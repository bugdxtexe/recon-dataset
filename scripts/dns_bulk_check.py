#!/usr/bin/env python3
"""Streaming bulk DNS liveness prober (stdlib raw-UDP) for multi-million hostname lists.

Each worker owns a UDP socket and pulls hostnames from a queue; results are written
incrementally to a gzip CSV so memory stays flat. A query is an A lookup; on NOERROR
without A an AAAA lookup is attempted (CNAME recorded). Statuses: resolved, cname_only,
nxdomain, noanswer, timeout, rcode_2/rcode_5/... , error:*.

Usage:
  python3 scripts/dns_bulk_check.py --input hosts.txt.gz --output out.csv.gz --workers 600 --timeout 2
  python3 scripts/dns_bulk_check.py --input hosts.txt.gz --output out.csv.gz --retry-only out.csv.gz
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import gzip
import io
import json
import random
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dns_liveness as dl


def open_text(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, "rt", encoding="utf-8")


async def _worker(hosts_iter, out_queue, lock, resolvers, timeout, workers_sem):
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    try:
        while True:
            async with workers_sem:
                try:
                    h = next(hosts_iter)
                except StopIteration:
                    return
            if not h:
                continue
            r = await _one(sock, h, loop, resolvers, timeout)
            await out_queue.put(r)
    finally:
        sock.close()


async def _query(sock, host, qtype, loop, resolvers, timeout):
    last = "timeout"
    last_resp = None
    for addr in resolvers:
        qid = random.randrange(1, 65535)
        try:
            pkt = dl.build_query(host, qtype, qid)
        except Exception as e:
            return {"status": "error", "error": repr(e)[:80]}
        try:
            await loop.sock_sendto(sock, pkt, addr)
            while True:
                data, _src = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), timeout=timeout)
                rid, rcode, a, aaaa, cname = dl.parse_response(data)
                if rid != qid:
                    continue
                resp = {"status": "ok", "rcode": rcode, "a": a, "aaaa": aaaa, "cname": cname}
                if rcode in (1, 2, 4, 5):
                    last_resp = resp
                    break
                return resp
        except asyncio.TimeoutError:
            last = "timeout"
        except ConnectionRefusedError:
            last = "connection_refused"
        except Exception as e:
            last = "error:" + type(e).__name__
    if last_resp is not None:
        return last_resp
    return {"status": last}


async def _one(sock, host, loop, resolvers, timeout):
    out = {"hostname": host, "status": "", "ips": "", "cname": "", "rcode": ""}
    r = await _query(sock, host, dl.TYPE_A, loop, resolvers, timeout)
    if r["status"] != "ok":
        out["status"] = r["status"]
        return out
    rcode = r["rcode"]
    if rcode == dl.RCODE_NXDOMAIN:
        out["status"] = "nxdomain"
        out["rcode"] = "NXDOMAIN"
        return out
    if rcode != dl.RCODE_NOERROR:
        out["status"] = f"rcode_{rcode}"
        out["rcode"] = str(rcode)
        return out
    ips = list(r["a"])
    cn = list(r["cname"])
    if not ips:
        r6 = await _query(sock, host, dl.TYPE_AAAA, loop, resolvers, timeout)
        if r6["status"] == "ok" and r6["rcode"] == dl.RCODE_NOERROR:
            ips += list(r6["aaaa"])
            cn += list(r6["cname"])
    out["ips"] = ";".join(ips)
    out["cname"] = ";".join(cn)
    out["rcode"] = "NOERROR"
    out["status"] = "resolved" if ips else ("cname_only" if cn else "noanswer")
    return out


async def run(input_path: str, output_path: str, workers: int, timeout: float, resolvers, limit: int = 0, progress_every: int = 100000):
    t0 = time.time()
    fh = open_text(input_path)
    it = (l.strip().lower() for l in fh if l.strip())
    sem = asyncio.Semaphore(workers)
    q: asyncio.Queue = asyncio.Queue(maxsize=workers * 8)
    lock = asyncio.Lock()
    done = 0
    counts = {}
    out_f = gzip.open(output_path, "wt", encoding="utf-8", newline="") if output_path.endswith(".gz") else open(output_path, "wt", encoding="utf-8", newline="")
    w = csv.writer(out_f, lineterminator="\n")
    w.writerow(["hostname", "status", "ips", "cname", "rcode"])
    tasks = [asyncio.create_task(_worker(it, q, lock, resolvers, timeout, sem)) for _ in range(workers)]
    try:
        while True:
            if all(t.done() for t in tasks) and q.empty():
                break
            try:
                r = await asyncio.wait_for(q.get(), timeout=0.5)
            except asyncio.TimeoutError:
                continue
            w.writerow([r["hostname"], r["status"], r["ips"], r["cname"], r["rcode"]])
            counts[r["status"]] = counts.get(r["status"], 0) + 1
            done += 1
            if done % progress_every == 0:
                el = time.time() - t0
                print(f"  {done:,} done ({done/el:.0f}/s, {el:.0f}s) {dict(sorted(counts.items(), key=lambda x: -x[1])[:6])}", flush=True)
            if limit and done >= limit:
                break
        await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        out_f.close()
        fh.close()
    el = time.time() - t0
    print(json.dumps({"done": done, "seconds": round(el, 1), "rate_per_s": round(done / el, 1) if el else None, "counts": counts}), flush=True)


def retry_pass(input_path: str, output_path: str, workers: int, timeout: float, resolvers):
    """Re-query hosts whose status is timeout/rcode_*/error and merge into a new file."""
    rows = []
    retry = []
    with gzip.open(input_path, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            rows.append(r)
            if r["status"] in ("timeout", "connection_refused") or r["status"].startswith(("rcode_", "error")):
                retry.append(r["hostname"])
    print(f"retry hosts: {len(retry):,}", flush=True)
    if not retry:
        # just copy
        with gzip.open(output_path, "wt", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["hostname", "status", "ips", "cname", "rcode"], lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        return
    tmp_in = "/tmp/dns_bulk_retry_in.txt"
    with open(tmp_in, "w", encoding="utf-8") as f:
        f.write("\n".join(retry) + "\n")
    tmp_out = "/tmp/dns_bulk_retry_out.csv.gz"
    asyncio.run(run(tmp_in, tmp_out, max(50, workers // 2), timeout, resolvers))
    new = {}
    with gzip.open(tmp_out, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["status"] in ("resolved", "cname_only", "nxdomain", "noanswer"):
                new[r["hostname"]] = r
    merged = 0
    for r in rows:
        if r["hostname"] in new:
            r.update(new[r["hostname"]])
            merged += 1
    with gzip.open(output_path, "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["hostname", "status", "ips", "cname", "rcode"], lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(f"merged improved results: {merged:,}", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--workers", type=int, default=600)
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--resolvers", default="8.8.8.8,9.9.9.9,1.1.1.1")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--retry-pass", action="store_true", help="retry timeout/error hosts from --input and write merged --output")
    args = ap.parse_args()
    resolvers = [(r, 53) for r in args.resolvers.split(",")]
    if args.retry_pass:
        retry_pass(args.input, args.output, args.workers, args.timeout, resolvers)
    else:
        asyncio.run(run(args.input, args.output, args.workers, args.timeout, resolvers, args.limit))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
