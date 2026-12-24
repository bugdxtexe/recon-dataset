#!/usr/bin/env python3
"""Minimal stdlib-only asynchronous DNS liveness prober.

Sends one A query per hostname (falling back to AAAA/CNAME on NOERROR with no A answer),
using raw UDP DNS packets so that NXDOMAIN / NOERROR / timeout are distinguishable.
Optional wildcard-DNS detection: resolve a random label under a registrable domain and
flag the domain as wildcard if that random label resolves.

Usage:
  python3 scripts/dns_liveness.py --input hosts.txt --output results.csv.gz --workers 200
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import gzip
import json
import random
import socket
import struct
import sys
import time
from collections import Counter
from pathlib import Path

TYPE_A = 1
TYPE_CNAME = 5
TYPE_AAAA = 28
RCODE_NOERROR = 0
RCODE_NXDOMAIN = 3


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        b = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode("ascii")
        if len(b) > 63:
            raise ValueError("label too long")
        out.append(len(b))
        out += b
    out.append(0)
    return bytes(out)


def build_query(name: str, qtype: int, qid: int) -> bytes:
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", qtype, 1)


def _read_name(msg: bytes, off: int):
    labels = []
    jumped = False
    end = None
    seen = 0
    while True:
        if off >= len(msg):
            raise ValueError("truncated name")
        ln = msg[off]
        if ln == 0:
            off += 1
            if not jumped:
                end = off
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if not jumped:
                end = off + 2
            off = ptr
            jumped = True
            seen += 1
            if seen > 40:
                raise ValueError("compression loop")
            continue
        labels.append(msg[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels), (end if end is not None else off)


def parse_response(msg: bytes):
    if len(msg) < 12:
        raise ValueError("short response")
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", msg[:12])
    rcode = flags & 0xF
    off = 12
    for _ in range(qd):
        _, off = _read_name(msg, off)
        off += 4
    a, aaaa, cname = [], [], []
    for _ in range(an):
        _, off = _read_name(msg, off)
        if off + 10 > len(msg):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        if rtype == TYPE_A and rdlen == 4:
            a.append(socket.inet_ntoa(rdata))
        elif rtype == TYPE_AAAA and rdlen == 16:
            aaaa.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype == TYPE_CNAME:
            try:
                c, _ = _read_name(msg, off)
                if c:
                    cname.append(c)
            except Exception:
                pass
        off += rdlen
    return qid, rcode, a, aaaa, cname


class DnsProber:
    def __init__(self, resolvers, timeout: float = 2.0, workers: int = 200, attempts_per_resolver: int = 1):
        self.resolvers = [(r, 53) for r in resolvers]
        self.timeout = timeout
        self.workers = workers
        self.attempts = attempts_per_resolver

    async def _query(self, sock, host: str, qtype: int, loop) -> dict:
        last = "timeout"
        last_resp = None
        for _ in range(self.attempts):
            for addr in self.resolvers:
                qid = random.randrange(1, 65535)
                try:
                    pkt = build_query(host, qtype, qid)
                except Exception as e:
                    return {"status": "error", "error": repr(e)[:120]}
                try:
                    await loop.sock_sendto(sock, pkt, addr)
                    while True:
                        data, _src = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), timeout=self.timeout)
                        rid, rcode, a, aaaa, cname = parse_response(data)
                        if rid != qid:
                            continue
                        resp = {"status": "ok", "rcode": rcode, "a": a, "aaaa": aaaa, "cname": cname}
                        # SERVFAIL(2)/REFUSED(5)/FORMERR(1)/NOTIMP(4) are resolver-side failures: try the next resolver.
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

    async def _one_host(self, sock, host: str, loop) -> dict:
        out = {"hostname": host, "status": "", "ips": "", "cname": "", "rcode": ""}
        r = await self._query(sock, host, TYPE_A, loop)
        if r["status"] != "ok":
            out["status"] = r["status"]
            return out
        rcode = r["rcode"]
        if rcode == RCODE_NXDOMAIN:
            out["status"] = "nxdomain"
            out["rcode"] = "NXDOMAIN"
            return out
        if rcode != RCODE_NOERROR:
            out["status"] = f"rcode_{rcode}"
            out["rcode"] = str(rcode)
            return out
        ips = list(r["a"])
        cn = list(r["cname"])
        if not ips:
            r6 = await self._query(sock, host, TYPE_AAAA, loop)
            if r6["status"] == "ok" and r6["rcode"] == RCODE_NOERROR:
                ips += list(r6["aaaa"])
                cn += list(r6["cname"])
        out["ips"] = ";".join(ips)
        out["cname"] = ";".join(cn)
        out["rcode"] = "NOERROR"
        if ips:
            out["status"] = "resolved"
        elif cn:
            out["status"] = "cname_only"
        else:
            out["status"] = "noanswer"
        return out

    async def run(self, hosts: list[str]) -> list[dict]:
        loop = asyncio.get_running_loop()
        results: list[dict] = []
        queue: asyncio.Queue = asyncio.Queue()
        for h in hosts:
            queue.put_nowait(h)
        lock = asyncio.Lock()

        async def worker():
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            try:
                while True:
                    try:
                        h = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    res = await self._one_host(sock, h, loop)
                    async with lock:
                        results.append(res)
            finally:
                sock.close()

        await asyncio.gather(*[worker() for _ in range(self.workers)])
        return results


async def resolve_hosts(hosts: list[str], resolvers=None, timeout: float = 2.0, workers: int = 200) -> list[dict]:
    if resolvers is None:
        resolvers = ["8.8.8.8", "9.9.9.9", "1.1.1.1", "172.20.172.31"]
    p = DnsProber(resolvers, timeout=timeout, workers=workers)
    return await p.run(hosts)


async def wildcard_check(roots: list[str], resolvers=None, timeout: float = 2.0, workers: int = 200) -> dict[str, bool]:
    """For each registrable root, query a random label; return root -> wildcard_resolves."""
    if resolvers is None:
        resolvers = ["8.8.8.8", "9.9.9.9", "1.1.1.1", "172.20.172.31"]
    p = DnsProber(resolvers, timeout=timeout, workers=workers)
    rand = "zz-%08x" % random.randrange(1, 0xFFFFFFFF)
    hosts = [f"{rand}.{r}" for r in roots]
    res = await p.run(hosts)
    return {r: (x["status"] in ("resolved", "cname_only")) for r, x in zip(roots, res)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--workers", type=int, default=200)
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--resolvers", default="8.8.8.8,9.9.9.9,1.1.1.1,172.20.172.31")
    args = ap.parse_args()
    hosts = [l.strip() for l in open(args.input, encoding="utf-8") if l.strip()]
    t = time.time()
    res = asyncio.run(resolve_hosts(hosts, args.resolvers.split(","), args.timeout, args.workers))
    res.sort(key=lambda x: x["hostname"])
    with gzip.open(args.output, "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["hostname", "status", "ips", "cname", "rcode"], lineterminator="\n")
        w.writeheader()
        w.writerows(res)
    print(json.dumps({"hosts": len(hosts), "seconds": round(time.time() - t, 1), "counts": dict(Counter(x["status"] for x in res))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
