#!/usr/bin/env python3
"""Bounded, resumable snapshot from static Certificate Transparency names tiles.

Fetches the live Google CT log list, selects tiled logs, reads their checkpoints
and pulls the latest N names tiles per eligible log. A names tile contains
JSONL records (Timestamp, Subject, DNS SANs). Tile indexes use zero-padded
three-digit path groups; a partial final tile uses `.p/<width>`.

The harvest is resumable: already downloaded checkpoints and tile bodies under
raw/ct-names/ are reused unless --no-cache is passed. HTTP 429 is not retried
inside tile collection; the log is recorded as rate-limited and skipped so one
slow host cannot stall the bounded snapshot.

Outputs:
  raw/ct-names/log_list_v3.json
  raw/ct-names/checkpoints/<log>.txt
  raw/ct-names/tiles/<log>/<tile>.jsonl.gz
  raw/ct-names/provenance.jsonl
  normalized/ct-names/ct_names.jsonl.gz
  normalized/ct-names/ct_hostnames.tsv.gz
  normalized/ct-names/unique_hostnames.txt.gz
  normalized/ct-names/summary.json
  normalized/ct-names/manifest.json

Normalized semantics:
  * hostname is built from DNS SAN entries only (the subject CommonName and IP
    SANs stay in ct_names.jsonl.gz but are not promoted to hostnames): strip
    whitespace, lowercase, remove a trailing dot. Wildcard-shaped names stay
    distinct keys with their "*." label intact; they are never expanded.
  * ct_hostnames.tsv.gz has one row per (hostname, source_log), giving the
    occurrence count over sampled tile records and the earliest/latest record
    Timestamp in ms. It is deliberately per-log and is not deduplicated across
    logs; unique_hostnames.txt.gz is the global dedupe (wildcards included, with
    summary.hostnames.unique_hostnames_excluding_wildcards reported separately).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "ct-names"
NORM = ROOT / "normalized" / "ct-names"
LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
UA = "recon-dataset-collector/1.0"


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def file_mtime_utc(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat(timespec="seconds")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def tile_path(index: int) -> str:
    """C2SP static-ct tile index encoding: left-pad to a multiple of 3 digits."""
    s = str(index)
    s = "0" * ((-len(s)) % 3) + s
    groups = [s[i:i + 3] for i in range(0, len(s), 3)]
    return "/".join(("x" + g if i < len(groups) - 1 else g) for i, g in enumerate(groups))


def http_get(url: str, timeout: int = 30, accept: str | None = None):
    headers = {"User-Agent": UA}
    if accept:
        headers["Accept-Encoding"] = accept
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
            h = {k.lower(): v for k, v in r.headers.items()}
            return r.status, data, h, None
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read()
        except Exception:
            pass
        return e.code, body, {k.lower(): v for k, v in (e.headers or {}).items()}, f"HTTP {e.code} {e.reason}"


def get_short_backoff(url: str, retries: int = 1, accept: str | None = None):
    """GET with at most a few seconds of backoff on HTTP 429."""
    attempt = 0
    while True:
        status, body, headers, err = http_get(url, accept=accept)
        if status != 429 or attempt >= retries:
            return status, body, headers, err
        wait = min(3, int(headers.get("retry-after", "1") or 1)) if headers.get("retry-after", "1").isdigit() else 1
        time.sleep(max(1, wait))
        attempt += 1


def safe_text(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)


def decode_body(body: bytes, headers: dict) -> bytes:
    if headers.get("content-encoding", "").lower() == "gzip" or body[:2] == b"\x1f\x8b":
        return gzip.decompress(body)
    return body


def parse_tile(raw_body: bytes, headers: dict):
    decoded = decode_body(raw_body, headers)
    lines = decoded.decode("utf-8").splitlines()
    recs = []
    bad = 0
    keys = Counter()
    for line in lines:
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            recs.append(r)
            keys.update(r.keys())
        except Exception:
            bad += 1
    return recs, len(lines), bad, dict(keys)


def tile_filename(index: int, width: int) -> str:
    return f"{index:09d}" + (f".p{width}" if width != 256 else "") + ".jsonl.gz"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tiles", type=int, default=16, help="latest names tiles per eligible log")
    ap.add_argument("--no-cache", action="store_true", help="ignore previously downloaded raw checkpoints/tiles")
    args = ap.parse_args()
    if args.tiles < 1:
        ap.error("--tiles must be >= 1")
    RAW.mkdir(parents=True, exist_ok=True)
    NORM.mkdir(parents=True, exist_ok=True)
    (RAW / "tiles").mkdir(exist_ok=True)
    (RAW / "checkpoints").mkdir(exist_ok=True)

    # The log list is tiny and always fetched fresh.
    st, body, headers, err = get_short_backoff(LOG_LIST_URL, retries=2)
    if st != 200:
        raise SystemExit(f"log list fetch failed: {err} body={body[:200]!r}")
    ll_path = RAW / "log_list_v3.json"
    ll_path.write_bytes(body)
    log_list = json.loads(body)
    prov = [{
        "kind": "log_list", "url": LOG_LIST_URL, "local_path": str(ll_path.relative_to(ROOT)),
        "fetched_at_utc": utcnow(), "http_status": st, "bytes": len(body),
        "sha256": sha256(body), "last_modified": headers.get("last-modified"),
        "etag": headers.get("etag"), "content_type": headers.get("content-type"),
    }]

    tiled = []
    for op in log_list.get("operators", []):
        for log in op.get("tiled_logs") or []:
            tiled.append({
                "operator": op.get("name"), "operator_email": "; ".join(op.get("email") or []),
                "name": log.get("name"), "description": log.get("description"),
                "state": next(iter(log.get("state") or {}), None),
                "monitoring_url": log.get("monitoring_url"), "submission_url": log.get("submission_url"),
                "log_id": log.get("log_id"),
            })

    per_log = []
    all_records = []
    host_stats = {}
    summary = {
        "generated_at_utc": utcnow(),
        "log_list": {
            "url": LOG_LIST_URL, "version": log_list.get("version"),
            "log_list_timestamp": log_list.get("log_list_timestamp"),
            "operators": len(log_list.get("operators", [])), "tiled_logs": len(tiled),
        },
        "sampling": {"tiles_per_eligible_log": args.tiles, "selection": "latest N names tiles at snapshot time"},
        "logs": [],
    }

    for li, log in enumerate(tiled):
        base = (log["monitoring_url"] or "").rstrip("/")
        rec = {
            **log,
            "checkpoint_http": None,
            "checkpoint_cached": False,
            "tree_size": None,
            "eligible": False,
            "tiles_selected": 0,
            "tiles_fetched": 0,
            "records": 0,
            "dns_names_total": 0,
            "errors": [],
        }
        if not base:
            rec["errors"].append("no monitoring_url")
            summary["logs"].append(rec)
            continue

        cp_url = base + "/checkpoint"
        cpath = RAW / "checkpoints" / f"{safe_text(log['name'])}.txt"
        if not args.no_cache and cpath.exists():
            cbody = cpath.read_bytes()
            cp_st, cp_err, cp_cached, cp_fetched = 200, None, True, file_mtime_utc(cpath)
            ch = {}
        else:
            time.sleep(0.05)
            cp_st, cbody, ch, cp_err = get_short_backoff(cp_url, retries=1)
            cp_cached = False
            cp_fetched = utcnow()
            if cp_st == 200:
                cpath.write_bytes(cbody)
        rec["checkpoint_http"] = cp_st
        rec["checkpoint_cached"] = cp_cached
        prov.append({
            "kind": "checkpoint", "log_name": log["name"], "url": cp_url,
            "local_path": str(cpath.relative_to(ROOT)), "fetched_at_utc": cp_fetched,
            "http_status": cp_st, "bytes": len(cbody), "sha256": sha256(cbody),
            "cached_raw": cp_cached, "last_modified": ch.get("last-modified"),
            "etag": ch.get("etag"), "content_type": ch.get("content-type"),
        })
        if cp_st != 200:
            rec["errors"].append(f"checkpoint failed: {cp_err or cp_st}")
            summary["logs"].append(rec)
            print(f"[{li+1}/{len(tiled)}] {log['operator']:14} {log['name']:40} checkpoint failed {cp_st}", flush=True)
            continue
        cp_text = cbody.decode("utf-8", "replace")
        lines = cp_text.strip().splitlines()
        if len(lines) < 2 or not lines[1].strip().isdigit():
            rec["errors"].append("checkpoint parse failed")
            summary["logs"].append(rec)
            continue
        tree_size = int(lines[1].strip())
        rec["tree_size"] = tree_size
        rec["checkpoint_origin"] = lines[0].strip()
        rec["checkpoint_root"] = lines[2].strip() if len(lines) > 2 else None
        if tree_size <= 0:
            rec["errors"].append("empty log")
            summary["logs"].append(rec)
            continue

        last_idx = (tree_size - 1) // 256
        last_width = tree_size - last_idx * 256
        candidates = [(last_idx, last_width)]
        if last_width != 256:
            candidates.append((last_idx - 1, 256))

        candidate_success = None
        candidate_errors = []
        rate_limited = False
        for idx, width in candidates:
            if idx < 0:
                continue
            suffix = tile_path(idx) + (f".p/{width}" if width != 256 else "")
            url = base + "/tile/names/" + suffix
            tdir = RAW / "tiles" / safe_text(log["name"])
            tpath = tdir / tile_filename(idx, width)
            cached = (not args.no_cache) and tpath.exists()
            if cached:
                tbody = tpath.read_bytes()
                ce = "gzip" if tbody[:2] == b"\x1f\x8b" else None
                th = {"content-encoding": ce} if ce else {}
                st, fetched_at, terr = 200, file_mtime_utc(tpath), None
            else:
                time.sleep(0.08)
                st, tbody, th, terr = get_short_backoff(url, retries=0, accept="gzip")
                fetched_at = utcnow()
                if st != 200:
                    candidate_errors.append(f"{idx}/{width}: {terr or st}")
                    if st == 429:
                        rate_limited = True
                        break
                    continue
                tdir.mkdir(parents=True, exist_ok=True)
                tpath.write_bytes(tbody)
            candidate_success = {
                "idx": idx, "width": width, "url": url, "tbody": tbody, "th": th,
                "st": st, "cached": cached, "fetched_at": fetched_at, "tpath": tpath,
            }
            break

        if candidate_success is None:
            rec["errors"].extend(candidate_errors)
            if rate_limited:
                rec["errors"].append("rate limited (HTTP 429); skipped")
            summary["logs"].append(rec)
            print(f"[{li+1}/{len(tiled)}] {log['operator']:14} {log['name']:40} not eligible/failed: {rec['errors'][-1]}", flush=True)
            continue
        if candidate_errors:
            # e.g. the latest partial tail was not yet served; retain why we
            # fell back to the preceding full tile instead of silently hiding it.
            rec["fallback_candidate_errors"] = candidate_errors

        rec["eligible"] = True
        first = candidate_success
        idx0, width0 = first["idx"], first["width"]
        idxs = list(range(idx0, max(-1, idx0 - args.tiles), -1))
        for idx in idxs:
            width = width0 if idx == idx0 else 256
            url = base + "/tile/names/" + tile_path(idx) + (f".p/{width}" if width != 256 else "")
            tdir = RAW / "tiles" / safe_text(log["name"])
            tpath = tdir / tile_filename(idx, width)
            rec["tiles_selected"] += 1
            if idx == idx0:
                tbody, th, st, cached, fetched_at = (first["tbody"], first["th"], first["st"],
                                                     first["cached"], first["fetched_at"])
            else:
                cached = (not args.no_cache) and tpath.exists()
                if cached:
                    tbody = tpath.read_bytes()
                    ce = "gzip" if tbody[:2] == b"\x1f\x8b" else None
                    th = {"content-encoding": ce} if ce else {}
                    st, fetched_at = 200, file_mtime_utc(tpath)
                else:
                    time.sleep(0.08)
                    st, tbody, th, terr = get_short_backoff(url, retries=0, accept="gzip")
                    fetched_at = utcnow()
                    if st != 200:
                        rec["errors"].append(f"tile {idx}/{width}: HTTP {st}")
                        if st == 429:
                            rec["rate_limited"] = True
                            break
                        if sum(e.startswith("tile ") for e in rec["errors"]) >= 3:
                            break
                        continue
                    tdir.mkdir(parents=True, exist_ok=True)
                    tpath.write_bytes(tbody)

            rec["tiles_fetched"] += 1
            decoded = decode_body(tbody, th)
            recs, nlines, bad, keys = parse_tile(tbody, th)
            prov.append({
                "kind": "tile", "log_name": log["name"], "operator": log["operator"],
                "tile_index": idx, "expected_records": width, "url": url,
                "local_path": str(tpath.relative_to(ROOT)), "fetched_at_utc": fetched_at,
                "http_status": st, "cached_raw": cached,
                "content_encoding": th.get("content-encoding"),
                "content_type": th.get("content-type"), "bytes_downloaded": len(tbody),
                "bytes_decoded": len(decoded), "sha256_downloaded": sha256(tbody),
                "last_modified": th.get("last-modified"), "etag": th.get("etag"),
                "parsed_records": len(recs), "jsonl_lines": nlines,
                "json_parse_errors": bad, "schema_keys": keys,
            })
            rec["records"] += len(recs)
            if len(recs) != width:
                rec["errors"].append(f"tile {idx}/{width}: parsed {len(recs)} records (expected {width})")
            if bad:
                rec["errors"].append(f"tile {idx}/{width}: {bad} JSON errors")
            for r in recs:
                ts = r.get("Timestamp")
                dns = r.get("DNS") or []
                subject = r.get("Subject") or {}
                cn = subject.get("CommonName") if isinstance(subject, dict) else None
                norm_names = []
                for d in dns:
                    if not isinstance(d, str):
                        continue
                    n = d.strip().lower().rstrip(".")
                    if n:
                        norm_names.append(n)
                        key = (n, log["name"])
                        st_host = host_stats.get(key)
                        if st_host is None:
                            st_host = {"occurrences": 0, "earliest_ms": None, "latest_ms": None, "operator": log["operator"]}
                            host_stats[key] = st_host
                        st_host["occurrences"] += 1
                        if isinstance(ts, int):
                            st_host["earliest_ms"] = ts if st_host["earliest_ms"] is None else min(st_host["earliest_ms"], ts)
                            st_host["latest_ms"] = ts if st_host["latest_ms"] is None else max(st_host["latest_ms"], ts)
                rec["dns_names_total"] += len(norm_names)
                all_records.append({
                    "source_log": log["name"], "operator": log["operator"],
                    "state_at_collection": log["state"], "tile_index": idx,
                    "timestamp_ms": ts, "subject_cn": cn, "dns_names": norm_names,
                })
        summary["logs"].append(rec)
        print(f"[{li+1}/{len(tiled)}] {log['operator']:14} {log['name']:40} tree={tree_size:>12} tiles={rec['tiles_fetched']}/{rec['tiles_selected']} records={rec['records']} errors={len(rec['errors'])}", flush=True)

    (RAW / "provenance.jsonl").write_text("\n".join(json.dumps(p, ensure_ascii=True) for p in prov) + "\n")
    with gzip.GzipFile(filename="", mode="wb", fileobj=(NORM / "ct_names.jsonl.gz").open("wb"), mtime=0) as gz:
        with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as out:
            for r in all_records:
                out.write(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n")
    with gzip.GzipFile(filename="", mode="wb", fileobj=(NORM / "ct_hostnames.tsv.gz").open("wb"), mtime=0) as gz:
        with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as out:
            out.write("hostname\tsource_log\toperator\tearliest_timestamp_ms\tlatest_timestamp_ms\toccurrences\n")
            for (host, log_name), st_host in sorted(host_stats.items()):
                out.write(f"{host}\t{log_name}\t{st_host['operator']}\t{st_host['earliest_ms'] if st_host['earliest_ms'] is not None else ''}\t{st_host['latest_ms'] if st_host['latest_ms'] is not None else ''}\t{st_host['occurrences']}\n")
    unique_hosts = sorted({k[0] for k in host_stats})
    with gzip.GzipFile(filename="", mode="wb", fileobj=(NORM / "unique_hostnames.txt.gz").open("wb"), mtime=0) as gz:
        with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as out:
            for h in unique_hosts:
                out.write(h + "\n")

    eligible = [r for r in summary["logs"] if r.get("eligible") and r.get("tiles_fetched", 0) > 0]
    ts_all = [r.get("timestamp_ms") for r in all_records if isinstance(r.get("timestamp_ms"), int)]
    gh = defaultdict(lambda: {"occurrences": 0, "logs": set(), "earliest_ms": None, "latest_ms": None})
    for (host, log_name), st_host in host_stats.items():
        g = gh[host]
        g["occurrences"] += st_host["occurrences"]
        g["logs"].add(log_name)
        for k in ("earliest_ms", "latest_ms"):
            if st_host[k] is not None:
                g[k] = st_host[k] if g[k] is None else (min if k == "earliest_ms" else max)(g[k], st_host[k])
    wildcard_hosts = sorted(h for h in gh if "*" in h)
    nonwildcard_hosts = sorted(h for h in gh if "*" not in h)
    nonascii_hosts = sorted(h for h in gh if not h.isascii())
    invalid_like = sorted(h for h in gh if (" " in h or "/" in h or not h))
    summary["eligibility"] = {
        "tiled_logs_probed": len(tiled),
        "eligible_logs": len(eligible),
        "eligible_by_state": dict(Counter(r["state"] for r in eligible)),
        "eligible_log_names": [r["name"] for r in eligible],
        "ineligible_or_failed": [{"name": r["name"], "first_errors": r["errors"][:3]} for r in summary["logs"] if not r.get("eligible")],
        "partially_collected_rate_limited": [
            {"name": r["name"], "tiles_fetched": r["tiles_fetched"], "tiles_selected": r["tiles_selected"], "errors": r["errors"][:4]}
            for r in eligible if r.get("rate_limited") or r["tiles_fetched"] < r["tiles_selected"]
        ],
    }
    summary["tiles"] = {
        "tiles_fetched": sum(r["tiles_fetched"] for r in eligible),
        "tiles_selected": sum(r["tiles_selected"] for r in eligible),
        "parsed_records": sum(r["records"] for r in eligible),
        "dns_name_occurrences": sum(r["dns_names_total"] for r in eligible),
        "per_log_tile_counts": {r["name"]: r["tiles_fetched"] for r in eligible},
        "logs_with_errors": [{"name": r["name"], "errors": r["errors"][:5]} for r in eligible if r["errors"]],
    }
    summary["hostnames"] = {
        "global_unique": len(unique_hosts),
        "per_log_unique_sum": len(host_stats),
        "hosts_in_multiple_logs": sum(1 for g in gh.values() if len(g["logs"]) > 1),
        "wildcard_hosts": len(wildcard_hosts),
        "wildcard_examples": wildcard_hosts[:10],
        "unique_hostnames_excluding_wildcards": len(nonwildcard_hosts),
        "nonascii_hosts": len(nonascii_hosts),
        "nonascii_examples": nonascii_hosts[:10],
        "invalid_like_hosts": len(invalid_like),
        "invalid_like_examples": invalid_like[:10],
        "timestamp_ms_min": min(ts_all) if ts_all else None,
        "timestamp_ms_max": max(ts_all) if ts_all else None,
        "timestamp_min_utc": datetime.fromtimestamp(min(ts_all) / 1000, timezone.utc).isoformat() if ts_all else None,
        "timestamp_max_utc": datetime.fromtimestamp(max(ts_all) / 1000, timezone.utc).isoformat() if ts_all else None,
        "top_hosts_by_occurrences": [
            {"hostname": h, "occurrences": g["occurrences"], "logs": len(g["logs"])}
            for h, g in sorted(gh.items(), key=lambda kv: kv[1]["occurrences"], reverse=True)[:15]
        ],
    }
    summary["generated_at_utc_end"] = utcnow()
    (NORM / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    (NORM / "manifest.json").write_text(json.dumps({
        "generated_at_utc": utcnow(),
        "raw_log_list": {"path": "raw/ct-names/log_list_v3.json", "sha256": sha256(body), "bytes": len(body)},
        "raw_provenance": "raw/ct-names/provenance.jsonl",
        "normalized_files": ["ct_names.jsonl.gz", "ct_hostnames.tsv.gz", "unique_hostnames.txt.gz", "summary.json"],
    }, indent=2) + "\n")
    print(json.dumps({k: summary[k] for k in ["log_list", "sampling", "eligibility", "tiles", "hostnames"]}, indent=2, ensure_ascii=False)[:8000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
