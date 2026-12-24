#!/usr/bin/env python3
"""Mirror the public ProjectDiscovery Chaos bug-bounty subdomain archive.

Public entry points:
  * https://chaos-data.projectdiscovery.io/index.json  (program index + zip URLs)
  * https://chaos-data.projectdiscovery.io/<name>.zip  (one archive per program)
  * https://dns.projectdiscovery.io/dns/stats          (global live API counters)

The JSON API at dns.projectdiscovery.io requires an Authorization token; the
public archive above is anonymously downloadable and is what this script mirrors.

Usage:
    python3 scripts/collect_chaos.py              # reuse downloaded archives
    python3 scripts/collect_chaos.py --refresh    # fetch index/stats and all zips again
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import gzip
import hashlib
import io
import json
import os
import sys
import time
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "chaos"
NORM = ROOT / "normalized" / "chaos"
INDEX_URL = "https://chaos-data.projectdiscovery.io/index.json"
STATS_URL = "https://dns.projectdiscovery.io/dns/stats"
UA = {"User-Agent": "recon-dataset-collector/1.0"}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def encode_url(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(
        (p.scheme, p.netloc, urllib.parse.quote(p.path, safe="/"), p.query, p.fragment)
    )


def fetch_bytes(url: str, timeout: int = 120, method: str = "GET") -> tuple[bytes, dict]:
    enc = encode_url(url)
    last_err = None
    for attempt in range(4):
        try:
            req = urllib.request.Request(enc, headers=UA, method=method)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read() if method != "HEAD" else b""
                h = {k.lower(): v for k, v in r.headers.items()}
                return data, {
                    "requested_url": url,
                    "encoded_url": enc,
                    "final_url": r.geturl(),
                    "http_status": r.status,
                    "content_type": h.get("content-type"),
                    "last_modified": h.get("last-modified"),
                    "etag": h.get("etag"),
                    "content_length_header": h.get("content-length"),
                }
        except Exception as e:  # public CDN; bounded retries
            last_err = e
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"fetch failed for {enc}: {last_err!r}")


def fetch_small(url: str, path: Path, refresh: bool) -> dict:
    if refresh or not path.exists():
        data, info = fetch_bytes(url)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        rec = {
            "source_url": url,
            "encoded_url": info["encoded_url"],
            "final_url": info["final_url"],
            "local_path": str(path.relative_to(ROOT)),
            "fetched_at_utc": utcnow(),
            "http_status": info["http_status"],
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "last_modified": info["last_modified"],
            "etag": info["etag"],
            "content_type": info["content_type"],
        }
    else:
        data = path.read_bytes()
        rec = {
            "source_url": url,
            "encoded_url": encode_url(url),
            "final_url": encode_url(url),
            "local_path": str(path.relative_to(ROOT)),
            "fetched_at_utc": None,
            "http_status": 200,
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "last_modified": None,
            "etag": None,
            "content_type": None,
        }
    return rec


def safe_basename(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    name = urllib.parse.unquote(p.path.rsplit("/", 1)[-1])
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise ValueError(f"unsafe archive filename in URL: {url!r}")
    return name


def download_one(entry: dict, zips_dir: Path, refresh: bool) -> dict:
    url = entry["URL"]
    name = safe_basename(url)
    path = zips_dir / name
    rec = {
        "name": entry.get("name"),
        "source_url": url,
        "local_path": str(path.relative_to(ROOT)),
    }
    try:
        if refresh or not path.exists():
            data, info = fetch_bytes(url, timeout=180)
            path.write_bytes(data)
            rec.update(
                {
                    "fetched_at_utc": utcnow(),
                    "http_status": info["http_status"],
                    "encoded_url": info["encoded_url"],
                    "final_url": info["final_url"],
                    "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "last_modified": info["last_modified"],
                    "etag": info["etag"],
                    "content_type": info["content_type"],
                }
            )
        else:
            rec.update(
                {
                    "fetched_at_utc": None,
                    "http_status": 200,
                    "encoded_url": encode_url(url),
                    "final_url": encode_url(url),
                    "bytes": path.stat().st_size,
                    "sha256": sha256_file(path),
                    "last_modified": None,
                    "etag": None,
                    "content_type": None,
                }
            )
    except Exception as e:
        rec.update({"error": repr(e), "http_status": None, "bytes": 0, "sha256": None})
    return rec


def inspect_zip(path: Path) -> tuple[list[str], list[dict], list[str]]:
    """Validate CRC and return (hostnames, per-file stats, issues)."""
    hosts: list[str] = []
    files: list[dict] = []
    issues: list[str] = []
    try:
        with zipfile.ZipFile(path) as zf:
            bad = zf.testzip()
            if bad is not None:
                issues.append(f"CRC failure: {bad}")
            for info in zf.infolist():
                if info.is_dir():
                    continue
                raw = zf.read(info.filename)
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    text = raw.decode("utf-8", "replace")
                    issues.append(f"non-UTF8 bytes in {info.filename}")
                lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                hosts.extend(lines)
                files.append(
                    {
                        "file": info.filename,
                        "bytes": info.file_size,
                        "lines": len(lines),
                        "wildcard_lines": sum("*" in x for x in lines),
                        "nonascii_lines": sum(not x.isascii() for x in lines),
                    }
                )
    except Exception as e:
        issues.append(f"zip error: {e!r}")
    return hosts, files, issues


def host_key(h: str) -> str:
    # Conservative normalization for dedupe only; raw line is preserved separately.
    return h.strip().rstrip(".").lower()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args()
    RAW.mkdir(parents=True, exist_ok=True)
    NORM.mkdir(parents=True, exist_ok=True)
    zips_dir = RAW / "zips"
    zips_dir.mkdir(parents=True, exist_ok=True)

    idx_path = RAW / "index.json"
    stats_path = RAW / "stats.json"
    small_prov = [
        fetch_small(INDEX_URL, idx_path, args.refresh),
        fetch_small(STATS_URL, stats_path, args.refresh),
    ]
    index = json.loads(idx_path.read_text())
    stats = json.loads(stats_path.read_text())

    zip_prov_path = RAW / "zip-provenance.jsonl"
    existing: dict[str, dict] = {}
    if zip_prov_path.exists():
        for line in zip_prov_path.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                existing[r["source_url"]] = r

    def work(entry: dict) -> dict:
        url = entry["URL"]
        if not args.refresh and url in existing and existing[url].get("sha256"):
            return existing[url]
        return download_one(entry, zips_dir, args.refresh)

    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        zip_prov = list(ex.map(work, index))
    with zip_prov_path.open("w") as fh:
        for r in zip_prov:
            fh.write(json.dumps(r, ensure_ascii=True) + "\n")

    # Validate archives and normalize.
    program_rows: list[dict] = []
    bad_programs: list[dict] = []
    total_lines = 0
    total_unique_lines = 0
    wildcard_lines = 0
    leading_dot_lines = 0
    nonascii_lines = 0
    url_like_lines = 0
    count_mismatch = []
    global_unique: set[str] = set()
    global_dupe_extra = 0
    sub_gz_path = NORM / "chaos_subdomains.tsv.gz"
    with gzip.GzipFile(filename="", mode="wb", fileobj=sub_gz_path.open("wb"), mtime=0) as gz:
        with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as out:
            out.write("program\thostname\tarchive_file\n")
            for entry, prov in zip(index, zip_prov):
                raw_path = ROOT / prov["local_path"]
                name = entry.get("name")
                meta = {
                    "name": name,
                    "index_count": entry.get("count"),
                    "index_change": entry.get("change"),
                    "index_is_new": entry.get("is_new"),
                    "program_url": entry.get("program_url"),
                    "zip_url": entry.get("URL"),
                    "platform": entry.get("platform"),
                    "bounty": entry.get("bounty"),
                    "swag": entry.get("swag"),
                    "last_updated": entry.get("last_updated"),
                    "zip_bytes": prov.get("bytes"),
                    "zip_sha256": prov.get("sha256"),
                    "zip_http_status": prov.get("http_status"),
                    "zip_last_modified": prov.get("last_modified"),
                    "zip_etag": prov.get("etag"),
                    "zip_local_path": prov.get("local_path"),
                    "zip_error": prov.get("error"),
                }
                if prov.get("error") or not raw_path.exists():
                    meta.update({"zip_entries": 0, "txt_files": [], "line_count": 0, "unique_line_count": 0, "issues": ["download failed"]})
                    bad_programs.append({"name": name, "error": prov.get("error")})
                    program_rows.append(meta)
                    continue
                hosts, files, issues = inspect_zip(raw_path)
                if len(hosts) != entry.get("count"):
                    count_mismatch.append(
                        {"name": name, "index_count": entry.get("count"), "actual_lines": len(hosts)}
                    )
                keys = [host_key(h) for h in hosts]
                for h, k in zip(hosts, keys):
                    if "*" in h:
                        wildcard_lines += 1
                    if h.startswith("."):
                        leading_dot_lines += 1
                    if not h.isascii():
                        nonascii_lines += 1
                    if "://" in h or "/" in h:
                        url_like_lines += 1
                    out.write(f"{name}\t{h}\t{os.path.basename(prov['local_path'])}\n")
                    if k in global_unique:
                        global_dupe_extra += 1
                    else:
                        global_unique.add(k)
                total_lines += len(hosts)
                total_unique_lines += len(set(keys))
                meta.update(
                    {
                        "zip_entries": len(files),
                        "txt_files": [f["file"] for f in files],
                        "txt_file_stats": files,
                        "line_count": len(hosts),
                        "unique_line_count": len(set(keys)),
                        "issues": issues,
                    }
                )
                program_rows.append(meta)

    with (NORM / "programs.jsonl").open("w") as fh:
        for r in program_rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    with (NORM / "programs.csv").open("w", newline="") as fh:
        fields = [
            "name", "platform", "bounty", "swag", "last_updated", "index_count",
            "line_count", "unique_line_count", "zip_entries", "zip_bytes",
            "zip_sha256", "program_url", "zip_url",
        ]
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in program_rows:
            w.writerow(r)

    with gzip.GzipFile(filename="", mode="wb", fileobj=(NORM / "unique_hostnames.txt.gz").open("wb"), mtime=0) as gz:
        with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as out:
            for h in sorted(global_unique):
                out.write(h + "\n")

    summary = {
        "generated_at_utc": utcnow(),
        "index": {
            "url": INDEX_URL,
            "bytes": len(idx_path.read_bytes()),
            "sha256": sha256_file(idx_path),
            "last_modified": small_prov[0].get("last_modified"),
            "records": len(index),
            "sum_index_count": sum(int(r.get("count") or 0) for r in index),
            "zero_count_programs": sum(int(r.get("count") or 0) == 0 for r in index),
        },
        "stats_endpoint": stats,
        "archive_set": {
            "zip_files_ok": sum(1 for p in zip_prov if p.get("sha256")),
            "zip_errors": sum(1 for p in zip_prov if p.get("error")),
            "total_zip_bytes": sum(int(p.get("bytes") or 0) for p in zip_prov),
            "programs_with_issues": len(bad_programs),
            "programs_with_count_mismatch": len(count_mismatch),
            "count_mismatch_sample": count_mismatch[:20],
        },
        "parsed": {
            "total_hostname_lines": total_lines,
            "total_unique_hostnames_per_program_sum": total_unique_lines,
            "global_unique_hostnames": len(global_unique),
            "line_occurrences_beyond_first": global_dupe_extra,
            "wildcard_lines": wildcard_lines,
            "leading_dot_lines": leading_dot_lines,
            "nonascii_lines": nonascii_lines,
            "url_or_path_like_lines": url_like_lines,
        },
        "platform_counts": dict(Counter((r.get("platform") or "(blank)") for r in index).most_common()),
        "platform_subdomain_sums": {
            k: sum(int(r.get("count") or 0) for r in index if (r.get("platform") or "(blank)") == k)
            for k, _ in Counter((r.get("platform") or "(blank)") for r in index).most_common()
        },
        "bounty_true_programs": sum(bool(r.get("bounty")) for r in index),
        "swag_true_programs": sum(bool(r.get("swag")) for r in index),
        "top_programs_by_count": [
            {"name": r["name"], "count": r["count"], "platform": r.get("platform")}
            for r in sorted(index, key=lambda r: int(r.get("count") or 0), reverse=True)[:15]
        ],
        "elapsed_download_seconds": round(time.time() - t0, 1),
    }
    (NORM / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (NORM / "manifest.json").write_text(
        json.dumps(
            {
                "generated_at_utc": utcnow(),
                "small_raw": small_prov,
                "zip_provenance_path": "raw/chaos/zip-provenance.jsonl",
                "normalized_files": [
                    "programs.jsonl", "programs.csv", "chaos_subdomains.tsv.gz",
                    "unique_hostnames.txt.gz", "summary.json",
                ],
            },
            indent=2,
        )
        + "\n"
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
