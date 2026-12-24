#!/usr/bin/env python3
"""Collect and normalize domain-ranking universes and DNS/CT/crawl registries.

Raw artifacts stay byte-identical under raw/domains/. Normalized files:
  normalized/domains/tranco_top1m.csv.gz
  normalized/domains/umbrella_top1m.csv.gz
  normalized/domains/majestic_million.csv.gz
  normalized/domains/openpagerank_top10m.csv.gz
  normalized/domains/domain_seed_union.tsv.gz
  normalized/domains/ct_logs.csv
  normalized/domains/common_crawl_crawls.csv
  normalized/domains/common_crawl_latest_warc_paths.txt.gz
  normalized/domains/public_suffix_rules.txt.gz
  normalized/domains/summary.json
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "domains"
NORM = ROOT / "normalized" / "domains"
UA = {"User-Agent": "recon-dataset-collector/1.0"}

SOURCES = [
    ("tranco_top1m.csv.zip", "https://tranco-list.eu/top-1m.csv.zip"),
    ("umbrella_top1m.csv.zip", "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"),
    ("majestic_million.csv", "https://downloads.majestic.com/majestic_million.csv"),
    ("openpagerank_top10m.csv.zip", "https://download.openpagerank.net/top10milliondomains.csv.zip"),
    ("ct_log_list_v3.json", "https://www.gstatic.com/ct/log_list/v3/log_list.json"),
    ("common_crawl_collinfo.json", "https://index.commoncrawl.org/collinfo.json"),
    ("public_suffix_list.dat", "https://publicsuffix.org/list/public_suffix_list.dat"),
]


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def iso_from_mtime(path: Path) -> str:
    return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc).isoformat(timespec="seconds")


def read_prior_provenance() -> dict[str, dict]:
    path = RAW / "provenance.json"
    if not path.exists():
        return {}
    try:
        prior = json.loads(path.read_text())
    except (OSError, ValueError):
        return {}
    if isinstance(prior, dict):
        prior = prior.get("raw", [])
    if not isinstance(prior, list):
        return {}
    return {r["local_path"]: r for r in prior if isinstance(r, dict) and r.get("local_path")}


def request(url: str, method: str = "GET") -> tuple[bytes, dict]:
    req = urllib.request.Request(url, headers=UA, method=method)
    with urllib.request.urlopen(req, timeout=300) as r:
        data = r.read() if method != "HEAD" else b""
        h = {k.lower(): v for k, v in r.headers.items()}
        return data, {
            "http_status": r.status,
            "final_url": r.geturl(),
            "content_type": h.get("content-type"),
            "last_modified": h.get("last-modified"),
            "etag": h.get("etag"),
            "content_length": h.get("content-length"),
        }


def ensure_raw(path: Path, url: str, refresh: bool, prior: dict | None = None) -> dict:
    """Download only when needed; on reuse keep capture headers and revalidate with HEAD.

    `fetched_at_utc` is the download-completion time (http path or raw-file mtime when
    reconstructing an earlier capture). HEAD at reuse time records `revalidated_utc`,
    `head_http_status` and whether upstream's headers still match the captured ones; the
    captured metadata (`http_status`, `last_modified`, `etag`, `content_length`) is kept
    so provenance continues to describe the bytes actually stored under raw/.
    """
    prev = prior or {}
    rel = str(path.relative_to(ROOT))
    if refresh or not path.exists():
        data, info = request(url)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        now = utcnow()
        return {
            "source_url": url,
            "local_path": rel,
            "fetched_at_utc": now,
            "fetched_at_basis": "download_completion",
            **info,
            "bytes": len(data),
            "sha256": sha256(data),
            "revalidated_utc": now,
            "revalidation_status": "downloaded",
            "head_http_status": None,
        }

    data = path.read_bytes()
    try:
        head_info = request(url, method="HEAD")[1]
        head_status = head_info.get("http_status")
        differs = head_status != 200 or any(
            prev.get(k) is not None and head_info.get(k) != prev.get(k)
            for k in ("etag", "last_modified", "content_length")
        )
        revalidation = "upstream_changed_or_head_differs" if differs else "unchanged"
    except Exception as e:
        head_info = {"final_url": url, "head_error": repr(e)}
        head_status = None
        revalidation = "head_failed"

    fetched_at = prev.get("fetched_at_utc")
    basis = prev.get("fetched_at_basis")
    if not fetched_at:
        fetched_at = iso_from_mtime(path)
        basis = "raw_file_mtime_download_completion"
    rec = {
        "source_url": url,
        "local_path": rel,
        "fetched_at_utc": fetched_at,
        "fetched_at_basis": basis or "unknown",
        **{k: prev.get(k, head_info.get(k)) for k in
           ("http_status", "final_url", "content_type", "last_modified", "etag", "content_length")},
        "bytes": len(data),
        "sha256": sha256(data),
        "revalidated_utc": utcnow(),
        "revalidation_status": revalidation,
        "head_http_status": head_status,
        "head_last_modified": head_info.get("last_modified"),
        "head_etag": head_info.get("etag"),
        "head_content_length": head_info.get("content_length"),
    }
    return rec


def gz_text(path: Path):
    return io.TextIOWrapper(
        gzip.GzipFile(filename="", mode="wb", fileobj=path.open("wb"), mtime=0),
        encoding="utf-8",
        newline="",
    )


def norm_domain(d: str) -> str:
    return d.strip().lower().rstrip(".")


def parse_tranco(path: Path, out_path: Path):
    seen: set[str] = set()
    ranks: dict[str, int] = {}
    raw_rows = 0
    changed = 0
    bad = 0
    rmin = rmax = None
    with zipfile.ZipFile(path) as zf:
        member = zf.namelist()[0]
        with zf.open(member) as fh, gzip.open(out_path, "wt", encoding="utf-8", newline="") as out:
            w = csv.writer(out)
            w.writerow(["rank", "domain"])
            for row in csv.reader(io.TextIOWrapper(fh, encoding="utf-8-sig", newline="")):
                if not row or not any(x.strip() for x in row):
                    continue
                raw_rows += 1
                try:
                    rank = int(row[0])
                    dom = row[1].strip()
                except Exception:
                    bad += 1
                    continue
                rmin = rank if rmin is None else min(rmin, rank)
                rmax = rank if rmax is None else max(rmax, rank)
                changed += norm_domain(dom) != dom
                key = norm_domain(dom)
                seen.add(key)
                ranks[key] = rank
                w.writerow([rank, dom])
    return {"rows": raw_rows, "unique_normalized_domains": len(seen), "bad_rows": bad,
            "normalization_changed": changed, "rank_min": rmin, "rank_max": rmax}, seen, ranks


def parse_umbrella(path: Path, out_path: Path):
    seen: set[str] = set()
    ranks: dict[str, int] = {}
    raw_rows = 0
    changed = 0
    bad = 0
    rmin = rmax = None
    with zipfile.ZipFile(path) as zf:
        member = zf.namelist()[0]
        with zf.open(member) as fh, gzip.open(out_path, "wt", encoding="utf-8", newline="") as out:
            w = csv.writer(out)
            w.writerow(["rank", "domain"])
            for row in csv.reader(io.TextIOWrapper(fh, encoding="utf-8-sig", newline="")):
                if not row or not any(x.strip() for x in row):
                    continue
                raw_rows += 1
                try:
                    rank = int(row[0])
                    dom = row[1].strip()
                except Exception:
                    bad += 1
                    continue
                rmin = rank if rmin is None else min(rmin, rank)
                rmax = rank if rmax is None else max(rmax, rank)
                changed += norm_domain(dom) != dom
                key = norm_domain(dom)
                seen.add(key)
                ranks[key] = rank
                w.writerow([rank, dom])
    return {"rows": raw_rows, "unique_normalized_domains": len(seen), "bad_rows": bad,
            "normalization_changed": changed, "rank_min": rmin, "rank_max": rmax}, seen, ranks


def parse_majestic(path: Path, out_path: Path):
    seen: set[str] = set()
    ranks: dict[str, int] = {}
    raw_rows = 0
    bad = 0
    changed = 0
    header = None
    rows: list[list[str]] = []
    with path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh)
        for row in reader:
            if not row or not any(x.strip() for x in row):
                continue
            if header is None:
                header = [x.strip() for x in row]
                continue
            rows.append(row)
    idx = {name: i for i, name in enumerate(header or [])}
    want = ["GlobalRank", "TldRank", "Domain", "TLD", "RefSubNets", "RefIPs",
            "IDN_Domain", "IDN_TLD", "PrevGlobalRank", "PrevTldRank",
            "PrevRefSubNets", "PrevRefIPs"]
    out_header = ["global_rank", "tld_rank", "domain", "tld", "ref_subnets", "ref_ips",
                  "idn_domain", "idn_tld", "prev_global_rank", "prev_tld_rank",
                  "prev_ref_subnets", "prev_ref_ips"]
    with gzip.open(out_path, "wt", encoding="utf-8", newline="") as out:
        w = csv.writer(out)
        w.writerow(out_header)
        for row in rows:
            d = row[idx["Domain"]].strip()
            if not d:
                bad += 1
                continue
            raw_rows += 1
            changed += norm_domain(d) != d
            key = norm_domain(d)
            seen.add(key)
            try:
                ranks[key] = int(row[idx["GlobalRank"]])
            except (KeyError, ValueError, IndexError):
                pass
            w.writerow([row[idx[c]].strip() if c in idx and idx[c] < len(row) else "" for c in want])
    return {"rows": raw_rows, "raw_csv_header": header, "unique_normalized_domains": len(seen),
            "bad_rows": bad, "normalization_changed": changed}, seen, ranks


def parse_openpagerank(path: Path, out_path: Path, union: dict, src_index: int) -> tuple[dict, set[str]]:
    seen: set[str] = set()
    raw_rows = 0
    bad = 0
    changed = 0
    rmin = rmax = None
    with zipfile.ZipFile(path) as zf:
        member = zf.namelist()[0]
        with zf.open(member) as fh, gzip.open(out_path, "wt", encoding="utf-8", newline="") as out:
            tr = io.TextIOWrapper(fh, encoding="utf-8-sig", newline="")
            reader = csv.reader(tr)
            w = csv.writer(out)
            header = None
            for row in reader:
                if not row or not any(x.strip() for x in row):
                    continue
                if header is None:
                    header = row
                    w.writerow(["rank", "domain", "extension", "open_page_rank", "referring_domains"])
                    continue
                if len(row) < 5:
                    bad += 1
                    continue
                raw_rows += 1
                try:
                    rank = int(row[0])
                    rmin = rank if rmin is None else min(rmin, rank)
                    rmax = rank if rmax is None else max(rmax, rank)
                except Exception:
                    bad += 1
                    continue
                dom = row[1].strip()
                key = norm_domain(dom)
                if not key:
                    bad += 1
                    continue
                changed += key != dom
                seen.add(key)
                w.writerow([rank, dom, row[2].strip(), row[3].strip(), row[4].strip()])
                union.setdefault(key, [None, None, None, None])[src_index] = rank
    return {"rows": raw_rows, "raw_csv_header": header, "unique_normalized_domains": len(seen),
            "bad_rows": bad, "normalization_changed": changed, "rank_min": rmin, "rank_max": rmax}, seen


def add_simple_union(seen: set[str], union: dict, src_index: int, rank_map: dict[str, int] | None = None):
    for d in seen:
        union.setdefault(d, [None, None, None, None])[src_index] = (rank_map or {}).get(d)


def parse_rank_zip(path: Path, out_path: Path) -> tuple[dict, set[str], dict[str, int]]:
    seen: set[str] = set()
    ranks: dict[str, int] = {}
    raw_rows = 0
    bad = 0
    rmin = rmax = None
    changed = 0
    with zipfile.ZipFile(path) as zf:
        member = zf.namelist()[0]
        with zf.open(member) as fh, gzip.open(out_path, "wt", encoding="utf-8", newline="") as out:
            w = csv.writer(out)
            w.writerow(["rank", "domain"])
            for row in csv.reader(io.TextIOWrapper(fh, encoding="utf-8-sig", newline="")):
                if not row or not any(x.strip() for x in row):
                    continue
                raw_rows += 1
                try:
                    rank = int(row[0])
                    dom = row[1].strip()
                except Exception:
                    bad += 1
                    continue
                rmin = rank if rmin is None else min(rmin, rank)
                rmax = rank if rmax is None else max(rmax, rank)
                key = norm_domain(dom)
                changed += key != dom
                seen.add(key)
                ranks[key] = rank
                w.writerow([rank, dom])
    return {"rows": raw_rows, "unique_normalized_domains": len(seen), "bad_rows": bad,
            "normalization_changed": changed, "rank_min": rmin, "rank_max": rmax}, seen, ranks


def normalize_ct_logs(path: Path, out_path: Path) -> dict:
    data = json.loads(path.read_text())
    n_ops = len(data.get("operators", []))
    rows = []
    for op in data.get("operators", []):
        for kind in ("logs", "tiled_logs"):
            for log in op.get(kind) or []:
                state_obj = log.get("state") or {}
                state_name = next(iter(state_obj), None) if isinstance(state_obj, dict) else None
                state_info = state_obj.get(state_name, {}) if state_name else {}
                fth = state_info.get("final_tree_head") if isinstance(state_info, dict) else None
                fth = fth if isinstance(fth, dict) else {}
                ti = log.get("temporal_interval") or {}
                rows.append(
                    {
                        "operator": op.get("name"),
                        "operator_email": "; ".join(op.get("email") or []) if isinstance(op.get("email"), list) else op.get("email"),
                        "log_kind": "legacy" if kind == "logs" else "tiled",
                        "name": log.get("name"),
                        "description": log.get("description"),
                        "url": log.get("url") or log.get("monitoring_url") or log.get("submission_url"),
                        "submission_url": log.get("submission_url"),
                        "monitoring_url": log.get("monitoring_url"),
                        "state": state_name,
                        "state_timestamp": state_info.get("timestamp") if isinstance(state_info, dict) else None,
                        "final_tree_size": fth.get("tree_size"),
                        "temporal_start": ti.get("start_inclusive"),
                        "temporal_end": ti.get("end_exclusive"),
                        "mmd": log.get("mmd"),
                        "log_id": log.get("log_id"),
                    }
                )
    fields = ["operator", "operator_email", "log_kind", "name", "description", "url",
              "submission_url", "monitoring_url", "state", "state_timestamp",
              "final_tree_size", "temporal_start", "temporal_end", "mmd", "log_id"]
    with out_path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    return {
        "log_list_version": data.get("version"),
        "log_list_timestamp": data.get("log_list_timestamp"),
        "operators": n_ops,
        "legacy_logs": sum(r["log_kind"] == "legacy" for r in rows),
        "tiled_logs": sum(r["log_kind"] == "tiled" for r in rows),
        "total_logs": len(rows),
        "states": dict(Counter(r["state"] for r in rows)),
        "operators_rows": [{"name": op.get("name"), "email": op.get("email"),
                            "legacy_logs": len(op.get("logs") or []),
                            "tiled_logs": len(op.get("tiled_logs") or [])}
                           for op in data.get("operators", [])],
    }


def normalize_common_crawl(coll_path: Path, warc_gz_path: Path, out_csv: Path, out_warc_gz: Path) -> dict:
    coll = json.loads(coll_path.read_text())
    fields = ["id", "name", "timegate", "cdx_api", "from", "to"]
    with out_csv.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for c in coll:
            w.writerow({k: c.get(k) for k in fields})
    paths = []
    with gzip.open(warc_gz_path, "rt", encoding="utf-8") as fh:
        for line in fh:
            p = line.strip()
            if p:
                paths.append(p)
    with gzip.open(out_warc_gz, "wt", encoding="utf-8", newline="") as fh:
        fh.write("\n".join(paths) + "\n")
    latest = max(coll, key=lambda c: c.get("id") or "")
    return {
        "crawls": len(coll),
        "newest_crawl": latest.get("id"),
        "newest_crawl_name": latest.get("name"),
        "newest_crawl_from": latest.get("from"),
        "newest_crawl_to": latest.get("to"),
        "latest_warc_path_count": len(paths),
        "latest_warc_first": paths[0] if paths else None,
        "latest_warc_last": paths[-1] if paths else None,
    }


def normalize_psl(path: Path, out_path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    rules = []
    section = None
    counts = {"icann": 0, "private": 0, "other": 0, "wildcard": 0, "exception": 0}
    for line in text.splitlines():
        s = line.strip()
        if "BEGIN ICANN DOMAINS" in s:
            section = "icann"
            continue
        if "BEGIN PRIVATE DOMAINS" in s:
            section = "private"
            continue
        if "END ICANN DOMAINS" in s or "END PRIVATE DOMAINS" in s:
            section = None
            continue
        if not s or s.startswith("//"):
            continue
        rules.append(s)
        counts[section or "other"] += 1
        if s.startswith("*."):
            counts["wildcard"] += 1
        if s.startswith("!"):
            counts["exception"] += 1
    with gzip.open(out_path, "wt", encoding="utf-8", newline="") as fh:
        fh.write("\n".join(rules) + "\n")
    return {"bytes": path.stat().st_size, "rules": len(rules), **counts}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    NORM.mkdir(parents=True, exist_ok=True)
    prior = read_prior_provenance()
    provenance = [
        ensure_raw(RAW / name, url, args.refresh, prior.get(str((RAW / name).relative_to(ROOT))))
        for name, url in SOURCES
    ]

    # Latest Common Crawl paths file is not in the current collinfo JSON schema.
    coll = json.loads((RAW / "common_crawl_collinfo.json").read_text())
    latest = max(coll, key=lambda c: c.get("id") or "")
    cc_warc_url = f"https://data.commoncrawl.org/crawl-data/{latest['id']}/warc.paths.gz"
    cc_warc_path = RAW / "common_crawl_latest_warc_paths.gz"
    provenance.append(ensure_raw(cc_warc_path, cc_warc_url, args.refresh,
                                 prior.get(str(cc_warc_path.relative_to(ROOT)))))
    (RAW / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")

    stats = {}
    union: dict[str, list] = {}
    t_stat, t_seen, t_ranks = parse_tranco(RAW / "tranco_top1m.csv.zip", NORM / "tranco_top1m.csv.gz")
    stats["tranco"] = t_stat
    add_simple_union(t_seen, union, 0, t_ranks)
    u_stat, u_seen, u_ranks = parse_umbrella(RAW / "umbrella_top1m.csv.zip", NORM / "umbrella_top1m.csv.gz")
    stats["umbrella"] = u_stat
    add_simple_union(u_seen, union, 1, u_ranks)
    m_stat, m_seen, m_ranks = parse_majestic(RAW / "majestic_million.csv", NORM / "majestic_million.csv.gz")
    stats["majestic"] = m_stat
    add_simple_union(m_seen, union, 2, m_ranks)
    o_stat, o_seen = parse_openpagerank(RAW / "openpagerank_top10m.csv.zip", NORM / "openpagerank_top10m.csv.gz", union, 3)
    stats["openpagerank"] = o_stat

    # Union + overlap stats. Each value is [tranco, umbrella, majestic, openpagerank].
    pair_names = ["tranco", "umbrella", "majestic", "openpagerank"]
    pairs = Counter()
    present = [0, 0, 0, 0]
    exact_count = Counter()
    with gzip.open(NORM / "domain_seed_union.tsv.gz", "wt", encoding="utf-8", newline="") as fh:
        fh.write("domain\ttranco_rank\tumbrella_rank\tmajestic_rank\topenpagerank_rank\tsources_count\n")
        for dom in sorted(union):
            vals = union[dom]
            mask = sum(v is not None for v in vals)
            exact_count[mask] += 1
            for i, v in enumerate(vals):
                if v is not None:
                    present[i] += 1
            for i in range(4):
                for j in range(i + 1, 4):
                    if vals[i] is not None and vals[j] is not None:
                        pairs[f"{pair_names[i]}+{pair_names[j]}"] += 1
            fh.write(f"{dom}\t{'' if vals[0] is None else vals[0]}\t{'' if vals[1] is None else vals[1]}\t{'' if vals[2] is None else vals[2]}\t{'' if vals[3] is None else vals[3]}\t{mask}\n")

    stats["union"] = {
        "unique_domains": len(union),
        "total_rows_across_sources": sum(s["rows"] for s in [t_stat, u_stat, m_stat, o_stat]),
        "domains_present_in_exactly_n_sources": {str(k): v for k, v in sorted(exact_count.items())},
        "domains_per_source": dict(zip(pair_names, present)),
        "pairwise_overlap": dict(sorted(pairs.items())),
    }
    stats["ct_logs"] = normalize_ct_logs(RAW / "ct_log_list_v3.json", NORM / "ct_logs.csv")
    stats["common_crawl"] = normalize_common_crawl(
        RAW / "common_crawl_collinfo.json", cc_warc_path,
        NORM / "common_crawl_crawls.csv", NORM / "common_crawl_latest_warc_paths.txt.gz",
    )
    stats["public_suffix_list"] = normalize_psl(RAW / "public_suffix_list.dat", NORM / "public_suffix_rules.txt.gz")
    stats["generated_at_utc"] = utcnow()
    (NORM / "summary.json").write_text(json.dumps(stats, indent=2) + "\n")
    (NORM / "manifest.json").write_text(json.dumps({"generated_at_utc": utcnow(), "raw": provenance,
        "normalized": [
            "tranco_top1m.csv.gz", "umbrella_top1m.csv.gz", "majestic_million.csv.gz",
            "openpagerank_top10m.csv.gz", "domain_seed_union.tsv.gz", "ct_logs.csv",
            "common_crawl_crawls.csv", "common_crawl_latest_warc_paths.txt.gz",
            "public_suffix_rules.txt.gz", "summary.json"]}, indent=2) + "\n")
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
