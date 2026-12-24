#!/usr/bin/env python3
"""Collect and normalize the arkadiyt/bounty-targets-data scope snapshots.

Upstream: https://github.com/arkadiyt/bounty-targets-data (``main`` branch), a
derived, frequently refreshed aggregation of public bug-bounty program scopes.
Raw bytes are preserved unchanged; normalized scope lists and one JSONL row per
program are derived from them.

Usage:
    python3 scripts/collect_bounty_targets.py            # reuse raw if present
    python3 scripts/collect_bounty_targets.py --refresh  # download all 8 raw files again
    python3 scripts/collect_bounty_targets.py --refresh --workers 4

Only the Python standard library is used. Requests are unauthenticated direct
GETs (proxy environment variables are ignored); at most ``--workers`` files are
fetched concurrently, once per run, with bounded retries.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "bounty-targets"
NORM = ROOT / "normalized" / "bounty-targets"
REPO = "https://github.com/arkadiyt/bounty-targets-data"
BASE = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/"
COMMIT_API = "https://api.github.com/repos/arkadiyt/bounty-targets-data/commits/main"
USER_AGENT = "recon-dataset-collector/2.0"
FILES = {
    "data/domains.txt": BASE + "data/domains.txt",
    "data/wildcards.txt": BASE + "data/wildcards.txt",
    "data/hackerone_data.json": BASE + "data/hackerone_data.json",
    "data/bugcrowd_data.json": BASE + "data/bugcrowd_data.json",
    "data/intigriti_data.json": BASE + "data/intigriti_data.json",
    "data/yeswehack_data.json": BASE + "data/yeswehack_data.json",
    "README.md": BASE + "README.md",
    "LICENSE.md": BASE + "LICENSE.md",
}
PLATFORMS = ("hackerone", "bugcrowd", "intigriti", "yeswehack")

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
README_STATUS_RE = re.compile(r"The last change was detected on `([^`]+)`")

# Program-level flags / categorical fields surfaced in platform_summary.json.
FLAG_FIELDS = {
    "hackerone": ["offers_bounties", "offers_swag", "submission_state", "managed_program", "allows_bounty_splitting"],
    "bugcrowd": ["allows_disclosure", "managed_by_bugcrowd", "safe_harbor"],
    "intigriti": ["status", "confidentiality_level", "tacRequired", "twoFactorRequired"],
    "yeswehack": ["public", "disabled", "managed"],
}
# Numeric / money fields counted as "present" (non-null) per platform.
BOUNTY_AMOUNT_FIELDS = {
    "hackerone": [],
    "bugcrowd": ["max_payout"],
    "intigriti": ["min_bounty", "max_bounty"],
    "yeswehack": ["min_bounty", "max_bounty"],
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def value_label(value: object) -> str:
    """Stable text label for a JSON flag value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return str(value)


def http_get(url: str, timeout: int = 240, headers: dict | None = None) -> tuple[int, dict, bytes]:
    """Anonymous direct GET. ProxyHandler({}) makes this ignore *_proxy env vars."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return int(resp.status), hdrs, data


def http_get_retry(url: str, timeout: int = 240, attempts: int = 3, headers: dict | None = None):
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return http_get(url, timeout=timeout, headers=headers)
        except Exception as exc:  # network errors, HTTP errors, timeouts
            last = exc
            if attempt < attempts:
                time.sleep(2 * attempt)
    raise RuntimeError(f"GET {url} failed after {attempts} attempts: {last!r}")


def fetch_head_meta() -> dict:
    """Best-effort GitHub API metadata pinning the upstream ``main`` commit."""
    meta: dict = {"source_url": COMMIT_API, "fetched_at_utc": utcnow()}
    try:
        status, headers, data = http_get_retry(
            COMMIT_API, timeout=30, attempts=2, headers={"Accept": "application/vnd.github+json"}
        )
        meta["http_status"] = status
        meta["etag"] = headers.get("etag")
        commit = (json.loads(data) or {}).get("commit") or {}
        meta["sha"] = (json.loads(data) or {}).get("sha")
        meta["commit_timestamp_utc"] = (commit.get("committer") or {}).get("date")
        meta["message"] = commit.get("message")
    except Exception as exc:
        meta["error"] = f"{type(exc).__name__}: {exc}"
    return meta


def fetch_all(refresh: bool, workers: int = 4) -> list[dict]:
    """Download (or reuse) the 8 raw artifacts and write provenance.json.

    On refresh all downloads must succeed before any file is written, so a
    partial failure never leaves a half-updated raw snapshot behind.
    """
    prov_path = RAW / "provenance.json"
    old: dict[str, dict] = {}
    if prov_path.exists():
        try:
            old = {r["source_url"]: r for r in json.loads(prov_path.read_text())}
        except Exception:
            old = {}
    records: list[dict] = []
    if refresh:
        fetched_at = utcnow()
        results: dict[str, tuple[int, dict, bytes]] = {}
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            futures = {rel: pool.submit(http_get_retry, url) for rel, url in FILES.items()}
            for rel, fut in futures.items():
                results[rel] = fut.result()  # raises before anything is written
        for rel, url in FILES.items():
            status, headers, data = results[rel]
            path = RAW / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            rec = {
                "source_url": url,
                "local_path": str(path.relative_to(ROOT)),
                "fetched_at_utc": fetched_at,
                "http_status": status,
                "bytes": len(data),
                "sha256": sha256_bytes(data),
                "last_modified": headers.get("last-modified"),
                "etag": headers.get("etag"),
                "content_type": headers.get("content-type"),
                "http_date": headers.get("date"),
            }
            records.append(rec)
    else:
        for rel, url in FILES.items():
            path = RAW / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            data = path.read_bytes() if path.exists() else b""
            prior = old.get(url, {})
            rec = {
                "source_url": url,
                "local_path": str(path.relative_to(ROOT)),
                "fetched_at_utc": prior.get("fetched_at_utc"),
                "http_status": prior.get("http_status"),
                "bytes": len(data),
                "sha256": sha256_bytes(data),
                "last_modified": prior.get("last_modified"),
                "etag": prior.get("etag"),
                "content_type": prior.get("content_type"),
                "http_date": prior.get("http_date"),
            }
            records.append(rec)
    (RAW / "provenance.json").write_text(json.dumps(records, indent=2) + "\n")
    return records


def classify_host(value: object) -> tuple[str | None, str]:
    """Return (normalized host pattern, kind). Never invent a host from prose.

    The kind is a string heuristic only: reverse-DNS mobile app identifiers
    (e.g. com.example.app) also match the hostname pattern and are reported as
    ``domain``; always consult the declared target type as well.
    """
    if not isinstance(value, str):
        return None, "other"
    s = value.strip()
    if not s or " " in s or "<" in s or ">" in s:
        return None, "other"
    # IP addresses and CIDRs are useful scope assets but are not hostnames.
    try:
        if "/" in s and s.count("/") == 1:
            ipaddress.ip_network(s, strict=False)
            return s.lower(), "cidr"
        ipaddress.ip_address(s.strip("[]"))
        return s.lower(), "ip"
    except ValueError:
        pass
    if "://" in s:
        try:
            host = urllib.parse.urlsplit(s).hostname
        except ValueError:
            host = None
    else:
        host = s.split("/")[0].split("?")[0].split("#")[0]
        if ":" in host and host.count(":") == 1:
            host = host.split(":")[0]
        if "@" in host:
            host = host.rsplit("@", 1)[-1]
    if not host:
        return None, "other"
    host = host.lower().rstrip(".")
    if HOST_RE.match(host):
        return host, "domain"
    if host.startswith("*.") and HOST_RE.match(host[2:]):
        return host, "wildcard"
    if "*" in host and HOST_RE.match(host.replace("*", "wild")):
        return host, "wildcard"
    try:
        ipaddress.ip_address(host.strip("[]"))
        return host, "ip"
    except ValueError:
        return None, "other"


def target_value(platform: str, t: dict) -> object:
    if platform == "hackerone":
        return t.get("asset_identifier")
    if platform == "bugcrowd":
        return t.get("target") or t.get("uri")
    if platform == "intigriti":
        return t.get("endpoint")
    if platform == "yeswehack":
        return t.get("target")
    return None


def target_type(platform: str, t: dict) -> object:
    if platform == "hackerone":
        return t.get("asset_type")
    return t.get("type")


def normalize_target(platform: str, t: object) -> dict:
    if not isinstance(t, dict):
        return {"raw": t, "type": None, "host": None, "host_kind": "other"}
    val = target_value(platform, t)
    host, kind = classify_host(val)
    out = {
        "raw": val,
        "type": target_type(platform, t),
        "host": host,
        "host_kind": kind,
    }
    if platform == "hackerone":
        out["eligible_for_bounty"] = t.get("eligible_for_bounty")
        out["eligible_for_submission"] = t.get("eligible_for_submission")
    if platform == "intigriti" and t.get("impact"):
        out["impact"] = t.get("impact")
    return out


def declared_flag_counts(data: list[dict], platform: str) -> dict:
    counts = {}
    for key in FLAG_FIELDS[platform]:
        c = Counter(value_label(p[key]) if key in p else "<absent>" for p in data)
        counts[key] = dict(sorted(c.items(), key=lambda kv: (-kv[1], kv[0])))
    return counts


def normalize_programs() -> tuple[list[dict], dict]:
    rows: list[dict] = []
    stats: dict = {}
    raw_domains_bytes = (RAW / "data/domains.txt").read_bytes()
    raw_wildcards_bytes = (RAW / "data/wildcards.txt").read_bytes()
    raw_domains = {x.strip() for x in raw_domains_bytes.decode("utf-8").splitlines() if x.strip()}
    raw_wildcards = {x.strip() for x in raw_wildcards_bytes.decode("utf-8").splitlines() if x.strip()}
    derived_domains: set[str] = set()
    derived_wildcards: set[str] = set()
    missing_domains_by_type: dict[str, set[str]] = defaultdict(set)
    missing_wildcards_by_type: dict[str, set[str]] = defaultdict(set)
    target_flag_counts: dict[str, dict[str, Counter]] = {
        scope: {"eligible_for_bounty": Counter(), "eligible_for_submission": Counter()}
        for scope in ("in_scope", "out_of_scope")
    }

    for plat in PLATFORMS:
        data = json.loads((RAW / "data" / f"{plat}_data.json").read_text())
        if not isinstance(data, list):
            raise ValueError(f"{plat}_data.json is not a JSON list")
        pstats: dict = {
            "programs": len(data),
            "in_scope_targets": 0,
            "out_of_scope_targets": 0,
            "in_scope_host_kinds": Counter(),
            "out_of_scope_host_kinds": Counter(),
            "in_scope_types": Counter(),
            "out_of_scope_types": Counter(),
            "flag_value_counts": declared_flag_counts(data, plat),
            "bounty_amount_fields_present": {
                key: sum(1 for p in data if p.get(key) is not None)
                for key in BOUNTY_AMOUNT_FIELDS[plat]
            },
        }
        plat_domains: set[str] = set()
        plat_wildcards: set[str] = set()
        for p in data:
            targets = p.get("targets") or {}
            ins = targets.get("in_scope") or []
            outs = targets.get("out_of_scope") or []
            norm_ins = [normalize_target(plat, t) for t in ins]
            norm_outs = [normalize_target(plat, t) for t in outs]
            for scope_name, norm_list in (("in_scope", norm_ins), ("out_of_scope", norm_outs)):
                for nt in norm_list:
                    kind = nt["host_kind"]
                    pstats[f"{scope_name}_host_kinds"][kind] += 1
                    pstats[f"{scope_name}_types"][str(nt["type"])] += 1
                    if scope_name == "in_scope":
                        if kind == "domain":
                            plat_domains.add(nt["host"])
                            if nt["host"] not in raw_domains:
                                missing_domains_by_type[str(nt["type"])].add(nt["host"])
                        elif kind == "wildcard":
                            plat_wildcards.add(nt["host"])
                            if nt["host"] not in raw_wildcards:
                                missing_wildcards_by_type[str(nt["type"])].add(nt["host"])
                    if plat == "hackerone" and "eligible_for_bounty" in nt:
                        target_flag_counts[scope_name]["eligible_for_bounty"][value_label(nt["eligible_for_bounty"])] += 1
                        target_flag_counts[scope_name]["eligible_for_submission"][value_label(nt["eligible_for_submission"])] += 1

            if plat == "hackerone":
                pid = p.get("handle") or p.get("id")
                pid_source = "handle" if p.get("handle") else ("id" if p.get("id") is not None else None)
            elif plat == "intigriti":
                pid = p.get("id") or p.get("handle")
                pid_source = "id" if p.get("id") is not None else ("handle" if p.get("handle") is not None else None)
            elif plat == "yeswehack":
                pid = p.get("id")
                pid_source = "id" if p.get("id") is not None else None
            else:  # Bugcrowd snapshot has no id field; the program URL is the only identity.
                pid = p.get("url")
                pid_source = "url_fallback (no id field in upstream schema)" if p.get("url") else None

            bounty = {}
            for key in ("offers_bounties", "min_bounty", "max_bounty", "max_payout", "offers_swag"):
                if key in p:
                    bounty[key] = p[key]

            state = None
            state_source = None
            if plat == "hackerone":
                state = p.get("submission_state")
                state_source = "submission_state" if "submission_state" in p else None
            elif plat == "intigriti":
                state = p.get("status")
                state_source = "status" if "status" in p else None
            elif plat == "yeswehack":
                state = "disabled" if p.get("disabled") else ("public" if p.get("public") else "non-public")
                state_source = "derived from upstream public/disabled flags (no upstream state field)"

            rows.append(
                {
                    "platform": plat,
                    "program_id": pid,
                    "program_id_source": pid_source,
                    "name": p.get("name"),
                    "url": p.get("url") or p.get("website"),
                    "state": state,
                    "state_source": state_source,
                    "confidentiality": p.get("confidentiality_level"),
                    "bounty": bounty,
                    "counts": {"in_scope": len(norm_ins), "out_of_scope": len(norm_outs)},
                    "in_scope": norm_ins,
                    "out_of_scope": norm_outs,
                    "platform_fields": {k: v for k, v in p.items() if k != "targets"},
                }
            )
            pstats["in_scope_targets"] += len(ins)
            pstats["out_of_scope_targets"] += len(outs)

        pstats["unique_parsed_domains"] = len(plat_domains)
        pstats["unique_parsed_wildcards"] = len(plat_wildcards)
        pstats["unique_parsed_domains_matching_raw_domains"] = len(plat_domains & raw_domains)
        pstats["unique_parsed_wildcards_matching_raw_wildcards"] = len(plat_wildcards & raw_wildcards)
        for field in ("in_scope_host_kinds", "out_of_scope_host_kinds", "in_scope_types", "out_of_scope_types"):
            pstats[field] = dict(pstats[field].most_common())
        stats[plat] = pstats
        derived_domains |= plat_domains
        derived_wildcards |= plat_wildcards

    flat_domains = [x.strip() for x in raw_domains_bytes.decode("utf-8").splitlines() if x.strip()]
    flat_wildcards = [x.strip() for x in raw_wildcards_bytes.decode("utf-8").splitlines() if x.strip()]
    stats["upstream_lists"] = {
        "domains_lines": len(flat_domains),
        "wildcards_lines": len(flat_wildcards),
        "domains_unique": len(raw_domains),
        "wildcards_unique": len(raw_wildcards),
        "domains_file_ends_with_newline": raw_domains_bytes.endswith(b"\n"),
        "wildcards_file_ends_with_newline": raw_wildcards_bytes.endswith(b"\n"),
        "domains_host_kind_counts": dict(Counter(classify_host(x)[1] for x in flat_domains).most_common()),
        "wildcards_host_kind_counts": dict(Counter(classify_host(x)[1] for x in flat_wildcards).most_common()),
    }
    stats["derived_from_json_in_scope"] = {
        "unique_domain_hosts": len(derived_domains),
        "unique_wildcard_hosts": len(derived_wildcards),
        "domain_hosts_not_in_upstream_domains": len(derived_domains - raw_domains),
        "wildcard_hosts_not_in_upstream_wildcards": len(derived_wildcards - raw_wildcards),
        "upstream_domains_not_in_derived_hosts": len(raw_domains - derived_domains),
        "upstream_wildcards_not_in_derived_hosts": len(raw_wildcards - derived_wildcards),
        "domain_hosts_not_in_upstream_domains_by_declared_type": {
            k: len(v) for k, v in sorted(missing_domains_by_type.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        },
        "wildcard_hosts_not_in_upstream_wildcards_by_declared_type": {
            k: len(v) for k, v in sorted(missing_wildcards_by_type.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        },
        "note": (
            "Counts are distinct normalized host strings. By-declared-type values are unique hosts per type and "
            "can overlap when a host has several declared types. host_kind is a string heuristic: reverse-DNS "
            "mobile app identifiers (e.g. com.example.app) also match the hostname pattern."
        ),
    }
    stats["hackerone_target_flags"] = {
        scope: {key: dict(sorted(c.most_common(), key=lambda kv: (-kv[1], kv[0]))) for key, c in d.items()}
        for scope, d in target_flag_counts.items()
    }
    stats["programs_total"] = len(rows)
    return rows, stats


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true", help="download all 8 raw files again")
    ap.add_argument("--workers", type=int, default=4, help="parallel downloads on --refresh (1-8, default 4)")
    args = ap.parse_args()
    if not 1 <= args.workers <= 8:
        ap.error("--workers must be between 1 and 8 (keep concurrency modest)")

    NORM.mkdir(parents=True, exist_ok=True)
    pre_head = fetch_head_meta() if args.refresh else None
    prov = fetch_all(args.refresh, args.workers)
    rows, stats = normalize_programs()

    raw_domains = [x.strip() for x in (RAW / "data/domains.txt").read_text().splitlines() if x.strip()]
    raw_wildcards = [x.strip() for x in (RAW / "data/wildcards.txt").read_text().splitlines() if x.strip()]
    (NORM / "scope_domains.txt").write_text("\n".join(sorted(set(raw_domains))) + "\n")
    (NORM / "scope_wildcards.txt").write_text("\n".join(sorted(set(raw_wildcards))) + "\n")
    with (NORM / "programs.jsonl").open("w") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    (NORM / "platform_summary.json").write_text(json.dumps(stats, indent=2) + "\n")

    readme_text = (RAW / "README.md").read_text(encoding="utf-8")
    m = README_STATUS_RE.search(readme_text)
    post_head = fetch_head_meta()
    upstream = {
        "repository": REPO,
        "branch": "main",
        "raw_mode": "refreshed" if args.refresh else "reused",
        "head_observed_at_utc": utcnow(),
        "head": post_head,
        "readme_last_change_statement": m.group(1) if m else None,
    }
    if pre_head is not None:
        upstream["head_before_refresh"] = {
            "sha": pre_head.get("sha"),
            "commit_timestamp_utc": pre_head.get("commit_timestamp_utc"),
            "http_status": pre_head.get("http_status"),
        }
        upstream["head_unchanged_during_refresh"] = (
            pre_head.get("sha") == post_head.get("sha")
            if pre_head.get("sha") and post_head.get("sha")
            else None
        )

    normalized_names = ["scope_domains.txt", "scope_wildcards.txt", "programs.jsonl", "platform_summary.json"]
    normalized_stats = []
    for name in normalized_names:
        data = (NORM / name).read_bytes()
        normalized_stats.append(
            {"path": str((NORM / name).relative_to(ROOT)), "bytes": len(data), "sha256": sha256_bytes(data)}
        )
    (NORM / "manifest.json").write_text(
        json.dumps(
            {
                "generated_at_utc": utcnow(),
                "script": "scripts/collect_bounty_targets.py",
                "upstream": upstream,
                "raw_files": prov,
                "normalized_files": normalized_names,
                "normalized_file_stats": normalized_stats,
            },
            indent=2,
        )
        + "\n"
    )
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
