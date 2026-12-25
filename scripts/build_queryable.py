#!/usr/bin/env python3
"""Build the clear, extractable, queryable dataset layer (Parquet + SQL examples).

Outputs under normalized/queryable/:
  programs.parquet            910 programmes (metadata + counts + zip path)
  program_subdomains.parquet  14,872,503 rows: programme × subdomain membership (queryable per-programme extract)
  program_wildcards.parquet   3,727 programme scope wildcard targets
  program_domains.parquet     39,247 programme scope domain targets
  in_scope_hosts.parquet      10,446,603 rows: master host table joined with DNS, HTTP, wildcard-root and programmes
  dns_results.parquet         10,423,097 DNS rows
  http_results.parquet        54,179 unique HTTP-probed hosts (high-signal + samples) with segment
  wildcard_roots.parquet      9,714 root wildcard checks
  hidden_gems.parquet         389 ranked hidden gems
  deep_high_signal_http.parquet 14,282 deep high-signal HTTP rows
  plus README.md, DATA_DICTIONARY.md, examples.sql, query.py, summary.json, manifest.json

Requires duckdb (installed in /tmp/hf-venv).

Usage: /tmp/hf-venv/bin/python scripts/build_queryable.py
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "normalized" / "queryable"
WORK = Path("/tmp/queryable-work")
REPORT = ROOT / "reports" / "queryable-datasets.md"
PHASE_SOURCE = {
    "1": "phase1-easy (Chaos + CT snapshot)",
    "3": "retired-CT-archives (nyuuzyou CC0 2017-2022)",
    "4": "Trickest-Cloud-SSL (TLS certs on AWS/GCP IPs)",
    "5": "Argon-2018 + CommonCrawl-2026-webgraph + Trickest-Inventory",
    "6": "CommonCrawl-2025-webgraph (cc-main-2025-jun-jul-aug)",
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(p: Path, obj) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_mapping_csv():
    """Write /tmp/queryable-work/program_subdomains.csv.gz (membership rows)."""
    t0 = time.time()
    WORK.mkdir(parents=True, exist_ok=True)
    out_csv = WORK / "program_subdomains.csv.gz"
    progs = []
    with (ROOT / "normalized/bounty-targets/programs.jsonl").open("r", encoding="utf-8") as fh:
        progs = [json.loads(l) for l in fh if l.strip()]

    def slugify(s):
        s = re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")
        return s or "program"

    used = {}
    slugs = []
    for i, p in enumerate(progs):
        base = slugify(p.get("name") or p.get("program_id") or f"program-{i}")
        slug = base
        if slug in used:
            slug = f"{base}-{p.get('platform','x')}"
            k = 2
            while slug in used:
                slug = f"{base}-{p.get('platform','x')}-{k}"
                k += 1
        used[slug] = i
        slugs.append(slug)

    suffix = defaultdict(set)
    complex_by_base = defaultdict(list)
    for idx, p in enumerate(progs):
        for x in p.get("in_scope", []):
            h = x.get("host")
            k = x.get("host_kind")
            if not h:
                continue
            h = h.strip().lower().rstrip(".")
            if not h:
                continue
            if k == "domain":
                suffix[h].add(idx)
            elif k == "wildcard":
                if h.startswith("*.") and "*" not in h[2:]:
                    base = h[2:].rstrip(".")
                    if base:
                        suffix[base].add(idx)
                elif h != "*.":
                    base = h.split("*")[-1].lstrip(".").rstrip(".")
                    if base:
                        pat = "^" + re.escape(h).replace(r"\*", ".*") + "$"
                        complex_by_base[base].append((re.compile(pat), idx))

    live_set = set()
    with gzip.open(ROOT / "normalized/bugbounty-probe/dns_all.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["status"] in ("resolved", "cname_only"):
                live_set.add(r["hostname"])
    http = {}
    for rel in ("normalized/bugbounty-probe/http_high_signal.csv.gz", "normalized/bugbounty-probe/http_nonwildcard_sample.csv.gz", "normalized/bugbounty-probe/http_wildcard_sample.csv.gz"):
        with gzip.open(ROOT / rel, "rt", encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                http[r["hostname"]] = r

    cols = ["program_slug", "platform", "program_id", "program_name", "hostname", "root_domain", "first_label", "high_signal", "phase", "dns_live", "http_status", "http_title", "http_server", "http_tech"]
    n_rows = 0
    with gzip.open(out_csv, "wt", encoding="utf-8", newline="") as fo:
        w = csv.writer(fo, lineterminator="\n")
        w.writerow(cols)
        with gzip.open(ROOT / "normalized/bugbounty/in_scope_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r["valid_hostname"] != "1" or r["wildcard_shaped"] != "0":
                    continue
                h = r["hostname"]
                parts = h.split(".")
                found = set()
                for i in range(len(parts)):
                    c = ".".join(parts[i:])
                    s = suffix.get(c)
                    if s:
                        found.update(s)
                    for rx, idx in complex_by_base.get(c, ()):
                        if rx.match(h):
                            found.add(idx)
                if not found:
                    continue
                hs = "true" if r["label_class"] == "interesting" else "false"
                live = "true" if h in live_set else "false"
                x = http.get(h)
                if x is not None:
                    st, title, server, tech = x["http_status"], x["title"], x["server"], x["tech"]
                else:
                    st = title = server = tech = ""
                for idx in found:
                    p = progs[idx]
                    w.writerow([slugs[idx], p.get("platform", ""), p.get("program_id", ""), p.get("name", ""), h, r["root_domain"], r["first_label"], hs, r["phase"], live, st, title, server, tech])
                    n_rows += 1
    print(f"mapping CSV: {n_rows:,} rows, {out_csv.stat().st_size:,} bytes in {time.time()-t0:.0f}s", flush=True)
    return n_rows


def build_tables():
    import duckdb
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect()
    con.execute("PRAGMA threads=8")
    q = con.execute
    # 1. programme tables
    q("""COPY (SELECT platform, program_id, name, slug, url, state,
                   CAST(offers_bounties AS BOOLEAN) AS offers_bounties, CAST(offers_swag AS BOOLEAN) AS offers_swag,
                   CAST(in_scope_targets AS INTEGER) AS in_scope_targets, CAST(out_of_scope_targets AS INTEGER) AS out_of_scope_targets,
                   CAST(scope_domains AS INTEGER) AS scope_domains, CAST(scope_wildcards AS INTEGER) AS scope_wildcards,
                   CAST(subdomains AS INTEGER) AS subdomains, CAST(subdomains_live AS INTEGER) AS subdomains_live,
                   CAST(subdomains_high_signal AS INTEGER) AS subdomains_high_signal,
                   CAST(http_probed AS INTEGER) AS http_probed, CAST(http_answered AS INTEGER) AS http_answered, zip_path
            FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')
            ORDER BY subdomains DESC, name) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""",
      [str(ROOT / "normalized/chaos-like/program_summary.csv.gz"), str(OUT / "programs.parquet")])
    q("""COPY (SELECT platform, program_id, name, slug, wildcard, type,
                   CAST(eligible_for_bounty AS BOOLEAN) AS eligible_for_bounty, CAST(eligible_for_submission AS BOOLEAN) AS eligible_for_submission
            FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""",
      [str(ROOT / "normalized/chaos-like/program_wildcards.csv.gz"), str(OUT / "program_wildcards.parquet")])
    q("""COPY (SELECT platform, program_id, name, slug, domain, type,
                   CAST(eligible_for_bounty AS BOOLEAN) AS eligible_for_bounty, CAST(eligible_for_submission AS BOOLEAN) AS eligible_for_submission
            FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""",
      [str(ROOT / "normalized/chaos-like/program_domains.csv.gz"), str(OUT / "program_domains.parquet")])
    print("programme tables done", round(time.time()-t0, 1), flush=True)

    # 2. programme subdomains membership (sorted for per-programme extraction)
    q("""COPY (SELECT program_slug, platform, program_id, program_name, hostname, root_domain, first_label,
                   CAST(high_signal AS BOOLEAN) AS high_signal, phase,
                   CAST(dns_live AS BOOLEAN) AS dns_live,
                   TRY_CAST(http_status AS INTEGER) AS http_status, http_title, http_server, http_tech
            FROM read_csv(?, header=true, quote='"', escape='"', columns={'program_slug':'VARCHAR','platform':'VARCHAR','program_id':'VARCHAR','program_name':'VARCHAR','hostname':'VARCHAR','root_domain':'VARCHAR','first_label':'VARCHAR','high_signal':'VARCHAR','phase':'VARCHAR','dns_live':'VARCHAR','http_status':'VARCHAR','http_title':'VARCHAR','http_server':'VARCHAR','http_tech':'VARCHAR'})
            ORDER BY program_slug, hostname) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""",
      [str(WORK / "program_subdomains.csv.gz"), str(OUT / "program_subdomains.parquet")])
    print("program_subdomains.parquet done", round(time.time()-t0, 1), flush=True)

    # 3. dns results
    q("""COPY (SELECT hostname, status AS dns_status, (status IN ('resolved','cname_only')) AS dns_live, ips AS dns_ips, cname AS dns_cname, rcode AS dns_rcode
            FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""",
      [str(ROOT / "normalized/bugbounty-probe/dns_all.csv.gz"), str(OUT / "dns_results.parquet")])
    print("dns_results.parquet done", round(time.time()-t0, 1), flush=True)

    # 4. http results combined + deduped
    q("""CREATE TABLE http_all AS
           SELECT 'high_signal' AS segment, * FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')
           UNION ALL SELECT 'nonwildcard_sample' AS segment, * FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')
           UNION ALL SELECT 'wildcard_sample' AS segment, * FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')""",
      [str(ROOT / "normalized/bugbounty-probe/http_high_signal.csv.gz"), str(ROOT / "normalized/bugbounty-probe/http_nonwildcard_sample.csv.gz"), str(ROOT / "normalized/bugbounty-probe/http_wildcard_sample.csv.gz")])
    q("""COPY (SELECT hostname, segment, scheme, TRY_CAST(http_status AS INTEGER) AS http_status, final_url, TRY_CAST(redirect_count AS INTEGER) AS redirect_count,
                   server, content_type, title, tech, error, TRY_CAST(elapsed_ms AS INTEGER) AS elapsed_ms, tls_version, tls_cipher, remote_ip, TRY_CAST(body_bytes AS INTEGER) AS body_bytes
            FROM http_all
            QUALIFY row_number() OVER (PARTITION BY hostname ORDER BY CASE segment WHEN 'high_signal' THEN 0 ELSE 1 END) = 1
            ORDER BY hostname) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""", [str(OUT / "http_results.parquet")])
    print("http_results.parquet done", round(time.time()-t0, 1), flush=True)

    # 5. wildcard roots, hidden gems, deep high-signal
    q("""COPY (SELECT root_domain, query_hostname, status, (status IN ('resolved','cname_only')) AS wildcard_dns, ips, cname, rcode
            FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""",
      [str(ROOT / "normalized/bugbounty-probe/wildcard_roots.csv.gz"), str(OUT / "wildcard_roots.parquet")])
    q("""COPY (SELECT TRY_CAST(rank AS INTEGER) AS rank, TRY_CAST(gem_score AS INTEGER) AS gem_score, categories, hostname, root_domain, phase, deep_source, first_label, matched_scope_rule,
                   CAST(in_registry AS BOOLEAN) AS in_registry, CAST(wildcard_root AS BOOLEAN) AS wildcard_root, http_scheme, TRY_CAST(http_status AS INTEGER) AS http_status, final_url, server, content_type, title, tech, error,
                   TRY_CAST(elapsed_ms AS INTEGER) AS elapsed_ms, tls_version, tls_cipher, remote_ip, dns_ips, CAST(generic_title AS BOOLEAN) AS generic_title
            FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""",
      [str(ROOT / "normalized/hidden-gems/hidden_gems_ranked.csv.gz"), str(OUT / "hidden_gems.parquet")])
    q("""COPY (SELECT hostname, root_domain, phase, deep_source, first_label, matched_scope_rule, CAST(in_registry AS BOOLEAN) AS in_registry, CAST(wildcard_root AS BOOLEAN) AS wildcard_root,
                   http_scheme, TRY_CAST(http_status AS INTEGER) AS http_status, final_url, server, content_type, title, tech, error, TRY_CAST(elapsed_ms AS INTEGER) AS elapsed_ms,
                   tls_version, tls_cipher, remote_ip, dns_ips, TRY_CAST(gem_score AS INTEGER) AS gem_score, categories, CAST(generic_title AS BOOLEAN) AS generic_title
            FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""",
      [str(ROOT / "normalized/hidden-gems/deep_high_signal_http.csv.gz"), str(OUT / "deep_high_signal_http.parquet")])
    print("small tables done", round(time.time()-t0, 1), flush=True)

    # 6. master host table
    q("""CREATE TABLE cand AS SELECT * FROM read_csv(?, header=true, all_varchar=true, quote='"', escape='"')""", [str(ROOT / "normalized/bugbounty/in_scope_candidates.csv.gz")])
    q("""CREATE TABLE dns AS SELECT * FROM read_parquet(?)""", [str(OUT / "dns_results.parquet")])
    q("""CREATE TABLE http AS SELECT * FROM read_parquet(?)""", [str(OUT / "http_results.parquet")])
    q("""CREATE TABLE progs AS SELECT hostname, COUNT(*) AS n_programs, string_agg(program_slug, ';' ORDER BY program_slug) AS programs FROM read_parquet(?) GROUP BY hostname""", [str(OUT / "program_subdomains.parquet")])
    q("""CREATE TABLE wroots AS SELECT DISTINCT root_domain FROM read_parquet(?) WHERE wildcard_dns""", [str(OUT / "wildcard_roots.parquet")])
    q("""COPY (
            SELECT c.hostname, c.root_domain, c.matched_scope_rule, c.first_label, c.label_class,
                   (c.label_class = 'interesting' AND c.valid_hostname = '1' AND c.wildcard_shaped = '0') AS high_signal,
                   (c.valid_hostname = '1') AS valid_hostname, (c.wildcard_shaped = '1') AS wildcard_shaped,
                   (c.in_registry = '1') AS in_registry, (c.is_subdomain = '1') AS is_subdomain,
                   c.phase,
                   CASE c.phase WHEN '1' THEN 'phase1-easy (Chaos + CT snapshot)' WHEN '3' THEN 'retired-CT-archives' WHEN '4' THEN 'Trickest-Cloud-SSL' WHEN '5' THEN 'Argon2018+CC2026+TrickestInventory' WHEN '6' THEN 'CommonCrawl-2025-webgraph' ELSE 'unknown' END AS source,
                   (c.phase <> '1') AS deep_source,
                   (w.root_domain IS NOT NULL) AS wildcard_root,
                   d.dns_status, COALESCE(d.dns_live, FALSE) AS dns_live, d.dns_ips, d.dns_cname,
                   (h.hostname IS NOT NULL) AS http_probed, h.segment AS http_segment, h.scheme AS http_scheme, h.http_status, h.final_url AS http_final_url,
                   h.server AS http_server, h.content_type AS http_content_type, h.title AS http_title, h.tech AS http_tech, h.error AS http_error,
                   h.elapsed_ms AS http_elapsed_ms, h.tls_version, h.tls_cipher, h.remote_ip,
                   COALESCE(p.n_programs, 0) AS n_programs, COALESCE(p.programs, '') AS programs
            FROM cand c
            LEFT JOIN dns d USING(hostname)
            LEFT JOIN http h USING(hostname)
            LEFT JOIN progs p USING(hostname)
            LEFT JOIN wroots w ON c.root_domain = w.root_domain
            ORDER BY c.hostname
        ) TO ? (FORMAT PARQUET, COMPRESSION ZSTD)""", [str(OUT / "in_scope_hosts.parquet")])
    print("in_scope_hosts.parquet done", round(time.time()-t0, 1), flush=True)
    con.close()


def stage_docs():
    import duckdb
    con = duckdb.connect()
    OUT.mkdir(parents=True, exist_ok=True)
    tables = [
        ("in_scope_hosts.parquet", "Master in-scope bug-bounty host table: one row per in-scope hostname with scope metadata, phase/source, DNS result, wildcard-root flag, HTTP probe result and matching programme slugs."),
        ("program_subdomains.parquet", "Programme × subdomain membership table (one row per matching programme): the queryable equivalent of the 910 Chaos-style programme zips."),
        ("programs.parquet", "One row per bug-bounty programme (910) with platform, scope counts, subdomain/live/high-signal/HTTP counts and zip path."),
        ("program_wildcards.parquet", "Programme in-scope wildcard targets (3,727 rows) with eligibility flags."),
        ("program_domains.parquet", "Programme in-scope domain targets (39,247 rows) with eligibility flags."),
        ("dns_results.parquet", "Bulk DNS result for every valid in-scope non-wildcard hostname (10,423,097 rows)."),
        ("http_results.parquet", "Combined unique HTTP(S) probe rows (high-signal + non-wildcard sample + wildcard sample) with title/server/tech/TLS fields."),
        ("wildcard_roots.parquet", "Random-label wildcard-DNS check per in-scope registrable root (9,714 rows)."),
        ("hidden_gems.parquet", "389 ranked deep-source-only hidden gems with score/categories/title/tech."),
        ("deep_high_signal_http.parquet", "All 14,282 deep (phase 3-6) high-signal HTTP rows with gem score/categories."),
    ]
    info = []
    for fn, desc in tables:
        p = OUT / fn
        cnt = con.execute(f"SELECT COUNT(*) FROM read_parquet(?)", [str(p)]).fetchone()[0]
        cols = con.execute(f"DESCRIBE SELECT * FROM read_parquet(?)", [str(p)]).fetchall()
        info.append({"table": fn, "rows": cnt, "bytes": p.stat().st_size, "description": desc,
                     "columns": [{"name": c[0], "type": c[1]} for c in cols]})
    summary = {
        "generated_at_utc": utcnow(),
        "lane": "queryable",
        "title": "Queryable dataset layer: typed Parquet tables + data dictionary + SQL examples",
        "tables": info,
        "totals": {"tables": len(info), "rows": sum(t["rows"] for t in info), "bytes": sum(t["bytes"] for t in info)},
        "how_to_query": "duckdb (pip install duckdb) or Python: duckdb.sql(\"SELECT * FROM 'normalized/queryable/in_scope_hosts.parquet' LIMIT 10\"); see examples.sql and query.py",
    }
    write_json(OUT / "summary.json", summary)
    # DATA_DICTIONARY.md
    L = ["# Data dictionary — normalized/queryable Parquet tables", "", f"Generated {utcnow()} UTC. All tables are typed Parquet (ZSTD).", ""]
    for t in info:
        L.append(f"## `{t['table']}` — {t['rows']:,} rows, {t['bytes']:,} bytes")
        L.append("")
        L.append(t["description"])
        L.append("")
        L.append("| Column | Type |")
        L.append("|---|---|")
        for c in t["columns"]:
            L.append(f"| `{c['name']}` | {c['type']} |")
        L.append("")
    (OUT / "DATA_DICTIONARY.md").write_text("\n".join(L) + "\n", encoding="utf-8")

    examples = """-- recon-dataset queryable examples (DuckDB)
-- Run: duckdb -c ".read normalized/queryable/examples.sql"   or use query.py

-- 1) All subdomains of one programme (e.g. Automattic)
SELECT hostname, dns_live, high_signal, http_status, http_title, http_tech
FROM 'normalized/queryable/program_subdomains.parquet'
WHERE program_slug = 'automattic'
ORDER BY hostname
LIMIT 100;

-- 2) Per-programme counts for every programme
SELECT p.name, p.platform, p.subdomains, p.subdomains_live, p.subdomains_high_signal, p.http_answered
FROM 'normalized/queryable/programs.parquet' p
ORDER BY p.subdomains DESC
LIMIT 50;

-- 3) Live high-signal hosts of one programme that answered HTTP 200 with a login/admin/dashboard title
SELECT hostname, http_status, http_title, http_server, http_tech
FROM 'normalized/queryable/program_subdomains.parquet'
WHERE program_slug = 'automattic'
  AND high_signal AND dns_live AND http_status = 200
ORDER BY hostname;

-- 4) Hidden gems (ranked)
SELECT rank, gem_score, hostname, phase, http_status, http_title, http_server, http_tech, categories
FROM 'normalized/queryable/hidden_gems.parquet'
ORDER BY rank
LIMIT 50;

-- 5) Wildcard roots to exclude from liveness claims
SELECT root_domain, query_hostname, status, ips, cname
FROM 'normalized/queryable/wildcard_roots.parquet'
WHERE wildcard_dns
ORDER BY root_domain;

-- 6) Deep-source-only live hosts with admin/login titles (not in Chaos/CT snapshot)
SELECT hostname, phase, source, http_status, http_title, http_tech, programs
FROM 'normalized/queryable/in_scope_hosts.parquet'
WHERE deep_source AND dns_live AND http_status IN (200, 401, 403)
  AND lower(COALESCE(http_title,'')) ~ 'admin|login|sign in|dashboard|portal|console|grafana|jenkins|gitlab|kibana|swagger'
ORDER BY hostname
LIMIT 200;

-- 7) Tech distribution among HTTP-answered high-signal hosts
SELECT tech, count(*) AS n
FROM 'normalized/queryable/http_results.parquet'
WHERE segment = 'high_signal' AND http_status IS NOT NULL
GROUP BY tech
ORDER BY n DESC
LIMIT 30;

-- 8) Programme wildcards and domains for one programme
SELECT 'wildcard' AS kind, wildcard AS target, type, eligible_for_bounty, eligible_for_submission
FROM 'normalized/queryable/program_wildcards.parquet' WHERE slug = 'automattic'
UNION ALL
SELECT 'domain', domain, type, eligible_for_bounty, eligible_for_submission
FROM 'normalized/queryable/program_domains.parquet' WHERE slug = 'automattic';

-- 9) Export one programme to CSV from the Parquet table
COPY (SELECT hostname FROM 'normalized/queryable/program_subdomains.parquet' WHERE program_slug = 'automattic' ORDER BY hostname)
TO 'automattic_subdomains.csv' (HEADER, DELIMITER ',');

-- 10) Per-phase and per-source coverage
SELECT phase, source, count(*) AS hosts, sum(CASE WHEN dns_live THEN 1 ELSE 0 END) AS dns_live,
       sum(CASE WHEN high_signal THEN 1 ELSE 0 END) AS high_signal, sum(CASE WHEN http_probed THEN 1 ELSE 0 END) AS http_probed
FROM 'normalized/queryable/in_scope_hosts.parquet'
GROUP BY 1,2 ORDER BY 1;
"""
    (OUT / "examples.sql").write_text(examples, encoding="utf-8")

    query_py = r'''#!/usr/bin/env python3
"""Query or extract from recon-dataset Parquet tables (only needs duckdb: pip install duckdb).

Examples:
  python query.py --sql "SELECT count(*) FROM 'in_scope_hosts.parquet'"
  python query.py --program automattic --live --high-signal --out automattic.csv
  python query.py --program automattic --live --format txt
  python query.py --table programs --limit 20
  python query.py --examples
"""
from __future__ import annotations
import argparse, csv, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(HERE), help="folder containing the parquet tables")
    ap.add_argument("--sql", default="")
    ap.add_argument("--table", default="", help="table name without .parquet (e.g. programs, in_scope_hosts, hidden_gems)")
    ap.add_argument("--program", default="", help="programme slug, e.g. automattic")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--high-signal", action="store_true")
    ap.add_argument("--answered", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", default="", help="write result CSV")
    ap.add_argument("--format", default="table", choices=["table", "csv", "txt"])
    ap.add_argument("--examples", action="store_true")
    a = ap.parse_args()
    try:
        import duckdb
    except Exception as e:
        print("duckdb is required: pip install duckdb", e, file=sys.stderr)
        return 2
    if a.examples:
        print((HERE / "examples.sql").read_text())
        return 0
    d = Path(a.dir).resolve()
    params = []
    if a.sql:
        sql = a.sql
    elif a.program:
        where = ["program_slug = ?"]
        params = [a.program]
        if a.live:
            where.append("dns_live")
        if a.high_signal:
            where.append("high_signal")
        if a.answered:
            where.append("http_status IS NOT NULL")
        cols = "hostname, program_slug, root_domain, first_label, high_signal, phase, dns_live, http_status, http_title, http_server, http_tech"
        sql = f"SELECT {cols} FROM '{d}/program_subdomains.parquet' WHERE " + " AND ".join(where) + " ORDER BY hostname"
        if a.limit:
            sql += f" LIMIT {a.limit}"
    elif a.table:
        sql = f"SELECT * FROM '{d}/{a.table}.parquet'" + (f" LIMIT {a.limit}" if a.limit else "")
    else:
        ap.error("give --sql, --program, --table or --examples")
    con = duckdb.connect()
    cur = con.execute(sql, params)
    cols = [x[0] for x in cur.description]
    rows = cur.fetchall()
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(cols)
            w.writerows(rows)
        print(f"wrote {len(rows):,} rows to {a.out}")
        return 0
    if a.format == "txt":
        idx = cols.index("hostname") if "hostname" in cols else 0
        print("\n".join(str(r[idx]) for r in rows))
        return 0
    if a.format == "csv":
        w = csv.writer(sys.stdout)
        w.writerow(cols)
        w.writerows(rows)
        return 0
    # simple aligned table
    data = [[("" if v is None else str(v)) for v in r] for r in rows]
    widths = [len(c) for c in cols]
    for r in data:
        for i, v in enumerate(r):
            widths[i] = min(max(widths[i], len(v)), 60)
    def fmt(vals):
        return "  ".join(v[:widths[i]].ljust(widths[i]) for i, v in enumerate(vals))
    print(fmt(cols))
    print(fmt(["-" * w for w in widths]))
    for r in data:
        print(fmt([v[:widths[i]] for i, v in enumerate(r)]))
    print(f"({len(rows):,} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''
    (OUT / "query.py").write_text(query_py, encoding="utf-8")
    os.chmod(OUT / "query.py", 0o755)

    readme = f"""# Queryable datasets — `normalized/queryable/`

Typed **Parquet** tables designed for fast extraction and SQL queries (DuckDB / Polars / pandas / PyArrow). Generated {utcnow()} UTC by `scripts/build_queryable.py`.

## Tables

| Table | Rows | What it is |
|---|---:|---|
""" + "\n".join(f"| `{t['table']}` | {t['rows']:,} | {t['description']} |" for t in info) + f"""

Total: **{summary['totals']['rows']:,} rows**, **{summary['totals']['bytes']:,} bytes** across {len(info)} Parquet tables. See [DATA_DICTIONARY.md](DATA_DICTIONARY.md) for every column and type, and [examples.sql](examples.sql) for ready-made queries.

## Quick start

```bash
pip install duckdb
# interactive SQL over the folder
python normalized/queryable/query.py --examples
python normalized/queryable/query.py --program automattic --live --high-signal --out automattic.csv
python normalized/queryable/query.py --table programs --limit 20
duckdb -c "SELECT count(*) FROM 'normalized/queryable/in_scope_hosts.parquet' WHERE deep_source AND dns_live AND http_status = 200;"
```

Per-programme extraction is one SQL query:

```sql
SELECT hostname FROM 'normalized/queryable/program_subdomains.parquet' WHERE program_slug = 'automattic';
```

Master host table (10,446,603 rows) already joins scope metadata + DNS + HTTP + wildcard-root flag + matching programme slugs:

```sql
SELECT hostname, root_domain, phase, source, dns_status, dns_ips, http_status, http_title, http_server, http_tech, n_programs, programs
FROM 'normalized/queryable/in_scope_hosts.parquet'
WHERE deep_source AND dns_live AND high_signal
ORDER BY hostname LIMIT 100;
```

## Caveats

- Candidates from the 2026-12-21 scope snapshot — **not authorization to test**; re-check current programme scope/exclusions.
- DNS liveness includes wildcard-DNS roots; filter `wildcard_root = FALSE` for real evidence (or join `wildcard_roots.parquet`).
- `http_status` is populated only for the 54,179 HTTP-probed hosts (high-signal + samples); NULL elsewhere. 4xx/5xx count as answered and are not vulnerability evidence.
- `programs` in `in_scope_hosts` is a semicolon-separated list of programme slugs; a hostname can belong to several programmes.
"""
    (OUT / "README.md").write_text(readme, encoding="utf-8")

    # manifest of queryable artifacts
    files = []
    for p in sorted(OUT.iterdir()):
        if not p.is_file() or p.name in ("manifest.json", "summary.json"):
            continue
        f = {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        files.append(f)
    manifest = {"generated_at_utc": utcnow(), "lane": "queryable", "normalized_dir": "normalized/queryable", "files": files,
                "summary_file": {"path": "normalized/queryable/summary.json", "bytes": (OUT / "summary.json").stat().st_size, "sha256": sha256_file(OUT / "summary.json")},
                "report": "reports/queryable-datasets.md"}
    write_json(OUT / "manifest.json", manifest)

    # report
    R = ["# Queryable datasets — typed Parquet tables, data dictionary and SQL examples", "", f"**Generated (UTC):** {utcnow()} · **lane:** `queryable` · **script:** `scripts/build_queryable.py`", "",
         "Converts the flagship bug-bounty datasets into typed Parquet tables with a data dictionary, ready-made SQL and a `query.py` helper so data can be extracted and queried directly instead of untangling gzip CSVs and per-programme zips.", "",
         "## Tables", "", "| Table | Rows | Bytes | Description |", "|---|---:|---:|---|"]
    for t in info:
        R.append(f"| `{t['table']}` | {t['rows']:,} | {t['bytes']:,} | {t['description']} |")
    R += ["", f"Total: **{summary['totals']['rows']:,} rows**, **{summary['totals']['bytes']:,} bytes**.", "",
          "## How to query", "", "```bash", "pip install duckdb", "python normalized/queryable/query.py --examples", "python normalized/queryable/query.py --program automattic --live --high-signal --out automattic.csv", "duckdb -c \"SELECT program_slug, count(*) FROM 'normalized/queryable/program_subdomains.parquet' GROUP BY 1 ORDER BY 2 DESC LIMIT 20;\"", "```", "",
          "See `normalized/queryable/DATA_DICTIONARY.md` for every column/type and `normalized/queryable/examples.sql` for 10 ready queries (per-programme subdomains, live high-signal, hidden gems, wildcard roots, tech distribution, CSV export).", "",
          "## Caveats", "", "- Candidates from the 2026-12-21 scope snapshot — **not authorization to test**.", "- DNS liveness includes wildcard-DNS roots; filter `wildcard_root = FALSE` for real evidence.", "- HTTP fields are populated only for the 54,179 probed hosts; 4xx/5xx count as answered, not vulnerability evidence.", "- `programs` is a semicolon-separated slug list; a hostname can match multiple programmes."]
    REPORT.write_text("\n".join(R) + "\n", encoding="utf-8")
    print(json.dumps({"tables": len(info), "rows": summary["totals"]["rows"], "bytes": summary["totals"]["bytes"], "per_table": {t["table"]: t["rows"] for t in info}}, indent=1))


def main() -> int:
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    if not (WORK / "program_subdomains.csv.gz").exists():
        build_mapping_csv()
    build_tables()
    stage_docs()
    print(f"queryable layer done in {time.time()-t0:.0f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
