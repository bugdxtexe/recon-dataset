#!/usr/bin/env python3
"""Verify raw integrity and key normalized counts for the recon dataset pack."""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
checks = 0


def ok(cond: bool, message: str) -> None:
    global checks
    if not cond:
        raise AssertionError(message)
    checks += 1
    print(f"PASS  {message}")


def sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_prov(prov_path: Path, rel_ok=None, records_key=None) -> int:
    rows = []
    if prov_path.suffix == ".jsonl":
        rows = [json.loads(x) for x in prov_path.read_text().splitlines() if x.strip()]
    else:
        rows = json.loads(prov_path.read_text())
    for r in rows:
        p = Path(r["local_path"])
        if not p.is_absolute():
            p = ROOT / p
        ok(p.exists(), f"raw exists: {p.relative_to(ROOT)}")
        d = p.read_bytes()
        ok(len(d) == r.get("bytes", r.get("bytes_downloaded")), f"raw bytes: {p.relative_to(ROOT)}")
        key = "sha256_downloaded" if "sha256_downloaded" in r else "sha256"
        ok(hashlib.sha256(d).hexdigest() == r[key], f"raw sha256: {p.relative_to(ROOT)}")
    return len(rows)


def gz_lines(p: Path) -> int:
    n = 0
    with gzip.open(p, "rt", encoding="utf-8") as f:
        for _ in f:
            n += 1
    return n


def gz_csv_rows(p: Path) -> int:
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        return sum(1 for _ in csv.reader(f)) - 1


def dir_bytes(d: Path) -> int:
    return sum(p.stat().st_size for p in d.rglob("*") if p.is_file())


def gz_newline_count(p: Path) -> int:
    """Fast newline count over a gzip stream (chunked, no line decoding)."""
    n = 0
    with gzip.open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 24), b""):
            n += chunk.count(b"\n")
    return n


def main() -> int:
    # ---- raw provenance / checksums ----
    ok(verify_prov(ROOT / "raw/bounty-targets/provenance.json") == 8, "bounty-targets raw provenance (8)")
    ok(verify_prov(ROOT / "raw/domains/provenance.json") == 8, "domains raw provenance (8)")
    ok(verify_prov(ROOT / "raw/ipasn/provenance.json") == 15, "ipasn raw provenance (15)")
    ok(verify_prov(ROOT / "raw/ct-names/provenance.jsonl") == 557, "ct-names raw provenance (557)")
    extras_prov = [json.loads(x) for x in (ROOT / "raw/extras/provenance.jsonl").read_text().splitlines() if x.strip()]
    for r in extras_prov:
        p = ROOT / "raw/extras" / r["path"]
        ok(p.exists(), f"extras raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"extras bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"extras sha256: {r['path']}")
    ok(len(extras_prov) == 33, "extras raw provenance (33)")
    extras_manifest = json.loads((ROOT / "normalized/extras/manifest.json").read_text())
    for f in extras_manifest["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"extras normalized hash: {p.name}")
    ok(len(extras_manifest["normalized_files"]) == 19, "extras normalized manifest (19 files)")

    # Chaos: small raw files + all 736 zips + normalized row counts.
    chaos_index = json.loads((ROOT / "raw/chaos/index.json").read_text())
    ok(len(chaos_index) == 736, "Chaos index records (736)")
    zip_prov = [json.loads(x) for x in (ROOT / "raw/chaos/zip-provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(zip_prov) == 736, "Chaos zip provenance (736)")
    for r in zip_prov:
        p = ROOT / r["local_path"]
        ok(p.exists(), f"Chaos zip exists: {r['name']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"] and hashlib.sha256(d).hexdigest() == r["sha256"], f"Chaos zip hash: {r['name']}")
        with zipfile.ZipFile(p) as zf:
            ok(zf.testzip() is None, f"Chaos zip CRC: {r['name']}")
    csum = json.loads((ROOT / "normalized/chaos/summary.json").read_text())
    ok(csum["archive_set"]["zip_files_ok"] == 736, "Chaos summary: 736 zip files OK")
    ok(csum["parsed"]["total_hostname_lines"] == 9146991, "Chaos summary: 9,146,991 hostname lines")
    ok(csum["parsed"]["global_unique_hostnames"] == 9146991, "Chaos summary: 9,146,991 unique")
    ok(csum["archive_set"]["programs_with_count_mismatch"] == 0, "Chaos index counts reconcile")

    # normalized row counts
    n = lambda p: gz_lines(ROOT / p)
    ok(len((ROOT / "normalized/bounty-targets/scope_domains.txt").read_text().splitlines()) == 38181, "scope_domains.txt 38,181")
    ok(len((ROOT / "normalized/bounty-targets/scope_wildcards.txt").read_text().splitlines()) == 3543, "scope_wildcards.txt 3,543")
    ok(sum(1 for _ in (ROOT / "normalized/bounty-targets/programs.jsonl").open()) == 910, "programs.jsonl 910")
    ok(n("normalized/domains/tranco_top1m.csv.gz") == 1000001, "Tranco normalized rows (1,000,000 + header)")
    ok(n("normalized/domains/umbrella_top1m.csv.gz") == 1000001, "Umbrella normalized rows (1,000,000 + header)")
    ok(n("normalized/domains/majestic_million.csv.gz") == 1000001, "Majestic normalized rows (1,000,000 + header)")
    ok(n("normalized/domains/openpagerank_top10m.csv.gz") == 10000001, "Open PageRank normalized rows (10,000,000 + header)")
    ok(n("normalized/domains/domain_seed_union.tsv.gz") == 11281140, "domain seed union 11,281,139 + header")
    ok(sum(1 for _ in (ROOT / "normalized/domains/common_crawl_crawls.csv").open()) == 132, "Common Crawl 131 crawls + header")
    ok(n("normalized/domains/common_crawl_latest_warc_paths.txt.gz") == 100000, "latest CC WARC paths 100,000")
    ok(n("normalized/domains/public_suffix_rules.txt.gz") == 10611, "PSL rules 10,611")
    ok(sum(1 for _ in (ROOT / "normalized/domains/ct_logs.csv").open()) == 90, "CT logs 89 + header")
    ok(n("normalized/ipasn/ipasn_v4.tsv.gz") == 540292, "IPv4 ASN rows 540,291 + header")
    ok(n("normalized/ipasn/ipasn_v6.tsv.gz") == 178859, "IPv6 ASN rows 178,858 + header")
    ok(n("normalized/ipasn/iana_ipv4_prefixes.csv.gz") == 257, "IANA IPv4 rows 256 + header")
    ok(n("normalized/ipasn/iana_as_assignments.csv.gz") == 175, "IANA AS rows 174 + header (88 16-bit + 86 32-bit)")
    ok(n("normalized/ipasn/cloud_ranges.csv.gz") == 19182, "cloud ranges 19,181 + header")
    ok(n("normalized/ipasn/azure_ranges.csv.gz") == 100884, "Azure ranges 100,883 + header")
    ok(sum(1 for _ in (ROOT / "normalized/chaos/programs.jsonl").open()) == 736, "Chaos normalized programs 736")
    ok(n("normalized/chaos/chaos_subdomains.tsv.gz") == 9146992, "Chaos subdomain TSV 9,146,991 + header")
    ok(n("normalized/chaos/unique_hostnames.txt.gz") == 9146991, "Chaos unique hostnames 9,146,991")
    ok(n("normalized/ct-names/ct_names.jsonl.gz") == 121380, "CT names JSONL 121,380 records")
    ok(n("normalized/ct-names/ct_hostnames.tsv.gz") == 139115, "CT per-log hostname rows 139,114 + header")
    ok(n("normalized/ct-names/unique_hostnames.txt.gz") == 96731, "CT unique hostnames 96,731")
    ok(n("normalized/hostname_universe.tsv.gz") == 9243689, "hostname universe 9,243,688 rows + header")
    ct_summary = json.loads((ROOT / "normalized/ct-names/summary.json").read_text())
    ok(ct_summary["hostnames"]["global_unique"] == 96731 and ct_summary["hostnames"]["unique_hostnames_excluding_wildcards"] == 84007,
       "CT unique hostnames 96,731 incl. 84,007 non-wildcard (12,724 wildcard-shaped)")

    # CT raw canonical files vs provenance
    prov = [json.loads(x) for x in (ROOT / "raw/ct-names/provenance.jsonl").read_text().splitlines() if x.strip()]
    tiled = [r for r in prov if r["kind"] == "tile"]
    ok(len(tiled) == 493 and len(list((ROOT / "raw/ct-names/tiles").glob("*/*"))) == 493, "CT canonical tile files = provenance = 493")
    ok(sum(r["parsed_records"] for r in tiled) == 121380 and all(r["json_parse_errors"] == 0 for r in tiled), "CT tile records reconcile, 0 JSON errors")
    ok(sum(1 for _ in (ROOT / "raw/ct-names/checkpoints").glob("*")) == 63, "CT checkpoints 63")

    # ---- phase 2: deep cloud / crawler / geo / ASN ranges ----
    dcloud_raw = ROOT / "raw/deep-cloud"
    cloud_prov = [json.loads(x) for x in (dcloud_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(cloud_prov) == 15, "deep-cloud raw provenance (15)")
    for r in cloud_prov:
        p = dcloud_raw / r["filename"]
        ok(p.exists(), f"deep-cloud raw exists: {r['id']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-cloud raw bytes: {r['id']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-cloud raw sha256: {r['id']}")
    cloud_probes = [json.loads(x) for x in (dcloud_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(cloud_probes) == 21, "deep-cloud probes (21)")
    dcloud_manifest = json.loads((ROOT / "normalized/deep-cloud/manifest.json").read_text())
    ok(len(dcloud_manifest["normalized_files"]) == 5, "deep-cloud normalized manifest (5 files)")
    for name in dcloud_manifest["normalized_files"]:
        ok((ROOT / "normalized/deep-cloud" / name).exists(), f"deep-cloud normalized exists: {name}")
    ok(gz_csv_rows(ROOT / "normalized/deep-cloud/provider_ranges.csv.gz") == 15172, "deep-cloud provider ranges 15,172 data rows")
    ok(gz_csv_rows(ROOT / "normalized/deep-cloud/bot_ranges.csv.gz") == 9774, "deep-cloud bot ranges 9,774 data rows")
    ok(gz_csv_rows(ROOT / "normalized/deep-cloud/dbip_country_lite.csv.gz") == 711243, "deep-cloud DB-IP Country Lite 711,243 rows")
    ok(gz_csv_rows(ROOT / "normalized/deep-cloud/dbip_asn_lite.csv.gz") == 489858, "deep-cloud DB-IP ASN Lite 489,858 rows")
    relay_rows = 0
    relay_unique = set()
    provider_total = 0
    with gzip.open(ROOT / "normalized/deep-cloud/provider_ranges.csv.gz", "rt", encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            provider_total += 1
            if r["provider"] == "fastly" and r["source_group"] == "agent-relay":
                relay_rows += 1
                relay_unique.add(r["cidr"])
    ok(provider_total == 15172 and relay_rows == 7268 and len(relay_unique) == 7268, "Fastly agent-relay rows = 7,268 unique prefixes inside 15,172 provider rows")
    asn_count = 0
    asn_unique = set()
    with gzip.open(ROOT / "normalized/deep-cloud/dbip_asn_lite.csv.gz", "rt", encoding="utf-8", newline="") as fh:
        for r in csv.DictReader(fh):
            asn_count += 1
            asn_unique.add(r["asn"])
    ok(asn_count == 489858 and len(asn_unique) == 83557, "DB-IP ASN Lite: 489,858 rows, 83,557 unique ASNs")
    dcloud = json.loads((ROOT / "normalized/deep-cloud/summary.json").read_text())
    ok(dcloud["provider_rows_total"] == 15172 and dcloud["bot_rows_total"] == 9774, "deep-cloud summary totals reconcile (15,172 / 9,774)")
    ok(dcloud["dbip_country_lite"]["rows"] == 711243 and dcloud["dbip_country_lite"]["invalid_rows"] == 0, "deep-cloud DB-IP Country Lite summary (711,243, 0 invalid)")
    ok(dcloud["dbip_asn_lite"]["rows"] == 489858 and dcloud["dbip_asn_lite"]["invalid_rows"] == 0, "deep-cloud DB-IP ASN Lite summary (489,858, 0 invalid)")
    ok(dcloud["provider_rows_by_provider"]["fastly"] == 7292, "deep-cloud Fastly 7,292 rows (24 CDN + 7,268 relay)")
    ok(all(r["http_status"] == 200 for r in cloud_prov if r["id"] != "dbip_asn_lite") and
       next(r for r in cloud_prov if r["id"] == "dbip_asn_lite")["http_status"] == 200, "deep-cloud 15 source GETs HTTP 200")

    # ---- phase 2: deep threat intelligence / vulnerability enrichment ----
    dintel_raw = ROOT / "raw/deep-intel"
    intel_manifest = json.loads((ROOT / "normalized/deep-intel/manifest.json").read_text())
    intel_prov = [json.loads(x) for x in (dintel_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(intel_prov) == 59, "deep-intel raw provenance (59)")
    intel_payload = 0
    for r in intel_prov:
        p = ROOT / r["local_path"]
        ok(p.exists(), f"deep-intel raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-intel raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-intel raw sha256: {r['path']}")
        intel_payload += len(d)
    ok(intel_payload == 239843685, "deep-intel raw payload bytes 239,843,685")
    ok(intel_manifest["raw_files_count"] == 59 and intel_manifest["raw_bytes_total"] == 239940824, "deep-intel manifest raw totals (59 files / 239,940,824 B)")
    intel_prov_info = intel_manifest["raw_provenance"]
    ip = ROOT / intel_prov_info["path"]
    ok(len(ip.read_bytes()) == intel_prov_info["bytes"] and hashlib.sha256(ip.read_bytes()).hexdigest() == intel_prov_info["sha256"], "deep-intel provenance hash matches manifest")
    intel_probes_info = intel_manifest["raw_probes"]
    ipr = ROOT / intel_probes_info["path"]
    ok(intel_probes_info["records"] == 18 and len(ipr.read_bytes()) == intel_probes_info["bytes"] and
       hashlib.sha256(ipr.read_bytes()).hexdigest() == intel_probes_info["sha256"], "deep-intel probes: 18 records, hash matches")
    ok(len(intel_manifest["normalized_files"]) == 23, "deep-intel normalized manifest (23 files)")
    for f in intel_manifest["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-intel normalized hash: {p.name}")
        ok(gz_csv_rows(p) == f["rows"], f"deep-intel normalized rows: {p.name} ({f['rows']})")
    isf = intel_manifest["summary_file"]
    isp = ROOT / isf["path"]
    ok(isp.stat().st_size == isf["bytes"] and hashlib.sha256(isp.read_bytes()).hexdigest() == isf["sha256"], "deep-intel summary hash matches manifest")
    isum = json.loads(isp.read_text())
    ok(isum["blocklists"]["domain_union"]["unique"] == 980931 and isum["blocklists"]["domain_union"]["multi_source"] == 24339, "deep-intel domain union (980,931 unique / 24,339 multi-source)")
    ok(isum["blocklists"]["ip_union"]["unique"] == 85026 and isum["blocklists"]["ip_union"]["multi_source"] == 888, "deep-intel IP union (85,026 unique / 888 multi-source)")
    ok(isum["tor"]["union_exit_unique_ips"] == 1354 and isum["tor"]["tor_exit_nodes_rows"] == 3174, "deep-intel Tor union (1,354 exit IPs; 3,174 exit relays)")
    ok(isum["nvd"]["unique_cves"] == 161827 and isum["enrichment"]["rows"] == 161827, "deep-intel NVD/enrichment tables (161,827 unique CVEs)")
    ok(isum["osv"]["total_rows"] == 13654, "deep-intel OSV advisories 13,654")
    ok(isum["attack"]["techniques_rows"] == 867 and isum["attack"]["groups_rows"] == 193 and isum["attack"]["relationships_rows"] == 21822, "deep-intel ATT&CK v20.1 rows (867 techniques / 193 groups / 21,822 relationships)")
    ok(isum["misp"]["threat_actor"]["rows"] == 1132 and isum["misp"]["mitre_intrusion_set"]["rows"] == 197, "deep-intel MISP galaxy rows (1,132 actors / 197 crosswalk)")
    ok(isum["poc"]["rows"] == 31112 and isum["poc"]["cves_with_at_least_one_repo"] == 13133, "deep-intel PoC metadata (31,112 links / 13,133 CVEs)")
    ok(isum["verification"]["ok"] is True and isum["verification"]["checks"] == 166, "deep-intel lane verification: 166 checks, PASS")

    # ---- deep bounty lane (scope refresh + disclosed reports) ----
    db_raw = ROOT / "raw/deep-bounty"
    dbm = json.loads((ROOT / "normalized/deep-bounty/manifest.json").read_text())
    db_prov = [json.loads(x) for x in (db_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(db_prov) == 12, "deep-bounty raw provenance (12)")
    db_payload = 0
    for r in db_prov:
        p = db_raw / r["path"]
        ok(p.exists(), f"deep-bounty raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-bounty raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-bounty raw sha256: {r['path']}")
        db_payload += len(d)
    ok(db_payload == 25167266, "deep-bounty raw payload bytes 25,167,266")
    ok(len(dbm["normalized_files"]) == 5, "deep-bounty normalized manifest (5 artifacts)")
    for f in dbm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-bounty normalized hash: {p.name}")
    dbs = json.loads((ROOT / "normalized/deep-bounty/summary.json").read_text())
    ok(dbs["hackerone_reports"]["rows"] == 15316 and dbs["hackerone_reports"]["new_vs_pack"] == 5520, "deep-bounty hackerone reports 15,316 (5,520 new vs pack)")
    ok(dbs["hackerone_reports"]["programs"] == 430 and abs(dbs["hackerone_reports"]["total_bounty_usd"] - 4948114.52) < 0.01, "deep-bounty hackerone reports 430 programmes / $4,948,114.52 total bounty")
    ok(dbs["scope_snapshot"]["programs"] == 889 and dbs["scope_snapshot"]["new_programs_vs_pack"] == 10, "deep-bounty scope snapshot 889 programmes (10 new)")
    ok(dbs["scope_snapshot"]["domains_new_vs_pack"] == 847 and dbs["scope_snapshot"]["wildcards_new_vs_pack"] == 36, "deep-bounty new scope domains 847 / wildcards 36")
    ok(dbs["diodb"]["programs"] == 2433 and dbs["diodb"]["offers_bounty_yes"] == 437, "deep-bounty diodb reference 2,433 programmes (437 bounty)")
    ok(dbs["pd_programs"]["programs"] == 805 and dbs["pd_programs"]["domains"] == 4113, "deep-bounty ProjectDiscovery public programmes 805 / 4,113 domains")
    ok(gz_csv_rows(ROOT / "normalized/deep-bounty/pd_programs.csv.gz") == 805, "deep-bounty pd_programs.csv.gz rows 805")
    ok(gz_csv_rows(ROOT / "normalized/deep-bounty/hackerone_reports.csv.gz") == 15316, "deep-bounty hackerone_reports.csv.gz rows 15,316")
    ok(gz_csv_rows(ROOT / "normalized/deep-bounty/bounty_targets_programs.csv.gz") == 889, "deep-bounty bounty_targets_programs.csv.gz rows 889")
    ok(gz_newline_count(ROOT / "normalized/deep-bounty/bounty_targets_domains_new.txt.gz") == 847, "deep-bounty new domains rows 847")
    ok(gz_newline_count(ROOT / "normalized/deep-bounty/bounty_targets_wildcards_new.txt.gz") == 36, "deep-bounty new wildcards rows 36")

    # ---- deep payloads lane (nuclei templates + payloads index) ----
    dp_raw = ROOT / "raw/deep-payloads"
    dpm = json.loads((ROOT / "normalized/deep-payloads/manifest.json").read_text())
    dp_prov = [json.loads(x) for x in (dp_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dp_prov) == 2, "deep-payloads raw provenance (2)")
    dp_payload = 0
    for r in dp_prov:
        p = dp_raw / r["path"]
        ok(p.exists(), f"deep-payloads raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-payloads raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-payloads raw sha256: {r['path']}")
        dp_payload += len(d)
    ok(dp_payload == 18468215, "deep-payloads raw payload bytes 18,468,215")
    ok(len(dpm["normalized_files"]) == 2, "deep-payloads normalized manifest (2 artifacts)")
    for f in dpm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-payloads normalized hash: {p.name}")
    dps = json.loads((ROOT / "normalized/deep-payloads/summary.json").read_text())
    ok(dps["nuclei"]["templates"] == 14985 and dps["nuclei"]["unique_ids"] == 14984 and dps["nuclei"]["unique_cves"] == 4912, "deep-payloads nuclei 14,985 templates / 14,984 ids / 4,912 CVEs")
    ok(dps["nuclei"]["severities"].get("critical") == 2269 and dps["nuclei"]["severities"].get("high") == 3338 and dps["nuclei"]["severities"].get("info") == 5520, "deep-payloads nuclei severity counts (critical 2,269 / high 3,338 / info 5,520)")
    ok(dps["payloads"]["files"] == 442 and dps["payloads"]["total_bytes"] == 12875956, "deep-payloads payloads index 442 files / 12,875,956 B")
    ok(gz_csv_rows(ROOT / "normalized/deep-payloads/nuclei_templates.csv.gz") == 14985, "deep-payloads nuclei_templates.csv.gz rows 14,985")
    ok(gz_csv_rows(ROOT / "normalized/deep-payloads/payloads_index.csv.gz") == 442, "deep-payloads payloads_index.csv.gz rows 442")

    # ---- deep domains lane (Tranco / Majestic / Umbrella) ----
    dd_raw = ROOT / "raw/deep-domains"
    ddm = json.loads((ROOT / "normalized/deep-domains/manifest.json").read_text())
    dd_prov = [json.loads(x) for x in (dd_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dd_prov) == 3, "deep-domains raw provenance (3)")
    dd_payload = 0
    for r in dd_prov:
        p = dd_raw / r["path"]
        ok(p.exists(), f"deep-domains raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-domains raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-domains raw sha256: {r['path']}")
        dd_payload += len(d)
    ok(dd_payload == 90052012, "deep-domains raw payload bytes 90,052,012")
    ok(len(ddm["normalized_files"]) == 4, "deep-domains normalized manifest (4 artifacts)")
    for f in ddm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-domains normalized hash: {p.name}")
    dds = json.loads((ROOT / "normalized/deep-domains/summary.json").read_text())
    ok(dds["tranco"]["rows"] == 1000000 and dds["majestic"]["rows"] == 1000000 and dds["umbrella"]["rows"] == 10000, "deep-domains tranco 1M / majestic 1M / umbrella 10K")
    ok(dds["tranco"]["overlap"]["in_scope_exact_or_wildcard"] == 3167 and dds["majestic"]["overlap"]["in_scope_exact_or_wildcard"] == 2214 and dds["umbrella"]["overlap"]["in_scope_exact_or_wildcard"] == 296, "deep-domains scope overlap (3167 / 2214 / 296)")
    ok(dds["union_unique_domains"] == 1594498 and dds["union_in_scope"] == 3385 and dds["union_new_vs_scope"] == 1591113, "deep-domains union 1,594,498 domains (3,385 in scope / 1,591,113 new)")
    ok(gz_csv_rows(ROOT / "normalized/deep-domains/tranco_top1m.csv.gz") == 1000000, "deep-domains tranco rows 1,000,000")
    ok(gz_csv_rows(ROOT / "normalized/deep-domains/majestic_million.csv.gz") == 1000000, "deep-domains majestic rows 1,000,000")
    ok(gz_newline_count(ROOT / "normalized/deep-domains/umbrella_top_domains.txt.gz") == 10000, "deep-domains umbrella rows 10,000")
    ok(gz_newline_count(ROOT / "normalized/deep-domains/scope_overlap_domains.txt.gz") == 3385, "deep-domains scope overlap rows 3,385")

    # ---- deep chaos refresh lane ----
    dc_raw = ROOT / "raw/deep-chaos"
    dcm = json.loads((ROOT / "normalized/deep-chaos/manifest.json").read_text())
    dc_prov = [json.loads(x) for x in (dc_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dc_prov) == 114, "deep-chaos raw provenance (114)")
    dc_payload = 0
    for r in dc_prov:
        p = dc_raw / r["path"]
        ok(p.exists(), f"deep-chaos raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-chaos raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-chaos raw sha256: {r['path']}")
        dc_payload += len(d)
    ok(dc_payload == 43485038, "deep-chaos raw payload bytes 43,485,038")
    ok(len(dcm["normalized_files"]) == 4, "deep-chaos normalized manifest (4 artifacts)")
    for f in dcm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-chaos normalized hash: {p.name}")
    dcs = json.loads((ROOT / "normalized/deep-chaos/summary.json").read_text())
    ok(dcs["index_total_programmes"] == 794 and dcs["selected_programmes"] == 114, "deep-chaos index 794 programmes / 114 selected (new+changed)")
    ok(dcs["rows"] == 5248785 and dcs["unique_hostnames"] == 5248785, "deep-chaos subdomain rows 5,248,785 / unique 5,248,785")
    ok(dcs["new_hostnames_vs_pack"] == 1052876 and dcs["scope_matched_new_hostnames"] == 761842, "deep-chaos new hostnames 1,052,876 / scope-matched 761,842")
    ok(gz_csv_rows(ROOT / "normalized/deep-chaos/programs_refresh.csv.gz") == 114, "deep-chaos programs_refresh.csv.gz rows 114")
    ok(gz_newline_count(ROOT / "normalized/deep-chaos/new_hostnames_vs_pack.txt.gz") == 1052876, "deep-chaos new_hostnames_vs_pack.txt.gz rows 1,052,876")
    ok(gz_newline_count(ROOT / "normalized/deep-chaos/scope_matched_new_hostnames.txt.gz") == 761842, "deep-chaos scope_matched_new_hostnames.txt.gz rows 761,842")

    # ---- phase 2: deep web / registries / disclosed-report corpora ----
    dweb_raw = ROOT / "raw/deep-web"
    web_manifest = json.loads((ROOT / "normalized/deep-web/manifest.json").read_text())
    ok(len(web_manifest["raw_files"]) == 71, "deep-web raw manifest (71 files)")
    for f in web_manifest["raw_files"]:
        p = ROOT / web_manifest["raw_dir"] / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-web raw hash: {f['path']}")
    ok(len(web_manifest["normalized_files"]) == 25, "deep-web normalized manifest (25 artifacts)")
    for f in web_manifest["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-web normalized hash: {p.name}")
    wsum = json.loads((ROOT / "normalized/deep-web/summary.json").read_text())
    ok(wsum["raw_files"] == 71 and wsum["raw_bytes"] == 66210919 and wsum["probe_rows"] == 70, "deep-web summary raw/probes (71 files / 66,210,919 B / 70 probes)")
    ok(wsum["normalized_csv_files"] == 24 and wsum["normalized_files_listed_in_manifest"] == 25, "deep-web summary normalized counts (24 CSV + summary; 25 manifest entries)")
    ws = wsum["stats"]
    ok(ws["hackerone_kaggle_reports"]["rows"] == 12339 and ws["hackerone_bugskill_reports"]["rows"] == 9950 and ws["hackerone_reports_union"]["rows"] == 12385, "deep-web HackerOne metadata rows (12,339 + 9,950 -> 12,385 union)")
    ok(ws["hackerone_report_index"]["unique_report_ids"] == 10000 and ws["hackerone_report_index"]["union_all_three_sources"] == 13957 and ws["hackerone_report_index"]["duplicate_lines"] == 5, "deep-web HackerOne top-index reach (10,000 IDs; 13,957 all-three union)")
    ok(ws["vdp_hunter"]["programs_rows"] == 30213 and ws["vdp_hunter"]["hits_rows"] == 5191 and ws["vdp_hunter"]["hits_unique_domains"] == 4549, "deep-web vdp-hunter 30,213 programmes / 5,191 hits / 4,549 hit domains")
    ok(ws["program_registry_domain_union"]["union_domains"] == 133062 and ws["program_registry_domain_union"]["new_vs_scope_domains_file"] == 127553 and ws["program_registry_domain_union"]["in_existing_scope_domains_file"] == 5509, "deep-web registry domain union (133,062; 127,553 new; 5,509 overlap)")
    ok(ws["security_txt_host_union"]["union_hosts"] == 9661 and ws["ocodata"]["security_txt"]["has_file"] == 1297 and
       ws["vdp_hunter"]["hits_unique_domains"] == 4549 and ws["trickest_safe_harbour"]["unique_hosts_all"] == 4901,
       "deep-web security.txt host union 9,661 (OCODATA has_file 1,297 / vdp-hunter 4,549 hosts / Trickest 4,901)")
    ok(ws["attackscout_website_security_index"]["rows"] == 11 and ws["trickest_safe_harbour"]["union_hosts"] == 6003, "deep-web AttackScout series (11) and Trickest Safe Harbour hosts (6,003)")

    # ---- phase 2: deep wordlists and fingerprints ----
    dw = json.loads((ROOT / "normalized/deep-wordlists/manifest.json").read_text())
    dw_prov = [json.loads(x) for x in (ROOT / "raw/deep-wordlists/provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw_prov) == 242 and dw["raw"]["payload_files"] == 242, "deep-wordlists raw provenance (242)")
    dw_bytes = 0
    for r in dw_prov:
        p = ROOT / "raw/deep-wordlists" / r["path"]
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-wordlists raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-wordlists raw sha256: {r['path']}")
        dw_bytes += len(d)
    ok(dw_bytes == 182944554, "deep-wordlists raw payload bytes 182,944,554")
    ok(dir_bytes(ROOT / "raw/deep-wordlists") == 183508141, "deep-wordlists raw tree bytes 183,508,141")
    ok(len(dw["normalized_files"]) == 17, "deep-wordlists normalized manifest (17 files)")
    for f in dw["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-wordlists normalized hash: {p.name}")
    ok(dw["wordlists"]["unique_labels"] == 6881304 and dw["wordlists"]["unique_labels_casefold"] == 6749066 and dw["wordlists"]["raw_lines"] == 10125265, "deep-wordlists counts (10,125,265 raw -> 6,881,304 unique labels / 6,749,066 casefolded)")
    ok(dw["fingerprints"]["unified_records"] == 9586 and dw["fingerprints"]["total_signature_entries"] == 167049, "deep-wordlists fingerprints (9,586 unified records / 167,049 signature entries)")
    ok(dw["verification"]["status"] == "PASS" and dw["verification"]["normalized_files_verified"] == 17, "deep-wordlists lane verification PASS (17 normalized files)")

    # ---- phase 3: deep hidden gems (non-Chaos CT archive hostnames + candidates + DNS liveness) ----
    dh_raw = ROOT / "raw/deep-hidden"
    dh_src = dh_raw / "nyuuzyou-hostnames"
    dh_prov = [json.loads(x) for x in (dh_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dh_prov) == 8, "deep-hidden raw provenance (8: 6 CT archives + README + HF tree)")
    dh_bytes = 0
    for r in dh_prov:
        p = dh_src / r["filename"]
        ok(p.exists(), f"deep-hidden raw exists: {r['filename']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-hidden raw bytes: {r['filename']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-hidden raw sha256: {r['filename']}")
        dh_bytes += len(d)
    ok(dh_bytes == 4277225907, "deep-hidden raw bytes total 4,277,225,907")
    dh_archives = [r for r in dh_prov if r["log_id"] not in ("readme", "hf_tree")]
    ok(len(dh_archives) == 6 and sum(r["bytes"] for r in dh_archives) == 4277219972, "deep-hidden 6 CT archives = 4,277,219,972 B")
    ok(all(r["http_status"] == 200 and r.get("sha256_matches_hf_lfs_oid") for r in dh_archives), "deep-hidden 6 archives HTTP 200 and sha256 == HF LFS OID")
    dh_probes = [json.loads(x) for x in (dh_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dh_probes) == 14, "deep-hidden probes (14)")
    dhm = json.loads((ROOT / "normalized/deep-hidden/manifest.json").read_text())
    ok(len(dhm["normalized_files"]) == 26, "deep-hidden normalized manifest (26 files)")
    for f in dhm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-hidden normalized hash: {p.name}")
    dh_ex = json.loads((ROOT / "normalized/deep-hidden/extract_stats.json").read_text())
    ok(dh_ex["global_unique_new_hostnames"] == 399215281, "deep-hidden global unique new hostnames 399,215,281")
    dh_expected = {"google_argon2017": 27953941, "google_xenon2018": 1089568, "google_xenon2019": 2772325, "trustasia_2022": 1598498, "letsencrypt_oak2022": 233400139, "digicert_nessie2022": 158280947}
    for log_id, exp in dh_expected.items():
        st = dh_ex["per_log"][log_id]
        ok(st["unique_hostnames_not_in_chaos_or_ct_snapshot"] == exp and st["lines_match_upstream"], f"deep-hidden per-log stats: {log_id} ({exp:,})")
    dh_cs = json.loads((ROOT / "normalized/deep-hidden/candidate_stats.json").read_text())
    dh_c = dh_cs["counts"]
    ok(dh_c["scanned_new_hostnames"] == 399215281 and dh_c["in_scope"] == 149731, "deep-hidden candidates scanned 399,215,281; in-scope 149,731")
    ok(dh_c["in_registry"] == 14165691 and dh_c["high_signal"] == 12082284, "deep-hidden registry candidates 14,165,691; high-signal 12,082,284")
    ok(dh_c["in_scope_and_registry"] == 134107 and dh_c["high_signal_and_registry"] == 297602 and dh_c["high_signal_and_in_scope"] == 10200, "deep-hidden candidate intersections (134,107 / 297,602 / 10,200)")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/ct_archive_new_hostnames.txt.gz") == 399215281, "deep-hidden union hostname file has 399,215,281 lines")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/in_scope_candidates.csv.gz") - 1 == 149731, "deep-hidden in_scope_candidates rows 149,731")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/registry_candidates.csv.gz") - 1 == 14165691, "deep-hidden registry_candidates rows 14,165,691")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/high_signal_candidates.csv.gz") - 1 == 12082284, "deep-hidden high_signal_candidates rows 12,082,284")
    dh_ds = json.loads((ROOT / "normalized/deep-hidden/dns_summary.json").read_text())
    dh_live = json.loads((ROOT / "normalized/deep-hidden/dns_live_hosts.json").read_text())
    ok(dh_ds["targets"] == 250000 and sum(dh_ds["by_priority"].values()) == 250000, "deep-hidden DNS targets 250,000")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/dns_live.csv.gz") - 1 == 250000, "deep-hidden dns_live.csv.gz rows 250,000")
    ok(sum(dh_ds["status_counts"].values()) == 250000, "deep-hidden DNS status counts sum to 250,000")
    ok(dh_ds["live_non_wildcard_total"] == len(dh_live["hosts"]) == dh_live["count"] == sum(dh_ds["live_non_wildcard_by_priority"].values()), "deep-hidden live non-wildcard host list reconciles with DNS summary")
    dh_txt = (ROOT / "normalized/deep-hidden/dns_live_hosts.txt").read_text().splitlines()
    ok(len(dh_txt) == 81976 and dh_txt == dh_live["hosts"], "deep-hidden dns_live_hosts.txt = 81,976 hosts in same order as JSON list")
    ok(dh_ds["by_priority"].get("1") == 128106, "deep-hidden DNS priority-1 in-scope targets = 128,106 non-wildcard")
    dh_rc = json.loads((ROOT / "normalized/deep-hidden/dns_recheck_summary.json").read_text())
    ok(dh_rc["checked"] == 81976 and dh_rc["recheck_live_non_wildcard"] == 81885 and dh_rc["recheck_live_pct"] == 99.89, "deep-hidden DNS re-check: 81,976 checked, 81,885 still live (99.89%)")
    ok(sum(dh_rc["recheck_status_counts"].values()) == 81976 and dh_rc["recheck_live_in_scope"] == 45034 and dh_rc["recheck_live_high_signal_in_scope"] == 4300, "deep-hidden DNS re-check status counts and in-scope totals reconcile")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/dns_recheck_2026-12-21.csv.gz") - 1 == 81976, "deep-hidden DNS re-check rows 81,976")
    dh_hc = json.loads((ROOT / "normalized/deep-hidden/http_live_summary.json").read_text())
    ok(dh_hc["targets"] == 4304 and dh_hc["any_http_response"] == 2936 and dh_hc["http_2xx_3xx"] == 1330, "deep-hidden HTTP check: 4,304 targets, 2,936 responded, 1,330 2xx/3xx")
    ok(sum(dh_hc["class_counts"].values()) == 4304 and dh_hc["class_counts"]["2xx"] == 1317 and dh_hc["class_counts"]["no_http_response"] == 1368, "deep-hidden HTTP class counts sum to 4,304")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/http_live_high_signal_in_scope.csv.gz") - 1 == 4304, "deep-hidden HTTP check rows 4,304")
    dh_hi = json.loads((ROOT / "normalized/deep-hidden/http_in_scope_summary.json").read_text())
    ok(dh_hi["targets"] == 45062 and dh_hi["http_2xx_3xx"] == 8591 and dh_hi["any_http_response"] == 18073, "deep-hidden full in-scope HTTP: 45,062 targets, 18,073 responded, 8,591 2xx/3xx")
    ok(sum(dh_hi["class_counts"].values()) == 45062 and dh_hi["class_counts"]["2xx"] == 8535 and dh_hi["class_counts"]["no_http_response"] == 26989, "deep-hidden full in-scope HTTP class counts sum to 45,062")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/http_live_in_scope_all.csv.gz") - 1 == 45062, "deep-hidden http_live_in_scope_all.csv.gz rows 45,062")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/http_live_in_scope_rest.csv.gz") - 1 == 40758, "deep-hidden http_live_in_scope_rest.csv.gz rows 40,758")
    dh_sl = json.loads((ROOT / "normalized/deep-hidden/shortlist_summary.json").read_text())
    ok(dh_sl["count"] == 8568 and dh_sl["high_signal"] == 1330 and dh_sl["tls_ok"] == 8387, "deep-hidden shortlist: 8,568 hosts, 1,330 high-signal, 8,387 TLS-ok")
    ok(sum(dh_sl["by_cert_age"].values()) == 8568 and dh_sl["by_cert_age"]["fresh_<30d"] == 2088, "deep-hidden shortlist cert-age buckets sum to 8,568")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/shortlist_ranked.csv.gz") - 1 == 8568, "deep-hidden shortlist_ranked.csv.gz rows 8,568")
    ok(gz_newline_count(ROOT / "normalized/deep-hidden/tls_shortlist.csv.gz") - 1 == 8568, "deep-hidden tls_shortlist.csv.gz rows 8,568")

    # ---- phase 4: deep cloud-cert hostnames (Trickest Cloud SSL database, MIT) ----
    dcc_raw = ROOT / "raw/deep-cloudcerts"
    dcc_src = dcc_raw / "trickest-cloud"
    dcc_prov = [json.loads(x) for x in (dcc_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dcc_prov) == 3213, "deep-cloudcerts raw provenance (3,213: 3,210 CSVs + LICENSE + README + commit)")
    dcc_bytes = 0
    for r in dcc_prov:
        p = dcc_src / r["path"]
        ok(p.exists(), f"deep-cloudcerts raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-cloudcerts raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-cloudcerts raw sha256: {r['path']}")
        dcc_bytes += len(d)
    ok(dcc_bytes == 1476943039, "deep-cloudcerts raw bytes total 1,476,943,039")
    dcc_meta = json.loads((dcc_raw / "source_meta.json").read_text())
    ok(dcc_meta["commit"] == "950a06122aa4cf14328a4a88b9823aad2dac9c33" and dcc_meta["license"].startswith("MIT"), "deep-cloudcerts source commit 950a0612 and MIT licence recorded")
    dcc_probes = [json.loads(x) for x in (dcc_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dcc_probes) == 13, "deep-cloudcerts probes (13)")
    dccm = json.loads((ROOT / "normalized/deep-cloudcerts/manifest.json").read_text())
    ok(len(dccm["normalized_files"]) == 18, "deep-cloudcerts normalized manifest (18 files)")
    for f in dccm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-cloudcerts normalized hash: {p.name}")
    dcc_ex = json.loads((ROOT / "normalized/deep-cloudcerts/extract_stats.json").read_text())
    ok(dcc_ex["rows"] == 10317018 and dcc_ex["error_rows"] == 0 and dcc_ex["files"] == 3210, "deep-cloudcerts parsed 3,210 CSVs / 10,317,018 rows / 0 errors")
    ok(dcc_ex["unique_hostnames_cn_or_san"] == 4690228 and dcc_ex["unique_wildcard_shaped"] == 954240 and dcc_ex["unique_ips"] == 9751005, "deep-cloudcerts hostnames 4,690,228 / wildcards 954,240 / IPs 9,751,005")
    ok(dcc_ex["new_vs_chaos_and_ct_snapshot"] == 4657827 and dcc_ex["overlap_with_ct_archive_union"] == 634037 and dcc_ex["new_vs_chaos_ct_snapshot_and_ct_archive"] == 4023790, "deep-cloudcerts new hostnames: 4,657,827 vs Chaos/CT snapshot; 634,037 in CT archive; 4,023,790 new overall")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_hostnames_all.txt.gz") == 4690228, "deep-cloudcerts all-hostnames file has 4,690,228 lines")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_new_hostnames.txt.gz") == 4023790, "deep-cloudcerts new-hostnames file has 4,023,790 lines")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_wildcards.txt.gz") == 954240, "deep-cloudcerts wildcard file has 954,240 lines")
    dcc_cs = json.loads((ROOT / "normalized/deep-cloudcerts/candidate_stats.json").read_text())
    dcc_c = dcc_cs["counts"]
    ok(dcc_c["in_scope"] == 17895 and dcc_c["in_registry"] == 1054601 and dcc_c["high_signal"] == 562338, "deep-cloudcerts candidates: in-scope 17,895 / registry 1,054,601 / high-signal 562,338")
    ok(dcc_c["in_scope_and_registry"] == 17202 and dcc_c["high_signal_and_registry"] == 48515 and dcc_c["high_signal_and_in_scope"] == 1582, "deep-cloudcerts candidate intersections (17,202 / 48,515 / 1,582)")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_in_scope_candidates.csv.gz") - 1 == 17895, "deep-cloudcerts in-scope candidates rows 17,895")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_registry_candidates.csv.gz") - 1 == 1054601, "deep-cloudcerts registry candidates rows 1,054,601")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_high_signal_candidates.csv.gz") - 1 == 562338, "deep-cloudcerts high-signal candidates rows 562,338")
    dcc_ds = json.loads((ROOT / "normalized/deep-cloudcerts/trickest_dns_summary.json").read_text())
    ok(dcc_ds["targets"] == 64964 and sum(dcc_ds["status_counts"].values()) == 64964, "deep-cloudcerts DNS targets 64,964 and status counts reconcile")
    ok(dcc_ds["live_non_wildcard_total"] == 46498 and dcc_ds["live_non_wildcard_by_priority"].get("1") == 10100 and dcc_ds["live_non_wildcard_by_priority"].get("2") == 36398, "deep-cloudcerts DNS live non-wildcard 46,498 (in-scope 10,100; high-signal∩registry 36,398)")
    ok(dcc_ds["wildcard_roots_checked"] == 4866 and dcc_ds["wildcard_roots_detected"] == 398, "deep-cloudcerts wildcard roots checked 4,866 / detected 398")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_dns_live.csv.gz") - 1 == 64964, "deep-cloudcerts DNS live table rows 64,964")
    dcc_live_txt = (ROOT / "normalized/deep-cloudcerts/trickest_dns_live_hosts.txt").read_text().splitlines()
    ok(len(dcc_live_txt) == 46498, "deep-cloudcerts DNS live hosts list 46,498 lines")
    dcc_http = json.loads((ROOT / "normalized/deep-cloudcerts/trickest_http_summary.json").read_text())
    ok(dcc_http["targets"] == 10100 and dcc_http["any_http_response"] == 8393 and dcc_http["http_2xx_3xx"] == 2717, "deep-cloudcerts HTTP: 10,100 targets, 8,393 responded, 2,717 2xx/3xx")
    ok(sum(dcc_http["class_counts"].values()) == 10100 and dcc_http["class_counts"]["2xx"] == 2671 and dcc_http["class_counts"]["no_http_response"] == 1707, "deep-cloudcerts HTTP class counts sum to 10,100")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_http_in_scope_live.csv.gz") - 1 == 10100, "deep-cloudcerts HTTP table rows 10,100")
    # ---- phase-4 follow-up: bulk DNS over all 4,023,790 new hostnames + HTTP for high-signal∩registry live hosts
    dcc_bulk = json.loads((ROOT / "normalized/deep-cloudcerts/trickest_dns_all_summary.json").read_text())
    ok(dcc_bulk["targets"] == 4023790 and sum(dcc_bulk["status_counts"].values()) == 4023790, "deep-cloudcerts bulk DNS targets 4,023,790 and status counts reconcile")
    ok(dcc_bulk["status_counts"]["resolved"] == 2759470 and dcc_bulk["status_counts"]["nxdomain"] == 1127464 and dcc_bulk["status_counts"]["cname_only"] == 2202, "deep-cloudcerts bulk DNS statuses: resolved 2,759,470 / NXDOMAIN 1,127,464 / cname-only 2,202")
    ok(dcc_bulk["status_counts"]["noanswer"] == 119241 and dcc_bulk["status_counts"]["timeout"] == 6484 and dcc_bulk["status_counts"]["rcode_2"] == 8929, "deep-cloudcerts bulk DNS: no-answer 119,241 / timeout 6,484 / SERVFAIL 8,929")
    ok(dcc_bulk["live_total"] == 2761672 and dcc_bulk["live_non_wildcard"] == 2747921, "deep-cloudcerts bulk DNS live: 2,761,672 total / 2,747,921 non-wildcard")
    ok(sum(dcc_bulk["live_by_class"].values()) == 2761672 and sum(dcc_bulk["live_non_wildcard_by_class"].values()) == 2747921, "deep-cloudcerts bulk DNS live-by-class counts sum to totals")
    ok(dcc_bulk["live_non_wildcard_by_class"]["in_scope"] == 10101 and dcc_bulk["live_non_wildcard_by_class"]["high_signal"] == 494492 and dcc_bulk["live_non_wildcard_by_class"]["registry"] == 486564 and dcc_bulk["live_non_wildcard_by_class"]["other"] == 1756764, "deep-cloudcerts bulk DNS live non-wildcard by class (in-scope 10,101; high-signal 494,492; registry 486,564; other 1,756,764)")
    ok(dcc_bulk["wildcard_roots_from_prioritised_pass"] == 398 and dcc_bulk["live_excluded_by_known_wildcard_roots"] == 13751, "deep-cloudcerts bulk DNS wildcard-root exclusion: 398 roots / 13,751 live hosts excluded")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_dns_all.csv.gz") - 1 == 4023790, "deep-cloudcerts bulk DNS table rows 4,023,790")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_dns_all_live.txt.gz") == 2747921, "deep-cloudcerts bulk DNS live hosts list 2,747,921 lines")
    dcc_h2 = json.loads((ROOT / "normalized/deep-cloudcerts/trickest_http_p2_summary.json").read_text())
    ok(dcc_h2["targets"] == 36398 and dcc_h2["any_http_response"] == 29179 and dcc_h2["http_2xx_3xx"] == 8606, "deep-cloudcerts P2 HTTP: 36,398 targets, 29,179 responded, 8,606 2xx/3xx")
    ok(sum(dcc_h2["class_counts"].values()) == 36398 and dcc_h2["class_counts"]["2xx"] == 8555 and dcc_h2["class_counts"]["no_http_response"] == 7219, "deep-cloudcerts P2 HTTP class counts sum to 36,398")
    ok(gz_newline_count(ROOT / "normalized/deep-cloudcerts/trickest_http_high_signal_registry_live.csv.gz") - 1 == 36398, "deep-cloudcerts P2 HTTP table rows 36,398")


    # ---- phase-5 deep hostnames: Argon 2018 CT archive + Common Crawl host web graph + Trickest Inventory
    dhs_raw = ROOT / "raw/deep-hostnames"
    dhs_prov = [json.loads(x) for x in (dhs_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dhs_prov) == 903, "deep-hostnames raw provenance (903 records: 3 argon + 50 CC vertices + 840 Trickest hostnames + 10 metadata/docs)")
    dhs_bytes = 0
    dhs_ds = {}
    for r in dhs_prov:
        p = dhs_raw / r["path"]
        ok(p.exists(), f"deep-hostnames raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-hostnames raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-hostnames raw sha256: {r['path']}")
        dhs_bytes += len(d)
        dhs_ds[r["dataset"]] = dhs_ds.get(r["dataset"], 0) + 1
    ok(dhs_bytes == 9230088440, "deep-hostnames raw provenance bytes total 9,230,088,440")
    ok(dhs_ds.get("nyuuzyou-hostnames-argon2018") == 3 and dhs_ds.get("commoncrawl-webgraph") == 50 and dhs_ds.get("commoncrawl-webgraph-meta") == 3 and dhs_ds.get("trickest-inventory-hostnames") == 840 and dhs_ds.get("trickest-inventory-meta") == 7, "deep-hostnames provenance dataset composition (3 / 50 / 3 / 840 / 7)")
    dhs_meta = json.loads((dhs_raw / "source_meta.json").read_text())
    ok(dhs_meta["sources"]["argon2018"]["sha256"] == "f8d707e680cc19fd8db136abe01ea6473b8b755dbc962302b4077228a128facd" and dhs_meta["sources"]["argon2018"]["bytes"] == 7201849625, "deep-hostnames argon2018 source sha256/bytes recorded (HF LFS OID)")
    ok(dhs_meta["sources"]["commoncrawl_webgraph"]["host_nodes"] == 229409498 and dhs_meta["sources"]["commoncrawl_webgraph"]["vertex_files"] == 48, "deep-hostnames CC host graph source: 229,409,498 nodes / 48 vertex files")
    ok(dhs_meta["sources"]["trickest_inventory"]["hostnames_files"] == 840 and dhs_meta["sources"]["trickest_inventory"]["repo_commit"] == "6bf2fd954cf7c859087dd68e1bc00b216fde4470", "deep-hostnames Trickest Inventory source: 840 files / commit 6bf2fd95")
    dhsm = json.loads((ROOT / "normalized/deep-hostnames/manifest.json").read_text())
    ok(len(dhsm["normalized_files"]) == 9, "deep-hostnames normalized manifest (9 artifacts)")
    for f in dhsm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-hostnames normalized hash: {p.name}")
    dhs_ex = json.loads((ROOT / "normalized/deep-hostnames/extract_stats.json").read_text())
    ok(dhs_ex["prior_union_hostnames"] == 412482759, "deep-hostnames prior union 412,482,759 hostnames")
    ok(dhs_ex["argon2018"]["lines"] == 1405659037 and dhs_ex["argon2018"]["empty_lines"] == 1 and dhs_ex["argon2018"]["wildcard_shaped_lines"] == 231584327, "Argon 2018 lines 1,405,659,037 (wildcard-shaped 231,584,327; 1 empty)")
    ok(dhs_ex["argon2018"]["unique_hostnames"] == 251815422 and dhs_ex["argon2018"]["new_vs_prior"] == 185577731, "Argon 2018 unique 251,815,422 / new vs prior 185,577,731")
    ok(dhs_ex["commoncrawl_hostgraph"]["vertex_lines"] == 229409498 and dhs_ex["commoncrawl_hostgraph"]["invalid_or_skipped"] == 1 and dhs_ex["commoncrawl_hostgraph"]["unique_valid_hostnames"] == 229409497, "CC host graph vertices 229,409,498 (invalid 1) / unique valid 229,409,497")
    ok(dhs_ex["commoncrawl_hostgraph"]["new_vs_prior"] == 188596332 and dhs_ex["commoncrawl_hostgraph"]["new_after_argon"] == 176576565, "CC host graph new vs prior 188,596,332 / new after Argon 176,576,565")
    ok(dhs_ex["trickest_inventory"]["hostnames_files"] == 840 and dhs_ex["trickest_inventory"]["lines"] == 7693007 and dhs_ex["trickest_inventory"]["invalid_skipped"] == 603, "Trickest Inventory 840 files / 7,693,007 lines / 603 invalid skipped")
    ok(dhs_ex["trickest_inventory"]["unique_hostnames"] == 7557828 and dhs_ex["trickest_inventory"]["new_vs_prior"] == 6439517 and dhs_ex["trickest_inventory"]["new_after_argon_and_cc"] == 6395979, "Trickest Inventory unique 7,557,828 / new 6,439,517 / after argon+CC 6,395,979")
    ok(dhs_ex["phase5_new_hostnames"] == 368550275 and dhs_ex["phase5_new_equals"] == 368550275 and dhs_ex["union_check"]["prior_plus_phase5"] == 781033034, "phase-5 new 368,550,275; prior+new = 781,033,034")
    ok(gz_newline_count(ROOT / "normalized/deep-hostnames/phase5_new_hostnames.txt.gz") == 368550275, "phase5_new_hostnames.txt.gz rows 368,550,275")
    ok(gz_newline_count(ROOT / "normalized/deep-hostnames/argon2018_new_hostnames.txt.gz") == 185577731, "argon2018_new_hostnames.txt.gz rows 185,577,731")
    ok(gz_newline_count(ROOT / "normalized/deep-hostnames/cc_hostgraph_new_hostnames.txt.gz") == 176576565, "cc_hostgraph_new_hostnames.txt.gz rows 176,576,565")
    ok(gz_newline_count(ROOT / "normalized/deep-hostnames/trickest_inventory_new_hostnames.txt.gz") == 6395979, "trickest_inventory_new_hostnames.txt.gz rows 6,395,979")
    dhs_cs = json.loads((ROOT / "normalized/deep-hostnames/candidate_stats.json").read_text())
    dhs_c = dhs_cs["counts"]
    ok(dhs_c["scanned_new_hostnames"] == 368550275 and dhs_c["wildcard_shaped"] == 12344231, "phase-5 candidate scan 368,550,275 / wildcard-shaped 12,344,231")
    ok(dhs_c["in_scope"] == 5589044 and dhs_c["in_registry"] == 15906211 and dhs_c["high_signal"] == 6050853, "phase-5 candidates: in-scope 5,589,044 / registry 15,906,211 / high-signal 6,050,853")
    ok(dhs_c["in_scope_and_registry"] == 5572077 and dhs_c["high_signal_and_registry"] == 163331 and dhs_c["high_signal_and_in_scope"] == 20936, "phase-5 candidate intersections (5,572,077 / 163,331 / 20,936)")
    ok(gz_newline_count(ROOT / "normalized/deep-hostnames/in_scope_candidates.csv.gz") - 1 == 5589044, "phase-5 in-scope candidate rows 5,589,044")
    ok(gz_newline_count(ROOT / "normalized/deep-hostnames/registry_candidates.csv.gz") - 1 == 15906211, "phase-5 registry candidate rows 15,906,211")
    ok(gz_newline_count(ROOT / "normalized/deep-hostnames/high_signal_candidates.csv.gz") - 1 == 6050853, "phase-5 high-signal candidate rows 6,050,853")
    dhs_probes = [json.loads(x) for x in (dhs_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dhs_probes) == 14, "deep-hostnames probes.jsonl (14 records)")


    # ---- phase-6 deep web graphs: earlier Common Crawl host-level web graph release
    dwg_raw = ROOT / "raw/deep-webgraph"
    dwg_prov = [json.loads(x) for x in (dwg_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dwg_prov) == 18, "deep-webgraph raw provenance (18 records: release index + paths + 16 host vertex files)")
    dwg_bytes = 0
    for r in dwg_prov:
        p = dwg_raw / r["path"]
        ok(p.exists(), f"deep-webgraph raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph raw sha256: {r['path']}")
        dwg_bytes += len(d)
    ok(dwg_bytes == 4957156510, "deep-webgraph raw provenance bytes total 4,957,156,510")
    dwg_meta = json.loads((dwg_raw / "source_meta.json").read_text())
    ok(dwg_meta["releases"][0]["id"] == "cc-main-2025-jun-jul-aug" and dwg_meta["releases"][0]["nodes"] == 691059743 and dwg_meta["releases"][0]["vertices_files"] == 16, "deep-webgraph release cc-main-2025-jun-jul-aug: 691,059,743 nodes / 16 vertex files")
    dwgm = json.loads((ROOT / "normalized/deep-webgraph/manifest.json").read_text())
    ok(len(dwgm["normalized_files"]) == 6, "deep-webgraph normalized manifest (6 artifacts)")
    for f in dwgm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph normalized hash: {p.name}")
    dwg_ex = json.loads((ROOT / "normalized/deep-webgraph/extract_stats.json").read_text())
    dwg_r = dwg_ex["releases"][0]
    ok(dwg_ex["prior_union_hostnames"] == 781033034 and dwg_ex["prior_union_matches"], "deep-webgraph prior union 781,033,034")
    ok(dwg_r["vertex_lines"] == 691059743 and dwg_r["invalid_or_skipped"] == 1 and dwg_r["unique_valid_hostnames"] == 691059742, "deep-webgraph vertices 691,059,743 (invalid 1) / unique valid 691,059,742")
    ok(dwg_r["new_vs_prior"] == 563595777 and dwg_ex["all_release_unique_hostnames"] == 691059742, "deep-webgraph new vs prior 563,595,777; all-release unique 691,059,742")
    ok(dwg_ex["phase6_new_hostnames"] == 563595777 and dwg_ex["running_total"] == 1344628811, "phase-6 new 563,595,777; running total 1,344,628,811")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph/phase6_new_hostnames.txt.gz") == 563595777, "phase6_new_hostnames.txt.gz rows 563,595,777")
    dwg_cs = json.loads((ROOT / "normalized/deep-webgraph/candidate_stats.json").read_text())
    dwg_c = dwg_cs["counts"]
    ok(dwg_c["scanned_new_hostnames"] == 563595777, "phase-6 candidate scan 563,595,777")
    ok(dwg_c["in_scope"] == 1896535 and dwg_c["in_registry"] == 4296206 and dwg_c["high_signal"] == 1208727, "phase-6 candidates: in-scope 1,896,535 / registry 4,296,206 / high-signal 1,208,727")
    ok(dwg_c["in_scope_and_registry"] == 1893644 and dwg_c["high_signal_and_registry"] == 22461 and dwg_c["high_signal_and_in_scope"] == 1069, "phase-6 candidate intersections (1,893,644 / 22,461 / 1,069)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph/in_scope_candidates.csv.gz") - 1 == 1896535, "phase-6 in-scope candidate rows 1,896,535")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph/registry_candidates.csv.gz") - 1 == 4296206, "phase-6 registry candidate rows 4,296,206")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph/high_signal_candidates.csv.gz") - 1 == 1208727, "phase-6 high-signal candidate rows 1,208,727")
    dwg_probes = [json.loads(x) for x in (dwg_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dwg_probes) == 15, "deep-webgraph probes.jsonl (15 records)")


    # ---- phase-7 deep web graphs: additional Common Crawl 2025 host-level web graph releases
    dw2_raw = ROOT / "raw/deep-webgraph2"
    dw2_prov = [json.loads(x) for x in (dw2_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw2_prov) == 46, "deep-webgraph2 raw provenance (46 records: 3 releases × index + paths + 40 host vertex files)")
    dw2_bytes = 0
    for r in dw2_prov:
        p = dw2_raw / r["path"]
        ok(p.exists(), f"deep-webgraph2 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph2 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph2 raw sha256: {r['path']}")
        dw2_bytes += len(d)
    ok(dw2_bytes == 11639349002, "deep-webgraph2 raw provenance bytes total 11,639,349,002")
    dw2_meta = json.loads((dw2_raw / "source_meta.json").read_text())
    ok([(r["id"], r["nodes"], r["vertices_files"]) for r in dw2_meta["releases"]] == [("cc-main-2025-jul-aug-sep", 628657326, 12), ("cc-main-2025-aug-sep-oct", 468402348, 16), ("cc-main-2025-may-jun-jul", 481648822, 12)], "deep-webgraph2 releases: jul-aug-sep 628,657,326/12 · aug-sep-oct 468,402,348/16 · may-jun-jul 481,648,822/12")
    dw2m = json.loads((ROOT / "normalized/deep-webgraph2/manifest.json").read_text())
    ok(len(dw2m["normalized_files"]) == 6, "deep-webgraph2 normalized manifest (6 artifacts)")
    for f in dw2m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph2 normalized hash: {p.name}")
    dw2_ex = json.loads((ROOT / "normalized/deep-webgraph2/extract_stats.json").read_text())
    ok(dw2_ex["prior_union_hostnames"] == 1344628811 and dw2_ex["prior_union_matches"], "deep-webgraph2 prior union 1,344,628,811")
    ok([(r["id"], r["vertex_lines"], r["invalid_or_skipped"], r["unique_valid_hostnames"], r["new_vs_prior"]) for r in dw2_ex["releases"]] == [("cc-main-2025-jul-aug-sep", 628657326, 1, 628657325, 37726424), ("cc-main-2025-aug-sep-oct", 468402348, 1, 468402347, 60634667), ("cc-main-2025-may-jun-jul", 481648822, 1, 481648821, 47983552)], "deep-webgraph2 per-release vertices/new: 628,657,326→37,726,424 · 468,402,348→60,634,667 · 481,648,822→47,983,552")
    ok(dw2_ex["all_release_unique_hostnames"] == 807368645, "deep-webgraph2 all-release unique hostnames 807,368,645")
    ok(dw2_ex["phase7_new_hostnames"] == 104740785 and dw2_ex["running_total"] == 1449369596, "phase-7 new 104,740,785; running total 1,449,369,596")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph2/phase7_new_hostnames.txt.gz") == 104740785, "phase7_new_hostnames.txt.gz rows 104,740,785")
    dw2_cs = json.loads((ROOT / "normalized/deep-webgraph2/candidate_stats.json").read_text())
    dw2_c = dw2_cs["counts"]
    ok(dw2_c["scanned_new_hostnames"] == 104740785, "phase-7 candidate scan 104,740,785")
    ok(dw2_c["in_scope"] == 779970 and dw2_c["in_registry"] == 1911540 and dw2_c["high_signal"] == 571511, "phase-7 candidates: in-scope 779,970 / registry 1,911,540 / high-signal 571,511")
    ok(dw2_c["in_scope_and_registry"] == 778425 and dw2_c["high_signal_and_registry"] == 11613 and dw2_c["high_signal_and_in_scope"] == 601, "phase-7 candidate intersections (778,425 / 11,613 / 601)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph2/in_scope_candidates.csv.gz") - 1 == 779970, "phase-7 in-scope candidate rows 779,970")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph2/registry_candidates.csv.gz") - 1 == 1911540, "phase-7 registry candidate rows 1,911,540")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph2/high_signal_candidates.csv.gz") - 1 == 571511, "phase-7 high-signal candidate rows 571,511")
    dw2_probes = [json.loads(x) for x in (dw2_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw2_probes) == 7, "deep-webgraph2 probes.jsonl (7 records)")


    # ---- phase-8 deep web graphs: Common Crawl cc-main-2025-apr-may-jun
    dw3_raw = ROOT / "raw/deep-webgraph3"
    dw3_prov = [json.loads(x) for x in (dw3_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw3_prov) == 14, "deep-webgraph3 raw provenance (14 records: index + paths + 12 host vertex files)")
    dw3_bytes = 0
    for r in dw3_prov:
        p = dw3_raw / r["path"]
        ok(p.exists(), f"deep-webgraph3 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph3 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph3 raw sha256: {r['path']}")
        dw3_bytes += len(d)
    ok(dw3_bytes == 2954761807, "deep-webgraph3 raw provenance bytes total 2,954,761,807")
    dw3_meta = json.loads((dw3_raw / "source_meta.json").read_text())
    ok(dw3_meta["releases"][0]["id"] == "cc-main-2025-apr-may-jun" and dw3_meta["releases"][0]["nodes"] == 371605733 and dw3_meta["releases"][0]["vertices_files"] == 12, "deep-webgraph3 release cc-main-2025-apr-may-jun: 371,605,733 nodes / 12 vertex files")
    dw3m = json.loads((ROOT / "normalized/deep-webgraph3/manifest.json").read_text())
    ok(len(dw3m["normalized_files"]) == 6, "deep-webgraph3 normalized manifest (6 artifacts)")
    for f in dw3m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph3 normalized hash: {p.name}")
    dw3_ex = json.loads((ROOT / "normalized/deep-webgraph3/extract_stats.json").read_text())
    dw3_r = dw3_ex["releases"][0]
    ok(dw3_ex["prior_union_hostnames"] == 1449369596 and dw3_ex["prior_union_matches"], "deep-webgraph3 prior union 1,449,369,596")
    ok(dw3_r["vertex_lines"] == 371605733 and dw3_r["invalid_or_skipped"] == 0 and dw3_r["unique_valid_hostnames"] == 371605733, "deep-webgraph3 vertices 371,605,733 (invalid 0) / unique valid 371,605,733")
    ok(dw3_r["new_vs_prior"] == 36662975 and dw3_ex["all_release_unique_hostnames"] == 371605733, "deep-webgraph3 new vs prior 36,662,975; all-release unique 371,605,733")
    ok(dw3_ex["phase8_new_hostnames"] == 36662975 and dw3_ex["running_total"] == 1486032571, "phase-8 new 36,662,975; running total 1,486,032,571")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph3/phase8_new_hostnames.txt.gz") == 36662975, "phase8_new_hostnames.txt.gz rows 36,662,975")
    dw3_cs = json.loads((ROOT / "normalized/deep-webgraph3/candidate_stats.json").read_text())
    dw3_c = dw3_cs["counts"]
    ok(dw3_c["scanned_new_hostnames"] == 36662975, "phase-8 candidate scan 36,662,975")
    ok(dw3_c["in_scope"] == 226793 and dw3_c["in_registry"] == 593970 and dw3_c["high_signal"] == 149838, "phase-8 candidates: in-scope 226,793 / registry 593,970 / high-signal 149,838")
    ok(dw3_c["in_scope_and_registry"] == 226550 and dw3_c["high_signal_and_registry"] == 4028 and dw3_c["high_signal_and_in_scope"] == 172, "phase-8 candidate intersections (226,550 / 4,028 / 172)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph3/in_scope_candidates.csv.gz") - 1 == 226793, "phase-8 in-scope candidate rows 226,793")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph3/registry_candidates.csv.gz") - 1 == 593970, "phase-8 registry candidate rows 593,970")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph3/high_signal_candidates.csv.gz") - 1 == 149838, "phase-8 high-signal candidate rows 149,838")
    dw3_probes = [json.loads(x) for x in (dw3_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw3_probes) == 6, "deep-webgraph3 probes.jsonl (6 records)")


    # ---- phase-9 deep web graphs: Common Crawl cc-main-2025-mar-apr-may
    dw4_raw = ROOT / "raw/deep-webgraph4"
    dw4_prov = [json.loads(x) for x in (dw4_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw4_prov) == 14, "deep-webgraph4 raw provenance (14 records: index + paths + 12 host vertex files)")
    dw4_bytes = 0
    for r in dw4_prov:
        p = dw4_raw / r["path"]
        ok(p.exists(), f"deep-webgraph4 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph4 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph4 raw sha256: {r['path']}")
        dw4_bytes += len(d)
    ok(dw4_bytes == 2593242745, "deep-webgraph4 raw provenance bytes total 2,593,242,745")
    dw4_meta = json.loads((dw4_raw / "source_meta.json").read_text())
    ok(dw4_meta["releases"][0]["id"] == "cc-main-2025-mar-apr-may" and dw4_meta["releases"][0]["nodes"] == 326803320 and dw4_meta["releases"][0]["vertices_files"] == 12, "deep-webgraph4 release cc-main-2025-mar-apr-may: 326,803,320 nodes / 12 vertex files")
    dw4m = json.loads((ROOT / "normalized/deep-webgraph4/manifest.json").read_text())
    ok(len(dw4m["normalized_files"]) == 6, "deep-webgraph4 normalized manifest (6 artifacts)")
    for f in dw4m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph4 normalized hash: {p.name}")
    dw4_ex = json.loads((ROOT / "normalized/deep-webgraph4/extract_stats.json").read_text())
    dw4_r = dw4_ex["releases"][0]
    ok(dw4_ex["prior_union_hostnames"] == 1486032571 and dw4_ex["prior_union_matches"], "deep-webgraph4 prior union 1,486,032,571")
    ok(dw4_r["vertex_lines"] == 326803320 and dw4_r["invalid_or_skipped"] == 1 and dw4_r["unique_valid_hostnames"] == 326803319, "deep-webgraph4 vertices 326,803,320 (invalid 1) / unique valid 326,803,319")
    ok(dw4_r["new_vs_prior"] == 38657289 and dw4_ex["all_release_unique_hostnames"] == 326803319, "deep-webgraph4 new vs prior 38,657,289; all-release unique 326,803,319")
    ok(dw4_ex["phase9_new_hostnames"] == 38657289 and dw4_ex["running_total"] == 1524689860, "phase-9 new 38,657,289; running total 1,524,689,860")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph4/phase9_new_hostnames.txt.gz") == 38657289, "phase9_new_hostnames.txt.gz rows 38,657,289")
    dw4_cs = json.loads((ROOT / "normalized/deep-webgraph4/candidate_stats.json").read_text())
    dw4_c = dw4_cs["counts"]
    ok(dw4_c["scanned_new_hostnames"] == 38657289, "phase-9 candidate scan 38,657,289")
    ok(dw4_c["in_scope"] == 209342 and dw4_c["in_registry"] == 525498 and dw4_c["high_signal"] == 286216, "phase-9 candidates: in-scope 209,342 / registry 525,498 / high-signal 286,216")
    ok(dw4_c["in_scope_and_registry"] == 208990 and dw4_c["high_signal_and_registry"] == 2552 and dw4_c["high_signal_and_in_scope"] == 90, "phase-9 candidate intersections (208,990 / 2,552 / 90)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph4/in_scope_candidates.csv.gz") - 1 == 209342, "phase-9 in-scope candidate rows 209,342")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph4/registry_candidates.csv.gz") - 1 == 525498, "phase-9 registry candidate rows 525,498")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph4/high_signal_candidates.csv.gz") - 1 == 286216, "phase-9 high-signal candidate rows 286,216")
    dw4_probes = [json.loads(x) for x in (dw4_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw4_probes) == 6, "deep-webgraph4 probes.jsonl (6 records)")


    # ---- phase-10 deep web graphs: Common Crawl cc-main-2024-oct-nov-dec
    dw5_raw = ROOT / "raw/deep-webgraph5"
    dw5_prov = [json.loads(x) for x in (dw5_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw5_prov) == 8, "deep-webgraph5 raw provenance (8 records: index + paths + 6 host vertex files)")
    dw5_bytes = 0
    for r in dw5_prov:
        p = dw5_raw / r["path"]
        ok(p.exists(), f"deep-webgraph5 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph5 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph5 raw sha256: {r['path']}")
        dw5_bytes += len(d)
    ok(dw5_bytes == 2176925547, "deep-webgraph5 raw provenance bytes total 2,176,925,547")
    dw5_meta = json.loads((dw5_raw / "source_meta.json").read_text())
    ok(dw5_meta["releases"][0]["id"] == "cc-main-2024-oct-nov-dec" and dw5_meta["releases"][0]["nodes"] == 283704061 and dw5_meta["releases"][0]["vertices_files"] == 6, "deep-webgraph5 release cc-main-2024-oct-nov-dec: 283,704,061 nodes / 6 vertex files")
    dw5m = json.loads((ROOT / "normalized/deep-webgraph5/manifest.json").read_text())
    ok(len(dw5m["normalized_files"]) == 6, "deep-webgraph5 normalized manifest (6 artifacts)")
    for f in dw5m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph5 normalized hash: {p.name}")
    dw5_ex = json.loads((ROOT / "normalized/deep-webgraph5/extract_stats.json").read_text())
    dw5_r = dw5_ex["releases"][0]
    ok(dw5_ex["prior_union_hostnames"] == 1524689860 and dw5_ex["prior_union_matches"], "deep-webgraph5 prior union 1,524,689,860")
    ok(dw5_r["vertex_lines"] == 283704061 and dw5_r["invalid_or_skipped"] == 1 and dw5_r["unique_valid_hostnames"] == 283704060, "deep-webgraph5 vertices 283,704,061 (invalid 1) / unique valid 283,704,060")
    ok(dw5_r["new_vs_prior"] == 124094462 and dw5_ex["all_release_unique_hostnames"] == 283704060, "deep-webgraph5 new vs prior 124,094,462; all-release unique 283,704,060")
    ok(dw5_ex["phase10_new_hostnames"] == 124094462 and dw5_ex["running_total"] == 1648784322, "phase-10 new 124,094,462; running total 1,648,784,322")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph5/phase10_new_hostnames.txt.gz") == 124094462, "phase10_new_hostnames.txt.gz rows 124,094,462")
    dw5_cs = json.loads((ROOT / "normalized/deep-webgraph5/candidate_stats.json").read_text())
    dw5_c = dw5_cs["counts"]
    ok(dw5_c["scanned_new_hostnames"] == 124094462, "phase-10 candidate scan 124,094,462")
    ok(dw5_c["in_scope"] == 537164 and dw5_c["in_registry"] == 1377525 and dw5_c["high_signal"] == 614219, "phase-10 candidates: in-scope 537,164 / registry 1,377,525 / high-signal 614,219")
    ok(dw5_c["in_scope_and_registry"] == 536548 and dw5_c["high_signal_and_registry"] == 7005 and dw5_c["high_signal_and_in_scope"] == 309, "phase-10 candidate intersections (536,548 / 7,005 / 309)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph5/in_scope_candidates.csv.gz") - 1 == 537164, "phase-10 in-scope candidate rows 537,164")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph5/registry_candidates.csv.gz") - 1 == 1377525, "phase-10 registry candidate rows 1,377,525")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph5/high_signal_candidates.csv.gz") - 1 == 614219, "phase-10 high-signal candidate rows 614,219")
    dw5_probes = [json.loads(x) for x in (dw5_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw5_probes) == 6, "deep-webgraph5 probes.jsonl (6 records)")


    # ---- phase-11 deep web graphs: Common Crawl cc-main-2026-sep-oct-nov
    dw6_raw = ROOT / "raw/deep-webgraph6"
    dw6_prov = [json.loads(x) for x in (dw6_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw6_prov) == 50, "deep-webgraph6 raw provenance (50 records: index + paths + 48 host vertex files)")
    dw6_bytes = 0
    for r in dw6_prov:
        p = dw6_raw / r["path"]
        ok(p.exists(), f"deep-webgraph6 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph6 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph6 raw sha256: {r['path']}")
        dw6_bytes += len(d)
    ok(dw6_bytes == 1910447179, "deep-webgraph6 raw provenance bytes total 1,910,447,179")
    dw6_meta = json.loads((dw6_raw / "source_meta.json").read_text())
    ok(dw6_meta["releases"][0]["id"] == "cc-main-2026-sep-oct-nov" and dw6_meta["releases"][0]["nodes"] == 250557392 and dw6_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph6 release cc-main-2026-sep-oct-nov: 250,557,392 nodes / 48 vertex files")
    dw6m = json.loads((ROOT / "normalized/deep-webgraph6/manifest.json").read_text())
    ok(len(dw6m["normalized_files"]) == 6, "deep-webgraph6 normalized manifest (6 artifacts)")
    for f in dw6m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph6 normalized hash: {p.name}")
    dw6_ex = json.loads((ROOT / "normalized/deep-webgraph6/extract_stats.json").read_text())
    dw6_r = dw6_ex["releases"][0]
    ok(dw6_ex["prior_union_hostnames"] == 1648784322 and dw6_ex["prior_union_matches"], "deep-webgraph6 prior union 1,648,784,322")
    ok(dw6_r["vertex_lines"] == 250557393 and dw6_r["invalid_or_skipped"] == 1 and dw6_r["unique_valid_hostnames"] == 250557392, "deep-webgraph6 vertices 250,557,393 (invalid 1) / unique valid 250,557,392")
    ok(dw6_r["new_vs_prior"] == 25450644 and dw6_ex["all_release_unique_hostnames"] == 250557392, "deep-webgraph6 new vs prior 25,450,644; all-release unique 250,557,392")
    ok(dw6_ex["phase11_new_hostnames"] == 25450644 and dw6_ex["running_total"] == 1674234966, "phase-11 new 25,450,644; running total 1,674,234,966")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph6/phase11_new_hostnames.txt.gz") == 25450644, "phase11_new_hostnames.txt.gz rows 25,450,644")
    dw6_cs = json.loads((ROOT / "normalized/deep-webgraph6/candidate_stats.json").read_text())
    dw6_c = dw6_cs["counts"]
    ok(dw6_c["scanned_new_hostnames"] == 25450644, "phase-11 candidate scan 25,450,644")
    ok(dw6_c["in_scope"] == 120834 and dw6_c["in_registry"] == 493294 and dw6_c["high_signal"] == 93937, "phase-11 candidates: in-scope 120,834 / registry 493,294 / high-signal 93,937")
    ok(dw6_c["in_scope_and_registry"] == 120321 and dw6_c["high_signal_and_registry"] == 1633 and dw6_c["high_signal_and_in_scope"] == 163, "phase-11 candidate intersections (120,321 / 1,633 / 163)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph6/in_scope_candidates.csv.gz") - 1 == 120834, "phase-11 in-scope candidate rows 120,834")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph6/registry_candidates.csv.gz") - 1 == 493294, "phase-11 registry candidate rows 493,294")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph6/high_signal_candidates.csv.gz") - 1 == 93937, "phase-11 high-signal candidate rows 93,937")
    dw6_probes = [json.loads(x) for x in (dw6_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw6_probes) == 6, "deep-webgraph6 probes.jsonl (6 records)")


    # ---- phase-12 deep web graphs: Common Crawl cc-main-2024-may-jun-jul
    dw7_raw = ROOT / "raw/deep-webgraph7"
    dw7_prov = [json.loads(x) for x in (dw7_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw7_prov) == 18, "deep-webgraph7 raw provenance (18 records: index + paths + 16 host vertex files)")
    dw7_bytes = 0
    for r in dw7_prov:
        p = dw7_raw / r["path"]
        ok(p.exists(), f"deep-webgraph7 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph7 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph7 raw sha256: {r['path']}")
        dw7_bytes += len(d)
    ok(dw7_bytes == 2761431163, "deep-webgraph7 raw provenance bytes total 2,761,431,163")
    dw7_meta = json.loads((dw7_raw / "source_meta.json").read_text())
    ok(dw7_meta["releases"][0]["id"] == "cc-main-2024-may-jun-jul" and dw7_meta["releases"][0]["nodes"] == 362168422 and dw7_meta["releases"][0]["vertices_files"] == 16, "deep-webgraph7 release cc-main-2024-may-jun-jul: 362,168,422 nodes / 16 vertex files")
    dw7m = json.loads((ROOT / "normalized/deep-webgraph7/manifest.json").read_text())
    ok(len(dw7m["normalized_files"]) == 6, "deep-webgraph7 normalized manifest (6 artifacts)")
    for f in dw7m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph7 normalized hash: {p.name}")
    dw7_ex = json.loads((ROOT / "normalized/deep-webgraph7/extract_stats.json").read_text())
    dw7_r = dw7_ex["releases"][0]
    ok(dw7_ex["prior_union_hostnames"] == 1674234966 and dw7_ex["prior_union_matches"], "deep-webgraph7 prior union 1,674,234,966")
    ok(dw7_r["vertex_lines"] == 362168422 and dw7_r["invalid_or_skipped"] == 1 and dw7_r["unique_valid_hostnames"] == 362168421, "deep-webgraph7 vertices 362,168,422 (invalid 1) / unique valid 362,168,421")
    ok(dw7_r["new_vs_prior"] == 163273772 and dw7_ex["all_release_unique_hostnames"] == 362168421, "deep-webgraph7 new vs prior 163,273,772; all-release unique 362,168,421")
    ok(dw7_ex["phase12_new_hostnames"] == 163273772 and dw7_ex["running_total"] == 1837508738, "phase-12 new 163,273,772; running total 1,837,508,738")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph7/phase12_new_hostnames.txt.gz") == 163273772, "phase12_new_hostnames.txt.gz rows 163,273,772")
    dw7_cs = json.loads((ROOT / "normalized/deep-webgraph7/candidate_stats.json").read_text())
    dw7_c = dw7_cs["counts"]
    ok(dw7_c["scanned_new_hostnames"] == 163273772, "phase-12 candidate scan 163,273,772")
    ok(dw7_c["in_scope"] == 715160 and dw7_c["in_registry"] == 1685279 and dw7_c["high_signal"] == 599944, "phase-12 candidates: in-scope 715,160 / registry 1,685,279 / high-signal 599,944")
    ok(dw7_c["in_scope_and_registry"] == 714136 and dw7_c["high_signal_and_registry"] == 8142 and dw7_c["high_signal_and_in_scope"] == 332, "phase-12 candidate intersections (714,136 / 8,142 / 332)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph7/in_scope_candidates.csv.gz") - 1 == 715160, "phase-12 in-scope candidate rows 715,160")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph7/registry_candidates.csv.gz") - 1 == 1685279, "phase-12 registry candidate rows 1,685,279")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph7/high_signal_candidates.csv.gz") - 1 == 599944, "phase-12 high-signal candidate rows 599,944")
    dw7_probes = [json.loads(x) for x in (dw7_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw7_probes) == 6, "deep-webgraph7 probes.jsonl (6 records)")


    # ---- phase-13 deep web graphs: Common Crawl cc-main-2024-aug-sep-oct
    dw8_raw = ROOT / "raw/deep-webgraph8"
    dw8_prov = [json.loads(x) for x in (dw8_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw8_prov) == 18, "deep-webgraph8 raw provenance (18 records: index + paths + 16 host vertex files)")
    dw8_bytes = 0
    for r in dw8_prov:
        p = dw8_raw / r["path"]
        ok(p.exists(), f"deep-webgraph8 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph8 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph8 raw sha256: {r['path']}")
        dw8_bytes += len(d)
    ok(dw8_bytes == 2233959852, "deep-webgraph8 raw provenance bytes total 2,233,959,852")
    dw8_meta = json.loads((dw8_raw / "source_meta.json").read_text())
    ok(dw8_meta["releases"][0]["id"] == "cc-main-2024-aug-sep-oct" and dw8_meta["releases"][0]["nodes"] == 299918956 and dw8_meta["releases"][0]["vertices_files"] == 16, "deep-webgraph8 release cc-main-2024-aug-sep-oct: 299,918,956 nodes / 16 vertex files")
    dw8m = json.loads((ROOT / "normalized/deep-webgraph8/manifest.json").read_text())
    ok(len(dw8m["normalized_files"]) == 6, "deep-webgraph8 normalized manifest (6 artifacts)")
    for f in dw8m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph8 normalized hash: {p.name}")
    dw8_ex = json.loads((ROOT / "normalized/deep-webgraph8/extract_stats.json").read_text())
    dw8_r = dw8_ex["releases"][0]
    ok(dw8_ex["prior_union_hostnames"] == 1837508738 and dw8_ex["prior_union_matches"], "deep-webgraph8 prior union 1,837,508,738")
    ok(dw8_r["vertex_lines"] == 299918956 and dw8_r["invalid_or_skipped"] == 0 and dw8_r["unique_valid_hostnames"] == 299918956, "deep-webgraph8 vertices 299,918,956 (invalid 0) / unique valid 299,918,956")
    ok(dw8_r["new_vs_prior"] == 67799008 and dw8_ex["all_release_unique_hostnames"] == 299918956, "deep-webgraph8 new vs prior 67,799,008; all-release unique 299,918,956")
    ok(dw8_ex["phase13_new_hostnames"] == 67799008 and dw8_ex["running_total"] == 1905307746, "phase-13 new 67,799,008; running total 1,905,307,746")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph8/phase13_new_hostnames.txt.gz") == 67799008, "phase13_new_hostnames.txt.gz rows 67,799,008")
    dw8_cs = json.loads((ROOT / "normalized/deep-webgraph8/candidate_stats.json").read_text())
    dw8_c = dw8_cs["counts"]
    ok(dw8_c["scanned_new_hostnames"] == 67799008, "phase-13 candidate scan 67,799,008")
    ok(dw8_c["in_scope"] == 190886 and dw8_c["in_registry"] == 468484 and dw8_c["high_signal"] == 230383, "phase-13 candidates: in-scope 190,886 / registry 468,484 / high-signal 230,383")
    ok(dw8_c["in_scope_and_registry"] == 190712 and dw8_c["high_signal_and_registry"] == 3253 and dw8_c["high_signal_and_in_scope"] == 184, "phase-13 candidate intersections (190,712 / 3,253 / 184)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph8/in_scope_candidates.csv.gz") - 1 == 190886, "phase-13 in-scope candidate rows 190,886")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph8/registry_candidates.csv.gz") - 1 == 468484, "phase-13 registry candidate rows 468,484")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph8/high_signal_candidates.csv.gz") - 1 == 230383, "phase-13 high-signal candidate rows 230,383")
    dw8_probes = [json.loads(x) for x in (dw8_raw / "probes.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw8_probes) == 6, "deep-webgraph8 probes.jsonl (6 records)")

    dw9_raw = ROOT / "raw/deep-webgraph9"
    dw9_prov = [json.loads(x) for x in (dw9_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw9_prov) == 18, "deep-webgraph9 raw provenance (18 records: index + paths + 16 host vertex files)")
    dw9_bytes = 0
    for r in dw9_prov:
        p = dw9_raw / r["path"]
        ok(p.exists(), f"deep-webgraph9 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph9 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph9 raw sha256: {r['path']}")
        dw9_bytes += len(d)
    ok(dw9_bytes == 2634449327, "deep-webgraph9 raw provenance bytes total 2,634,449,327")
    dw9_meta = json.loads((dw9_raw / "source_meta.json").read_text())
    ok(dw9_meta["releases"][0]["id"] == "cc-main-2024-feb-apr-may" and dw9_meta["releases"][0]["nodes"] == 336594926 and dw9_meta["releases"][0]["vertices_files"] == 16, "deep-webgraph9 release cc-main-2024-feb-apr-may: 336,594,926 nodes / 16 vertex files")
    dw9m = json.loads((ROOT / "normalized/deep-webgraph9/manifest.json").read_text())
    ok(len(dw9m["normalized_files"]) == 6, "deep-webgraph9 normalized manifest (6 artifacts)")
    for f in dw9m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph9 normalized hash: {p.name}")
    dw9_ex = json.loads((ROOT / "normalized/deep-webgraph9/extract_stats.json").read_text())
    dw9_r = dw9_ex["releases"][0]
    ok(dw9_ex["prior_union_hostnames"] == 1905307746 and dw9_ex["prior_union_matches"], "deep-webgraph9 prior union 1,905,307,746")
    ok(dw9_r["vertex_lines"] == 336594926 and dw9_r["invalid_or_skipped"] == 1 and dw9_r["unique_valid_hostnames"] == 336594925, "deep-webgraph9 vertices 336,594,926 (invalid 1) / unique valid 336,594,925")
    ok(dw9_r["new_vs_prior"] == 102448614 and dw9_ex["all_release_unique_hostnames"] == 336594925, "deep-webgraph9 new vs prior 102,448,614; all-release unique 336,594,925")
    ok(dw9_ex["phase14_new_hostnames"] == 102448614 and dw9_ex["running_total"] == 2007756360, "phase-14 new 102,448,614; running total 2,007,756,360")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph9/phase14_new_hostnames.txt.gz") == 102448614, "phase14_new_hostnames.txt.gz rows 102,448,614")
    dw9_cs = json.loads((ROOT / "normalized/deep-webgraph9/candidate_stats.json").read_text())
    dw9_c = dw9_cs["counts"]
    ok(dw9_c["scanned_new_hostnames"] == 102448614, "phase-14 candidate scan 102,448,614")
    ok(dw9_c["in_scope"] == 340398 and dw9_c["in_registry"] == 1294832 and dw9_c["high_signal"] == 317728, "phase-14 candidates: in-scope 340,398 / registry 1,294,832 / high-signal 317,728")
    ok(dw9_c["in_scope_and_registry"] == 339964 and dw9_c["high_signal_and_registry"] == 3870 and dw9_c["high_signal_and_in_scope"] == 209, "phase-14 candidate intersections (339,964 / 3,870 / 209)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph9/in_scope_candidates.csv.gz") - 1 == 340398, "phase-14 in-scope candidate rows 340,398")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph9/registry_candidates.csv.gz") - 1 == 1294832, "phase-14 registry candidate rows 1,294,832")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph9/high_signal_candidates.csv.gz") - 1 == 317728, "phase-14 high-signal candidate rows 317,728")

    dw10_raw = ROOT / "raw/deep-webgraph10"
    dw10_prov = [json.loads(x) for x in (dw10_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw10_prov) == 26, "deep-webgraph10 raw provenance (26 records: index + paths + 24 host vertex files)")
    dw10_bytes = 0
    for r in dw10_prov:
        p = dw10_raw / r["path"]
        ok(p.exists(), f"deep-webgraph10 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph10 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph10 raw sha256: {r['path']}")
        dw10_bytes += len(d)
    ok(dw10_bytes == 2624377783, "deep-webgraph10 raw provenance bytes total 2,624,377,783")
    dw10_meta = json.loads((dw10_raw / "source_meta.json").read_text())
    ok(dw10_meta["releases"][0]["id"] == "cc-main-2024-nov-feb-apr" and dw10_meta["releases"][0]["nodes"] == 335267082 and dw10_meta["releases"][0]["vertices_files"] == 24, "deep-webgraph10 release cc-main-2024-nov-feb-apr: 335,267,082 nodes / 24 vertex files")
    dw10m = json.loads((ROOT / "normalized/deep-webgraph10/manifest.json").read_text())
    ok(len(dw10m["normalized_files"]) == 6, "deep-webgraph10 normalized manifest (6 artifacts)")
    for f in dw10m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph10 normalized hash: {p.name}")
    dw10_ex = json.loads((ROOT / "normalized/deep-webgraph10/extract_stats.json").read_text())
    dw10_r = dw10_ex["releases"][0]
    ok(dw10_ex["prior_union_hostnames"] == 2007756360 and dw10_ex["prior_union_matches"], "deep-webgraph10 prior union 2,007,756,360")
    ok(dw10_r["vertex_lines"] == 335267082 and dw10_r["invalid_or_skipped"] == 1 and dw10_r["unique_valid_hostnames"] == 335267081, "deep-webgraph10 vertices 335,267,082 (invalid 1) / unique valid 335,267,081")
    ok(dw10_r["new_vs_prior"] == 47443050 and dw10_ex["all_release_unique_hostnames"] == 335267081, "deep-webgraph10 new vs prior 47,443,050; all-release unique 335,267,081")
    ok(dw10_ex["phase15_new_hostnames"] == 47443050 and dw10_ex["running_total"] == 2055199410, "phase-15 new 47,443,050; running total 2,055,199,410")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph10/phase15_new_hostnames.txt.gz") == 47443050, "phase15_new_hostnames.txt.gz rows 47,443,050")
    dw10_cs = json.loads((ROOT / "normalized/deep-webgraph10/candidate_stats.json").read_text())
    dw10_c = dw10_cs["counts"]
    ok(dw10_c["scanned_new_hostnames"] == 47443050, "phase-15 candidate scan 47,443,050")
    ok(dw10_c["in_scope"] == 406057 and dw10_c["in_registry"] == 830587 and dw10_c["high_signal"] == 231482, "phase-15 candidates: in-scope 406,057 / registry 830,587 / high-signal 231,482")
    ok(dw10_c["in_scope_and_registry"] == 405757 and dw10_c["high_signal_and_registry"] == 1811 and dw10_c["high_signal_and_in_scope"] == 141, "phase-15 candidate intersections (405,757 / 1,811 / 141)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph10/in_scope_candidates.csv.gz") - 1 == 406057, "phase-15 in-scope candidate rows 406,057")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph10/registry_candidates.csv.gz") - 1 == 830587, "phase-15 registry candidate rows 830,587")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph10/high_signal_candidates.csv.gz") - 1 == 231482, "phase-15 high-signal candidate rows 231,482")

    dw11_raw = ROOT / "raw/deep-webgraph11"
    dw11_prov = [json.loads(x) for x in (dw11_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw11_prov) == 18, "deep-webgraph11 raw provenance (18 records: index + paths + 16 host vertex files)")
    dw11_bytes = 0
    for r in dw11_prov:
        p = dw11_raw / r["path"]
        ok(p.exists(), f"deep-webgraph11 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph11 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph11 raw sha256: {r['path']}")
        dw11_bytes += len(d)
    ok(dw11_bytes == 3062476619, "deep-webgraph11 raw provenance bytes total 3,062,476,619")
    dw11_meta = json.loads((dw11_raw / "source_meta.json").read_text())
    ok(dw11_meta["releases"][0]["id"] == "cc-main-2023-mar-may-oct" and dw11_meta["releases"][0]["nodes"] == 378733557 and dw11_meta["releases"][0]["vertices_files"] == 16, "deep-webgraph11 release cc-main-2023-mar-may-oct: 378,733,557 nodes / 16 vertex files")
    dw11m = json.loads((ROOT / "normalized/deep-webgraph11/manifest.json").read_text())
    ok(len(dw11m["normalized_files"]) == 6, "deep-webgraph11 normalized manifest (6 artifacts)")
    for f in dw11m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph11 normalized hash: {p.name}")
    dw11_ex = json.loads((ROOT / "normalized/deep-webgraph11/extract_stats.json").read_text())
    dw11_r = dw11_ex["releases"][0]
    ok(dw11_ex["prior_union_hostnames"] == 2055199410 and dw11_ex["prior_union_matches"], "deep-webgraph11 prior union 2,055,199,410")
    ok(dw11_r["vertex_lines"] == 378733557 and dw11_r["invalid_or_skipped"] == 1 and dw11_r["unique_valid_hostnames"] == 378733556, "deep-webgraph11 vertices 378,733,557 (invalid 1) / unique valid 378,733,556")
    ok(dw11_r["new_vs_prior"] == 147603107 and dw11_ex["all_release_unique_hostnames"] == 378733556, "deep-webgraph11 new vs prior 147,603,107; all-release unique 378,733,556")
    ok(dw11_ex["phase16_new_hostnames"] == 147603107 and dw11_ex["running_total"] == 2202802517, "phase-16 new 147,603,107; running total 2,202,802,517")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph11/phase16_new_hostnames.txt.gz") == 147603107, "phase16_new_hostnames.txt.gz rows 147,603,107")
    dw11_cs = json.loads((ROOT / "normalized/deep-webgraph11/candidate_stats.json").read_text())
    dw11_c = dw11_cs["counts"]
    ok(dw11_c["scanned_new_hostnames"] == 147603107, "phase-16 candidate scan 147,603,107")
    ok(dw11_c["in_scope"] == 2211353 and dw11_c["in_registry"] == 3306879 and dw11_c["high_signal"] == 782476, "phase-16 candidates: in-scope 2,211,353 / registry 3,306,879 / high-signal 782,476")
    ok(dw11_c["in_scope_and_registry"] == 2210908 and dw11_c["high_signal_and_registry"] == 4783 and dw11_c["high_signal_and_in_scope"] == 371, "phase-16 candidate intersections (2,210,908 / 4,783 / 371)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph11/in_scope_candidates.csv.gz") - 1 == 2211353, "phase-16 in-scope candidate rows 2,211,353")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph11/registry_candidates.csv.gz") - 1 == 3306879, "phase-16 registry candidate rows 3,306,879")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph11/high_signal_candidates.csv.gz") - 1 == 782476, "phase-16 high-signal candidate rows 782,476")

    dw12_raw = ROOT / "raw/deep-webgraph12"
    dw12_prov = [json.loads(x) for x in (dw12_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw12_prov) == 18, "deep-webgraph12 raw provenance (18 records: index + paths + 16 host vertex files)")
    dw12_bytes = 0
    for r in dw12_prov:
        p = dw12_raw / r["path"]
        ok(p.exists(), f"deep-webgraph12 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph12 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph12 raw sha256: {r['path']}")
        dw12_bytes += len(d)
    ok(dw12_bytes == 2827093576, "deep-webgraph12 raw provenance bytes total 2,827,093,576")
    dw12_meta = json.loads((dw12_raw / "source_meta.json").read_text())
    ok(dw12_meta["releases"][0]["id"] == "cc-main-2023-24-sep-nov-feb" and dw12_meta["releases"][0]["nodes"] == 348360632 and dw12_meta["releases"][0]["vertices_files"] == 16, "deep-webgraph12 release cc-main-2023-24-sep-nov-feb: 348,360,632 nodes / 16 vertex files")
    dw12m = json.loads((ROOT / "normalized/deep-webgraph12/manifest.json").read_text())
    ok(len(dw12m["normalized_files"]) == 6, "deep-webgraph12 normalized manifest (6 artifacts)")
    for f in dw12m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph12 normalized hash: {p.name}")
    dw12_ex = json.loads((ROOT / "normalized/deep-webgraph12/extract_stats.json").read_text())
    dw12_r = dw12_ex["releases"][0]
    ok(dw12_ex["prior_union_hostnames"] == 2202802517 and dw12_ex["prior_union_matches"], "deep-webgraph12 prior union 2,202,802,517")
    ok(dw12_r["vertex_lines"] == 348360632 and dw12_r["invalid_or_skipped"] == 1 and dw12_r["unique_valid_hostnames"] == 348360631, "deep-webgraph12 vertices 348,360,632 (invalid 1) / unique valid 348,360,631")
    ok(dw12_r["new_vs_prior"] == 69457208 and dw12_ex["all_release_unique_hostnames"] == 348360631, "deep-webgraph12 new vs prior 69,457,208; all-release unique 348,360,631")
    ok(dw12_ex["phase17_new_hostnames"] == 69457208 and dw12_ex["running_total"] == 2272259725, "phase-17 new 69,457,208; running total 2,272,259,725")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph12/phase17_new_hostnames.txt.gz") == 69457208, "phase17_new_hostnames.txt.gz rows 69,457,208")
    dw12_cs = json.loads((ROOT / "normalized/deep-webgraph12/candidate_stats.json").read_text())
    dw12_c = dw12_cs["counts"]
    ok(dw12_c["scanned_new_hostnames"] == 69457208, "phase-17 candidate scan 69,457,208")
    ok(dw12_c["in_scope"] == 330453 and dw12_c["in_registry"] == 749747 and dw12_c["high_signal"] == 172100, "phase-17 candidates: in-scope 330,453 / registry 749,747 / high-signal 172,100")
    ok(dw12_c["in_scope_and_registry"] == 329240 and dw12_c["high_signal_and_registry"] == 2327 and dw12_c["high_signal_and_in_scope"] == 156, "phase-17 candidate intersections (329,240 / 2,327 / 156)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph12/in_scope_candidates.csv.gz") - 1 == 330453, "phase-17 in-scope candidate rows 330,453")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph12/registry_candidates.csv.gz") - 1 == 749747, "phase-17 registry candidate rows 749,747")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph12/high_signal_candidates.csv.gz") - 1 == 172100, "phase-17 high-signal candidate rows 172,100")

    dw13_raw = ROOT / "raw/deep-webgraph13"
    dw13_prov = [json.loads(x) for x in (dw13_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw13_prov) == 6, "deep-webgraph13 raw provenance (6 records: index + paths + 4 host vertex files)")
    dw13_bytes = 0
    for r in dw13_prov:
        p = dw13_raw / r["path"]
        ok(p.exists(), f"deep-webgraph13 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph13 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph13 raw sha256: {r['path']}")
        dw13_bytes += len(d)
    ok(dw13_bytes == 2508508051, "deep-webgraph13 raw provenance bytes total 2,508,508,051")
    dw13_meta = json.loads((dw13_raw / "source_meta.json").read_text())
    ok(dw13_meta["releases"][0]["id"] == "cc-main-2022-23-sep-nov-jan" and dw13_meta["releases"][0]["nodes"] == 324703686 and dw13_meta["releases"][0]["vertices_files"] == 4, "deep-webgraph13 release cc-main-2022-23-sep-nov-jan: 324,703,686 nodes / 4 vertex files")
    dw13m = json.loads((ROOT / "normalized/deep-webgraph13/manifest.json").read_text())
    ok(len(dw13m["normalized_files"]) == 6, "deep-webgraph13 normalized manifest (6 artifacts)")
    for f in dw13m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph13 normalized hash: {p.name}")
    dw13_ex = json.loads((ROOT / "normalized/deep-webgraph13/extract_stats.json").read_text())
    dw13_r = dw13_ex["releases"][0]
    ok(dw13_ex["prior_union_hostnames"] == 2272259725 and dw13_ex["prior_union_matches"], "deep-webgraph13 prior union 2,272,259,725")
    ok(dw13_r["vertex_lines"] == 324703686 and dw13_r["invalid_or_skipped"] == 2 and dw13_r["unique_valid_hostnames"] == 324703684, "deep-webgraph13 vertices 324,703,686 (invalid 2) / unique valid 324,703,684")
    ok(dw13_r["new_vs_prior"] == 166879710 and dw13_ex["all_release_unique_hostnames"] == 324703684, "deep-webgraph13 new vs prior 166,879,710; all-release unique 324,703,684")
    ok(dw13_ex["phase18_new_hostnames"] == 166879710 and dw13_ex["running_total"] == 2439139435, "phase-18 new 166,879,710; running total 2,439,139,435")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph13/phase18_new_hostnames.txt.gz") == 166879710, "phase18_new_hostnames.txt.gz rows 166,879,710")
    dw13_cs = json.loads((ROOT / "normalized/deep-webgraph13/candidate_stats.json").read_text())
    dw13_c = dw13_cs["counts"]
    ok(dw13_c["scanned_new_hostnames"] == 166879710, "phase-18 candidate scan 166,879,710")
    ok(dw13_c["in_scope"] == 1152362 and dw13_c["in_registry"] == 2662996 and dw13_c["high_signal"] == 582918, "phase-18 candidates: in-scope 1,152,362 / registry 2,662,996 / high-signal 582,918")
    ok(dw13_c["in_scope_and_registry"] == 1151769 and dw13_c["high_signal_and_registry"] == 8429 and dw13_c["high_signal_and_in_scope"] == 543, "phase-18 candidate intersections (1,151,769 / 8,429 / 543)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph13/in_scope_candidates.csv.gz") - 1 == 1152362, "phase-18 in-scope candidate rows 1,152,362")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph13/registry_candidates.csv.gz") - 1 == 2662996, "phase-18 registry candidate rows 2,662,996")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph13/high_signal_candidates.csv.gz") - 1 == 582918, "phase-18 high-signal candidate rows 582,918")

    dw14_raw = ROOT / "raw/deep-webgraph14"
    dw14_prov = [json.loads(x) for x in (dw14_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw14_prov) == 6, "deep-webgraph14 raw provenance (6 records: index + paths + 4 host vertex files)")
    dw14_bytes = 0
    for r in dw14_prov:
        p = dw14_raw / r["path"]
        ok(p.exists(), f"deep-webgraph14 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph14 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph14 raw sha256: {r['path']}")
        dw14_bytes += len(d)
    ok(dw14_bytes == 3317171545, "deep-webgraph14 raw provenance bytes total 3,317,171,545")
    dw14_meta = json.loads((dw14_raw / "source_meta.json").read_text())
    ok(dw14_meta["releases"][0]["id"] == "cc-main-2022-may-jun-aug" and dw14_meta["releases"][0]["nodes"] == 449151318 and dw14_meta["releases"][0]["vertices_files"] == 4, "deep-webgraph14 release cc-main-2022-may-jun-aug: 449,151,318 nodes / 4 vertex files")
    dw14m = json.loads((ROOT / "normalized/deep-webgraph14/manifest.json").read_text())
    ok(len(dw14m["normalized_files"]) == 6, "deep-webgraph14 normalized manifest (6 artifacts)")
    for f in dw14m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph14 normalized hash: {p.name}")
    dw14_ex = json.loads((ROOT / "normalized/deep-webgraph14/extract_stats.json").read_text())
    dw14_r = dw14_ex["releases"][0]
    ok(dw14_ex["prior_union_hostnames"] == 2439139435 and dw14_ex["prior_union_matches"], "deep-webgraph14 prior union 2,439,139,435")
    ok(dw14_r["vertex_lines"] == 449151318 and dw14_r["invalid_or_skipped"] == 1 and dw14_r["unique_valid_hostnames"] == 449151317, "deep-webgraph14 vertices 449,151,318 (invalid 1) / unique valid 449,151,317")
    ok(dw14_r["new_vs_prior"] == 284556157 and dw14_ex["all_release_unique_hostnames"] == 449151317, "deep-webgraph14 new vs prior 284,556,157; all-release unique 449,151,317")
    ok(dw14_ex["phase19_new_hostnames"] == 284556157 and dw14_ex["running_total"] == 2723695592, "phase-19 new 284,556,157; running total 2,723,695,592")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph14/phase19_new_hostnames.txt.gz") == 284556157, "phase19_new_hostnames.txt.gz rows 284,556,157")
    dw14_cs = json.loads((ROOT / "normalized/deep-webgraph14/candidate_stats.json").read_text())
    dw14_c = dw14_cs["counts"]
    ok(dw14_c["scanned_new_hostnames"] == 284556157, "phase-19 candidate scan 284,556,157")
    ok(dw14_c["in_scope"] == 900465 and dw14_c["in_registry"] == 2811121 and dw14_c["high_signal"] == 606465, "phase-19 candidates: in-scope 900,465 / registry 2,811,121 / high-signal 606,465")
    ok(dw14_c["in_scope_and_registry"] == 899879 and dw14_c["high_signal_and_registry"] == 17395 and dw14_c["high_signal_and_in_scope"] == 1129, "phase-19 candidate intersections (899,879 / 17,395 / 1,129)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph14/in_scope_candidates.csv.gz") - 1 == 900465, "phase-19 in-scope candidate rows 900,465")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph14/registry_candidates.csv.gz") - 1 == 2811121, "phase-19 registry candidate rows 2,811,121")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph14/high_signal_candidates.csv.gz") - 1 == 606465, "phase-19 high-signal candidate rows 606,465")

    dw15_raw = ROOT / "raw/deep-webgraph15"
    dw15_prov = [json.loads(x) for x in (dw15_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw15_prov) == 50, "deep-webgraph15 raw provenance (50 records)")
    dw15_bytes = 0
    for r in dw15_prov:
        p = dw15_raw / r["path"]
        ok(p.exists(), f"deep-webgraph15 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph15 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph15 raw sha256: {r['path']}")
        dw15_bytes += len(d)
    ok(dw15_bytes == 1868300137, "deep-webgraph15 raw provenance bytes total 1868300137")
    dw15_meta = json.loads((dw15_raw / "source_meta.json").read_text())
    ok(dw15_meta["releases"][0]["id"] == "cc-main-2026-aug-sep-oct" and dw15_meta["releases"][0]["nodes"] == 242809947 and dw15_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph15 release cc-main-2026-aug-sep-oct: 242809947 nodes / 48 vertex files")
    dw15m = json.loads((ROOT / "normalized/deep-webgraph15/manifest.json").read_text())
    ok(len(dw15m["normalized_files"]) == 6, "deep-webgraph15 normalized manifest (6 artifacts)")
    for f in dw15m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph15 normalized hash: {p.name}")
    dw15_ex = json.loads((ROOT / "normalized/deep-webgraph15/extract_stats.json").read_text())
    dw15_r = dw15_ex["releases"][0]
    ok(dw15_ex["prior_union_hostnames"] == 2723695592 and dw15_ex["prior_union_matches"], "deep-webgraph15 prior union 2723695592")
    ok(dw15_r["vertex_lines"] == 242809947 and dw15_r["invalid_or_skipped"] == 1 and dw15_r["unique_valid_hostnames"] == 242809946, "deep-webgraph15 vertices 242809947 (invalid 1) / unique valid 242809946")
    ok(dw15_r["new_vs_prior"] == 12489848 and dw15_ex["all_release_unique_hostnames"] == 242809946, "deep-webgraph15 new vs prior 12489848; all-release unique 242809946")
    ok(dw15_ex["phase20_new_hostnames"] == 12489848 and dw15_ex["running_total"] == 2736185440, "phase-20 new 12489848; running total 2736185440")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph15/phase20_new_hostnames.txt.gz") == 12489848, "phase20_new_hostnames.txt.gz rows 12489848")
    dw15_cs = json.loads((ROOT / "normalized/deep-webgraph15/candidate_stats.json").read_text())
    dw15_c = dw15_cs["counts"]
    ok(dw15_c["scanned_new_hostnames"] == 12489848, "phase-20 candidate scan 12489848")
    ok(dw15_c["in_scope"] == 57955 and dw15_c["in_registry"] == 258125 and dw15_c["high_signal"] == 85128, "phase-20 candidates: in-scope 57955 / registry 258125 / high-signal 85128")
    ok(dw15_c["in_scope_and_registry"] == 57726 and dw15_c["high_signal_and_registry"] == 1111 and dw15_c["high_signal_and_in_scope"] == 61, "phase-20 candidate intersections (57726 / 1111 / 61)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph15/in_scope_candidates.csv.gz") - 1 == 57955, "phase-20 in-scope candidate rows 57955")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph15/registry_candidates.csv.gz") - 1 == 258125, "phase-20 registry candidate rows 258125")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph15/high_signal_candidates.csv.gz") - 1 == 85128, "phase-20 high-signal candidate rows 85128")

    dw16_raw = ROOT / "raw/deep-webgraph16"
    dw16_prov = [json.loads(x) for x in (dw16_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw16_prov) == 50, "deep-webgraph16 raw provenance (50 records)")
    dw16_bytes = 0
    for r in dw16_prov:
        p = dw16_raw / r["path"]
        ok(p.exists(), f"deep-webgraph16 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph16 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph16 raw sha256: {r['path']}")
        dw16_bytes += len(d)
    ok(dw16_bytes == 1899577749, "deep-webgraph16 raw provenance bytes total 1899577749")
    dw16_meta = json.loads((dw16_raw / "source_meta.json").read_text())
    ok(dw16_meta["releases"][0]["id"] == "cc-main-2026-jul-aug-sep" and dw16_meta["releases"][0]["nodes"] == 245776589 and dw16_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph16 release cc-main-2026-jul-aug-sep: 245776589 nodes / 48 vertex files")
    dw16m = json.loads((ROOT / "normalized/deep-webgraph16/manifest.json").read_text())
    ok(len(dw16m["normalized_files"]) == 6, "deep-webgraph16 normalized manifest (6 artifacts)")
    for f in dw16m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph16 normalized hash: {p.name}")
    dw16_ex = json.loads((ROOT / "normalized/deep-webgraph16/extract_stats.json").read_text())
    dw16_r = dw16_ex["releases"][0]
    ok(dw16_ex["prior_union_hostnames"] == 2736185440 and dw16_ex["prior_union_matches"], "deep-webgraph16 prior union 2736185440")
    ok(dw16_r["vertex_lines"] == 245776589 and dw16_r["invalid_or_skipped"] == 1 and dw16_r["unique_valid_hostnames"] == 245776588, "deep-webgraph16 vertices 245776589 (invalid 1) / unique valid 245776588")
    ok(dw16_r["new_vs_prior"] == 10696257 and dw16_ex["all_release_unique_hostnames"] == 245776588, "deep-webgraph16 new vs prior 10696257; all-release unique 245776588")
    ok(dw16_ex["phase21_new_hostnames"] == 10696257 and dw16_ex["running_total"] == 2746881697, "phase-21 new 10696257; running total 2746881697")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph16/phase21_new_hostnames.txt.gz") == 10696257, "phase21_new_hostnames.txt.gz rows 10696257")
    dw16_cs = json.loads((ROOT / "normalized/deep-webgraph16/candidate_stats.json").read_text())
    dw16_c = dw16_cs["counts"]
    ok(dw16_c["scanned_new_hostnames"] == 10696257, "phase-21 candidate scan 10696257")
    ok(dw16_c["in_scope"] == 52551 and dw16_c["in_registry"] == 214902 and dw16_c["high_signal"] == 77970, "phase-21 candidates: in-scope 52551 / registry 214902 / high-signal 77970")
    ok(dw16_c["in_scope_and_registry"] == 52385 and dw16_c["high_signal_and_registry"] == 765 and dw16_c["high_signal_and_in_scope"] == 58, "phase-21 candidate intersections (52385 / 765 / 58)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph16/in_scope_candidates.csv.gz") - 1 == 52551, "phase-21 in-scope candidate rows 52551")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph16/registry_candidates.csv.gz") - 1 == 214902, "phase-21 registry candidate rows 214902")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph16/high_signal_candidates.csv.gz") - 1 == 77970, "phase-21 high-signal candidate rows 77970")

    dw17_raw = ROOT / "raw/deep-webgraph17"
    dw17_prov = [json.loads(x) for x in (dw17_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw17_prov) == 50, "deep-webgraph17 raw provenance (50 records)")
    dw17_bytes = 0
    for r in dw17_prov:
        p = dw17_raw / r["path"]
        ok(p.exists(), f"deep-webgraph17 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph17 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph17 raw sha256: {r['path']}")
        dw17_bytes += len(d)
    ok(dw17_bytes == 1846838508, "deep-webgraph17 raw provenance bytes total 1846838508")
    dw17_meta = json.loads((dw17_raw / "source_meta.json").read_text())
    ok(dw17_meta["releases"][0]["id"] == "cc-main-2026-jun-jul-aug" and dw17_meta["releases"][0]["nodes"] == 235013701 and dw17_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph17 release cc-main-2026-jun-jul-aug: 235013701 nodes / 48 vertex files")
    dw17m = json.loads((ROOT / "normalized/deep-webgraph17/manifest.json").read_text())
    ok(len(dw17m["normalized_files"]) == 6, "deep-webgraph17 normalized manifest (6 artifacts)")
    for f in dw17m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph17 normalized hash: {p.name}")
    dw17_ex = json.loads((ROOT / "normalized/deep-webgraph17/extract_stats.json").read_text())
    dw17_r = dw17_ex["releases"][0]
    ok(dw17_ex["prior_union_hostnames"] == 2746881697 and dw17_ex["prior_union_matches"], "deep-webgraph17 prior union 2746881697")
    ok(dw17_r["vertex_lines"] == 235013701 and dw17_r["invalid_or_skipped"] == 1 and dw17_r["unique_valid_hostnames"] == 235013700, "deep-webgraph17 vertices 235013701 (invalid 1) / unique valid 235013700")
    ok(dw17_r["new_vs_prior"] == 11216913 and dw17_ex["all_release_unique_hostnames"] == 235013700, "deep-webgraph17 new vs prior 11216913; all-release unique 235013700")
    ok(dw17_ex["phase22_new_hostnames"] == 11216913 and dw17_ex["running_total"] == 2758098610, "phase-22 new 11216913; running total 2758098610")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph17/phase22_new_hostnames.txt.gz") == 11216913, "phase22_new_hostnames.txt.gz rows 11216913")
    dw17_cs = json.loads((ROOT / "normalized/deep-webgraph17/candidate_stats.json").read_text())
    dw17_c = dw17_cs["counts"]
    ok(dw17_c["scanned_new_hostnames"] == 11216913, "phase-22 candidate scan 11216913")
    ok(dw17_c["in_scope"] == 41478 and dw17_c["in_registry"] == 191748 and dw17_c["high_signal"] == 80221, "phase-22 candidates: in-scope 41478 / registry 191748 / high-signal 80221")
    ok(dw17_c["in_scope_and_registry"] == 41366 and dw17_c["high_signal_and_registry"] == 686 and dw17_c["high_signal_and_in_scope"] == 96, "phase-22 candidate intersections (41366 / 686 / 96)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph17/in_scope_candidates.csv.gz") - 1 == 41478, "phase-22 in-scope candidate rows 41478")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph17/registry_candidates.csv.gz") - 1 == 191748, "phase-22 registry candidate rows 191748")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph17/high_signal_candidates.csv.gz") - 1 == 80221, "phase-22 high-signal candidate rows 80221")

    dw18_raw = ROOT / "raw/deep-webgraph18"
    dw18_prov = [json.loads(x) for x in (dw18_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw18_prov) == 50, "deep-webgraph18 raw provenance (50 records)")
    dw18_bytes = 0
    for r in dw18_prov:
        p = dw18_raw / r["path"]
        ok(p.exists(), f"deep-webgraph18 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph18 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph18 raw sha256: {r['path']}")
        dw18_bytes += len(d)
    ok(dw18_bytes == 1873593091, "deep-webgraph18 raw provenance bytes total 1873593091")
    dw18_meta = json.loads((dw18_raw / "source_meta.json").read_text())
    ok(dw18_meta["releases"][0]["id"] == "cc-main-2026-may-jun-jul" and dw18_meta["releases"][0]["nodes"] == 240380987 and dw18_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph18 release cc-main-2026-may-jun-jul: 240380987 nodes / 48 vertex files")
    dw18m = json.loads((ROOT / "normalized/deep-webgraph18/manifest.json").read_text())
    ok(len(dw18m["normalized_files"]) == 6, "deep-webgraph18 normalized manifest (6 artifacts)")
    for f in dw18m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph18 normalized hash: {p.name}")
    dw18_ex = json.loads((ROOT / "normalized/deep-webgraph18/extract_stats.json").read_text())
    dw18_r = dw18_ex["releases"][0]
    ok(dw18_ex["prior_union_hostnames"] == 2758098610 and dw18_ex["prior_union_matches"], "deep-webgraph18 prior union 2758098610")
    ok(dw18_r["vertex_lines"] == 240380987 and dw18_r["invalid_or_skipped"] == 1 and dw18_r["unique_valid_hostnames"] == 240380986, "deep-webgraph18 vertices 240380987 (invalid 1) / unique valid 240380986")
    ok(dw18_r["new_vs_prior"] == 13974316 and dw18_ex["all_release_unique_hostnames"] == 240380986, "deep-webgraph18 new vs prior 13974316; all-release unique 240380986")
    ok(dw18_ex["phase23_new_hostnames"] == 13974316 and dw18_ex["running_total"] == 2772072926, "phase-23 new 13974316; running total 2772072926")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph18/phase23_new_hostnames.txt.gz") == 13974316, "phase23_new_hostnames.txt.gz rows 13974316")
    dw18_cs = json.loads((ROOT / "normalized/deep-webgraph18/candidate_stats.json").read_text())
    dw18_c = dw18_cs["counts"]
    ok(dw18_c["scanned_new_hostnames"] == 13974316, "phase-23 candidate scan 13974316")
    ok(dw18_c["in_scope"] == 41470 and dw18_c["in_registry"] == 224544 and dw18_c["high_signal"] == 64973, "phase-23 candidates: in-scope 41470 / registry 224544 / high-signal 64973")
    ok(dw18_c["in_scope_and_registry"] == 41361 and dw18_c["high_signal_and_registry"] == 589 and dw18_c["high_signal_and_in_scope"] == 51, "phase-23 candidate intersections (41361 / 589 / 51)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph18/in_scope_candidates.csv.gz") - 1 == 41470, "phase-23 in-scope candidate rows 41470")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph18/registry_candidates.csv.gz") - 1 == 224544, "phase-23 registry candidate rows 224544")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph18/high_signal_candidates.csv.gz") - 1 == 64973, "phase-23 high-signal candidate rows 64973")

    dw19_raw = ROOT / "raw/deep-webgraph19"
    dw19_prov = [json.loads(x) for x in (dw19_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw19_prov) == 50, "deep-webgraph19 raw provenance (50 records)")
    dw19_bytes = 0
    for r in dw19_prov:
        p = dw19_raw / r["path"]
        ok(p.exists(), f"deep-webgraph19 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph19 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph19 raw sha256: {r['path']}")
        dw19_bytes += len(d)
    ok(dw19_bytes == 1923018491, "deep-webgraph19 raw provenance bytes total 1923018491")
    dw19_meta = json.loads((dw19_raw / "source_meta.json").read_text())
    ok(dw19_meta["releases"][0]["id"] == "cc-main-2026-apr-may-jun" and dw19_meta["releases"][0]["nodes"] == 247316865 and dw19_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph19 release cc-main-2026-apr-may-jun: 247316865 nodes / 48 vertex files")
    dw19m = json.loads((ROOT / "normalized/deep-webgraph19/manifest.json").read_text())
    ok(len(dw19m["normalized_files"]) == 6, "deep-webgraph19 normalized manifest (6 artifacts)")
    for f in dw19m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph19 normalized hash: {p.name}")
    dw19_ex = json.loads((ROOT / "normalized/deep-webgraph19/extract_stats.json").read_text())
    dw19_r = dw19_ex["releases"][0]
    ok(dw19_ex["prior_union_hostnames"] == 2772072926 and dw19_ex["prior_union_matches"], "deep-webgraph19 prior union 2772072926")
    ok(dw19_r["vertex_lines"] == 247316865 and dw19_r["invalid_or_skipped"] == 1 and dw19_r["unique_valid_hostnames"] == 247316864, "deep-webgraph19 vertices 247316865 (invalid 1) / unique valid 247316864")
    ok(dw19_r["new_vs_prior"] == 12583353 and dw19_ex["all_release_unique_hostnames"] == 247316864, "deep-webgraph19 new vs prior 12583353; all-release unique 247316864")
    ok(dw19_ex["phase24_new_hostnames"] == 12583353 and dw19_ex["running_total"] == 2784656279, "phase-24 new 12583353; running total 2784656279")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph19/phase24_new_hostnames.txt.gz") == 12583353, "phase24_new_hostnames.txt.gz rows 12583353")
    dw19_cs = json.loads((ROOT / "normalized/deep-webgraph19/candidate_stats.json").read_text())
    dw19_c = dw19_cs["counts"]
    ok(dw19_c["scanned_new_hostnames"] == 12583353, "phase-24 candidate scan 12583353")
    ok(dw19_c["in_scope"] == 44234 and dw19_c["in_registry"] == 166479 and dw19_c["high_signal"] == 93480, "phase-24 candidates: in-scope 44234 / registry 166479 / high-signal 93480")
    ok(dw19_c["in_scope_and_registry"] == 44124 and dw19_c["high_signal_and_registry"] == 897 and dw19_c["high_signal_and_in_scope"] == 32, "phase-24 candidate intersections (44124 / 897 / 32)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph19/in_scope_candidates.csv.gz") - 1 == 44234, "phase-24 in-scope candidate rows 44234")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph19/registry_candidates.csv.gz") - 1 == 166479, "phase-24 registry candidate rows 166479")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph19/high_signal_candidates.csv.gz") - 1 == 93480, "phase-24 high-signal candidate rows 93480")

    dw20_raw = ROOT / "raw/deep-webgraph20"
    dw20_prov = [json.loads(x) for x in (dw20_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw20_prov) == 50, "deep-webgraph20 raw provenance (50 records)")
    dw20_bytes = 0
    for r in dw20_prov:
        p = dw20_raw / r["path"]
        ok(p.exists(), f"deep-webgraph20 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph20 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph20 raw sha256: {r['path']}")
        dw20_bytes += len(d)
    ok(dw20_bytes == 2024114709, "deep-webgraph20 raw provenance bytes total 2024114709")
    dw20_meta = json.loads((dw20_raw / "source_meta.json").read_text())
    ok(dw20_meta["releases"][0]["id"] == "cc-main-2026-mar-apr-may" and dw20_meta["releases"][0]["nodes"] == 262351908 and dw20_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph20 release cc-main-2026-mar-apr-may: 262351908 nodes / 48 vertex files")
    dw20m = json.loads((ROOT / "normalized/deep-webgraph20/manifest.json").read_text())
    ok(len(dw20m["normalized_files"]) == 6, "deep-webgraph20 normalized manifest (6 artifacts)")
    for f in dw20m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph20 normalized hash: {p.name}")
    dw20_ex = json.loads((ROOT / "normalized/deep-webgraph20/extract_stats.json").read_text())
    dw20_r = dw20_ex["releases"][0]
    ok(dw20_ex["prior_union_hostnames"] == 2784656279 and dw20_ex["prior_union_matches"], "deep-webgraph20 prior union 2784656279")
    ok(dw20_r["vertex_lines"] == 262351908 and dw20_r["invalid_or_skipped"] == 1 and dw20_r["unique_valid_hostnames"] == 262351907, "deep-webgraph20 vertices 262351908 (invalid 1) / unique valid 262351907")
    ok(dw20_r["new_vs_prior"] == 25609216 and dw20_ex["all_release_unique_hostnames"] == 262351907, "deep-webgraph20 new vs prior 25609216; all-release unique 262351907")
    ok(dw20_ex["phase25_new_hostnames"] == 25609216 and dw20_ex["running_total"] == 2810265495, "phase-25 new 25609216; running total 2810265495")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph20/phase25_new_hostnames.txt.gz") == 25609216, "phase25_new_hostnames.txt.gz rows 25609216")
    dw20_cs = json.loads((ROOT / "normalized/deep-webgraph20/candidate_stats.json").read_text())
    dw20_c = dw20_cs["counts"]
    ok(dw20_c["scanned_new_hostnames"] == 25609216, "phase-25 candidate scan 25609216")
    ok(dw20_c["in_scope"] == 29246 and dw20_c["in_registry"] == 153599 and dw20_c["high_signal"] == 62502, "phase-25 candidates: in-scope 29246 / registry 153599 / high-signal 62502")
    ok(dw20_c["in_scope_and_registry"] == 29142 and dw20_c["high_signal_and_registry"] == 443 and dw20_c["high_signal_and_in_scope"] == 43, "phase-25 candidate intersections (29142 / 443 / 43)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph20/in_scope_candidates.csv.gz") - 1 == 29246, "phase-25 in-scope candidate rows 29246")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph20/registry_candidates.csv.gz") - 1 == 153599, "phase-25 registry candidate rows 153599")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph20/high_signal_candidates.csv.gz") - 1 == 62502, "phase-25 high-signal candidate rows 62502")

    dw21_raw = ROOT / "raw/deep-webgraph21"
    dw21_prov = [json.loads(x) for x in (dw21_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw21_prov) == 62, "deep-webgraph21 raw provenance (62 records)")
    dw21_bytes = 0
    for r in dw21_prov:
        p = dw21_raw / r["path"]
        ok(p.exists(), f"deep-webgraph21 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph21 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph21 raw sha256: {r['path']}")
        dw21_bytes += len(d)
    ok(dw21_bytes == 2088604440, "deep-webgraph21 raw provenance bytes total 2088604440")
    dw21_meta = json.loads((dw21_raw / "source_meta.json").read_text())
    ok(dw21_meta["releases"][0]["id"] == "cc-main-2026-feb-mar-apr" and dw21_meta["releases"][0]["nodes"] == 268996919 and dw21_meta["releases"][0]["vertices_files"] == 60, "deep-webgraph21 release cc-main-2026-feb-mar-apr: 268996919 nodes / 60 vertex files")
    dw21m = json.loads((ROOT / "normalized/deep-webgraph21/manifest.json").read_text())
    ok(len(dw21m["normalized_files"]) == 6, "deep-webgraph21 normalized manifest (6 artifacts)")
    for f in dw21m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph21 normalized hash: {p.name}")
    dw21_ex = json.loads((ROOT / "normalized/deep-webgraph21/extract_stats.json").read_text())
    dw21_r = dw21_ex["releases"][0]
    ok(dw21_ex["prior_union_hostnames"] == 2810265495 and dw21_ex["prior_union_matches"], "deep-webgraph21 prior union 2810265495")
    ok(dw21_r["vertex_lines"] == 268996919 and dw21_r["invalid_or_skipped"] == 1 and dw21_r["unique_valid_hostnames"] == 268996918, "deep-webgraph21 vertices 268996919 (invalid 1) / unique valid 268996918")
    ok(dw21_r["new_vs_prior"] == 12229735 and dw21_ex["all_release_unique_hostnames"] == 268996918, "deep-webgraph21 new vs prior 12229735; all-release unique 268996918")
    ok(dw21_ex["phase26_new_hostnames"] == 12229735 and dw21_ex["running_total"] == 2822495230, "phase-26 new 12229735; running total 2822495230")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph21/phase26_new_hostnames.txt.gz") == 12229735, "phase26_new_hostnames.txt.gz rows 12229735")
    dw21_cs = json.loads((ROOT / "normalized/deep-webgraph21/candidate_stats.json").read_text())
    dw21_c = dw21_cs["counts"]
    ok(dw21_c["scanned_new_hostnames"] == 12229735, "phase-26 candidate scan 12229735")
    ok(dw21_c["in_scope"] == 39205 and dw21_c["in_registry"] == 136813 and dw21_c["high_signal"] == 51229, "phase-26 candidates: in-scope 39205 / registry 136813 / high-signal 51229")
    ok(dw21_c["in_scope_and_registry"] == 39146 and dw21_c["high_signal_and_registry"] == 355 and dw21_c["high_signal_and_in_scope"] == 23, "phase-26 candidate intersections (39146 / 355 / 23)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph21/in_scope_candidates.csv.gz") - 1 == 39205, "phase-26 in-scope candidate rows 39205")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph21/registry_candidates.csv.gz") - 1 == 136813, "phase-26 registry candidate rows 136813")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph21/high_signal_candidates.csv.gz") - 1 == 51229, "phase-26 high-signal candidate rows 51229")

    dw22_raw = ROOT / "raw/deep-webgraph22"
    dw22_prov = [json.loads(x) for x in (dw22_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw22_prov) == 50, "deep-webgraph22 raw provenance (50 records)")
    dw22_bytes = 0
    for r in dw22_prov:
        p = dw22_raw / r["path"]
        ok(p.exists(), f"deep-webgraph22 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph22 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph22 raw sha256: {r['path']}")
        dw22_bytes += len(d)
    ok(dw22_bytes == 2110994707, "deep-webgraph22 raw provenance bytes total 2110994707")
    dw22_meta = json.loads((dw22_raw / "source_meta.json").read_text())
    ok(dw22_meta["releases"][0]["id"] == "cc-main-2026-jan-feb-mar" and dw22_meta["releases"][0]["nodes"] == 270241065 and dw22_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph22 release cc-main-2026-jan-feb-mar: 270241065 nodes / 48 vertex files")
    dw22m = json.loads((ROOT / "normalized/deep-webgraph22/manifest.json").read_text())
    ok(len(dw22m["normalized_files"]) == 6, "deep-webgraph22 normalized manifest (6 artifacts)")
    for f in dw22m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph22 normalized hash: {p.name}")
    dw22_ex = json.loads((ROOT / "normalized/deep-webgraph22/extract_stats.json").read_text())
    dw22_r = dw22_ex["releases"][0]
    ok(dw22_ex["prior_union_hostnames"] == 2822495230 and dw22_ex["prior_union_matches"], "deep-webgraph22 prior union 2822495230")
    ok(dw22_r["vertex_lines"] == 270241065 and dw22_r["invalid_or_skipped"] == 1 and dw22_r["unique_valid_hostnames"] == 270241064, "deep-webgraph22 vertices 270241065 (invalid 1) / unique valid 270241064")
    ok(dw22_r["new_vs_prior"] == 14171260 and dw22_ex["all_release_unique_hostnames"] == 270241064, "deep-webgraph22 new vs prior 14171260; all-release unique 270241064")
    ok(dw22_ex["phase27_new_hostnames"] == 14171260 and dw22_ex["running_total"] == 2836666490, "phase-27 new 14171260; running total 2836666490")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph22/phase27_new_hostnames.txt.gz") == 14171260, "phase27_new_hostnames.txt.gz rows 14171260")
    dw22_cs = json.loads((ROOT / "normalized/deep-webgraph22/candidate_stats.json").read_text())
    dw22_c = dw22_cs["counts"]
    ok(dw22_c["scanned_new_hostnames"] == 14171260, "phase-27 candidate scan 14171260")
    ok(dw22_c["in_scope"] == 47560 and dw22_c["in_registry"] == 107991 and dw22_c["high_signal"] == 43090, "phase-27 candidates: in-scope 47560 / registry 107991 / high-signal 43090")
    ok(dw22_c["in_scope_and_registry"] == 47525 and dw22_c["high_signal_and_registry"] == 320 and dw22_c["high_signal_and_in_scope"] == 21, "phase-27 candidate intersections (47525 / 320 / 21)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph22/in_scope_candidates.csv.gz") - 1 == 47560, "phase-27 in-scope candidate rows 47560")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph22/registry_candidates.csv.gz") - 1 == 107991, "phase-27 registry candidate rows 107991")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph22/high_signal_candidates.csv.gz") - 1 == 43090, "phase-27 high-signal candidate rows 43090")

    dw23_raw = ROOT / "raw/deep-webgraph23"
    dw23_prov = [json.loads(x) for x in (dw23_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw23_prov) == 50, "deep-webgraph23 raw provenance (50 records)")
    dw23_bytes = 0
    for r in dw23_prov:
        p = dw23_raw / r["path"]
        ok(p.exists(), f"deep-webgraph23 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph23 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph23 raw sha256: {r['path']}")
        dw23_bytes += len(d)
    ok(dw23_bytes == 2287137992, "deep-webgraph23 raw provenance bytes total 2287137992")
    dw23_meta = json.loads((dw23_raw / "source_meta.json").read_text())
    ok(dw23_meta["releases"][0]["id"] == "cc-main-2025-26-dec-jan-feb" and dw23_meta["releases"][0]["nodes"] == 288604261 and dw23_meta["releases"][0]["vertices_files"] == 48, "deep-webgraph23 release cc-main-2025-26-dec-jan-feb: 288604261 nodes / 48 vertex files")
    dw23m = json.loads((ROOT / "normalized/deep-webgraph23/manifest.json").read_text())
    ok(len(dw23m["normalized_files"]) == 6, "deep-webgraph23 normalized manifest (6 artifacts)")
    for f in dw23m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph23 normalized hash: {p.name}")
    dw23_ex = json.loads((ROOT / "normalized/deep-webgraph23/extract_stats.json").read_text())
    dw23_r = dw23_ex["releases"][0]
    ok(dw23_ex["prior_union_hostnames"] == 2836666490 and dw23_ex["prior_union_matches"], "deep-webgraph23 prior union 2836666490")
    ok(dw23_r["vertex_lines"] == 288604261 and dw23_r["invalid_or_skipped"] == 1 and dw23_r["unique_valid_hostnames"] == 288604260, "deep-webgraph23 vertices 288604261 (invalid 1) / unique valid 288604260")
    ok(dw23_r["new_vs_prior"] == 32827743 and dw23_ex["all_release_unique_hostnames"] == 288604260, "deep-webgraph23 new vs prior 32827743; all-release unique 288604260")
    ok(dw23_ex["phase28_new_hostnames"] == 32827743 and dw23_ex["running_total"] == 2869494233, "phase-28 new 32827743; running total 2869494233")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph23/phase28_new_hostnames.txt.gz") == 32827743, "phase28_new_hostnames.txt.gz rows 32827743")
    dw23_cs = json.loads((ROOT / "normalized/deep-webgraph23/candidate_stats.json").read_text())
    dw23_c = dw23_cs["counts"]
    ok(dw23_c["scanned_new_hostnames"] == 32827743, "phase-28 candidate scan 32827743")
    ok(dw23_c["in_scope"] == 30539 and dw23_c["in_registry"] == 84504 and dw23_c["high_signal"] == 51600, "phase-28 candidates: in-scope 30539 / registry 84504 / high-signal 51600")
    ok(dw23_c["in_scope_and_registry"] == 30444 and dw23_c["high_signal_and_registry"] == 377 and dw23_c["high_signal_and_in_scope"] == 21, "phase-28 candidate intersections (30444 / 377 / 21)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph23/in_scope_candidates.csv.gz") - 1 == 30539, "phase-28 in-scope candidate rows 30539")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph23/registry_candidates.csv.gz") - 1 == 84504, "phase-28 registry candidate rows 84504")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph23/high_signal_candidates.csv.gz") - 1 == 51600, "phase-28 high-signal candidate rows 51600")

    dw24_raw = ROOT / "raw/deep-webgraph24"
    dw24_prov = [json.loads(x) for x in (dw24_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw24_prov) == 26, "deep-webgraph24 raw provenance (26 records)")
    dw24_bytes = 0
    for r in dw24_prov:
        p = dw24_raw / r["path"]
        ok(p.exists(), f"deep-webgraph24 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph24 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph24 raw sha256: {r['path']}")
        dw24_bytes += len(d)
    ok(dw24_bytes == 2226062010, "deep-webgraph24 raw provenance bytes total 2226062010")
    dw24_meta = json.loads((dw24_raw / "source_meta.json").read_text())
    ok(dw24_meta["releases"][0]["id"] == "cc-main-2025-26-nov-dec-jan" and dw24_meta["releases"][0]["nodes"] == 279356058 and dw24_meta["releases"][0]["vertices_files"] == 24, "deep-webgraph24 release cc-main-2025-26-nov-dec-jan: 279356058 nodes / 24 vertex files")
    dw24m = json.loads((ROOT / "normalized/deep-webgraph24/manifest.json").read_text())
    ok(len(dw24m["normalized_files"]) == 6, "deep-webgraph24 normalized manifest (6 artifacts)")
    for f in dw24m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph24 normalized hash: {p.name}")
    dw24_ex = json.loads((ROOT / "normalized/deep-webgraph24/extract_stats.json").read_text())
    dw24_r = dw24_ex["releases"][0]
    ok(dw24_ex["prior_union_hostnames"] == 2869494233 and dw24_ex["prior_union_matches"], "deep-webgraph24 prior union 2869494233")
    ok(dw24_r["vertex_lines"] == 279356058 and dw24_r["invalid_or_skipped"] == 1 and dw24_r["unique_valid_hostnames"] == 279356057, "deep-webgraph24 vertices 279356058 (invalid 1) / unique valid 279356057")
    ok(dw24_r["new_vs_prior"] == 12940560 and dw24_ex["all_release_unique_hostnames"] == 279356057, "deep-webgraph24 new vs prior 12940560; all-release unique 279356057")
    ok(dw24_ex["phase29_new_hostnames"] == 12940560 and dw24_ex["running_total"] == 2882434793, "phase-29 new 12940560; running total 2882434793")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph24/phase29_new_hostnames.txt.gz") == 12940560, "phase29_new_hostnames.txt.gz rows 12940560")
    dw24_cs = json.loads((ROOT / "normalized/deep-webgraph24/candidate_stats.json").read_text())
    dw24_c = dw24_cs["counts"]
    ok(dw24_c["scanned_new_hostnames"] == 12940560, "phase-29 candidate scan 12940560")
    ok(dw24_c["in_scope"] == 32282 and dw24_c["in_registry"] == 88533 and dw24_c["high_signal"] == 76851, "phase-29 candidates: in-scope 32282 / registry 88533 / high-signal 76851")
    ok(dw24_c["in_scope_and_registry"] == 32244 and dw24_c["high_signal_and_registry"] == 1876 and dw24_c["high_signal_and_in_scope"] == 949, "phase-29 candidate intersections (32244 / 1876 / 949)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph24/in_scope_candidates.csv.gz") - 1 == 32282, "phase-29 in-scope candidate rows 32282")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph24/registry_candidates.csv.gz") - 1 == 88533, "phase-29 registry candidate rows 88533")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph24/high_signal_candidates.csv.gz") - 1 == 76851, "phase-29 high-signal candidate rows 76851")

    dw25_raw = ROOT / "raw/deep-webgraph25"
    dw25_prov = [json.loads(x) for x in (dw25_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw25_prov) == 20, "deep-webgraph25 raw provenance (20 records)")
    dw25_bytes = 0
    for r in dw25_prov:
        p = dw25_raw / r["path"]
        ok(p.exists(), f"deep-webgraph25 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph25 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph25 raw sha256: {r['path']}")
        dw25_bytes += len(d)
    ok(dw25_bytes == 2069107144, "deep-webgraph25 raw provenance bytes total 2069107144")
    dw25_meta = json.loads((dw25_raw / "source_meta.json").read_text())
    ok(dw25_meta["releases"][0]["id"] == "cc-main-2025-oct-nov-dec" and dw25_meta["releases"][0]["nodes"] == 250753325 and dw25_meta["releases"][0]["vertices_files"] == 18, "deep-webgraph25 release cc-main-2025-oct-nov-dec: 250753325 nodes / 18 vertex files")
    dw25m = json.loads((ROOT / "normalized/deep-webgraph25/manifest.json").read_text())
    ok(len(dw25m["normalized_files"]) == 6, "deep-webgraph25 normalized manifest (6 artifacts)")
    for f in dw25m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph25 normalized hash: {p.name}")
    dw25_ex = json.loads((ROOT / "normalized/deep-webgraph25/extract_stats.json").read_text())
    dw25_r = dw25_ex["releases"][0]
    ok(dw25_ex["prior_union_hostnames"] == 2882434793 and dw25_ex["prior_union_matches"], "deep-webgraph25 prior union 2882434793")
    ok(dw25_r["vertex_lines"] == 250753325 and dw25_r["invalid_or_skipped"] == 0 and dw25_r["unique_valid_hostnames"] == 250753325, "deep-webgraph25 vertices 250753325 (invalid 0) / unique valid 250753325")
    ok(dw25_r["new_vs_prior"] == 838147 and dw25_ex["all_release_unique_hostnames"] == 250753325, "deep-webgraph25 new vs prior 838147; all-release unique 250753325")
    ok(dw25_ex["phase30_new_hostnames"] == 838147 and dw25_ex["running_total"] == 2883272940, "phase-30 new 838147; running total 2883272940")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph25/phase30_new_hostnames.txt.gz") == 838147, "phase30_new_hostnames.txt.gz rows 838147")
    dw25_cs = json.loads((ROOT / "normalized/deep-webgraph25/candidate_stats.json").read_text())
    dw25_c = dw25_cs["counts"]
    ok(dw25_c["scanned_new_hostnames"] == 838147, "phase-30 candidate scan 838147")
    ok(dw25_c["in_scope"] == 1356 and dw25_c["in_registry"] == 5303 and dw25_c["high_signal"] == 2389, "phase-30 candidates: in-scope 1356 / registry 5303 / high-signal 2389")
    ok(dw25_c["in_scope_and_registry"] == 1351 and dw25_c["high_signal_and_registry"] == 31 and dw25_c["high_signal_and_in_scope"] == 6, "phase-30 candidate intersections (1351 / 31 / 6)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph25/in_scope_candidates.csv.gz") - 1 == 1356, "phase-30 in-scope candidate rows 1356")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph25/registry_candidates.csv.gz") - 1 == 5303, "phase-30 registry candidate rows 5303")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph25/high_signal_candidates.csv.gz") - 1 == 2389, "phase-30 high-signal candidate rows 2389")

    dw26_raw = ROOT / "raw/deep-webgraph26"
    dw26_prov = [json.loads(x) for x in (dw26_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw26_prov) == 14, "deep-webgraph26 raw provenance (14 records)")
    dw26_bytes = 0
    for r in dw26_prov:
        p = dw26_raw / r["path"]
        ok(p.exists(), f"deep-webgraph26 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph26 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph26 raw sha256: {r['path']}")
        dw26_bytes += len(d)
    ok(dw26_bytes == 2478967462, "deep-webgraph26 raw provenance bytes total 2478967462")
    dw26_meta = json.loads((dw26_raw / "source_meta.json").read_text())
    ok(dw26_meta["releases"][0]["id"] == "cc-main-2025-feb-mar-apr" and dw26_meta["releases"][0]["nodes"] == 309173088 and dw26_meta["releases"][0]["vertices_files"] == 12, "deep-webgraph26 release cc-main-2025-feb-mar-apr: 309173088 nodes / 12 vertex files")
    dw26m = json.loads((ROOT / "normalized/deep-webgraph26/manifest.json").read_text())
    ok(len(dw26m["normalized_files"]) == 6, "deep-webgraph26 normalized manifest (6 artifacts)")
    for f in dw26m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph26 normalized hash: {p.name}")
    dw26_ex = json.loads((ROOT / "normalized/deep-webgraph26/extract_stats.json").read_text())
    dw26_r = dw26_ex["releases"][0]
    ok(dw26_ex["prior_union_hostnames"] == 2883272940 and dw26_ex["prior_union_matches"], "deep-webgraph26 prior union 2883272940")
    ok(dw26_r["vertex_lines"] == 309173088 and dw26_r["invalid_or_skipped"] == 1 and dw26_r["unique_valid_hostnames"] == 309173087, "deep-webgraph26 vertices 309173088 (invalid 1) / unique valid 309173087")
    ok(dw26_r["new_vs_prior"] == 26207676 and dw26_ex["all_release_unique_hostnames"] == 309173087, "deep-webgraph26 new vs prior 26207676; all-release unique 309173087")
    ok(dw26_ex["phase31_new_hostnames"] == 26207676 and dw26_ex["running_total"] == 2909480616, "phase-31 new 26207676; running total 2909480616")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph26/phase31_new_hostnames.txt.gz") == 26207676, "phase31_new_hostnames.txt.gz rows 26207676")
    dw26_cs = json.loads((ROOT / "normalized/deep-webgraph26/candidate_stats.json").read_text())
    dw26_c = dw26_cs["counts"]
    ok(dw26_c["scanned_new_hostnames"] == 26207676, "phase-31 candidate scan 26207676")
    ok(dw26_c["in_scope"] == 33148 and dw26_c["in_registry"] == 103289 and dw26_c["high_signal"] == 228951, "phase-31 candidates: in-scope 33148 / registry 103289 / high-signal 228951")
    ok(dw26_c["in_scope_and_registry"] == 33065 and dw26_c["high_signal_and_registry"] == 871 and dw26_c["high_signal_and_in_scope"] == 158, "phase-31 candidate intersections (33065 / 871 / 158)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph26/in_scope_candidates.csv.gz") - 1 == 33148, "phase-31 in-scope candidate rows 33148")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph26/registry_candidates.csv.gz") - 1 == 103289, "phase-31 registry candidate rows 103289")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph26/high_signal_candidates.csv.gz") - 1 == 228951, "phase-31 high-signal candidate rows 228951")

    dw27_raw = ROOT / "raw/deep-webgraph27"
    dw27_prov = [json.loads(x) for x in (dw27_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw27_prov) == 14, "deep-webgraph27 raw provenance (14 records)")
    dw27_bytes = 0
    for r in dw27_prov:
        p = dw27_raw / r["path"]
        ok(p.exists(), f"deep-webgraph27 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph27 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph27 raw sha256: {r['path']}")
        dw27_bytes += len(d)
    ok(dw27_bytes == 2358513441, "deep-webgraph27 raw provenance bytes total 2358513441")
    dw27_meta = json.loads((dw27_raw / "source_meta.json").read_text())
    ok(dw27_meta["releases"][0]["id"] == "cc-main-2025-jan-feb-mar" and dw27_meta["releases"][0]["nodes"] == 293276643 and dw27_meta["releases"][0]["vertices_files"] == 12, "deep-webgraph27 release cc-main-2025-jan-feb-mar: 293276643 nodes / 12 vertex files")
    dw27m = json.loads((ROOT / "normalized/deep-webgraph27/manifest.json").read_text())
    ok(len(dw27m["normalized_files"]) == 6, "deep-webgraph27 normalized manifest (6 artifacts)")
    for f in dw27m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph27 normalized hash: {p.name}")
    dw27_ex = json.loads((ROOT / "normalized/deep-webgraph27/extract_stats.json").read_text())
    dw27_r = dw27_ex["releases"][0]
    ok(dw27_ex["prior_union_hostnames"] == 2909480616 and dw27_ex["prior_union_matches"], "deep-webgraph27 prior union 2909480616")
    ok(dw27_r["vertex_lines"] == 293276643 and dw27_r["invalid_or_skipped"] == 1 and dw27_r["unique_valid_hostnames"] == 293276642, "deep-webgraph27 vertices 293276643 (invalid 1) / unique valid 293276642")
    ok(dw27_r["new_vs_prior"] == 26115367 and dw27_ex["all_release_unique_hostnames"] == 293276642, "deep-webgraph27 new vs prior 26115367; all-release unique 293276642")
    ok(dw27_ex["phase32_new_hostnames"] == 26115367 and dw27_ex["running_total"] == 2935595983, "phase-32 new 26115367; running total 2935595983")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph27/phase32_new_hostnames.txt.gz") == 26115367, "phase32_new_hostnames.txt.gz rows 26115367")
    dw27_cs = json.loads((ROOT / "normalized/deep-webgraph27/candidate_stats.json").read_text())
    dw27_c = dw27_cs["counts"]
    ok(dw27_c["scanned_new_hostnames"] == 26115367, "phase-32 candidate scan 26115367")
    ok(dw27_c["in_scope"] == 36021 and dw27_c["in_registry"] == 124981 and dw27_c["high_signal"] == 456913, "phase-32 candidates: in-scope 36021 / registry 124981 / high-signal 456913")
    ok(dw27_c["in_scope_and_registry"] == 35879 and dw27_c["high_signal_and_registry"] == 540 and dw27_c["high_signal_and_in_scope"] == 44, "phase-32 candidate intersections (35879 / 540 / 44)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph27/in_scope_candidates.csv.gz") - 1 == 36021, "phase-32 in-scope candidate rows 36021")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph27/registry_candidates.csv.gz") - 1 == 124981, "phase-32 registry candidate rows 124981")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph27/high_signal_candidates.csv.gz") - 1 == 456913, "phase-32 high-signal candidate rows 456913")

    dw28_raw = ROOT / "raw/deep-webgraph28"
    dw28_prov = [json.loads(x) for x in (dw28_raw / "provenance.jsonl").read_text().splitlines() if x.strip()]
    ok(len(dw28_prov) == 14, "deep-webgraph28 raw provenance (14 records)")
    dw28_bytes = 0
    for r in dw28_prov:
        p = dw28_raw / r["path"]
        ok(p.exists(), f"deep-webgraph28 raw exists: {r['path']}")
        d = p.read_bytes()
        ok(len(d) == r["bytes"], f"deep-webgraph28 raw bytes: {r['path']}")
        ok(hashlib.sha256(d).hexdigest() == r["sha256"], f"deep-webgraph28 raw sha256: {r['path']}")
        dw28_bytes += len(d)
    ok(dw28_bytes == 3564937740, "deep-webgraph28 raw provenance bytes total 3,564,937,740")
    dw28_meta = json.loads((dw28_raw / "source_meta.json").read_text())
    ok(dw28_meta["releases"][0]["id"] == "cc-main-2020-jul-aug-sep" and dw28_meta["releases"][0]["nodes"] == 538570861 and dw28_meta["releases"][0]["vertices_files"] == 12, "deep-webgraph28 release cc-main-2020-jul-aug-sep: 538,570,861 nodes / 12 vertex files")
    dw28m = json.loads((ROOT / "normalized/deep-webgraph28/manifest.json").read_text())
    ok(len(dw28m["normalized_files"]) == 6, "deep-webgraph28 normalized manifest (6 artifacts)")
    for f in dw28m["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"deep-webgraph28 normalized hash: {p.name}")
    dw28_ex = json.loads((ROOT / "normalized/deep-webgraph28/extract_stats.json").read_text())
    dw28_r = dw28_ex["releases"][0]
    ok(dw28_ex["prior_union_hostnames"] == 2935595983 and dw28_ex["prior_union_matches"], "deep-webgraph28 prior union 2,935,595,983")
    ok(dw28_r["vertex_lines"] == 538570861 and dw28_r["invalid_or_skipped"] == 2208 and dw28_r["unique_valid_hostnames"] == 538568653, "deep-webgraph28 vertices 538,570,861 (invalid 2,208) / unique valid 538,568,653")
    ok(dw28_r["new_vs_prior"] == 398635395 and dw28_ex["all_release_unique_hostnames"] == 538568653, "deep-webgraph28 new vs prior 398,635,395; all-release unique 538,568,653")
    ok(dw28_ex["phase33_new_hostnames"] == 398635395 and dw28_ex["running_total"] == 3334231378, "phase-33 new 398,635,395; running total 3,334,231,378")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph28/phase33_new_hostnames.txt.gz") == 398635395, "phase33_new_hostnames.txt.gz rows 398,635,395")
    dw28_cs = json.loads((ROOT / "normalized/deep-webgraph28/candidate_stats.json").read_text())
    dw28_c = dw28_cs["counts"]
    ok(dw28_c["scanned_new_hostnames"] == 398635395, "phase-33 candidate scan 398,635,395")
    ok(dw28_c["in_scope"] == 2168117 and dw28_c["in_registry"] == 4432573 and dw28_c["high_signal"] == 2556419, "phase-33 candidates: in-scope 2,168,117 / registry 4,432,573 / high-signal 2,556,419")
    ok(dw28_c["in_scope_and_registry"] == 2167318 and dw28_c["high_signal_and_registry"] == 12054 and dw28_c["high_signal_and_in_scope"] == 462, "phase-33 candidate intersections (2,167,318 / 12,054 / 462)")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph28/in_scope_candidates.csv.gz") - 1 == 2168117, "phase-33 in-scope candidate rows 2,168,117")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph28/registry_candidates.csv.gz") - 1 == 4432573, "phase-33 registry candidate rows 4,432,573")
    ok(gz_newline_count(ROOT / "normalized/deep-webgraph28/high_signal_candidates.csv.gz") - 1 == 2556419, "phase-33 high-signal candidate rows 2,556,419")

    # ---- bugbounty consolidated subdomain lane
    bb = ROOT / "normalized/bugbounty"
    bbm = json.loads((bb / "manifest.json").read_text())
    ok(len(bbm["normalized_files"]) == 10, "bugbounty normalized manifest (10 artifacts)")
    for f in bbm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"bugbounty normalized hash: {p.name}")
    bbs = json.loads((bb / "summary.json").read_text())
    bi = bbs["in_scope"]; br = bbs["registry"]
    ok(bi["rows_unique"] == 10446603 and bi["duplicates_skipped"] == 0, "bugbounty in-scope unique rows 10,446,603 (duplicates 0)")
    ok(bi["valid_nonwildcard_hostnames"] == 10423097 and bi["subdomains_nonwildcard"] == 10415401, "bugbounty in-scope valid non-wildcard 10,423,097 / subdomains 10,415,401")
    ok(bi["high_signal_in_scope"] == 87828 and bi["dns_resolved_or_cname"] == 62107, "bugbounty in-scope high-signal 87,828 / DNS resolved+cname 62,107")
    ok(bi["roots_with_hostnames"] == 9714, "bugbounty in-scope distinct roots 9,714")
    ok(bi["by_phase_rows"] == {"1": 2793398, "3": 149731, "4": 17895, "5": 5589044, "6": 1896535}, "bugbounty in-scope by phase: 2,793,398 / 149,731 / 17,895 / 5,589,044 / 1,896,535")
    ok(br["rows_total"] == 44394248 and br["unique_hostnames_sorted"] == 44394248, "bugbounty registry rows/unique 44,394,248")
    ok(br["valid_nonwildcard"] == 29760339 and br["high_signal_registry"] == 531909 and br["roots_with_hostnames"] == 111790, "bugbounty registry valid non-wildcard 29,760,339 / high-signal 531,909 / roots 111,790")
    ok(gz_csv_rows(bb / "in_scope_candidates.csv.gz") == 10446603, "bugbounty in_scope_candidates.csv.gz rows 10,446,603")
    ok(gz_newline_count(bb / "in_scope_hostnames.txt.gz") == 10446603, "bugbounty in_scope_hostnames.txt.gz rows 10,446,603")
    ok(gz_newline_count(bb / "in_scope_valid_nonwildcard_hostnames.txt.gz") == 10423097, "bugbounty valid non-wildcard list rows 10,423,097")
    ok(gz_newline_count(bb / "in_scope_subdomains_nonwildcard.txt.gz") == 10415401, "bugbounty subdomains list rows 10,415,401")
    ok(gz_csv_rows(bb / "high_signal_in_scope.csv.gz") == 87828 and gz_newline_count(bb / "high_signal_in_scope_hostnames.txt.gz") == 87828, "bugbounty high-signal in-scope list rows 87,828")
    ok(gz_newline_count(bb / "registry_hostnames.txt.gz") == 44394248, "bugbounty registry_hostnames.txt.gz rows 44,394,248")
    ok(gz_newline_count(bb / "high_signal_registry_hostnames.txt.gz") == 531909, "bugbounty high_signal_registry_hostnames.txt.gz rows 531,909")
    ok(gz_csv_rows(bb / "by_root.csv.gz") == 9714 and gz_csv_rows(bb / "registry_by_root.csv.gz") == 111790, "bugbounty by_root 9,714 / registry_by_root 111,790 rows")


    # ---- bugbounty liveness probe lane
    bp = ROOT / "normalized/bugbounty-probe"
    bpm = json.loads((bp / "manifest.json").read_text())
    ok(len(bpm["normalized_files"]) == 11, "bugbounty-probe normalized manifest (11 artifacts)")
    for f in bpm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"bugbounty-probe normalized hash: {p.name}")
    bps = json.loads((bp / "summary.json").read_text())
    bpd = bps["dns"]; bph = bps["http"]
    ok(bpd["targets_total"] == 10423097 and bpd["live_total"] == 7850986, "bugbounty-probe DNS targets 10,423,097 / live 7,850,986")
    ok(bpd["status_counts"]["resolved"] == 7682243 and bpd["status_counts"]["cname_only"] == 168743 and bpd["status_counts"]["nxdomain"] == 1753419 and bpd["status_counts"]["noanswer"] == 529902 and bpd["status_counts"]["timeout"] == 131920 and bpd["status_counts"]["rcode_2"] == 145270, "bugbounty-probe DNS status counts (resolved 7,682,243 / cname_only 168,743 / nxdomain 1,753,419 / noanswer 529,902 / timeout 131,920 / rcode_2 145,270)")
    ok(bpd["wildcard_roots_detected"] == 1263 and bpd["hosts_under_wildcard_roots"] == 6137163 and bpd["live_under_wildcard_roots"] == 5957935, "bugbounty-probe wildcard roots 1,263 / hosts under wildcard roots 6,137,163 / live under wildcard 5,957,935")
    ok(bpd["hosts_under_nonwildcard_roots"] == 4285934 and bpd["live_under_nonwildcard_roots"] == 1509415 and bpd["live_skipped_non_public_ip"] == 392704 and bpd["roots_with_live_nonwildcard_hosts"] == 6530, "bugbounty-probe non-wildcard hosts 4,285,934 / live public-IP 1,509,415 / non-public skipped 392,704 / roots 6,530")
    ok(bpd["high_signal_total"] == 87828 and bpd["high_signal_live"] == 40696 and bpd["wildcard_sample_hosts"] == 5490, "bugbounty-probe high-signal 87,828 total / 40,696 live; wildcard sample 5,490")
    ok(gz_csv_rows(bp / "dns_all.csv.gz") == 10423097, "bugbounty-probe dns_all.csv.gz rows 10,423,097")
    ok(gz_newline_count(bp / "dns_live_nonwildcard_hosts.txt.gz") == 1509415, "bugbounty-probe dns_live_nonwildcard_hosts.txt.gz rows 1,509,415")
    ok(gz_newline_count(bp / "http_targets_nonwildcard.tsv.gz") == 1509415, "bugbounty-probe http_targets_nonwildcard.tsv.gz rows 1,509,415")
    ok(gz_newline_count(bp / "http_targets_wildcard_sample.tsv.gz") == 5490, "bugbounty-probe http_targets_wildcard_sample.tsv.gz rows 5,490")
    ok(gz_csv_rows(bp / "wildcard_roots.csv.gz") == 9714, "bugbounty-probe wildcard_roots.csv.gz rows 9,714")
    ok(bph["high_signal"]["rows"] == 38311 and bph["high_signal"]["responded"] == 28579, "bugbounty-probe high-signal HTTP: 38,311 probed / 28,579 responded")
    ok(bph["nonwildcard_sample"]["rows"] == 12671 and bph["nonwildcard_sample"]["responded"] == 10394, "bugbounty-probe non-wildcard sample HTTP: 12,671 probed / 10,394 responded")
    ok(bph["wildcard_sample"]["rows"] == 5490 and bph["wildcard_sample"]["responded"] == 4574, "bugbounty-probe wildcard sample HTTP: 5,490 probed / 4,574 responded")
    ok(gz_csv_rows(bp / "http_high_signal.csv.gz") == 38311 and gz_csv_rows(bp / "http_nonwildcard_sample.csv.gz") == 12671 and gz_csv_rows(bp / "http_wildcard_sample.csv.gz") == 5490, "bugbounty-probe HTTP CSV rows: 38,311 / 12,671 / 5,490")


    # ---- focused target extracts: PayPal + Epic Games
    tg = ROOT / "normalized/targets/paypal-epicgames"
    tgm = json.loads((tg / "manifest.json").read_text())
    ok(len(tgm["normalized_files"]) == 11, "targets/paypal-epicgames normalized manifest (11 artifacts)")
    for f in tgm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"targets normalized hash: {p.name}")
    tgs = json.loads((tg / "summary.json").read_text())
    tp = tgs["groups"]["paypal"]; te = tgs["groups"]["epicgames"]
    ok(tp["in_scope_rows"] == 9379 and tp["valid_nonwildcard"] == 9364 and tp["subdomains_nonwildcard"] == 9360 and tp["high_signal_subdomains"] == 1137, "targets PayPal: rows 9,379 / valid non-wildcard 9,364 / subdomains 9,360 / high-signal 1,137")
    ok(tp["dns_live"] == 1801 and tp["dns_live_public_ip_probed"] == 1789 and tp["http_answered"] == 962 and tp["http_answered_pct"] == 53.8, "targets PayPal: DNS live 1,801 / HTTP probed 1,789 / answered 962 (53.8%)")
    ok(te["in_scope_rows"] == 5776 and te["valid_nonwildcard"] == 5648 and te["subdomains_nonwildcard"] == 5646 and te["high_signal_subdomains"] == 241, "targets Epic Games: rows 5,776 / valid non-wildcard 5,648 / subdomains 5,646 / high-signal 241")
    ok(te["dns_live"] == 1525 and te["dns_live_public_ip_probed"] == 1143 and te["http_answered"] == 801 and te["http_answered_pct"] == 70.1, "targets Epic Games: DNS live 1,525 / HTTP probed 1,143 / answered 801 (70.1%)")
    ok(tgs["paypalinc_registry_only"]["hostnames"] == 2528 and tgs["paypalinc_registry_only"]["valid_nonwildcard"] == 2525, "targets paypalinc registry-only 2,528 hostnames / 2,525 valid")
    ok(gz_newline_count(tg / "paypal_subdomains.txt.gz") == 9360 and gz_newline_count(tg / "paypal_valid_nonwildcard_hostnames.txt.gz") == 9364 and gz_newline_count(tg / "paypal_high_signal_subdomains.txt.gz") == 1137 and gz_csv_rows(tg / "paypal_candidates.csv.gz") == 9379, "targets PayPal file rows: subdomains 9,360 / valid 9,364 / high-signal 1,137 / candidates 9,379")
    ok(gz_newline_count(tg / "epicgames_subdomains.txt.gz") == 5646 and gz_newline_count(tg / "epicgames_valid_nonwildcard_hostnames.txt.gz") == 5648 and gz_newline_count(tg / "epicgames_high_signal_subdomains.txt.gz") == 241 and gz_csv_rows(tg / "epicgames_candidates.csv.gz") == 5776, "targets Epic file rows: subdomains 5,646 / valid 5,648 / high-signal 241 / candidates 5,776")
    ok(gz_csv_rows(tg / "http_paypal.csv.gz") == 1789 and gz_csv_rows(tg / "http_epicgames.csv.gz") == 1143, "targets HTTP CSV rows: paypal 1,789 / epicgames 1,143")
    ok(gz_newline_count(tg / "paypalinc_registry_only.txt.gz") == 2528, "targets paypalinc_registry_only.txt.gz rows 2,528")


    # ---- hidden gems lane (deep-source high-signal live hosts)
    hg = ROOT / "normalized/hidden-gems"
    hgm = json.loads((hg / "manifest.json").read_text())
    ok(len(hgm["normalized_files"]) == 15, "hidden-gems normalized manifest (15 artifacts)")
    for f in hgm["normalized_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"hidden-gems normalized hash: {p.name}")
    hgs = json.loads((hg / "summary.json").read_text())
    hc = hgs["counts"]
    ok(hc["deep_high_signal_http_rows"] == 14282 and hc["deep_answered"] == 11438 and hc["deep_wildcard_root_rows"] == 2574, "hidden-gems deep rows 14,282 / answered 11,438 / wildcard-root 2,574")
    ok(hc["ranked_gems"] == 389 and hc["top_gems_score_ge_15"] == 52, "hidden-gems ranked 389 / top (score>=15) 52")
    ok(hc["by_phase_ranked"] == {"5": 196, "3": 130, "4": 53, "6": 10}, "hidden-gems ranked by phase: 5=196 / 3=130 / 4=53 / 6=10")
    ok(hc["by_status_ranked"] == {"200": 374, "403": 9, "401": 3, "302": 3}, "hidden-gems ranked by status: 200=374 / 403=9 / 401=3 / 302=3")
    ok(hc["by_category"] == {"admin_panel": 160, "login_portal": 154, "api_docs": 54, "cicd_observability": 29, "auth_required": 12}, "hidden-gems categories: admin 160 / login 154 / api_docs 54 / cicd 29 / auth_required 12")
    ok(gz_csv_rows(hg / "deep_high_signal_http.csv.gz") == 14282 and gz_csv_rows(hg / "hidden_gems_ranked.csv.gz") == 389 and gz_newline_count(hg / "hidden_gems_ranked_hostnames.txt.gz") == 389, "hidden-gems file rows: deep 14,282 / ranked 389 / ranked hostnames 389")
    ok(gz_csv_rows(hg / "top_hidden_gems.csv.gz") == 52 and gz_newline_count(hg / "top_hidden_gems.txt.gz") == 52, "hidden-gems top files rows 52")
    ok(gz_csv_rows(hg / "gems_admin_panel.csv.gz") == 160 and gz_newline_count(hg / "gems_admin_panel.txt.gz") == 160 and gz_csv_rows(hg / "gems_login_portal.csv.gz") == 154 and gz_newline_count(hg / "gems_login_portal.txt.gz") == 154 and gz_csv_rows(hg / "gems_api_docs.csv.gz") == 54 and gz_newline_count(hg / "gems_api_docs.txt.gz") == 54 and gz_csv_rows(hg / "gems_cicd_observability.csv.gz") == 29 and gz_newline_count(hg / "gems_cicd_observability.txt.gz") == 29 and gz_csv_rows(hg / "gems_auth_required.csv.gz") == 12 and gz_newline_count(hg / "gems_auth_required.txt.gz") == 12, "hidden-gems category file rows: admin 160 / login 154 / api_docs 54 / cicd 29 / auth 12")


    # ---- chaos-like per-programme database
    cl = ROOT / "normalized/chaos-like"
    clm = json.loads((cl / "manifest.json").read_text())
    ok(len(clm["top_level_files"]) == 4, "chaos-like top-level manifest (4 files)")
    for f in clm["top_level_files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"chaos-like top-level hash: {p.name}")
    cls = json.loads((cl / "summary.json").read_text())
    ok(cls["programs_total"] == 910 and cls["programs_with_subdomains"] == 796, "chaos-like programmes 910 total / 796 with subdomains")
    ok(cls["total_in_scope_rows"] == 10446603 and cls["total_subdomain_memberships"] == 14872503, "chaos-like in-scope rows 10,446,603 / subdomain memberships 14,872,503")
    ok(cls["total_live_memberships"] == 7931949 and cls["total_high_signal_memberships"] == 163765, "chaos-like live memberships 7,931,949 / high-signal memberships 163,765")
    ok(cls["total_http_probed_memberships"] == 59137 and cls["total_http_answered_memberships"] == 46211, "chaos-like HTTP probed memberships 59,137 / answered 46,211")
    ok(cls["multi_program_hostnames"] == 340024 and cls["no_match_rows"] == 98, "chaos-like multi-programme hostnames 340,024 / unmatched rows 98")
    ok(cls["zip_files"] == 910 and cls["zip_total_bytes"] == 130218208, "chaos-like programme zips 910 / 130,218,208 bytes")
    cli = json.loads((cl / "index.json").read_text())
    ok(cli["programs_total"] == 910 and len(cli["programs"]) == 910, "chaos-like index.json has 910 programme entries")
    ok(sum(x["subdomains"] for x in cli["programs"]) == 14872503 and sum(x["subdomains_live"] for x in cli["programs"]) == 7931949 and sum(x["subdomains_high_signal"] for x in cli["programs"]) == 163765, "chaos-like index sums reconcile (subdomains/live/high-signal)")
    zips = [cl / x["zip_path"] for x in cli["programs"]]
    ok(all(p.exists() for p in zips) and len(zips) == 910 and sum(p.stat().st_size for p in zips) == 130218208, "chaos-like all 910 programme zips exist with total bytes 130,218,208")
    ok(gz_csv_rows(cl / "program_summary.csv.gz") == 910 and gz_csv_rows(cl / "program_wildcards.csv.gz") == 3727 and gz_csv_rows(cl / "program_domains.csv.gz") == 39247, "chaos-like CSV rows: summary 910 / wildcards 3,727 / domains 39,247")
    az = cli["programs"][0]
    with zipfile.ZipFile(cl / az["zip_path"]) as z:
        names = set(z.namelist())
        ok({"subdomains.txt", "subdomains_live.txt", "subdomains_high_signal.txt", "domains.txt", "wildcards.txt", "http_probed.csv"} <= names, "chaos-like sample zip has the 6 expected files")
        with z.open("subdomains.txt") as fh:
            n = sum(1 for _ in fh)
        ok(n == az["subdomains"], f"chaos-like sample zip subdomains.txt rows match index ({n:,})")


    # ---- queryable Parquet dataset layer
    ql = ROOT / "normalized/queryable"
    qlm = json.loads((ql / "manifest.json").read_text())
    ok(len(qlm["files"]) == 14, "queryable manifest (14 artifacts)")
    for f in qlm["files"]:
        p = ROOT / f["path"]
        d = p.read_bytes()
        ok(len(d) == f["bytes"] and hashlib.sha256(d).hexdigest() == f["sha256"], f"queryable artifact hash: {p.name}")
    qls = json.loads((ql / "summary.json").read_text())
    ok(qls["totals"] == {"tables": 10, "rows": 35864651, "bytes": 470374011}, "queryable totals: 10 tables / 35,864,651 rows / 470,374,011 bytes")
    qrows = {t["table"]: t["rows"] for t in qls["tables"]}
    ok(qrows == {"in_scope_hosts.parquet": 10446603, "program_subdomains.parquet": 14872503, "programs.parquet": 910, "program_wildcards.parquet": 3727, "program_domains.parquet": 39247, "dns_results.parquet": 10423097, "http_results.parquet": 54179, "wildcard_roots.parquet": 9714, "hidden_gems.parquet": 389, "deep_high_signal_http.parquet": 14282}, "queryable table row counts match expected (in_scope_hosts 10,446,603 / program_subdomains 14,872,503 / dns_results 10,423,097 / http_results 54,179 / programs 910 / hidden_gems 389 / ...)")
    ok(all((ql / t).read_bytes()[:4] == b"PAR1" and (ql / t).read_bytes()[-4:] == b"PAR1" for t in qrows), "queryable tables have valid Parquet magic bytes (PAR1)")
    ok((ql / "query.py").exists() and (ql / "examples.sql").exists() and (ql / "README.md").exists() and (ql / "DATA_DICTIONARY.md").exists(), "queryable docs/helpers present (README, DATA_DICTIONARY, examples.sql, query.py)")

    print(f"\nALL CHECKS PASSED ({checks} assertions)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AssertionError as e:
        print("VERIFICATION FAILED:", e)
        sys.exit(1)
