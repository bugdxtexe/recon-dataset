#!/usr/bin/env python3
"""Collect, normalize and verify the deep-web recon dataset pack (task-9).

Families covered
  * disclosed bug-bounty report / write-up corpora that carry an explicit
    redistribution licence (MIT / CC-BY / Apache-2.0 / CC0), plus licence-
    blocked candidates that are only catalogued;
  * additional public bug-bounty / VDP / rewards / taxonomy registries;
  * security.txt scan corpora and vulnerability-disclosure metadata;
  * Common Crawl index-layout metadata (the CDX HTTP API and index shards
    were probed, not downloaded);
  * live access probes for gated endpoints (HackerOne API, Bugcrowd,
    Intigriti, YesWeHack, Kaggle, Hugging Face gated datasets, URLScan,
    Crawlbase, BigQuery, Wayback CDX, Common Crawl CDX).

Stdlib only.  GitHub raw URLs are pinned to commit SHAs and Hugging Face
datasets to revision SHAs, so a re-download is byte-reproducible.

Usage
  python3 scripts/collect_deep_web.py                # ensure raw, normalize, verify
  python3 scripts/collect_deep_web.py --refresh      # re-download + re-probe, rebuild
  python3 scripts/collect_deep_web.py --verify-only  # hash + row-count verification only

The raw archive budget is respected: the retained raw payload is ~75 MB
(under the 200 MB cap).  Personal data minimisation: the Kaggle Hacktivity
archive's report bodies and reporter column are NOT retained in raw (only
22 metadata columns); the bugskill raw JSON is kept byte-identical but its
reporter relationships are dropped from every normalized output.
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as _dt
import gzip
import hashlib
import io
import json
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-web"
NORM = ROOT / "normalized" / "deep-web"
PROVENANCE_PATH = RAW / "provenance.jsonl"
PROBES_PATH = RAW / "probes.jsonl"
MANIFEST_PATH = NORM / "manifest.json"
SUMMARY_PATH = NORM / "summary.json"

UA = "recon-dataset-research/1.0 (public metadata audit; no auth; local dataset build)"
GITHUB_RAW = "https://raw.githubusercontent.com/"
HF = "https://huggingface.co/datasets/"

# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compact_json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def b01(v) -> str:
    if v is None:
        return ""
    return "1" if bool(v) else "0"


def sjoin(v, sep="|") -> str:
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        return sep.join("" if x is None else str(x) for x in v)
    if isinstance(v, dict):
        return sep.join(f"{k}={v[k]}" for k in sorted(v))
    return str(v)


def clean_text(v) -> str:
    if v is None:
        return ""
    return re.sub(r"\s+", " ", str(v)).strip()


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".part")
    tmp.write_bytes(data)
    tmp.replace(path)


def write_gz_text(path: Path, text: str) -> None:
    write_bytes(path, gzip.compress(text.encode("utf-8"), mtime=0, compresslevel=9))


def load_jsonl(path: Path):
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def write_jsonl(path: Path, rows) -> None:
    text = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows)
    write_bytes(path, text.encode("utf-8"))


def write_json(path: Path, obj) -> None:
    write_bytes(path, (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"))


# ---------------------------------------------------------------------------
# source catalogue (pinned)
# ---------------------------------------------------------------------------

# GitHub raw URLs are pinned to these commit SHAs; HF datasets to revisions.
DATASETS = {
    "hackerone-bugskill-ai": {
        "title": "BugSkill AI - HackerOne Hacktivity disclosed-report metadata (9,950 reports)",
        "homepage": "https://github.com/Security-Talent/bugskill-ai",
        "source": {"kind": "github", "repo": "Security-Talent/bugskill-ai",
                   "commit": "237bafb5b78f8fa21ee1fff937f317b18f05ffd3"},
        "license": "MIT",
        "license_url": "https://raw.githubusercontent.com/Security-Talent/bugskill-ai/237bafb5b78f8fa21ee1fff937f317b18f05ffd3/LICENSE",
        "license_evidence": "LICENSE is MIT (Copyright (c) 2026 SecurityTalent); README section 'License & Responsible Disclosure' says 'Distributed under the MIT License'.",
        "why": "Metadata-only HackerOne Hacktivity corpus: 9,950 disclosed reports (title, program, severity, CWE, bounty, votes, dates, links) with disclosed:true filter; vulnerability_information is null throughout. Raw JSON includes public reporter display name/username relationships; normalized output drops reporter fields.",
        "files": [
            ("hackerone_public_reports.json", "hackerone_public_reports.json",
             "primary: 9,950 Hacktivity report items (metadata; generated hacktivity summaries for 3,290; vulnerability_information null)"),
            ("README.md", "README.md", "upstream README: dataset overview, provenance, license"),
            ("LICENSE", "LICENSE", "MIT license text"),
        ],
    },
    "hackerone-top-index": {
        "title": "shreyaschavhan/10000-h1-disclosed-reports - 10,000 HackerOne report URL index",
        "homepage": "https://github.com/shreyaschavhan/10000-h1-disclosed-reports",
        "source": {"kind": "github", "repo": "shreyaschavhan/10000-h1-disclosed-reports",
                   "commit": "15ac097adbc41c335e8542f11d1445f457ae6bf2"},
        "license": "MIT",
        "license_url": "https://raw.githubusercontent.com/shreyaschavhan/10000-h1-disclosed-reports/15ac097adbc41c335e8542f11d1445f457ae6bf2/LICENSE",
        "license_evidence": "LICENSE is MIT (Copyright (c) 2024 Shreyas Chavhan); README documents how the list was collected from public HackerOne hacktivity.",
        "why": "10,000 disclosed HackerOne report URLs (10,005 lines, 5 duplicate lines) collected Jan-Mar 2024; older than the 2026 Kaggle and bugskill snapshots and useful as a historical report index.",
        "files": [
            ("10000-h1reports.txt", "10000-h1reports.txt", "primary: report URLs, 10,005 lines / 10,000 unique report ids"),
            ("README.md", "README.md", "upstream README: collection method"),
            ("LICENSE", "LICENSE", "MIT license text"),
        ],
    },
    "bug-bounty-atlas": {
        "title": "Bug Bounty Atlas - curated write-up and program metadata atlas",
        "homepage": "https://github.com/GULJAR-E-MOSTAFA/Bug-Bounty-Atlas",
        "source": {"kind": "github", "repo": "GULJAR-E-MOSTAFA/Bug-Bounty-Atlas",
                   "commit": "5e57422e6c5a071889199c7c149aa372cb3399c0"},
        "license": "MIT",
        "license_url": "https://raw.githubusercontent.com/GULJAR-E-MOSTAFA/Bug-Bounty-Atlas/5e57422e6c5a071889199c7c149aa372cb3399c0/LICENSE",
        "license_evidence": "LICENSE is MIT (Copyright (c) 2026 Bug Bounty Atlas contributors); README describes the compiled datasets. Upstream derivation caveat: README lists devanshbatham/Awesome-Bugbounty-Writeups and ngalongc/bug-bounty-reference as sources (those repos have no explicit LICENSE) and djadmin/awesome-bug-bounty (CC0); the Atlas compilation itself is MIT-licensed.",
        "why": "1,302 structured entries: 787 kind=writeup, 468 kind=program, 22 platform, 20 author, 5 learn (stats.json says 792 writeups - measured kind field differs; reported). Compact curated index of write-ups and programs with category, year, bounty (only 7 non-null), host and source list.",
        "files": [
            ("data/entries.json", "data/entries.json", "primary: all 1,302 entries"),
            ("data/entries.csv", "data/entries.csv", "CSV representation of entries"),
            ("data/programs.json", "data/programs.json", "program entries (468) JSON"),
            ("data/stats.json", "data/stats.json", "upstream stats"),
            ("README.md", "README.md", "upstream README: dataset counts, sources"),
            ("LICENSE", "LICENSE", "MIT license text"),
        ],
    },
    "malikhettige-reports": {
        "title": "MalikHettige/Bug-bounty-reports - 17 disclosed-report analysis markdown files",
        "homepage": "https://github.com/MalikHettige/Bug-bounty-reports",
        "source": {"kind": "github", "repo": "MalikHettige/Bug-bounty-reports",
                   "commit": "d5e9f494f1ec973454bdc10945c78e2b194a2912"},
        "license": "MIT",
        "license_url": "https://raw.githubusercontent.com/MalikHettige/Bug-bounty-reports/d5e9f494f1ec973454bdc10945c78e2b194a2912/LICENSE",
        "license_evidence": "LICENSE is MIT (Copyright (c) 2026 Malik Dishan Hettige); repository README explains these are the author's own analyses of publicly disclosed reports.",
        "why": "Small, genuinely licensed write-up corpus: 17 markdown files under disclosed-report-analysis (16 analyses with HackerOne report ids + 1 pre-report research note), total ~? KB. Contains no API keys/passwords/private data in a scan; placeholder attacker emails only. The repo README was not retained because it contains the author's personal contact details.",
        "files": [
            ("disclosed-report-analysis/Authentication/642886-how-I-would-have-found-this.md", "disclosed-report-analysis/Authentication/642886-how-I-would-have-found-this.md", "writeup: reauthentication bypass analysis"),
            ("disclosed-report-analysis/Authentication/ATO-via-leaked-session-cookie-745324.md", "disclosed-report-analysis/Authentication/ATO-via-leaked-session-cookie-745324.md", "writeup"),
            ("disclosed-report-analysis/Authentication/Full-ATO-from-unsafe-HTTP-protocol-1888915.md", "disclosed-report-analysis/Authentication/Full-ATO-from-unsafe-HTTP-protocol-1888915.md", "writeup"),
            ("disclosed-report-analysis/Pre-report research.md", "disclosed-report-analysis/Pre-report research.md", "research note (not a report analysis)"),
            ("disclosed-report-analysis/WebSocket/Predictable-WebSocket-Mask.md", "disclosed-report-analysis/WebSocket/Predictable-WebSocket-Mask.md", "writeup"),
            ("disclosed-report-analysis/business-logic/1849626-how-I-would-have-found-this.md", "disclosed-report-analysis/business-logic/1849626-how-I-would-have-found-this.md", "writeup"),
            ("disclosed-report-analysis/business-logic/272570-how-I-would-have-found-this.md", "disclosed-report-analysis/business-logic/272570-how-I-would-have-found-this.md", "writeup"),
            ("disclosed-report-analysis/business-logic/ATO-without-shopify-ID-867513.md", "disclosed-report-analysis/business-logic/ATO-without-shopify-ID-867513.md", "writeup"),
            ("disclosed-report-analysis/business-logic/Full-ATO-via-email-confirmation-791775.md", "disclosed-report-analysis/business-logic/Full-ATO-via-email-confirmation-791775.md", "writeup"),
            ("disclosed-report-analysis/business-logic/aws-coupon-reuse-3426839.md", "disclosed-report-analysis/business-logic/aws-coupon-reuse-3426839.md", "writeup"),
            ("disclosed-report-analysis/graphql/PolicyPageAssetGroup disclosure in private programs via graphql.md", "disclosed-report-analysis/graphql/PolicyPageAssetGroup disclosure in private programs via graphql.md", "writeup"),
            ("disclosed-report-analysis/graphql/permissions disclosure via graphql.md", "disclosed-report-analysis/graphql/permissions disclosure via graphql.md", "writeup"),
            ("disclosed-report-analysis/idor/120121-how-I-would-have-found-this.md", "disclosed-report-analysis/idor/120121-how-I-would-have-found-this.md", "writeup"),
            ("disclosed-report-analysis/idor/318751-how-I-would-have-found-this.md", "disclosed-report-analysis/idor/318751-how-I-would-have-found-this.md", "writeup"),
            ("disclosed-report-analysis/idor/3219944-how-I-would-have-found-this.md", "disclosed-report-analysis/idor/3219944-how-I-would-have-found-this.md", "writeup"),
            ("disclosed-report-analysis/idor/415081-how-I-would-have-found-this.md", "disclosed-report-analysis/idor/415081-how-I-would-have-found-this.md", "writeup"),
            ("disclosed-report-analysis/race-conditions/multiple-gift-card-bug-759247.md", "disclosed-report-analysis/race-conditions/multiple-gift-card-bug-759247.md", "writeup"),
            ("LICENSE", "LICENSE", "MIT license text"),
        ],
    },
    "vdp-hunter": {
        "title": "RuneStone0/vdp-hunter - VDP/program registry and RFC 9116 security.txt hit log",
        "homepage": "https://github.com/RuneStone0/vdp-hunter",
        "source": {"kind": "github", "repo": "RuneStone0/vdp-hunter",
                   "commit": "d85912f46c2cb47802eb838e9317d4b0306bc486"},
        "license": "MIT (pipeline/repo); upstream data keeps upstream licences",
        "license_url": "https://raw.githubusercontent.com/RuneStone0/vdp-hunter/d85912f46c2cb47802eb838e9317d4b0306bc486/LICENSE",
        "license_evidence": "LICENSE is MIT. README 'Licence' section: 'Upstream data keeps its own licence (MIT for bounty-targets-data, CC0 for diodb). This pipeline is MIT.' docs/sources.md lists sources: HackerOne/Bugcrowd/Intigriti/YesWeHack (904 programs), disclose.io diodb 2,433 orgs, disclose.io directory 28,115 orgs, RFC 9116 Tranco crawl, CZDS.",
        "why": "30,213 registrable-domain program rows (sources: securitytxt, diodb, disclose-directory, hackerone, bugcrowd, intigriti, yeswehack) + 5,191 raw security.txt hit rows from a 2026-11-21 Tranco-reachability crawl + 121-row Intigriti snapshot. Includes 772 full / 1,572 partial safe-harbor claims per docs.",
        "files": [
            ("data/programs.jsonl", "data/programs.jsonl", "primary: 30,213 merged program rows"),
            ("data/hits.jsonl", "data/hits.jsonl", "raw RFC 9116 security.txt hits (5,191 rows; 2026-11-21)"),
            ("data/intigriti_api.json", "data/intigriti_api.json", "Intigriti API snapshot: 121 programs with in/out scope"),
            ("data/NEWS.md", "data/NEWS.md", "latest dataset diff notes"),
            ("docs/sources.md", "docs/sources.md", "source counts, merge rules, maturity mapping"),
            ("README.md", "README.md", "upstream README: pipeline, schema, licence"),
            ("LICENSE", "LICENSE", "MIT license text"),
        ],
    },
    "rix4uni-bugbountydata": {
        "title": "rix4uni/BugBountyData - public bug-bounty/VDP program domain index (unfiltered subdomain counts)",
        "homepage": "https://github.com/rix4uni/BugBountyData",
        "source": {"kind": "github", "repo": "rix4uni/BugBountyData",
                   "commit": "d1beea62027c5684ed9ed6a6a10a07834ad952e9"},
        "license": "MIT",
        "license_url": "https://raw.githubusercontent.com/rix4uni/BugBountyData/d1beea62027c5684ed9ed6a6a10a07834ad952e9/LICENSE",
        "license_evidence": "LICENSE is MIT (Copyright (c) 2024 Bhagirath Saxena).",
        "why": "index.json is a compact index of 103,910 program-domain files: 60,224,417 unfiltered subdomain lines in total, 1,292,555 marked new in the repository's 2025-06-23 stats. Only the 20.8 MB index is downloaded here (the data/ tree is 2.6 GB and over budget). README warns the subdomain lists are unfiltered and may contain unrelated domains.",
        "files": [
            ("index.json", "index.json", "primary: 103,910 program-domain entries {name, URL, count, new}"),
            ("stats.json", "stats.json", "upstream roll-up stats (last_updated 2025-06-23)"),
            ("stats-changelog.json", "stats-changelog.json", "upstream stats history"),
            ("README.md", "README.md", "README: unfiltered subdomains caveat and usage note"),
            ("LICENSE", "LICENSE", "MIT license text"),
        ],
    },
    "trickest-safe-harbour": {
        "title": "Trickest Safe Harbour - security.txt collection for popular domains",
        "homepage": "https://github.com/trickest/safe-harbour",
        "source": {"kind": "github", "repo": "trickest/safe-harbour",
                   "commit": "3314133b0339b2516e30b071be3d876468e6b6f7"},
        "license": "MIT",
        "license_url": "https://raw.githubusercontent.com/trickest/safe-harbour/3314133b0339b2516e30b071be3d876468e6b6f7/LICENSE",
        "license_evidence": "LICENSE is MIT (Copyright (c) 2022 Trickest).",
        "why": "security.txt collection: all.csv has 4,901 host rows across country TLD scans; top.csv has 1,704 host rows for the top-10k set (only 602 host overlap, 86 differing rows). Commit date 2023-09-25 -> stale snapshot, not live state. Contact fields are the published security.txt Contact values (public role mailboxes/URLs).",
        "files": [
            ("all.csv", "all.csv", "primary: 4,901 security.txt rows (all scanned domains)"),
            ("top.csv", "top.csv", "1,704 security.txt rows for the top-10k cohort"),
            ("README.md", "README.md", "method and source description"),
            ("LICENSE", "LICENSE", "MIT license text"),
        ],
    },
    "ocodata-security-txt": {
        "title": "OCODATA Security.txt Index, Nov 2026 (top 10,000 domains)",
        "homepage": "https://huggingface.co/datasets/ocodata/security-txt-index-2026-11",
        "source": {"kind": "hf", "repo": "ocodata/security-txt-index-2026-11",
                   "rev": "0360c6f8e5ed6701b9d7a932ae1358bf257530f1"},
        "license": "CC-BY-4.0",
        "license_url": "https://huggingface.co/datasets/ocodata/security-txt-index-2026-11/raw/0360c6f8e5ed6701b9d7a932ae1358bf257530f1/README.md",
        "license_evidence": "Dataset card frontmatter `license: cc-by-4.0`; README says 'Free under CC BY 4.0'. Attribution: OCODATA, security-txt-index-2026-11, https://huggingface.co/datasets/ocodata/security-txt-index-2026-11.",
        "why": "10,000-row machine-readable security.txt scan of the top 10,000 domains: answered, has_file, location, valid, expired, contact_kind, platform, signed, policy, hiring, preferred_languages. 1,297 has_file; 943 valid (9.4%); 108 expired valid files. Published 2026-11-26.",
        "files": [
            ("security-txt-index-2026-11.csv", "security-txt-index-2026-11.csv", "primary: 10,000-row security.txt index"),
            ("README.md", "README.md", "dataset card (license, columns, method link)"),
        ],
    },
    "ocodata-robots-txt": {
        "title": "OCODATA Robots.txt Index, Nov 2026 (top 10,000 domains)",
        "homepage": "https://huggingface.co/datasets/ocodata/robots-txt-index-2026-11",
        "source": {"kind": "hf", "repo": "ocodata/robots-txt-index-2026-11",
                   "rev": "631bbd0bc2615fd3965d7861695806fc7458d874"},
        "license": "CC-BY-4.0",
        "license_url": "https://huggingface.co/datasets/ocodata/robots-txt-index-2026-11/raw/631bbd0bc2615fd3965d7861695806fc7458d874/README.md",
        "license_evidence": "Dataset card frontmatter `license: cc-by-4.0`; README says 'Free under CC BY 4.0'. Attribution: OCODATA, robots-txt-index-2026-11.",
        "why": "10,000-row robots.txt index: status/kind, lines/bytes, groups, disallow_all, sitemap presence, AI rules, crawl_delay, errors. Crawl-policy metadata for the same top-10k panel as the security.txt index. Published 2026-11-26.",
        "files": [
            ("robots-txt-index-2026-11.csv", "robots-txt-index-2026-11.csv", "primary: 10,000-row robots.txt index"),
            ("README.md", "README.md", "dataset card (license, columns, method link)"),
        ],
    },
    "ocodata-plain-fetch": {
        "title": "OCODATA Web Access Index, Nov 2026 (top 10,000 domains)",
        "homepage": "https://huggingface.co/datasets/ocodata/plain-fetch-index-2026-11",
        "source": {"kind": "hf", "repo": "ocodata/plain-fetch-index-2026-11",
                   "rev": "fbdfccb5a6db6d8f1f7f7ee43ff624fc7811b62e"},
        "license": "CC-BY-4.0",
        "license_url": "https://huggingface.co/datasets/ocodata/plain-fetch-index-2026-11/raw/fbdfccb5a6db6d8f1f7f7ee43ff624fc7811b62e/README.md",
        "license_evidence": "Dataset card frontmatter `license: cc-by-4.0`; README says 'Free under CC BY 4.0'. Attribution: OCODATA, plain-fetch-index-2026-11.",
        "why": "10,000-row web-access index: Chrome/Googlebot status, challenge_vendor, blocked flags, antibot_seen. Per-domain bot-wall observation (Not a fingerprint signature database; wordlists lane owns fingerprint DBs). Published 2026-11-26.",
        "files": [
            ("plain-fetch-index-2026-11.csv", "plain-fetch-index-2026-11.csv", "primary: 10,000-row anti-bot/web-access index"),
            ("README.md", "README.md", "dataset card (license, columns, method link)"),
        ],
    },
    "attackscout-website-security-index": {
        "title": "AttackScout Website Security Index - daily aggregate security.txt/DMARC/HSTS/CSP/TLS series",
        "homepage": "https://github.com/AttackScout/website-security-index",
        "source": {"kind": "github", "repo": "AttackScout/website-security-index",
                   "commit": "dbec6222a9a688352e836567e1f370cd2ab98566"},
        "license": "CC-BY-4.0 (data; LICENSE-DATA); code MIT (LICENSE)",
        "license_url": "https://raw.githubusercontent.com/AttackScout/website-security-index/dbec6222a9a688352e836567e1f370cd2ab98566/LICENSE-DATA",
        "license_evidence": "LICENSE-DATA: 'The data in this repository (data/, chart.svg and the figures in README.md) is licensed under Creative Commons Attribution 4.0 International License (CC BY 4.0).' Attribution: Website Security Index, AttackScout, https://github.com/AttackScout/website-security-index.",
        "why": "Aggregate-only daily panel of 1,000 domains: history.csv (11 days 2026-12-09..2026-12-19) + latest.json (2026-12-20); includes security_txt share, DMARC, SPF, HSTS, CSP, TLS 1.3. No per-domain rows; useful only as adoption-trend metadata.",
        "files": [
            ("data/history.csv", "data/history.csv", "daily aggregate series (11 rows)"),
            ("data/latest.json", "data/latest.json", "latest aggregate snapshot (2026-12-20)"),
            ("LICENSE", "LICENSE", "MIT license (code)"),
            ("LICENSE-DATA", "LICENSE-DATA", "CC-BY-4.0 data licence"),
            ("README.md", "README.md", "method and measure definitions"),
        ],
    },
    "lesis-bug-bounty-programs-rewards": {
        "title": "Bug Bounty Programs Rewards - platform reward ranges by severity (research dataset)",
        "homepage": "https://huggingface.co/datasets/lesis-lat/bug-bounty-programs-rewards",
        "source": {"kind": "hf", "repo": "lesis-lat/bug-bounty-programs-rewards",
                   "rev": "2c40169e43afaf9b572e0cbdadf7e5d7c6016c41"},
        "license": "MIT",
        "license_url": "https://huggingface.co/datasets/lesis-lat/bug-bounty-programs-rewards/raw/2c40169e43afaf9b572e0cbdadf7e5d7c6016c41/README.md",
        "license_evidence": "Hugging Face dataset card frontmatter `license: mit` and API tag license:mit; README describes scraping HackerOne, Bugcrowd, YesWeHack, Intigriti, BugHunt, BugPay and censoring private program names with MD5. No separate LICENSE file in the repo.",
        "why": "808 program records: Program, Low, Medium, High, Critical, Visibility, Platform, Currency. 592 public / 216 private (private names MD5-hashed upstream); 426 HackerOne, 197 Bugcrowd, 74 Intigriti, 73 YesWeHack, 35 BugHunt, 3 BugPay; 652 USD, 117 EUR, 38 BRL, 1 GBP. Values use comma decimal separators; normalized adds numeric columns with a documented heuristic.",
        "files": [
            ("programs-data.csv", "programs-data.csv", "primary: 808 program reward rows"),
            ("README.md", "README.md", "dataset card: methodology, fields, license"),
        ],
    },
    "bugcrowd-vrt": {
        "title": "Bugcrowd Vulnerability Rating Taxonomy (VRT) - machine-readable vulnerability categories/priorities",
        "homepage": "https://github.com/bugcrowd/vulnerability-rating-taxonomy",
        "source": {"kind": "github", "repo": "bugcrowd/vulnerability-rating-taxonomy",
                   "commit": "75f888a997a1cc307c62235d6b3325e53a215c60"},
        "license": "Apache-2.0",
        "license_url": "https://raw.githubusercontent.com/bugcrowd/vulnerability-rating-taxonomy/75f888a997a1cc307c62235d6b3325e53a215c60/LICENSE.md",
        "license_evidence": "LICENSE.md is Apache License 2.0 (copyright Bugcrowd).",
        "why": "Vulnerability classification/severity metadata (not a report corpus): 37 top-level categories, 437 leaf nodes, priority mapping, slug ids; useful for normalizing report/CWE taxonomies.",
        "files": [
            ("vulnerability-rating-taxonomy.json", "vulnerability-rating-taxonomy.json", "primary: VRT tree"),
            ("deprecated-node-mapping.json", "deprecated-node-mapping.json", "deprecated id -> current id mapping (113 keys)"),
            ("LICENSE.md", "LICENSE.md", "Apache-2.0 license text"),
            ("README.md", "README.md", "VRT overview and usage"),
        ],
    },
    "lissy93-bug-bounties": {
        "title": "Lissy93/Bug-Bounties - community-compiled responsible-disclosure / bug-bounty programme registry",
        "homepage": "https://github.com/lissy93/bug-bounties",
        "source": {"kind": "github", "repo": "lissy93/bug-bounties",
                   "commit": "b02c9e8d0848ce1992ee7628aaf2975ebd567c90"},
        "license": "MIT",
        "license_url": "https://raw.githubusercontent.com/lissy93/bug-bounties/b02c9e8d0848ce1992ee7628aaf2975ebd567c90/LICENSE",
        "license_evidence": "LICENSE is MIT (Copyright (c) 2023 Alicia Sykes); .github/README.md section 'License' states the project is MIT.",
        "why": "3,210 program records across platform-programs.yml (2,964; HackerOne/Bugcrowd/Intigriti/YesWeHack/etc. with handle/managed/rewards/domains) and independent-programs.yml (246; self-managed programs with scope, rewards, safe harbor, payout ranges). Contact fields are public programme contacts submitted for disclosure.",
        "files": [
            ("platform-programs.yml", "platform-programs.yml", "primary: 2,964 platform-managed programme entries"),
            ("independent-programs.yml", "independent-programs.yml", "246 independently managed programme entries"),
            ("LICENSE", "LICENSE", "MIT license text"),
        ],
    },
    "commoncrawl-index-layout": {
        "title": "Common Crawl CC-MAIN-2026-51 index layout (shard path lists only)",
        "homepage": "https://commoncrawl.org/",
        "source": {"kind": "direct"},
        "files": [
            ("cc-index.paths.gz", "https://data.commoncrawl.org/crawl-data/CC-MAIN-2026-51/cc-index.paths.gz",
             "302 CDX index shard paths for CC-MAIN-2026-51 (December 2026)"),
            ("cc-index-table.paths.gz", "https://data.commoncrawl.org/crawl-data/CC-MAIN-2026-51/cc-index-table.paths.gz",
             "900 columnar-index Parquet part paths for CC-MAIN-2026-51"),
            ("terms-of-use.html", "https://commoncrawl.org/terms-of-use",
             "Common Crawl Terms of Use snapshot (license evidence; no SPDX licence)"),
        ],
        "license": "Common Crawl Terms of Use (no SPDX licence; public open crawl metadata; Crawled Content may have third-party terms)",
        "license_url": "https://commoncrawl.org/terms-of-use",
        "license_evidence": "FAQ: 'As strong believers in Open Data, we apply as few restrictions as possible to the dataset'; ToU grants limited access/use, prohibits PII harvesting, spam, illegal use etc. No explicit CC licence for Crawled Content; index layout files are CC-generated metadata. CDX API returned HTTP 504 during verification; each CDX shard is ~892 MB (over budget), so no URL samples were retained.",
        "why": "Crawl index layout metadata: 302 CDX shards, 900 Parquet paths (subset breakdown in normalized output); no URL content downloaded.",
    },
}

# Kaggle / Hacktivity dataset handled as a privacy-minimised raw snapshot.
KAGGLE = {
    "dataset": "hackerone-kaggle-hacktivity",
    "title": "Kaggle 'HackerOne Hacktivity 2013-2026' (EsatAk) - metadata-only raw snapshot (12,339 disclosed reports)",
    "homepage": "https://www.kaggle.com/datasets/esatak/hackerone-hacktivity-2013-2026",
    "archive_url": "https://www.kaggle.com/api/v1/datasets/download/esatak/hackerone-hacktivity-2013-2026",
    "view_url": "https://www.kaggle.com/api/v1/datasets/view/esatak/hackerone-hacktivity-2013-2026",
    "license": "MIT (dataset metadata licenseName; uploader EsatAk)",
    "archive_sha256": "d9265a72b985195db8ec3006134340e319b8aa052609e386b32be441fbf8e380",
    "archive_bytes": 8231808,
    "csv_member": "hacktivity.csv",
    "csv_sha256": "bea473567d654b44a1fb20df5f3c6ddff9f56fb4e7dc45cd14d7eaa169306167",
    "csv_bytes": 26008524,
    "retained_columns": [
        "id", "title", "url", "disclosed_at", "program_handle", "program_name",
        "severity_rating", "weakness", "cwe", "cve_ids", "industry", "bounty_awarded",
        "currency", "votes", "state", "substate", "severity_rating_full",
        "weakness_full", "bounty_amount", "cve_ids_full", "public", "submitted_at",
    ],
    "dropped_columns": ["reporter", "vulnerability_information", "scope_asset", "scope_asset_type"],
    "license_evidence": "Kaggle API datasets/view returns licenseName='MIT' for esatak/hackerone-hacktivity-2013-2026 (lastUpdated 2026-07-04); description says 12,339 disclosed reports, 2013-2026, CSV. Search API lists 3 hackerone datasets: this MIT one, one with license 'Unknown' (mohammedmahdiali/hackerone-hacktivity, 127,493 B, 2022), and hitbit/claude-powered-qwen-hackerone-data (CC0, 4,959 B; not downloaded).",
    "why": "12,339 unique disclosed HackerOne reports, a 2013-2026 census snapshot (last update 2026-07-04); overlap with bugskill 9,950 is 9,904 reports, union 12,385. Raw archive contains full report bodies (vulnerability_information non-empty for 9,665 rows; 1,697 contain '@'), which were dropped from the retained raw metadata CSV along with reporter handles; the metadata snapshot keeps 22 columns.",
}
KAGGLE["files"] = [
    ("hacktivity_metadata.csv", "privacy-minimised CSV extracted from the upstream archive", "primary: 12,339 rows x 22 metadata columns"),
    ("kaggle_dataset_metadata.json", "https://www.kaggle.com/api/v1/datasets/view/esatak/hackerone-hacktivity-2013-2026", "license evidence snapshot from Kaggle API"),
]


def dataset_source(ds: str):
    return DATASETS[ds].get("source", {})


def raw_url_for(ds: str, upstream_path: str) -> str:
    src = dataset_source(ds)
    kind = src.get("kind")
    if kind == "github":
        return GITHUB_RAW + src["repo"] + "/" + src["commit"] + "/" + urllib.parse.quote(upstream_path, safe="/")
    if kind == "hf":
        mode = "raw" if upstream_path == "README.md" else "resolve"
        return HF + src["repo"] + "/" + mode + "/" + src["rev"] + "/" + urllib.parse.quote(upstream_path, safe="/")
    raise ValueError(f"unknown source kind for {ds}")


def raw_specs():
    specs = []
    for ds, meta in DATASETS.items():
        src = dataset_source(ds)
        for filename, upstream_path, role in meta["files"]:
            if src.get("kind") == "direct":
                url = upstream_path
            else:
                url = raw_url_for(ds, upstream_path or filename)
            specs.append({
                "dataset": ds,
                "path": ds + "/" + filename,
                "local": filename,
                "url": url,
                "role": role,
                "license": meta.get("license", ""),
                "license_url": meta.get("license_url", ""),
            })
    return specs


# ---------------------------------------------------------------------------
# live access probes (rejected / candidate / licence-evidence)
# ---------------------------------------------------------------------------

PROBES = []


def add_probe(pid, group, url, method="GET", body=None, headers=None, assessment="", read_limit=120000):
    PROBES.append({
        "probe": pid, "group": group, "method": method, "url": url,
        "body": body, "headers": headers or {}, "assessment": assessment,
        "read_limit": read_limit,
    })


# --- HackerOne -------------------------------------------------------------
add_probe("hackerone_api_v1_programs", "hackerone", "https://api.hackerone.com/v1/hackers/programs",
          assessment="401 without credentials (HTTP Basic auth required); platform API not public for bulk programme data. Not downloaded.")
add_probe("hackerone_graphql_typename", "hackerone", "https://hackerone.com/graphql", method="POST",
          body={"query": "query { __typename }"}, headers={"Content-Type": "application/json"},
          assessment="Public GraphQL endpoint answers __typename without auth; hacktivity corpus is already captured via MIT-licensed bugskill snapshot; platform ToS/no open dataset licence -> candidate only.")
add_probe("hackerone_hacktivity_page", "hackerone", "https://hackerone.com/hacktivity",
          assessment="Public HTML page (200); disclosed-report corpus under HackerOne ToS, no open redistribution licence -> candidate only; MIT snapshots already downloaded.")
add_probe("hackerone_directory_page", "hackerone", "https://hackerone.com/directory",
          assessment="Public directory HTML; no open licence -> candidate only, not downloaded.")
add_probe("hackerone_robots_txt", "hackerone", "https://hackerone.com/robots.txt",
          assessment="200, sitemap-only robots.txt (no Disallow rules).")
add_probe("hackerone_terms_page", "hackerone", "https://hackerone.com/terms",
          assessment="200; HackerOne Terms page (licence not open for bulk redistribution).")
# --- Bugcrowd --------------------------------------------------------------
add_probe("bugcrowd_robots_txt", "bugcrowd", "https://bugcrowd.com/robots.txt",
          assessment="200; disallows preview/redirect paths, sitemap link.")
add_probe("bugcrowd_engagements_json", "bugcrowd", "https://bugcrowd.com/engagements.json",
          assessment="200 application/json (~21 KB) with current engagement records; no open redistribution licence -> candidate only, not downloaded.")
add_probe("bugcrowd_programs_json", "bugcrowd", "https://bugcrowd.com/programs.json",
          assessment="404 Not found.")
add_probe("bugcrowd_crowdstream_page", "bugcrowd", "https://bugcrowd.com/crowdstream",
          assessment="Public crowdstream HTML (disclosed Bugcrowd reports); platform ToS/no open licence -> candidate only.")
add_probe("bugcrowd_terms_page", "bugcrowd", "https://www.bugcrowd.com/terms/",
          assessment="200 Bugcrowd terms page (platform terms, not an open data licence).")
# --- Intigriti -------------------------------------------------------------
add_probe("intigriti_programs_page", "intigriti", "https://www.intigriti.com/programs",
          assessment="Public program directory HTML; candidate only (no open dataset licence).")
add_probe("intigriti_api_programs", "intigriti", "https://api.intigriti.com/external/researcher/v1/programs",
          assessment="401 unauthenticated; not public.")
add_probe("intigriti_robots_txt", "intigriti", "https://www.intigriti.com/robots.txt",
          assessment="200; allows crawl, disallows *.pdf.")
# --- YesWeHack -------------------------------------------------------------
add_probe("yeswehack_programs_page", "yeswehack", "https://yeswehack.com/programs",
          assessment="Public program directory HTML; candidate only (no open licence).")
add_probe("yeswehack_api_programs", "yeswehack", "https://api.yeswehack.com/programs",
          assessment="200 public JSON: pagination nb_results=49, results_per_page=42, nb_pages=2; no open redistribution licence -> candidate only, not downloaded.")
add_probe("yeswehack_robots_txt", "yeswehack", "https://yeswehack.com/robots.txt",
          assessment="200; disallows vulnerability-center/dashboard paths.")
# --- firebounty ------------------------------------------------------------
add_probe("firebounty_home_page", "firebounty", "https://firebounty.com/",
          assessment="200 HTML; no public API or open licence found -> candidate only.")
add_probe("firebounty_robots_txt", "firebounty", "https://firebounty.com/robots.txt",
          assessment="404 Not Found.")
# --- Kaggle ----------------------------------------------------------------
add_probe("kaggle_api_search_hackerone", "kaggle", "https://www.kaggle.com/api/v1/datasets/list?search=hackerone",
          assessment="200 JSON without auth: 3 HackerOne-related datasets (one MIT dataset used here, one Unknown-licence 2022 dataset, one CC0 synthetic 4.9 KB dataset). Kaggle API download endpoint worked without auth via 302 signed URL for the MIT dataset; the 'Kaggle is account-gated' premise is only partly true for public datasets.")
add_probe("kaggle_search_page", "kaggle", "https://www.kaggle.com/datasets?search=hackerone",
          assessment="200 HTML search page.")
add_probe("kaggle_dataset_page_esatak", "kaggle", "https://www.kaggle.com/datasets/esatak/hackerone-hacktivity-2013-2026",
          assessment="200 dataset page for the MIT Hacktivity dataset.")
add_probe("kaggle_api_view_esatak", "kaggle", "https://www.kaggle.com/api/v1/datasets/view/esatak/hackerone-hacktivity-2013-2026",
          assessment="200 JSON; licenseName='MIT', lastUpdated 2026-07-04, description states 12,339 disclosed reports 2013-2026, CSV; used as licence evidence.")
add_probe("kaggle_api_view_mohammedmahdiali", "kaggle", "https://www.kaggle.com/api/v1/datasets/view/mohammedmahdiali/hackerone-hacktivity",
          assessment="200 JSON; licenseName='Unknown'; 127,493 B xlsx, lastUpdated 2022-01-26 -> candidate only (licence unknown).")
# --- Hugging Face ----------------------------------------------------------
add_probe("hf_official_hackerone_disclosed_reports_api", "huggingface",
          "https://huggingface.co/api/datasets/Hacker0x01/hackerone_disclosed_reports",
          assessment="200 JSON from the official Hacker0x01 org: gated=false, lastModified 2024-05-17, 12,618 rows (train/test/validation), cardData has no license key; README says 'made available under HackerOne's Terms of Service' -> candidate only (not an open redistribution licence).")
add_probe("hf_vasu_h1_disclosed_kg_api", "huggingface", "https://huggingface.co/api/datasets/Vasu911/h1-disclosed-kg",
          assessment="200 JSON: license 'other' (public-disclosure-aggregation), >50,640 aggregated reports/writeups, 76 MB markdown expansion; not a clear open redistribution licence -> candidate only.")
add_probe("hf_gated_lana_api", "huggingface", "https://huggingface.co/api/datasets/LANA-CyberSecurity/bugbounty-hunter-v1",
          assessment="200 API metadata shows gated='manual'; license: other; candidate only.")
add_probe("hf_gated_lana_data_resolve", "huggingface",
          "https://huggingface.co/datasets/LANA-CyberSecurity/bugbounty-hunter-v1/resolve/main/data/train-00000-of-00001.parquet",
          assessment="HTTP 401 without accepted access -> gated download unavailable without account/agreement.")
add_probe("hf_gated_brdoors_api", "huggingface", "https://huggingface.co/api/datasets/brdoors/hackerone00",
          assessment="200 API metadata shows gated='manual'; candidate only.")
# --- URLScan / Crawlbase / BigQuery ---------------------------------------
add_probe("urlscan_api_search", "urlscan", "https://urlscan.io/api/v1/search/?q=domain:example.com",
          assessment="200 JSON without an API key for this query; URLScan ToS/rate limits prohibit bulk scraping/redistribution -> candidate only, not downloaded.")
add_probe("urlscan_robots_txt", "urlscan", "https://urlscan.io/robots.txt",
          assessment="200; disallows /thumbs/, /screenshots/, /responses/, /dom/, /live/.")
add_probe("crawlbase_api_no_key", "crawlbase", "https://api.crawlbase.com/?url=https%3A%2F%2Fexample.com",
          assessment="400 'Request invalid. Please check Crawling API documentation' (paid Crawling API requires a token) -> rejected.")
add_probe("crawlbase_home_page", "crawlbase", "https://crawlbase.com/",
          assessment="200 commercial landing page; paid API, no open dataset.")
add_probe("bigquery_unauth_datasets", "google", "https://bigquery.googleapis.com/bigquery/v2/projects/httparchive/datasets",
          assessment="401 UNAUTHENTICATED: 'Request is missing required authentication credential. Expected OAuth 2 access token...' -> credentials/billing required; rejected.")
# --- Wayback / Internet Archive --------------------------------------------
add_probe("wayback_cdx_example", "archive", "https://web.archive.org/cdx/search/cdx?url=example.com&limit=1&output=json",
          assessment="200 CDX JSON without auth; Internet Archive terms/licensing are not an open redistribution licence for bulk copies -> candidate only, not downloaded.")
add_probe("wayback_terms_page", "archive", "https://archive.org/about/terms.php",
          assessment="200 Internet Archive terms page.")
# --- Common Crawl ----------------------------------------------------------
add_probe("commoncrawl_cdx_example", "commoncrawl",
          "https://index.commoncrawl.org/CC-MAIN-2026-51-index?url=example.com&output=json&limit=2",
          assessment="Flaky live API: responses alternated between HTTP 504/503 and 200 during verification; one successful example.com query returned 2 homepage captures (921 B JSONL). Wildcard queries returned repeated homepage captures sorted by urlkey; collapse/filter regex did not yield diverse URLs, and pagination/showNumPages returned 504/400/503. No diverse URL sample corpus retained.")
add_probe("commoncrawl_index_shard_head", "commoncrawl",
          "https://data.commoncrawl.org/cc-index/collections/CC-MAIN-2026-51/indexes/cdx-00000.gz", method="HEAD",
          assessment="HTTP 200 with content-length 892,141,268 (~892 MB per shard) -> single shard over the 200 MB raw budget; not downloaded.")
add_probe("commoncrawl_terms_page", "commoncrawl", "https://commoncrawl.org/terms-of-use",
          assessment="200 Common Crawl Terms of Use (no SPDX licence; public open metadata; attribution/ToU caveats).")
# --- GitHub repositories with no LICENSE (catalogue, no download) ---------
_UNLICENSED = [
    ("reddelexc/hackerone-reports", "reddelexc HackerOne top-reports list"),
    ("ngalongc/bug-bounty-reference", "ngalongc bug-bounty-reference"),
    ("devanshbatham/Awesome-Bugbounty-Writeups", "devanshbatham Awesome-Bugbounty-Writeups"),
    ("ARPSyndicate/bug-bounty-domains", "ARPSyndicate bug-bounty-domains"),
    ("aldaor/HackerOneReports", "aldaor HackerOneReports"),
    ("ajaysenr/HackerOne-Disclosed-Reports", "ajaysenr HackerOne-Disclosed-Reports"),
    ("B3nac/Android-Reports-and-Resources", "B3nac Android-Reports-and-Resources"),
]
for _repo, _label in _UNLICENSED:
    for _lic in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"):
        add_probe(f"license_probe_{_repo.replace('/', '_')}_{_lic}",
                  "github-license-probe",
                  f"https://raw.githubusercontent.com/{_repo}/HEAD/{_lic}",
                  assessment=f"{_label}: no open licence file found ({_lic} 404); candidate only, not downloaded.")
add_probe("github_reddelexc_readme", "github-license-probe",
          "https://raw.githubusercontent.com/reddelexc/hackerone-reports/HEAD/README.md",
          assessment="200 README (5,864 B): top HackerOne reports list + data.csv mention; repository has no LICENSE, so not redistributed here.")
add_probe("github_bountydb_readme", "github-license-probe",
          "https://raw.githubusercontent.com/coleleavitt/bountydb/HEAD/README.md",
          assessment="MIT repo but data/ JSONL files are gitignored/not committed (17 files, ~95 KB code only); builder requires upstream normalized/*.jsonl -> candidate/tool only.")
add_probe("github_bb_intel_readme", "github-license-probe",
          "https://raw.githubusercontent.com/orgito1015/BB-intel/HEAD/README.md",
          assessment="MIT code-only toolkit (scrapers/normalizer); no dataset checked in -> candidate/tool only.")


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


def _http_headers(headers):
    h = {"User-Agent": UA, "Accept": "*/*"}
    if headers:
        h.update(headers)
    return h


def probe_http(url: str, method: str = "GET", body=None, headers=None, read_limit: int = 120000, timeout: int = 30):
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        if isinstance(body, (dict, list)):
            data = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = body
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=_http_headers(hdrs), method=method)
    ctx = None
    fetched = utcnow()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(read_limit) if method != "HEAD" else b""
            hdr = {k.lower(): v for k, v in r.headers.items()}
            txt = raw.decode("utf-8", "replace")
            excerpt = re.sub(r"\s+", " ", txt)[:320]
            return {
                "status": r.status, "final_url": r.geturl(),
                "content_type": hdr.get("content-type"),
                "content_length_header": hdr.get("content-length"),
                "bytes_read": len(raw), "excerpt": excerpt,
                "fetched_at_utc": fetched,
            }
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(read_limit)
        except Exception:
            raw = b""
        txt = raw.decode("utf-8", "replace")
        return {
            "status": e.code, "final_url": e.geturl(),
            "content_type": e.headers.get("content-type") if e.headers else None,
            "content_length_header": e.headers.get("content-length") if e.headers else None,
            "bytes_read": len(raw), "excerpt": re.sub(r"\s+", " ", txt)[:320],
            "fetched_at_utc": fetched,
        }
    except Exception as e:  # noqa: BLE001 - evidence probe, record all failures
        return {
            "status": None, "error": f"{type(e).__name__}: {e}",
            "bytes_read": 0, "excerpt": "", "fetched_at_utc": fetched,
        }


def download_to_file(url: str, dest: Path, timeout: int = 240) -> dict:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers=_http_headers(None))
    fetched = utcnow()
    with urllib.request.urlopen(req, timeout=timeout) as r:
        hdr = {k.lower(): v for k, v in r.headers.items()}
        status = r.status
        final_url = r.geturl()
        clen = hdr.get("content-length")
        h = hashlib.sha256()
        total = 0
        with tmp.open("wb") as f:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
                h.update(chunk)
                total += len(chunk)
        tmp.replace(dest)
        return {
            "url": url, "final_url": final_url, "http_status": status,
            "content_type": hdr.get("content-type"),
            "content_length_header": clen,
            "content_length_matches": (int(clen) == total) if clen and clen.isdigit() else None,
            "last_modified": hdr.get("last-modified"),
            "etag": hdr.get("etag"),
            "bytes": total, "sha256": h.hexdigest(),
            "fetched_at_utc": fetched,
        }


def run_probes(refresh: bool = False):
    if PROBES_PATH.exists() and not refresh:
        return load_jsonl(PROBES_PATH)
    rows = []
    print(f"[probes] running {len(PROBES)} live probes ...")
    for spec in PROBES:
        body = spec.get("body")
        if isinstance(body, dict):
            body = json.dumps(body).encode("utf-8")
        res = probe_http(spec["url"], method=spec["method"], body=body,
                         headers=spec.get("headers"), read_limit=spec.get("read_limit", 120000))
        rec = {
            "probe": spec["probe"], "group": spec["group"], "method": spec["method"],
            "url": spec["url"], "assessment": spec["assessment"],
        }
        rec.update(res)
        rows.append(rec)
        print(f"  {spec['probe']}: {res.get('status')} ({res.get('bytes_read', 0)} B read)")
        time.sleep(0.05)
    write_jsonl(PROBES_PATH, rows)
    return rows


# ---------------------------------------------------------------------------
# raw download orchestration
# ---------------------------------------------------------------------------


def ensure_raw(refresh: bool = False):
    RAW.mkdir(parents=True, exist_ok=True)
    old_rows = load_jsonl(PROVENANCE_PATH)
    old = {r.get("path"): r for r in old_rows}
    records = []
    for spec in raw_specs():
        dest = RAW / spec["path"]
        reused = False
        if dest.exists() and not refresh:
            cur_sha = sha256_file(dest)
            cur_bytes = dest.stat().st_size
            prev = old.get(spec["path"])
            if prev and prev.get("sha256") == cur_sha and prev.get("bytes") == cur_bytes:
                records.append(prev)
                continue
        print(f"[raw] GET {spec['dataset']}/{spec['path']}")
        info = download_to_file(spec["url"], dest)
        rec = {
            "path": spec["path"], "dataset": spec["dataset"],
            "url": spec["url"], "final_url": info["final_url"],
            "role": spec["role"], "http_status": info["http_status"],
            "bytes": info["bytes"], "sha256": info["sha256"],
            "content_type": info["content_type"],
            "content_length_header": info["content_length_header"],
            "content_length_matches": info["content_length_matches"],
            "last_modified": info["last_modified"], "etag": info["etag"],
            "fetched_at_utc": info["fetched_at_utc"],
            "license": spec.get("license", ""), "license_url": spec.get("license_url", ""),
        }
        records.append(rec)

    # --- Kaggle: privacy-minimised metadata snapshot ------------------------
    kdir = RAW / KAGGLE["dataset"]
    kdir.mkdir(parents=True, exist_ok=True)
    meta_dest = kdir / "kaggle_dataset_metadata.json"
    meta_prev = old.get(KAGGLE["dataset"] + "/kaggle_dataset_metadata.json")
    meta_ok = False
    if meta_dest.exists() and not refresh and meta_prev:
        meta_ok = sha256_file(meta_dest) == meta_prev.get("sha256")
    if not meta_ok:
        print("[raw] GET kaggle_dataset_metadata.json")
        info = download_to_file(KAGGLE["view_url"], meta_dest)
        meta_rec = {
            "path": KAGGLE["dataset"] + "/kaggle_dataset_metadata.json",
            "dataset": KAGGLE["dataset"], "url": KAGGLE["view_url"],
            "final_url": info["final_url"], "role": "Kaggle API datasets/view response: licenseName=MIT, title, description, lastUpdated, totalBytes",
            "http_status": info["http_status"], "bytes": info["bytes"], "sha256": info["sha256"],
            "content_type": info["content_type"], "content_length_header": info["content_length_header"],
            "content_length_matches": info["content_length_matches"], "last_modified": info["last_modified"],
            "etag": info["etag"], "fetched_at_utc": info["fetched_at_utc"],
            "license": KAGGLE["license"], "license_url": KAGGLE["homepage"],
        }
    else:
        meta_rec = meta_prev
    records.append(meta_rec)

    snap_dest = kdir / "hacktivity_metadata.csv"
    snap_prev = old.get(KAGGLE["dataset"] + "/hacktivity_metadata.csv")
    snap_ok = False
    if snap_dest.exists() and not refresh and snap_prev:
        snap_ok = sha256_file(snap_dest) == snap_prev.get("sha256") and snap_dest.stat().st_size == snap_prev.get("bytes")
    if snap_ok:
        records.append(snap_prev)
    else:
        print("[raw] GET Kaggle archive -> metadata snapshot (streamed; archive not retained)")
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "archive.zip"
            info = download_to_file(KAGGLE["archive_url"], zpath, timeout=300)
            if info["sha256"] != KAGGLE["archive_sha256"] or info["bytes"] != KAGGLE["archive_bytes"]:
                raise SystemExit(f"Kaggle archive changed: sha256={info['sha256']} bytes={info['bytes']}")
            with zipfile.ZipFile(zpath) as zf:
                member = zpath_with_member = zf.open(KAGGLE["csv_member"])
                csv_bytes = member.read()
            if sha256_bytes(csv_bytes) != KAGGLE["csv_sha256"] or len(csv_bytes) != KAGGLE["csv_bytes"]:
                raise SystemExit("Kaggle hacktivity.csv hash mismatch")
            reader = csv.DictReader(io.StringIO(csv_bytes.decode("utf-8")))
            buf = io.StringIO()
            w = csv.DictWriter(buf, fieldnames=KAGGLE["retained_columns"], extrasaction="ignore", lineterminator="\n")
            w.writeheader()
            nrows = 0
            for row in reader:
                w.writerow({k: row.get(k, "") for k in KAGGLE["retained_columns"]})
                nrows += 1
            snap_bytes = buf.getvalue().encode("utf-8")
            write_bytes(snap_dest, snap_bytes)
            snap_rec = {
                "path": KAGGLE["dataset"] + "/hacktivity_metadata.csv",
                "dataset": KAGGLE["dataset"], "url": KAGGLE["archive_url"],
                "final_url": info["final_url"], "role": "privacy-minimised metadata snapshot (22 columns) extracted from hacktivity.csv; report bodies and reporter handles dropped",
                "http_status": info["http_status"], "bytes": len(snap_bytes), "sha256": sha256_bytes(snap_bytes),
                "content_type": "text/csv; charset=utf-8",
                "content_length_header": None, "content_length_matches": None,
                "last_modified": info["last_modified"], "etag": info["etag"],
                "fetched_at_utc": info["fetched_at_utc"],
                "license": KAGGLE["license"], "license_url": KAGGLE["homepage"],
                "upstream_archive_url": KAGGLE["archive_url"],
                "upstream_archive_bytes": KAGGLE["archive_bytes"],
                "upstream_archive_sha256": KAGGLE["archive_sha256"],
                "upstream_csv_member": KAGGLE["csv_member"],
                "upstream_csv_bytes": KAGGLE["csv_bytes"],
                "upstream_csv_sha256": KAGGLE["csv_sha256"],
                "transformation": "zip extracted in memory; csv.reader -> 22 metadata columns retained; dropped columns: " + ",".join(KAGGLE["dropped_columns"]) + f"; rows={nrows}",
            }
        records.append(snap_rec)
    write_jsonl(PROVENANCE_PATH, records)
    return records


# ---------------------------------------------------------------------------
# normalization
# ---------------------------------------------------------------------------


def csv_text(fieldnames, rows) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow({k: ("" if r.get(k) is None else r.get(k)) for k in fieldnames})
    return buf.getvalue()


def save_csv_gz(path: Path, fieldnames, rows):
    text = csv_text(fieldnames, rows)
    data = gzip.compress(text.encode("utf-8"), mtime=0, compresslevel=9)
    write_bytes(path, data)
    return {"path": str(path.relative_to(ROOT)), "bytes": len(data), "sha256": sha256_bytes(data),
            "rows": len(rows), "columns": list(fieldnames)}


def read_csv_rows(path: Path):
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        return list(csv.DictReader(f))


def read_jsonl_raw(path: Path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


# ---- HackerOne / Kaggle report corpora ------------------------------------

BUGSKILL_FIELDS = [
    "report_id", "title", "url", "program_handle", "program_name", "severity_rating",
    "cwe", "cve_ids", "bounty_usd", "votes", "substate", "disclosed_at", "submitted_at",
    "latest_disclosable_action", "latest_disclosable_activity_at",
    "has_generated_summary", "summary_chars",
]


def bugskill_rows():
    d = json.loads((RAW / "hackerone-bugskill-ai/hackerone_public_reports.json").read_text(encoding="utf-8"))
    rows = []
    for r in d["reports"]:
        a = r.get("attributes") or {}
        rel = r.get("relationships") or {}
        prog = ((rel.get("program") or {}).get("data") or {}).get("attributes") or {}
        gen = ((rel.get("report_generated_content") or {}).get("data") or {}).get("attributes") or {}
        summary = gen.get("hacktivity_summary") or ""
        cves = a.get("cve_ids") or []
        rows.append({
            "report_id": str(r.get("id", "")),
            "title": a.get("title", ""),
            "url": a.get("url", ""),
            "program_handle": prog.get("handle", ""),
            "program_name": prog.get("name", ""),
            "severity_rating": a.get("severity_rating") or "",
            "cwe": a.get("cwe") or "",
            "cve_ids": "|".join(str(x) for x in cves),
            "bounty_usd": a.get("total_awarded_amount") if a.get("total_awarded_amount") is not None else "",
            "votes": a.get("votes") if a.get("votes") is not None else "",
            "substate": a.get("substate") or "",
            "disclosed_at": a.get("disclosed_at") or "",
            "submitted_at": a.get("submitted_at") or "",
            "latest_disclosable_action": a.get("latest_disclosable_action") or "",
            "latest_disclosable_activity_at": a.get("latest_disclosable_activity_at") or "",
            "has_generated_summary": b01(bool(summary)),
            "summary_chars": len(summary),
        })
    rows.sort(key=lambda x: int(x["report_id"]))
    return d, rows


def bugskill_stats(d, rows):
    sev = collections.Counter((r["severity_rating"] or "(blank)") for r in rows)
    sub = collections.Counter(r["substate"] for r in rows)
    bounties = [float(r["bounty_usd"]) for r in rows if r["bounty_usd"] not in ("", None)]
    cwes = [r["cwe"] for r in rows if r["cwe"]]
    dates = [r["disclosed_at"] for r in rows if r["disclosed_at"]]
    return {
        "rows": len(rows),
        "source_total_collected": d.get("total_collected"),
        "source_filter": d.get("filter"),
        "unique_programs": len({r["program_handle"] for r in rows if r["program_handle"]}),
        "severity_counts": dict(sev),
        "substate_counts": dict(sub),
        "bounty_nonempty_rows": len(bounties),
        "bounty_sum_usd": round(sum(bounties), 2),
        "bounty_max_usd": max(bounties) if bounties else None,
        "bounty_mean_usd": round(sum(bounties) / len(bounties), 2) if bounties else None,
        "rows_with_cve_ids": sum(1 for r in rows if r["cve_ids"]),
        "rows_with_cwe": len(cwes),
        "top_cwe": collections.Counter(cwes).most_common(8),
        "disclosed_at_min": min(dates) if dates else None,
        "disclosed_at_max": max(dates) if dates else None,
        "rows_with_generated_summary": sum(1 for r in rows if r["has_generated_summary"] == "1"),
        "generated_summary_chars": sum(int(r["summary_chars"]) for r in rows),
        "normalized_note": "reporter relationship (public display name/username) excluded from normalized CSV; vulnerability_information is null in all raw rows",
    }


KAGGLE_NORM_FIELDS = [
    "report_id", "title", "url", "disclosed_at", "program_handle", "program_name",
    "severity_rating", "weakness", "cwe", "cve_ids", "bounty_usd", "currency", "votes",
    "state", "substate", "industry", "public", "submitted_at",
]


def kaggle_rows():
    src = read_csv_rows(RAW / KAGGLE["dataset"] / "hacktivity_metadata.csv")
    rows = []
    for r in src:
        rows.append({
            "report_id": r["id"], "title": r["title"], "url": r["url"],
            "disclosed_at": r["disclosed_at"], "program_handle": r["program_handle"],
            "program_name": r["program_name"], "severity_rating": r["severity_rating"],
            "weakness": r["weakness"], "cwe": r["cwe"], "cve_ids": r["cve_ids"],
            "bounty_usd": r["bounty_awarded"], "currency": r["currency"], "votes": r["votes"],
            "state": r["state"], "substate": r["substate"], "industry": r["industry"],
            "public": r["public"], "submitted_at": r["submitted_at"],
        })
    rows.sort(key=lambda x: int(x["report_id"]))
    return rows


def kaggle_stats(rows):
    bounties = [float(r["bounty_usd"]) for r in rows if r["bounty_usd"]]
    dates = [r["disclosed_at"] for r in rows if r["disclosed_at"]]
    return {
        "rows": len(rows),
        "unique_report_ids": len({r["report_id"] for r in rows}),
        "severity_counts": dict(collections.Counter((r["severity_rating"] or "(blank)") for r in rows)),
        "substate_counts": dict(collections.Counter(r["substate"] for r in rows)),
        "bounty_nonempty_rows": len(bounties),
        "bounty_sum_usd": round(sum(bounties), 2),
        "disclosed_date_min": min(dates) if dates else None,
        "disclosed_date_max": max(dates) if dates else None,
        "rows_with_weakness": sum(1 for r in rows if r["weakness"]),
        "rows_with_cve_ids": sum(1 for r in rows if r["cve_ids"] and r["cve_ids"] != "[]"),
        "top_industries": collections.Counter(r["industry"] for r in rows if r["industry"]).most_common(8),
        "privacy": "raw snapshot is metadata-only: reporter, vulnerability_information, scope_asset, scope_asset_type were dropped before writing; upstream full CSV has 26 columns",
    }


UNION_FIELDS = ["report_id", "title", "url", "disclosed_at", "program_handle", "program_name",
                "severity_rating", "weakness", "cwe", "cve_ids", "bounty_usd", "votes",
                "substate", "submitted_at", "sources"]


def report_union_rows(brows, krows):
    bmap = {r["report_id"]: r for r in brows}
    kmap = {r["report_id"]: r for r in krows}
    out = []
    for rid in sorted(set(bmap) | set(kmap), key=int):
        b = bmap.get(rid)
        k = kmap.get(rid)
        if k is not None:
            base = {
                "report_id": rid, "title": k["title"], "url": k["url"],
                "disclosed_at": k["disclosed_at"], "program_handle": k["program_handle"],
                "program_name": k["program_name"], "severity_rating": k["severity_rating"],
                "weakness": k["weakness"], "cwe": k["cwe"], "cve_ids": k["cve_ids"],
                "bounty_usd": k["bounty_usd"], "votes": k["votes"], "substate": k["substate"],
                "submitted_at": k["submitted_at"],
            }
            src = "kaggle_esatak"
            if b is not None:
                src += "|bugskill"
        else:
            base = {
                "report_id": rid, "title": b["title"], "url": b["url"],
                "disclosed_at": b["disclosed_at"], "program_handle": b["program_handle"],
                "program_name": b["program_name"], "severity_rating": b["severity_rating"],
                "weakness": b["cwe"], "cwe": b["cwe"], "cve_ids": b["cve_ids"].replace("|", "|"),
                "bounty_usd": b["bounty_usd"], "votes": b["votes"], "substate": b["substate"],
                "submitted_at": b["submitted_at"],
            }
            src = "bugskill"
        base["sources"] = src
        out.append(base)
    return out


def index_rows():
    p = RAW / "hackerone-top-index/10000-h1reports.txt"
    lines = [l.strip() for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
    ids = []
    bad = 0
    for l in lines:
        m = re.search(r"hackerone\.com/reports/(\d+)", l)
        if m:
            ids.append(m.group(1))
        else:
            bad += 1
    uniq = sorted(set(ids), key=int)
    rows = [{"report_id": i, "url": f"https://hackerone.com/reports/{i}"} for i in uniq]
    return lines, ids, uniq, bad, rows


def atlas_rows():
    entries = json.loads((RAW / "bug-bounty-atlas/data/entries.json").read_text(encoding="utf-8"))
    rows = []
    for e in entries:
        rows.append({
            "id": e.get("id", ""), "kind": e.get("kind", ""), "category": e.get("category", ""),
            "title": e.get("title", ""), "url": e.get("url", ""), "host": e.get("host", ""),
            "year": e.get("year") if e.get("year") is not None else "",
            "bounty_usd": e.get("bounty_usd") if e.get("bounty_usd") is not None else "",
            "origin": e.get("origin", ""), "source_count": len(e.get("sources") or []),
            "sources": sjoin(e.get("sources") or []), "tags": sjoin(e.get("tags") or []),
            "curated_score": e.get("curated_score", ""), "upstream_section": e.get("upstream_section", ""),
        })
    rows.sort(key=lambda x: (x["kind"], x["id"]))
    return entries, rows


MALIK_FIELDS = ["file", "title", "category", "report_id", "report_url", "severity_raw", "bounty_raw", "words", "sha256"]


def malik_rows():
    base = RAW / "malikhettige-reports"
    rows = []
    for p in sorted((base / "disclosed-report-analysis").rglob("*.md")):
        rel = p.relative_to(base).as_posix()
        text = p.read_text(encoding="utf-8", errors="replace")
        title = ""
        for line in text.splitlines():
            if line.startswith("# "):
                title = re.sub(r"[*_`]+", "", line[2:]).strip()
                break
        m = re.search(r"hackerone\.com/reports/(\d+)", text)
        rid = m.group(1) if m else ""
        if not rid:
            m2 = re.match(r"(\d+)[-_]", p.stem)
            if m2:
                rid = m2.group(1)
        sev = re.search(r"^\*\*Severity:\*\*\s*(.+)$", text, re.M)
        bount = re.search(r"^\*\*Bounty:\*\*\s*(.+)$", text, re.M)
        parts = rel.split("/")
        category = parts[1] if len(parts) > 2 else "(root)"
        rows.append({
            "file": rel, "title": title, "category": category, "report_id": rid,
            "report_url": f"https://hackerone.com/reports/{rid}" if rid else "",
            "severity_raw": clean_text(sev.group(1)) if sev else "",
            "bounty_raw": clean_text(bount.group(1)) if bount else "",
            "words": len(text.split()), "sha256": sha256_file(p),
        })
    rows.sort(key=lambda x: x["file"])
    return rows


def parse_yaml_companies(path: Path):
    """Minimal indentation-aware parser for the two lissy93 program YAML files.

    Handles the subset used there: a `companies:` list of `- company:` mappings,
    scalar values, inline `[]`, block scalars (description), and string lists
    whose items start with `- ` at two-space indentation.  It is deliberately
    small and stdlib-only; multi-line block scalar contents are ignored.
    """
    out = []
    cur = None
    curkey = None
    blockkey = None

    def unq(s):
        s = s.strip()
        if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
            return s[1:-1]
        return s

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip("\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("- company:"):
            if cur:
                out.append(cur)
            cur = {"company": unq(line.split("company:", 1)[1]), "_lists": {}, "_blocks": {}}
            curkey = None
            blockkey = None
            continue
        if cur is None:
            continue
        m = re.match(r"^  ([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", line)
        if m:
            key, val = m.group(1), m.group(2).strip()
            if val in ("|", "|-", ">", ">-", "|+", ">+"):
                blockkey = key
                cur["_blocks"].setdefault(key, [])
                curkey = None
            elif val == "":
                cur["_lists"][key] = []
                curkey = "list:" + key
                blockkey = None
            else:
                cur[key] = unq(val)
                curkey = None
                blockkey = None
            continue
        if blockkey is not None:
            if line.startswith("    "):
                cur["_blocks"][blockkey].append(line.strip())
                continue
            blockkey = None
        if curkey and curkey.startswith("list:"):
            mm = re.match(r"^  - (.*)$", line)
            if mm:
                cur["_lists"][curkey[5:]].append(unq(mm.group(1)))
                continue
            if line.startswith("    ") and cur["_lists"].get(curkey[5:]):
                cur["_lists"][curkey[5:]][-1] += " " + line.strip()
                continue
    if cur:
        out.append(cur)
    return out


def lissy_parse_all():
    base = RAW / "lissy93-bug-bounties"
    out = []
    for fname in ("platform-programs.yml", "independent-programs.yml"):
        rows = parse_yaml_companies(base / fname)
        for r in rows:
            rewards = r.get("rewards", r.get("_lists", {}).get("rewards", []))
            if isinstance(rewards, str):
                rewards = [] if rewards.strip() in ("[]", "") else [rewards]
            r["rewards_list"] = rewards or []
            r["source_file"] = fname
            out.append(r)
    return out


HOST_RE = re.compile(r"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


def extract_hosts_from_text(text: str):
    out = set()
    if not text:
        return out
    s = text.lower().strip()
    for m in HOST_RE.finditer(s):
        h = m.group(0)
        if h.startswith("*."):
            h = h[2:]
        h = h.strip(".")
        if h and "." in h:
            out.add(h)
    # URLs / bare hosts with ports
    for tok in re.split(r"[|,\s]+", s):
        tok = tok.strip()
        if not tok:
            continue
        u = tok if "://" in tok else "//" + tok
        try:
            import urllib.parse as _up
            host = _up.urlsplit(u).hostname
        except Exception:
            host = None
        if host:
            host = host.lower().strip(".")
            if re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
                out.add(host)
    return out


DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def valid_domain(d: str) -> bool:
    d = (d or "").strip().lower().strip(".")
    if not d or "*" in d or " " in d:
        return False
    if not DOMAIN_RE.fullmatch(d):
        return False
    # avoid obvious non-host strings with numeric TLD or regex glue
    tld = d.rsplit(".", 1)[-1]
    if tld.isdigit():
        return False
    return True


def load_scope_domains():
    p = ROOT / "normalized" / "bounty-targets" / "scope_domains.txt"
    if not p.exists():
        return set()
    return {l.strip().lower().rstrip(".") for l in p.read_text(encoding="utf-8").splitlines() if l.strip()}


def overlap_hostname_universe(domains):
    """Exact first-column match against the pre-existing hostname universe (streaming)."""
    p = ROOT / "normalized" / "hostname_universe.tsv.gz"
    if not p.exists():
        return None, None
    hits = set()
    n = 0
    with gzip.open(p, "rt", encoding="utf-8", errors="replace") as f:
        header = f.readline()
        for line in f:
            n += 1
            host = line.split("\t", 1)[0].strip()
            if host in domains:
                hits.add(host)
    return len(hits), n


def main_collect(refresh=False, verify_only=False):
    started = utcnow()
    if verify_only:
        return verify_pack()

    if refresh and RAW.exists():
        # do not delete anything; ensure_raw/run_probes overwrite in place
        pass
    raw_records = ensure_raw(refresh=refresh)
    probes = run_probes(refresh=refresh)

    NORM.mkdir(parents=True, exist_ok=True)
    normalized = []
    stats = {}

    # ---- 1. bugskill H1 reports -------------------------------------------
    d, brows = bugskill_rows()
    normalized.append(save_csv_gz(NORM / "hackerone_reports_meta.csv.gz", BUGSKILL_FIELDS, brows))
    stats["hackerone_bugskill_reports"] = bugskill_stats(d, brows)

    # ---- 2. Kaggle Hacktivity metadata snapshot ---------------------------
    krows = kaggle_rows()
    normalized.append(save_csv_gz(NORM / "hackerone_reports_kaggle_meta.csv.gz", KAGGLE_NORM_FIELDS, krows))
    stats["hackerone_kaggle_reports"] = kaggle_stats(krows)

    # ---- 3. union of the two HackerOne metadata corpora -------------------
    union_rows = report_union_rows(brows, krows)
    normalized.append(save_csv_gz(NORM / "hackerone_reports_union.csv.gz", UNION_FIELDS, union_rows))
    bset = {r["report_id"] for r in brows}
    kset = {r["report_id"] for r in krows}
    stats["hackerone_reports_union"] = {
        "rows": len(union_rows),
        "bugskill_only": len(bset - kset),
        "kaggle_only": len(kset - bset),
        "both": len(bset & kset),
        "bugskill_rows": len(bset),
        "kaggle_rows": len(kset),
        "union_all_three_sources_including_top_index": None,  # filled below
        "merge_rule": "Kaggle metadata preferred when a report is in both corpora; bugskill fills the 46 reports absent from Kaggle; sources column records provenance.",
    }

    # ---- 4. 10k HackerOne report index ------------------------------------
    lines, ids, uniq, bad, ir = index_rows()
    for r in ir:
        r["in_bugskill"] = b01(r["report_id"] in bset)
        r["in_kaggle"] = b01(r["report_id"] in kset)
    idx_fields = ["report_id", "url", "in_bugskill", "in_kaggle"]
    normalized.append(save_csv_gz(NORM / "hackerone_report_index.csv.gz", idx_fields, ir))
    stats["hackerone_report_index"] = {
        "nonempty_lines": len(lines),
        "parsed_report_lines": len(ids),
        "bad_lines": bad,
        "unique_report_ids": len(uniq),
        "duplicate_lines": len(ids) - len(uniq),
        "in_bugskill": sum(1 for i in uniq if i in bset),
        "in_kaggle": sum(1 for i in uniq if i in kset),
        "union_all_three_sources": len(bset | kset | set(uniq)),
    }
    stats["hackerone_reports_union"]["union_all_three_sources_including_top_index"] = stats["hackerone_report_index"]["union_all_three_sources"]

    # ---- 5. Bug Bounty Atlas ---------------------------------------------
    entries, arows = atlas_rows()
    atlas_fields = ["id", "kind", "category", "title", "url", "host", "year", "bounty_usd",
                    "origin", "source_count", "sources", "tags", "curated_score", "upstream_section"]
    normalized.append(save_csv_gz(NORM / "atlas_entries.csv.gz", atlas_fields, arows))
    prows = [r for r in arows if r["kind"] == "program"]
    wrows = [r for r in arows if r["kind"] == "writeup"]
    normalized.append(save_csv_gz(NORM / "atlas_programs.csv.gz", atlas_fields, prows))
    normalized.append(save_csv_gz(NORM / "atlas_writeups.csv.gz", atlas_fields, wrows))
    upstream_stats = json.loads((RAW / "bug-bounty-atlas/data/stats.json").read_text(encoding="utf-8"))
    stats["bug_bounty_atlas"] = {
        "rows": len(arows),
        "kind_counts": dict(collections.Counter(r["kind"] for r in arows)),
        "program_rows": len(prows),
        "writeup_rows": len(wrows),
        "upstream_stats_claim": upstream_stats,
        "claimed_vs_measured_note": f"upstream stats.json claims writeups={upstream_stats.get('writeups')} (README says 792); entries.json kind=writeup has {len(wrows)} rows, plus 5 kind=learn rows (787+5=792), so the 792 figure counts learn entries as writeups. Measured kinds are reported as-is.",
        "unique_urls": len({r["url"] for r in arows}),
        "bounty_nonnull": sum(1 for r in arows if r["bounty_usd"] != ""),
        "year_nonnull": sum(1 for r in arows if r["year"] != ""),
    }

    # ---- 6. Malik Hettige report analyses --------------------------------
    mrows = malik_rows()
    normalized.append(save_csv_gz(NORM / "malikhettige_writeups.csv.gz", MALIK_FIELDS, mrows))
    stats["malikhettige_writeups"] = {
        "files": len(mrows),
        "with_report_id": sum(1 for r in mrows if r["report_id"]),
        "without_report_id": [r["file"] for r in mrows if not r["report_id"]],
        "categories": dict(collections.Counter(r["category"] for r in mrows)),
        "total_words": sum(r["words"] for r in mrows),
        "raw_markdown_bytes": sum(p.stat().st_size for p in (RAW / "malikhettige-reports/disclosed-report-analysis").rglob("*.md")),
        "note": "16 report analyses + 1 pre-report research note in disclosed-report-analysis/; repo README not retained (contains author's personal contact details).",
    }

    # ---- 7. vdp-hunter ----------------------------------------------------
    vprogs = read_jsonl_raw(RAW / "vdp-hunter/data/programs.jsonl")
    vhits = read_jsonl_raw(RAW / "vdp-hunter/data/hits.jsonl")
    vint = json.loads((RAW / "vdp-hunter/data/intigriti_api.json").read_text(encoding="utf-8"))
    vp_rows = []
    invalid_vdp = []
    for p in vprogs:
        ok = valid_domain(p.get("domain"))
        if not ok:
            invalid_vdp.append(p.get("domain"))
        vp_rows.append({
            "domain": (p.get("domain") or "").lower(), "name": p.get("name") or "",
            "sources": sjoin(p.get("sources") or []), "platforms": sjoin(p.get("platforms") or []),
            "policy": p.get("policy") or "", "offers_bounty": p.get("offers_bounty") or "",
            "safe_harbor": p.get("safe_harbor") or "", "expiry": p.get("expiry") or "",
            "expires_on": p.get("expires_on") or "", "tls_verified": b01(p.get("tls_verified")) if p.get("tls_verified") is not None else "",
            "first_seen": p.get("first_seen") or "", "self_managed": b01(p.get("self_managed")),
            "submit_access": p.get("submit_access") or "", "scopes_count": p.get("scopes_count") if p.get("scopes_count") is not None else "",
            "disclose_maturity": p.get("disclose_maturity") or "", "disclose_score": p.get("disclose_score") if p.get("disclose_score") is not None else "",
            "securitytxt_url": p.get("securitytxt_url") or "",
            "scope_in_count": len(p.get("scope_in") or []), "scope_out_count": len(p.get("scope_out") or []),
            "in_scope_domains_count": len(p.get("in_scope_domains") or []),
            "out_of_scope_domains_count": len(p.get("out_of_scope_domains") or []),
            "contact_urls_count": len(p.get("contact_urls") or []), "emails_count": len(p.get("emails") or []),
            "valid_domain": b01(ok),
        })
    vp_rows.sort(key=lambda x: x["domain"])
    vp_fields = ["domain", "name", "sources", "platforms", "policy", "offers_bounty", "safe_harbor",
                 "expiry", "expires_on", "tls_verified", "first_seen", "self_managed", "submit_access",
                 "scopes_count", "disclose_maturity", "disclose_score", "securitytxt_url",
                 "scope_in_count", "scope_out_count", "in_scope_domains_count",
                 "out_of_scope_domains_count", "contact_urls_count", "emails_count", "valid_domain"]
    normalized.append(save_csv_gz(NORM / "vdp_hunter_programs.csv.gz", vp_fields, vp_rows))

    vh_rows = []
    for h in vhits:
        fields = h.get("fields") or {}
        vh_rows.append({
            "domain": (h.get("domain") or "").lower(), "checked_at": h.get("checked_at") or "",
            "found_at": h.get("found_at") or "", "http_status": h.get("http_status") if h.get("http_status") is not None else "",
            "tls_verified": b01(h.get("tls_verified")) if h.get("tls_verified") is not None else "",
            "expiry": h.get("expiry") or "", "expires_on": h.get("expires_on") or "",
            "policy": h.get("policy") or "", "has_bounty_field": b01(h.get("has_bounty_field")),
            "contact_url_count": len(h.get("contact_urls") or []), "email_count": len(h.get("emails") or []),
            "field_names": "|".join(sorted(fields.keys())),
            "statuses_json": compact_json(h.get("statuses")) if h.get("statuses") is not None else "",
            "tls_errors_json": compact_json(h.get("tls_errors")) if h.get("tls_errors") is not None else "",
        })
    vh_rows.sort(key=lambda x: (x["domain"], x["found_at"]))
    vh_fields = ["domain", "checked_at", "found_at", "http_status", "tls_verified", "expiry",
                 "expires_on", "policy", "has_bounty_field", "contact_url_count", "email_count",
                 "field_names", "statuses_json", "tls_errors_json"]
    normalized.append(save_csv_gz(NORM / "vdp_hunter_securitytxt_hits.csv.gz", vh_fields, vh_rows))

    vi_rows = []
    for p in vint:
        vi_rows.append({
            "id": p.get("id") or "", "handle": p.get("handle") or "", "name": p.get("name") or "",
            "public": p.get("public") or "", "bounty": b01(p.get("bounty")), "safe_harbour": b01(p.get("safe_harbour")),
            "submit_access": p.get("submit_access") or "",
            "scope_in_count": len(p.get("scope_in") or []), "scope_out_count": len(p.get("scope_out") or []),
            "in_scope_targets": "|".join(str(it.get("target", "")) for it in (p.get("scope_in") or []) if isinstance(it, dict)),
            "out_of_scope_targets": "|".join(str(it.get("target", "")) for it in (p.get("scope_out") or []) if isinstance(it, dict)),
        })
    vi_rows.sort(key=lambda x: x["handle"])
    vi_fields = ["id", "handle", "name", "public", "bounty", "safe_harbour", "submit_access",
                 "scope_in_count", "scope_out_count", "in_scope_targets", "out_of_scope_targets"]
    normalized.append(save_csv_gz(NORM / "vdp_hunter_intigriti_programs.csv.gz", vi_fields, vi_rows))

    def cc(vals):
        return dict(collections.Counter(str(v) for v in vals))

    stats["vdp_hunter"] = {
        "programs_rows": len(vp_rows),
        "valid_domains": sum(1 for r in vp_rows if r["valid_domain"] == "1"),
        "invalid_domain_rows": invalid_vdp,
        "sources_counts": cc(p.get("sources") for p in vprogs),
        "source_combinations_top": collections.Counter(tuple(p.get("sources") or []) for p in vprogs).most_common(10),
        "platforms_counts": cc(p.get("platforms") for p in vprogs),
        "safe_harbor_counts": cc(p.get("safe_harbor") for p in vprogs),
        "offers_bounty_counts": cc(p.get("offers_bounty") for p in vprogs),
        "expiry_counts": cc(p.get("expiry") for p in vprogs),
        "scope_in_targets_total": sum(r["scope_in_count"] for r in vp_rows),
        "scope_out_targets_total": sum(r["scope_out_count"] for r in vp_rows),
        "rows_with_contact_urls": sum(1 for p in vprogs if p.get("contact_urls")),
        "rows_with_emails": sum(1 for p in vprogs if p.get("emails")),
        "total_email_values": sum(len(p.get("emails") or []) for p in vprogs),
        "hits_rows": len(vh_rows),
        "hits_unique_domains": len({r["domain"] for r in vh_rows if r["domain"]}),
        "hits_http_status": cc(h.get("http_status") for h in vhits),
        "hits_expiry": cc(h.get("expiry") for h in vhits),
        "hits_with_emails": sum(1 for h in vhits if h.get("emails")),
        "hits_with_contact_urls": sum(1 for h in vhits if h.get("contact_urls")),
        "intigriti_rows": len(vi_rows),
        "intigriti_public": cc(p.get("public") for p in vint),
        "intigriti_bounty": cc(p.get("bounty") for p in vint),
        "intigriti_safe_harbour": cc(p.get("safe_harbour") for p in vint),
        "intigriti_scope_in_total": sum(r["scope_in_count"] for r in vi_rows),
        "intigriti_scope_out_total": sum(r["scope_out_count"] for r in vi_rows),
        "note": "Emails in raw are public security.txt Contact addresses / programme contacts (e.g. security@example.com); normalized keeps counts only for programs and hits. vdp-hunter README says: upstream data keeps upstream licences; pipeline MIT.",
    }

    # ---- 8. rix4uni BugBountyData index -----------------------------------
    rix = json.loads((RAW / "rix4uni-bugbountydata/index.json").read_text(encoding="utf-8"))
    rix_rows = []
    invalid_rix = 0
    for x in rix:
        name = (x.get("name") or "").strip().lower()
        ok = valid_domain(name)
        if not ok:
            invalid_rix += 1
        rix_rows.append({"domain": name, "count": x.get("count", ""), "new": x.get("new", ""),
                         "subdomain_file_url": x.get("URL") or "", "valid_domain": b01(ok)})
    rix_rows.sort(key=lambda x: x["domain"])
    normalized.append(save_csv_gz(NORM / "bugbountydata_domain_index.csv.gz",
                                  ["domain", "count", "new", "subdomain_file_url", "valid_domain"], rix_rows))
    stats["rix4uni_bugbountydata"] = {
        "index_rows": len(rix_rows),
        "unique_names": len({x["domain"] for x in rix_rows}),
        "valid_domains": sum(1 for r in rix_rows if r["valid_domain"] == "1"),
        "invalid_names": invalid_rix,
        "sum_count": sum(int(x.get("count") or 0) for x in rix),
        "sum_new": sum(int(x.get("new") or 0) for x in rix),
        "stats_json": json.loads((RAW / "rix4uni-bugbountydata/stats.json").read_text(encoding="utf-8")),
        "top5_by_count": sorted(rix, key=lambda x: -(int(x.get("count") or 0)))[:5],
        "invalid_examples": [x.get("name") for x in rix if not valid_domain((x.get("name") or "").strip().lower())][:12],
        "note": "data/ directory (146,423 files, 2.6 GB, 60.2M lines) NOT downloaded; only the index.json is retained. README warns subdomain lists are unfiltered; counts are not unique-host counts.",
    }

    # ---- 9. Trickest safe-harbour -----------------------------------------
    tall = read_csv_rows(RAW / "trickest-safe-harbour/all.csv")
    ttop = read_csv_rows(RAW / "trickest-safe-harbour/top.csv")
    ts_rows = []
    for r in tall:
        ts_rows.append({"host": r["host"].strip().lower().rstrip("."), "list": "all",
                        **{k: r.get(k, "") for k in ("platform", "email", "url", "acknowledgements", "hiring", "policy", "encryption", "languages")}})
    for r in ttop:
        ts_rows.append({"host": r["host"].strip().lower().rstrip("."), "list": "top",
                        **{k: r.get(k, "") for k in ("platform", "email", "url", "acknowledgements", "hiring", "policy", "encryption", "languages")}})
    ts_rows.sort(key=lambda x: (x["host"], x["list"]))
    ts_fields = ["host", "list", "platform", "email", "url", "acknowledgements", "hiring", "policy", "encryption", "languages"]
    normalized.append(save_csv_gz(NORM / "trickest_safe_harbour.csv.gz", ts_fields, ts_rows))
    allh = {r["host"] for r in ts_rows if r["list"] == "all"}
    toph = {r["host"] for r in ts_rows if r["list"] == "top"}
    stats["trickest_safe_harbour"] = {
        "all_rows": len(tall), "top_rows": len(ttop), "normalized_rows": len(ts_rows),
        "unique_hosts_all": len(allh), "unique_hosts_top": len(toph),
        "hosts_in_both_lists": len(allh & toph), "hosts_only_top": len(toph - allh),
        "hosts_only_all": len(allh - toph), "union_hosts": len(allh | toph),
        "rows_with_email": sum(1 for r in ts_rows if r["email"]),
        "rows_with_policy": sum(1 for r in ts_rows if r["policy"]),
        "rows_with_hiring": sum(1 for r in ts_rows if r["hiring"]),
        "rows_with_encryption": sum(1 for r in ts_rows if r["encryption"]),
        "snapshot_note": "Raw data from repo commit dated 2023-09-25; no per-row date in CSV. Treat as historical security.txt corpus; contact fields are published Contact values.",
    }

    # ---- 10. OCODATA indexes ----------------------------------------------
    oco = read_csv_rows(RAW / "ocodata-security-txt/security-txt-index-2026-11.csv")
    orb = read_csv_rows(RAW / "ocodata-robots-txt/robots-txt-index-2026-11.csv")
    opf = read_csv_rows(RAW / "ocodata-plain-fetch/plain-fetch-index-2026-11.csv")
    for rows in (oco, orb, opf):
        rows.sort(key=lambda r: int(r["rank"]))
    oco_fields = ["domain", "rank", "answered", "has_file", "location", "valid", "expired",
                  "contact_kind", "platform", "signed", "policy", "hiring", "preferred_languages"]
    orb_fields = ["domain", "rank", "status", "kind", "lines", "bytes", "groups", "disallow_all",
                  "sitemaps", "ai_rules", "crawl_delay", "errors"]
    opf_fields = ["rank", "domain", "status_chrome", "status_googlebot", "challenge_vendor",
                  "blocked", "blocked_googlebot", "blocked_by", "antibot_seen", "answered"]
    normalized.append(save_csv_gz(NORM / "ocodata_security_txt_index_2026_11.csv.gz", oco_fields, oco))
    normalized.append(save_csv_gz(NORM / "ocodata_robots_txt_index_2026_11.csv.gz", orb_fields, orb))
    normalized.append(save_csv_gz(NORM / "ocodata_plain_fetch_index_2026_11.csv.gz", opf_fields, opf))
    stats["ocodata"] = {
        "security_txt": {
            "rows": len(oco),
            "has_file": sum(1 for r in oco if r["has_file"] == "1"),
            "valid": sum(1 for r in oco if r["valid"] == "1"),
            "expired": sum(1 for r in oco if r["expired"] == "1"),
            "answered": dict(collections.Counter(r["answered"] for r in oco)),
            "location": dict(collections.Counter(r["location"] for r in oco)),
            "contact_kind_top": collections.Counter(r["contact_kind"] for r in oco if r["contact_kind"]).most_common(10),
            "platform_top": collections.Counter(r["platform"] for r in oco if r["platform"]).most_common(10),
            "valid_rate_of_10000": round(100 * sum(1 for r in oco if r["valid"] == "1") / len(oco), 2),
        },
        "robots_txt": {
            "rows": len(orb),
            "status": dict(collections.Counter(r["status"] for r in orb)),
            "kind_top": collections.Counter(r["kind"] for r in orb if r["kind"]).most_common(10),
            "disallow_all": sum(1 for r in orb if r["disallow_all"] == "1"),
            "sitemaps": sum(1 for r in orb if r["sitemaps"] == "1"),
            "ai_rules": sum(1 for r in orb if r["ai_rules"] == "1"),
            "errors": sum(1 for r in orb if r["errors"] == "1"),
        },
        "plain_fetch": {
            "rows": len(opf),
            "blocked": dict(collections.Counter(r["blocked"] for r in opf)),
            "status_chrome_top": collections.Counter(r["status_chrome"] for r in opf).most_common(10),
            "challenge_vendor_top": collections.Counter(r["challenge_vendor"] for r in opf if r["challenge_vendor"]).most_common(12),
            "antibot_seen_top": collections.Counter(r["antibot_seen"] for r in opf if r["antibot_seen"]).most_common(12),
            "answered": dict(collections.Counter(r["answered"] for r in opf)),
        },
        "license": "CC-BY-4.0; attribution 'OCODATA' required. Datasets published 2026-11-26.",
    }

    # ---- 11. AttackScout aggregate daily security index -------------------
    hist = read_csv_rows(RAW / "attackscout-website-security-index/data/history.csv")
    latest = json.loads((RAW / "attackscout-website-security-index/data/latest.json").read_text(encoding="utf-8"))
    hist_dates = {r["date"] for r in hist}
    hs_fields = ["date", "domains", "https_answering", "dmarc_any", "dmarc_reject", "spf",
                 "https", "hsts", "csp", "tls13", "security_txt"]
    hs_rows = [{k: str(r.get(k, "")) for k in hs_fields} for r in hist]
    if latest.get("date") not in hist_dates:
        hs_rows.append({k: str(latest.get(k, "")) for k in hs_fields})
    hs_rows.sort(key=lambda r: r["date"])
    normalized.append(save_csv_gz(NORM / "attackscout_security_index_history.csv.gz", hs_fields, hs_rows))
    stats["attackscout_website_security_index"] = {
        "rows": len(hs_rows),
        "date_min": hs_rows[0]["date"], "date_max": hs_rows[-1]["date"],
        "latest": latest,
        "licence_note": "data CC-BY-4.0 (LICENSE-DATA); code MIT. Aggregate-only; no per-domain rows.",
    }

    # ---- 12. lesis rewards -------------------------------------------------
    lrows_raw = read_csv_rows(RAW / "lesis-bug-bounty-programs-rewards/programs-data.csv")

    def parse_money(s: str):
        s = (s or "").strip().replace('"', "")
        if not s:
            return ""
        neg = s.startswith("-")
        if neg:
            s = s[1:]
        if "," in s and "." in s:
            s = s.replace(".", "").replace(",", ".")
        elif "," in s:
            s = s.replace(",", ".")
        elif "." in s:
            # Values in this dataset are whole hundreds; the only dot-only values are
            # pt-BR thousands like "2.000" (2,000). Treat exactly 3 trailing digits as thousands.
            if re.fullmatch(r"\d{1,3}\.\d{3}", s):
                s = s.replace(".", "")
        try:
            v = float(s)
            return -v if neg else v
        except Exception:
            return ""

    lrows = []
    for r in lrows_raw:
        lrows.append({
            "program": r["Program"], "platform": r["Platform"], "visibility": r["Visibility"],
            "currency": r["Currency"], "low_raw": r["Low"], "medium_raw": r["Medium"],
            "high_raw": r["High"], "critical_raw": r["Critical"],
            "low": parse_money(r["Low"]), "medium": parse_money(r["Medium"]),
            "high": parse_money(r["High"]), "critical": parse_money(r["Critical"]),
        })
    lrows.sort(key=lambda x: (x["platform"], x["program"].lower()))
    lfields = ["program", "platform", "visibility", "currency", "low_raw", "medium_raw", "high_raw",
               "critical_raw", "low", "medium", "high", "critical"]
    normalized.append(save_csv_gz(NORM / "bug_bounty_rewards.csv.gz", lfields, lrows))
    stats["lesis_bug_bounty_rewards"] = {
        "rows": len(lrows),
        "platforms": dict(collections.Counter(r["platform"] for r in lrows)),
        "visibility": dict(collections.Counter(r["visibility"] for r in lrows)),
        "currencies": dict(collections.Counter(r["currency"] for r in lrows)),
        "rows_with_critical_numeric": sum(1 for r in lrows if r["critical"] != ""),
        "note": "numeric columns are derived heuristically from comma-decimal pt-BR-style strings ('1.500,00' -> 1500.0); original strings are retained as *_raw. Private program names are MD5-hashed upstream.",
    }

    # ---- 13. Bugcrowd VRT taxonomy ----------------------------------------
    vrt = json.loads((RAW / "bugcrowd-vrt/vulnerability-rating-taxonomy.json").read_text(encoding="utf-8"))

    def walk_vrt(node, cat=None, sub=None):
        rows = []
        t = node.get("type")
        if t == "category":
            cat = node
        elif t == "subcategory":
            sub = node
        children = node.get("children") or []
        if children:
            for c in children:
                rows.extend(walk_vrt(c, cat, sub))
        else:
            variant = node if t == "variant" else None
            rows.append({
                "category_id": cat.get("id") if cat else "", "category_name": cat.get("name") if cat else "",
                "subcategory_id": sub.get("id") if sub else "", "subcategory_name": sub.get("name") if sub else "",
                "variant_id": variant.get("id") if variant else "",
                "variant_name": variant.get("name") if variant else "",
                "leaf_type": t or "", "leaf_id": node.get("id") or "", "leaf_name": node.get("name") or "node",
                "priority": node.get("priority") if node.get("priority") is not None else "",
            })
        return rows

    vrt_rows = []
    for n in vrt.get("content", []):
        vrt_rows.extend(walk_vrt(n))
    vrt_rows.sort(key=lambda r: (r["category_id"], r["subcategory_id"], r["variant_id"], r["leaf_id"]))
    vrt_fields = ["category_id", "category_name", "subcategory_id", "subcategory_name", "variant_id",
                  "variant_name", "leaf_type", "leaf_id", "leaf_name", "priority"]
    normalized.append(save_csv_gz(NORM / "bugcrowd_vrt_variants.csv.gz", vrt_fields, vrt_rows))
    stats["bugcrowd_vrt"] = {
        "release_date": (vrt.get("metadata") or {}).get("release_date"),
        "categories": len(vrt.get("content", [])),
        "leaf_rows": len(vrt_rows),
        "leaf_types": dict(collections.Counter(r["leaf_type"] for r in vrt_rows)),
        "priority_counts": dict(collections.Counter(str(r["priority"]) for r in vrt_rows)),
        "top_categories": collections.Counter(r["category_name"] for r in vrt_rows).most_common(8),
        "note": "Flattened leaf paths; intermediate leaf nodes possible (e.g. category/subcategory leaves). priority kept where present in the JSON.",
    }

    # ---- 14. lissy93 registry ---------------------------------------------
    liss = lissy_parse_all()
    lrows = []
    for r in liss:
        rewards = r.get("rewards_list") or []
        domains = r["_lists"].get("domains") or []
        contact = r.get("contact") or ""
        lrows.append({
            "company": r.get("company") or "", "url": r.get("url") or "", "contact": contact,
            "rewards": "|".join(rewards), "safe_harbor": r.get("safe_harbor") or "",
            "managed": r.get("managed") or "", "handle": r.get("handle") or "",
            "domains": "|".join(domains), "domains_count": len(domains),
            "max_payout": r.get("max_payout") or "", "min_payout": r.get("min_payout") or "",
            "currency": r.get("currency") or "", "program_type": r.get("program_type") or "",
            "status": r.get("status") or "", "allows_disclosure": r.get("allows_disclosure") or "",
            "preferred_languages": r.get("preferred_languages") or "",
            "requires_account": r.get("requires_account") or "",
            "response_sla_days": r.get("response_sla_days") or "",
            "disclosure_timeline_days": r.get("disclosure_timeline_days") or "",
            "source_file": r.get("source_file") or "",
        })
    lrows.sort(key=lambda x: (x["source_file"], x["company"].lower()))
    lfields = ["company", "url", "contact", "rewards", "safe_harbor", "managed", "handle",
               "domains", "domains_count", "max_payout", "min_payout", "currency", "program_type",
               "status", "allows_disclosure", "preferred_languages", "requires_account",
               "response_sla_days", "disclosure_timeline_days", "source_file"]
    normalized.append(save_csv_gz(NORM / "lissy93_programs.csv.gz", lfields, lrows))
    lhosts = set()
    for r in lrows:
        lhosts |= extract_hosts_from_text(r["url"])
        lhosts |= extract_hosts_from_text(r["domains"])
    stats["lissy93_bug_bounties"] = {
        "rows": len(lrows),
        "by_file": dict(collections.Counter(r["source_file"] for r in lrows)),
        "rows_with_contact": sum(1 for r in lrows if r["contact"]),
        "contact_mailto_rows": sum(1 for r in lrows if r["contact"].lower().startswith("mailto:")),
        "rows_with_rewards": sum(1 for r in lrows if r["rewards"]),
        "rows_with_domains": sum(1 for r in lrows if r["domains"]),
        "rows_with_url": sum(1 for r in lrows if r["url"]),
        "safe_harbor": dict(collections.Counter(r["safe_harbor"] or "(blank)" for r in lrows)),
        "managed": dict(collections.Counter(r["managed"] or "(blank)" for r in lrows)),
        "top_handles": collections.Counter(r["handle"] for r in lrows if r["handle"]).most_common(12),
        "domains_entries_total": sum(r["domains_count"] for r in lrows),
        "extracted_unique_hosts": len(lhosts),
        "host_extraction_note": "hostnames parsed heuristically from url and domains free-text fields; '*' wildcards stripped; some domains fields are prose (API names etc.) and do not yield hosts.",
    }

    # ---- 15. Common Crawl index layout ------------------------------------
    cc_idx = gzip.decompress((RAW / "commoncrawl-index-layout/cc-index.paths.gz").read_bytes()).decode("utf-8").splitlines()
    cc_tab = gzip.decompress((RAW / "commoncrawl-index-layout/cc-index-table.paths.gz").read_bytes()).decode("utf-8").splitlines()
    cc_idx_rows = []
    for i, p in enumerate(cc_idx, 1):
        m = re.search(r"/indexes/(cdx-\d+\.gz)$", p)
        cc_idx_rows.append({"ordinal": i, "shard": m.group(1) if m else Path(p).name,
                            "crawl": "CC-MAIN-2026-51", "rel_path": p,
                            "url": "https://data.commoncrawl.org/" + p})
    cc_tab_rows = []
    for i, p in enumerate(cc_tab, 1):
        m = re.search(r"subset=([^/]+)/", p)
        cc_tab_rows.append({"ordinal": i, "subset": m.group(1) if m else "",
                            "crawl": "CC-MAIN-2026-51", "rel_path": p,
                            "url": "https://data.commoncrawl.org/" + p})
    normalized.append(save_csv_gz(NORM / "commoncrawl_index_paths.csv.gz", ["ordinal", "shard", "crawl", "rel_path", "url"], cc_idx_rows))
    normalized.append(save_csv_gz(NORM / "commoncrawl_index_table_paths.csv.gz", ["ordinal", "subset", "crawl", "rel_path", "url"], cc_tab_rows))
    stats["commoncrawl_index_layout"] = {
        "cc_index_paths_rows": len(cc_idx_rows),
        "cc_index_table_paths_rows": len(cc_tab_rows),
        "table_subsets": dict(collections.Counter(r["subset"] for r in cc_tab_rows)),
        "first_index_shard_url": cc_idx_rows[0]["url"] if cc_idx_rows else None,
        "license_note": "Common Crawl Terms of Use, no SPDX licence. Shard cdx-00000.gz HEAD = 892,141,268 bytes (too large); CDX API returned 504.",
    }

    # ---- 16. security.txt host union --------------------------------------
    oco_by_host = {r["domain"].strip().lower().rstrip("."): r for r in oco}
    ocof = {h for h, r in oco_by_host.items() if r["has_file"] == "1"}
    vdphits_by_host = collections.defaultdict(list)
    for h in vh_rows:
        dom = h["domain"].strip().lower().rstrip(".")
        if dom:
            vdphits_by_host[dom].append(h)
    union = sorted(ocof | allh | toph | set(vdphits_by_host))
    st_fields = ["host", "sources", "source_count", "ocodata_rank", "ocodata_has_file", "ocodata_valid",
                 "ocodata_expired", "ocodata_location", "ocodata_platform", "trickest_in_all",
                 "trickest_in_top", "vdp_hit_rows", "vdp_http_status", "vdp_expiry", "vdp_tls_verified",
                 "in_scope_domains_file"]
    scope = load_scope_domains()
    st_rows = []
    for host in union:
        srcs = []
        if host in ocof:
            srcs.append("ocodata")
        if host in allh:
            srcs.append("trickest_all")
        if host in toph:
            srcs.append("trickest_top")
        if host in vdphits_by_host:
            srcs.append("vdphunter_hits")
        o = oco_by_host.get(host, {})
        vh = sorted(vdphits_by_host.get(host, []), key=lambda x: (x["checked_at"], x["found_at"]))
        first_vh = vh[0] if vh else {}
        st_rows.append({
            "host": host, "sources": "|".join(srcs), "source_count": len(srcs),
            "ocodata_rank": o.get("rank", "") if host in ocof else "",
            "ocodata_has_file": o.get("has_file", "") if host in ocof else "",
            "ocodata_valid": o.get("valid", "") if host in ocof else "",
            "ocodata_expired": o.get("expired", "") if host in ocof else "",
            "ocodata_location": o.get("location", "") if host in ocof else "",
            "ocodata_platform": o.get("platform", "") if host in ocof else "",
            "trickest_in_all": b01(host in allh), "trickest_in_top": b01(host in toph),
            "vdp_hit_rows": len(vh),
            "vdp_http_status": first_vh.get("http_status", ""),
            "vdp_expiry": first_vh.get("expiry", ""),
            "vdp_tls_verified": first_vh.get("tls_verified", ""),
            "in_scope_domains_file": b01(host in scope),
        })
    normalized.append(save_csv_gz(NORM / "security_txt_host_union.csv.gz", st_fields, st_rows))
    st_union = set(union)
    hu_hits, hu_total = overlap_hostname_universe(st_union)
    stats["security_txt_host_union"] = {
        "union_hosts": len(union),
        "ocodata_has_file_hosts": len(ocof),
        "trickest_all_hosts": len(allh), "trickest_top_hosts": len(toph),
        "vdp_hunter_hit_hosts": len(vdphits_by_host),
        "overlap_ocodata_trickest_all": len(ocof & allh),
        "overlap_ocodata_vdphits": len(ocof & set(vdphits_by_host)),
        "overlap_trickest_all_vdphits": len(allh & set(vdphits_by_host)),
        "source_counts": dict(collections.Counter(r["sources"] for r in st_rows)),
        "in_existing_scope_domains_file": sum(1 for r in st_rows if r["in_scope_domains_file"] == "1"),
        "in_hostname_universe_exact": hu_hits,
        "hostname_universe_rows_scanned": hu_total,
        "note": "host union aggregates OCODATA has_file=1 (1,297), Trickest all (4,901) and top (1,704) hosts, and vdp-hunter RFC9116 hits (5,191 rows / 4,549 unique hosts). No email/contact data in this union file.",
    }

    # ---- 17. program registry domain union --------------------------------
    vdp_valid = {r["domain"] for r in vp_rows if r["valid_domain"] == "1"}
    rix_valid = {r["domain"] for r in rix_rows if r["valid_domain"] == "1"}
    atlas_hosts = set()
    for r in prows:
        h = (r["host"] or "").strip().lower().strip(".")
        for x in extract_hosts_from_text(h):
            if valid_domain(x):
                atlas_hosts.add(x)
    lhosts_valid = {h for h in lhosts if valid_domain(h)}
    runion = sorted(vdp_valid | rix_valid | lhosts_valid | atlas_hosts)
    ru_rows = []
    for d in runion:
        srcs = []
        if d in vdp_valid:
            srcs.append("vdp_hunter")
        if d in rix_valid:
            srcs.append("rix4uni")
        if d in lhosts_valid:
            srcs.append("lissy93")
        if d in atlas_hosts:
            srcs.append("bug_bounty_atlas")
        ru_rows.append({"domain": d, "sources": "|".join(srcs), "source_count": len(srcs),
                        "in_scope_domains_file": b01(d in scope)})
    ru_fields = ["domain", "sources", "source_count", "in_scope_domains_file"]
    normalized.append(save_csv_gz(NORM / "program_registry_domain_union.csv.gz", ru_fields, ru_rows))
    ru_set = set(runion)
    hu2, hu2_total = overlap_hostname_universe(ru_set)
    stats["program_registry_domain_union"] = {
        "union_domains": len(runion),
        "vdp_hunter_valid_domains": len(vdp_valid),
        "rix4uni_valid_domains": len(rix_valid),
        "lissy93_extracted_hosts": len(lhosts_valid),
        "bug_bounty_atlas_program_hosts": len(atlas_hosts),
        "overlap_vdp_rix": len(vdp_valid & rix_valid),
        "overlap_vdp_lissy": len(vdp_valid & lhosts_valid),
        "overlap_rix_lissy": len(rix_valid & lhosts_valid),
        "in_existing_scope_domains_file": sum(1 for r in ru_rows if r["in_scope_domains_file"] == "1"),
        "new_vs_scope_domains_file": len(runion) - sum(1 for r in ru_rows if r["in_scope_domains_file"] == "1"),
        "in_hostname_universe_exact": hu2,
        "hostname_universe_rows_scanned": hu2_total,
        "source_counts": dict(collections.Counter(r["sources"] for r in ru_rows)),
        "note": "union of new registry domains only; existing scope_domains.txt overlap computed by exact lowercase match. Hostname universe is Chaos+CT exact-match only (no suffix matching). rix4uni names are treated as domains.",
    }

    # ---- write summary + manifest ------------------------------------------
    raw_total_bytes = sum(r["bytes"] for r in raw_records)
    norm_total_bytes = sum(r["bytes"] for r in normalized)
    probes_status = collections.Counter(str(p.get("status")) for p in probes)
    summary = {
        "generated_at_utc": utcnow(),
        "task": "task-9 deep-web recon datasets",
        "raw_files": len(raw_records),
        "raw_bytes": raw_total_bytes,
        "raw_bytes_mb": round(raw_total_bytes / 1_000_000, 2),
        "normalized_csv_files": len(normalized),
        "normalized_csv_bytes": norm_total_bytes,
        "normalized_csv_bytes_mb": round(norm_total_bytes / 1_000_000, 2),
        "normalized_files_listed_in_manifest": len(normalized) + 1,
        "probe_rows": len(probes),
        "probe_status_counts": dict(probes_status),
        "stats": stats,
        "notes": [
            "All raw GitHub URLs pinned to commit SHAs; HF datasets pinned to revision SHAs; files fetched 2026-12-21 UTC.",
            "Raw payloads are byte-identical upstream except hackerone-kaggle-hacktivity/hacktivity_metadata.csv, a privacy-minimised CSV (22 metadata columns) derived from the MIT Kaggle zip; reporter names, report bodies and empty scope columns were dropped.",
            "Raw hackerone-bugskill-ai/hackerone_public_reports.json contains public HackerOne reporter display names/usernames (relationships.reporter), as upstream; every normalized report output omits reporter fields.",
            "No credentials, passwords, API keys, exploit payloads or private submissions are included. vdp-hunter/Trickest/lissy93 raw files contain public security.txt Contact emails (role mailboxes) intentionally published for vulnerability disclosure; normalized program/hit tables keep contact counts, and only the trickest host table keeps published email strings.",
            "Kaggle public download endpoint returned a 302 signed storage URL and worked without authentication; the 'account-gated' assumption was only partly true. The Unknown-license Kaggle dataset was not retained.",
        ],
    }
    summary["normalized_file_list"] = [{"path": n["path"], "bytes": n["bytes"], "sha256": n["sha256"],
                                       "rows": n["rows"], "columns": n["columns"]} for n in normalized]

    raw_paths_by_ds = collections.defaultdict(list)
    for r in raw_records:
        raw_paths_by_ds[r["dataset"]].append(r["path"])
    datasets_meta = {}
    for ds, meta in DATASETS.items():
        datasets_meta[ds] = {
            "title": meta.get("title", ""), "homepage": meta.get("homepage", ""),
            "license": meta.get("license", ""), "license_url": meta.get("license_url", ""),
            "license_evidence": meta.get("license_evidence", ""), "why": meta.get("why", ""),
            "raw_paths": raw_paths_by_ds.get(ds, []),
        }
    datasets_meta[KAGGLE["dataset"]] = {
        "title": KAGGLE["title"], "homepage": KAGGLE["homepage"], "license": KAGGLE["license"],
        "license_url": KAGGLE["homepage"], "license_evidence": KAGGLE["license_evidence"],
        "why": KAGGLE["why"], "raw_paths": raw_paths_by_ds.get(KAGGLE["dataset"], []),
    }
    manifest = {
        "generated_at_utc": summary["generated_at_utc"],
        "note": "Deep-web recon datasets (task-9). Raw files in raw/deep-web, normalized outputs in normalized/deep-web. Raw provenance: raw/deep-web/provenance.jsonl; live access probes: raw/deep-web/probes.jsonl; detailed counts: normalized/deep-web/summary.json.",
        "raw_dir": "raw/deep-web", "normalized_dir": "normalized/deep-web",
        "datasets": datasets_meta,
        "raw_files": [{"path": r["path"], "bytes": r["bytes"], "sha256": r["sha256"], "url": r.get("url", ""), "dataset": r.get("dataset", "")} for r in raw_records],
        "normalized_files": [{"path": n["path"], "bytes": n["bytes"], "sha256": n["sha256"], "rows": n["rows"], "columns": n["columns"]} for n in normalized],
        "normalized_dataset_summary": stats,
        "probes_file": "raw/deep-web/probes.jsonl",
        "provenance_file": "raw/deep-web/provenance.jsonl",
    }
    # summary.json and manifest.json are written after computing hashes of CSV outputs.
    write_json(SUMMARY_PATH, summary)
    # Add summary.json to manifest normalized_files with hash (manifest itself is excluded).
    summary_bytes = SUMMARY_PATH.read_bytes()
    manifest["normalized_files"].append({"path": "normalized/deep-web/summary.json",
                                         "bytes": len(summary_bytes), "sha256": sha256_bytes(summary_bytes),
                                         "rows": None, "columns": None})
    manifest["counts"] = {
        "raw_files": len(raw_records), "raw_bytes": raw_total_bytes,
        "normalized_csv_files": len(normalized), "normalized_csv_bytes": norm_total_bytes,
        "normalized_files_listed": len(manifest["normalized_files"]),
        "normalized_listed_bytes": sum(f["bytes"] for f in manifest["normalized_files"]),
        "probe_rows": len(probes),
        "manifest_note": "manifest.json itself is not listed; normalized CSV files plus summary.json are listed",
    }
    manifest["normalized_dataset_summary"] = "see normalized/deep-web/summary.json for full stats"
    write_json(MANIFEST_PATH, manifest)

    print(f"[done] raw files={len(raw_records)} bytes={raw_total_bytes} normalized files={len(normalized)}+summary bytes={norm_total_bytes} probes={len(probes)}")
    print(f"[done] summary: {SUMMARY_PATH}")
    print(f"[done] manifest: {MANIFEST_PATH}")
    return verify_pack()


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------


def verify_pack() -> bool:
    ok = True
    problems = []

    def check(cond, msg):
        nonlocal ok
        if cond:
            print("PASS  " + msg)
        else:
            ok = False
            problems.append(msg)
            print("FAIL  " + msg)

    # raw provenance
    if not PROVENANCE_PATH.exists():
        print("FAIL  provenance missing")
        return False
    prov = load_jsonl(PROVENANCE_PATH)
    check(len(prov) > 0, f"provenance rows present ({len(prov)})")
    raw_bytes = 0
    for r in prov:
        p = RAW / r["path"]
        check(p.exists(), f"raw exists: {r['path']}")
        if not p.exists():
            continue
        b = p.read_bytes()
        raw_bytes += len(b)
        check(len(b) == r["bytes"], f"raw bytes: {r['path']} ({len(b)}=={r['bytes']})")
        check(sha256_bytes(b) == r["sha256"], f"raw sha256: {r['path']}")
    check(len(prov) == len(raw_specs()) + 2, f"raw provenance count == specs + 2 Kaggle files ({len(prov)} == {len(raw_specs())}+2)")
    check(raw_bytes <= 200_000_000, f"raw payload <=200 MB ({raw_bytes} B)")

    # probes
    probes = load_jsonl(PROBES_PATH)
    check(len(probes) > 0, f"probes rows present ({len(probes)})")
    check(all(("probe" in p) and ("url" in p) for p in probes), "probe rows have probe+url")

    # normalized manifest and hashes / row counts
    if not MANIFEST_PATH.exists():
        print("FAIL  manifest missing")
        return False
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    raw_manifest_sum = sum(f["bytes"] for f in manifest["raw_files"])
    check(raw_manifest_sum == raw_bytes, f"manifest raw bytes == provenance sum ({raw_manifest_sum}=={raw_bytes})")
    for f in manifest["normalized_files"]:
        p = ROOT / f["path"]
        check(p.exists(), f"normalized exists: {f['path']}")
        if not p.exists():
            continue
        b = p.read_bytes()
        check(len(b) == f["bytes"], f"normalized bytes: {Path(f['path']).name} ({len(b)}=={f['bytes']})")
        check(sha256_bytes(b) == f["sha256"], f"normalized sha256: {Path(f['path']).name}")
        if f["path"].endswith(".csv.gz"):
            with gzip.open(p, "rt", encoding="utf-8", newline="") as fh:
                rd = csv.reader(fh)
                header = next(rd, None)
                n = sum(1 for _ in rd)
            check(n == f["rows"], f"normalized rows: {Path(f['path']).name} ({n}=={f['rows']})")
            check(header is not None and len(header) == len(f["columns"] or []),
                  f"normalized columns: {Path(f['path']).name}")
    # summary file listed too
    check((NORM / "summary.json").exists(), "summary.json exists")
    check((NORM / "manifest.json").exists(), "manifest.json exists")
    print(f"VERIFY {'PASS' if ok else 'FAIL'}: raw_files={len(prov)} raw_bytes={raw_bytes} normalized_files={len(manifest['normalized_files'])} problems={len(problems)}")
    return ok


def main(argv=None):
    ap = argparse.ArgumentParser(description="Collect/normalize/verify deep-web recon datasets (task-9)")
    ap.add_argument("--refresh", action="store_true", help="re-download raw files and re-run live probes")
    ap.add_argument("--refresh-probes", action="store_true", help="re-run live probes only, then rebuild normalized outputs")
    ap.add_argument("--verify-only", action="store_true", help="only verify hashes/counts of existing output")
    args = ap.parse_args(argv)
    if args.verify_only:
        return 0 if verify_pack() else 1
    try:
        if args.refresh_probes and not args.refresh:
            run_probes(refresh=True)
        ok = main_collect(refresh=args.refresh)
    except Exception as e:
        print(f"ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
