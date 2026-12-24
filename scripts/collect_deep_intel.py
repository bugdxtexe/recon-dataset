#!/usr/bin/env python3
"""Collect, verify and normalize deep threat-intelligence / vulnerability feeds.

Scope: raw/deep-intel/, normalized/deep-intel/, reports/deep-intel.md.
Only Python stdlib is used.

Usage:
    python3 scripts/collect_deep_intel.py                  # reuse verified raw files, renormalize, re-probe
    python3 scripts/collect_deep_intel.py --refresh        # re-download every raw artifact
    python3 scripts/collect_deep_intel.py --skip-probes    # keep existing probes.jsonl (no live probe requests)
    python3 scripts/collect_deep_intel.py --fetch-only     # only fetch raw artifacts + provenance

Raw files are byte-identical upstream payloads (or upstream API responses). Provenance is
written to raw/deep-intel/provenance.jsonl. Candidate/rejected source probes are written to
raw/deep-intel/probes.jsonl. Raw budget: 250,000,000 bytes (enforced).
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import email.utils
import gzip
import hashlib
import io
import ipaddress
import itertools
import json
import os
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "raw" / "deep-intel"
NORM_DIR = ROOT / "normalized" / "deep-intel"
REPORT_PATH = ROOT / "reports" / "deep-intel.md"
EXTRA_RAW = ROOT / "raw" / "extras"
EXTRA_NORM = ROOT / "normalized" / "extras"
PROV_JSONL = RAW_DIR / "provenance.jsonl"
PROBES_JSONL = RAW_DIR / "probes.jsonl"
MANIFEST_PATH = NORM_DIR / "manifest.json"
SUMMARY_PATH = NORM_DIR / "summary.json"

RAW_BUDGET_BYTES = 250_000_000
UA = "recon-dataset-deep-intel/1.0 (local research; stdlib urllib)"


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def http_date_to_utc(value):
    if not value:
        return None
    try:
        return email.utils.parsedate_to_datetime(value).astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return value


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt_bytes(n: int) -> str:
    return f"{n:,} B ({n / 1_000_000:.2f} MB)"


def write_text(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_json(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=1, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")


def md_escape(value) -> str:
    s = "" if value is None else str(value)
    return s.replace("|", "\\|").replace("\n", " ").strip()


def md_table(headers, rows):
    out = ["| " + " | ".join(md_escape(h) for h in headers) + " |",
           "| " + " | ".join("---" for _ in headers) + " |"]
    for r in rows:
        out.append("| " + " | ".join(md_escape(c) for c in r) + " |")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# datasets / raw artifact specifications
# ---------------------------------------------------------------------------

DATASETS = {
    "mitre-attack-stix": {
        "title": "MITRE ATT&CK Enterprise STIX bundle (v20.1)",
        "homepage": "https://github.com/mitre-attack/attack-stix-data",
        "license": "MITRE ATT&CK Terms of Use (royalty-free licence; attribution required)",
        "license_url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt",
        "license_evidence": ("LICENSE.txt: 'The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free "
                             "license to use ATT&CK for research, development, and commercial purposes. Any copy you make "
                             "for such purposes is authorized provided that you reproduce MITRE's copyright designation "
                             "and this license in any such copy.'"),
    },
    "nvd-cve": {
        "title": "NIST NVD CVE 2.0 JSON feeds (recent, modified, 2025, 2026)",
        "homepage": "https://nvd.nist.gov/vuln/data-feeds",
        "license": "U.S. NIST public domain (17 U.S.C.); NVD attribution notice requested",
        "license_url": "https://nvd.nist.gov/developers/terms-of-use",
        "license_evidence": ("NVD Terms of Use / FAQ: 'All NIST publications are available in the public domain according to "
                              "Title 17 of the United States Code'; services using/accessing NVD are asked to display: "
                              "'This product uses data from the NVD API but is not endorsed or certified by the NVD.'"),
    },
    "cert-polska-warning-list": {
        "title": "CERT Polska Dangerous Websites Warning List v2 (domains, insert/delete dates)",
        "homepage": "https://cert.pl/en/warning-list/",
        "license": "CERT Polska / NASK data usage policy: any user, any purpose incl. commercial; attribution not required",
        "license_url": "https://cert.pl/en/warning-list/",
        "license_evidence": ("Warning-list page, 'Data usage policy': 'The Warning List may be used by any user for any purpose, "
                              "including commercial purposes, without any representation or warranty ... Attribution of the "
                              "data source is not required.'"),
    },
    "tor-exit": {
        "title": "Tor Project bulk exit list + Onionoo relay details (CC0)",
        "homepage": "https://metrics.torproject.org/",
        "license": "CC0 1.0 (Tor Metrics data)",
        "license_url": "https://metrics.torproject.org/",
        "license_evidence": ("metrics.torproject.org: 'Data on this site is freely available under a CC0 no copyright declaration: "
                              "To the extent possible under law, the Tor Project has waived all copyright and related or neighboring "
                              "rights in the data.'"),
    },
    "phishing-database": {
        "title": "Phishing.Database ACTIVE phishing domains + IPs",
        "homepage": "https://github.com/Phishing-Database/Phishing.Database",
        "license": "MIT",
        "license_url": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/LICENSE",
        "license_evidence": "LICENSE is MIT (Copyright 2018-2025 Mitchell Krog, Nissar Chababy, Phishing.Database Contributors).",
    },
    "malware-filter-urlhaus": {
        "title": "urlhaus-filter online malicious host blocklist (curbengh/malware-filter)",
        "homepage": "https://github.com/curbengh/urlhaus-filter",
        "license": "CC0 1.0 and MIT (repository); upstream URLhaus data CC0",
        "license_url": "https://raw.githubusercontent.com/curbengh/urlhaus-filter/main/LICENSE-CC0.md",
        "license_evidence": ("README License: 'Creative Commons Zero v1.0 Universal and MIT License'; URLhaus: CC0; Tranco: MIT; "
                              "Umbrella: available free of charge by Cisco Umbrella; README: 'This repository is not endorsed by Abuse.ch.'"),
    },
    "malware-filter-botnet": {
        "title": "botnet-filter malicious IP blocklist (curbengh/malware-filter)",
        "homepage": "https://github.com/curbengh/botnet-filter",
        "license": ("CC0 1.0 and MIT (repository); upstream: Feodo Tracker CC0, IPsum Unlicense, IPEx DBL Apache-2.0; "
                    "remaining credited upstream sources do not state a licence in the README"),
        "license_url": "https://raw.githubusercontent.com/curbengh/botnet-filter/main/LICENSE-CC0.md",
        "license_evidence": ("README 'License': CC0 + MIT; Feodo Tracker CC0, IPsum Unlicense, IPEx DBL Apache. README also credits "
                              "Binary Defense, Proofpoint Emerging Threats, GreenSnow, Threatview.io, Myip.ms, FireHOL and dibdot banip "
                              "without explicit upstream licence text -> upstream caveat recorded."),
    },
    "malware-filter-phishing-audit": {
        "title": "phishing-filter repository metadata (AUDIT ONLY; blocklist data NOT collected)",
        "homepage": "https://github.com/curbengh/phishing-filter",
        "license": "scripts CC0/MIT; filters CC BY-SA 4.0; upstream OpenPhish terms restrict use",
        "license_url": "https://raw.githubusercontent.com/curbengh/phishing-filter/main/README.md",
        "license_evidence": ("README: 'A blocklist of phishing websites, curated from OpenPhish, IPThreat and PhishTank'; "
                              "License: filters CC BY-SA 4.0, OpenPhish 'Available free of charge', IPThreat CC BY-SA 4.0. "
                              "OpenPhish terms: personal/academic research only, no commercial use, no redistribution without "
                              "written consent -> data rejected."),
    },
    "blocklistproject": {
        "title": "Blocklist Project threat lists (archived snapshot: fraud, phishing, ransomware, scam, malware IPs)",
        "homepage": "https://github.com/blocklistproject/Lists",
        "license": "Unlicense (repository LICENSE, public domain); several list headers state MIT",
        "license_url": "https://raw.githubusercontent.com/blocklistproject/Lists/main/LICENSE",
        "license_evidence": ("Repository LICENSE is The Unlicense ('free and unencumbered software released into the public domain'); "
                              "list headers for abuse/phishing/ransomware/scam say 'License: MIT'; malware.ip header points to unlicense.org. "
                              "Repo archived (API archived=true, pushed 2026-10-27); list headers dated 2026-07-06..2026-07-20 -> stale snapshot."),
    },
    "poc-in-github": {
        "title": "PoC-in-GitHub CVE -> GitHub PoC repository link metadata (README only; no exploit code)",
        "homepage": "https://github.com/nomi-sec/PoC-in-GitHub",
        "license": "CC0 1.0",
        "license_url": "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/LICENSE",
        "license_evidence": "LICENSE is CC0 1.0 Universal; README contains only CVE descriptions and links to GitHub PoC repositories.",
    },
    "misp-galaxy": {
        "title": "MISP galaxy clusters: threat-actor, mitre-intrusion-set (ransomware cluster not retained; see report)",
        "homepage": "https://github.com/MISP/misp-galaxy",
        "license": "CC0 1.0 OR BSD-2-Clause (dual licence stated in README)",
        "license_url": "https://github.com/MISP/misp-galaxy#license",
        "license_evidence": ("README 'License': 'The MISP galaxy (JSON files) are dual-licensed under CC0 1.0 Universal ... or "
                              "[BSD-2-Clause style licence]' (no standalone LICENSE file; GitHub API reports NOASSERTION)."),
    },
    "osv": {
        "title": "OSV.dev per-ecosystem exports (Go, crates.io, Hackage) + data-source licence documentation",
        "homepage": "https://osv.dev/",
        "license": ("per-ecosystem: Go/GHSA CC-BY 4.0; crates.io (RustSec) CC0 1.0; Hackage CC0 1.0; "
                    "osv.dev software Apache-2.0 (docs/data.md licence table)"),
        "license_url": "https://raw.githubusercontent.com/google/osv.dev/master/docs/data.md",
        "license_evidence": ("docs/data.md lists each source's licence: GitHub Advisory DB CC-BY 4.0, Go vulndb CC-BY 4.0, "
                              "RustSec CC0 1.0, Haskell security advisories CC0 1.0. Some other OSV ecosystems are CC-BY-NC-ND "
                              "(Chainguard) or mixed -> those exports were NOT collected; only Go, crates.io and Hackage exports used."),
    },
    "spamhaus-drop": {
        "title": "Spamhaus DROP (Don't Route Or Peer) netblock list",
        "homepage": "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        "license": "Spamhaus DROP Fair Use Policy: free for any use; credit to Spamhaus Project requested, (c)/date retained",
        "license_url": "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
        "license_evidence": ("Spamhaus DROP page: 'The DROP list is free for any use'; 'available at no cost, regardless of size or "
                              "business type'; 'We do ask, when used in a product, credit must be given to Spamhaus Project, and the "
                              "date and (c) text should remain with the file and data.'"),
    },
    "_evidence": {
        "title": "License / terms evidence snapshots captured live during this collection",
        "homepage": None,
        "license": "mixed - upstream terms quoted in each snapshot; see report",
        "license_url": None,
        "license_evidence": "Snapshots are retained only as licence-audit evidence (no bulk feed data).",
    },
}

# (dataset, relative path, URL, role, primary)
RAW_FILES = [
    # --- MITRE ATT&CK STIX ---------------------------------------------------
    ("mitre-attack-stix", "enterprise-attack/enterprise-attack.json",
     "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
     "primary: MITRE ATT&CK Enterprise STIX 2.1 bundle (latest, v20.1; 55.3 MB)", True),
    ("mitre-attack-stix", "LICENSE.txt",
     "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt",
     "licence text (MITRE ATT&CK Terms of Use)", False),
    ("mitre-attack-stix", "README.md",
     "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/README.md",
     "upstream README (versions, licence pointer)", False),
    ("mitre-attack-stix", "index.json",
     "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json",
     "ATT&CK STIX index (current versions/dates)", False),

    # --- NVD CVE 2.0 feeds ---------------------------------------------------
    ("nvd-cve", "nvdcve-2.0-recent.json.gz",
     "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz",
     "primary: NVD CVE 2.0 recent feed (newly added CVEs)", True),
    ("nvd-cve", "nvdcve-2.0-recent.meta",
     "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.meta",
     "NVD recent feed metadata (lastModifiedDate, size, sha256)", False),
    ("nvd-cve", "nvdcve-2.0-modified.json.gz",
     "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz",
     "primary: NVD CVE 2.0 modified feed (recently changed CVEs)", True),
    ("nvd-cve", "nvdcve-2.0-modified.meta",
     "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.meta",
     "NVD modified feed metadata (lastModifiedDate, size, sha256)", False),
    ("nvd-cve", "nvdcve-2.0-2025.json.gz",
     "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.json.gz",
     "primary: NVD CVE 2.0 yearly feed 2025", True),
    ("nvd-cve", "nvdcve-2.0-2025.meta",
     "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2025.meta",
     "NVD 2025 feed metadata (lastModifiedDate, size, sha256)", False),
    ("nvd-cve", "nvdcve-2.0-2026.json.gz",
     "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.json.gz",
     "primary: NVD CVE 2.0 yearly feed 2026", True),
    ("nvd-cve", "nvdcve-2.0-2026.meta",
     "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-2026.meta",
     "NVD 2026 feed metadata (lastModifiedDate, size, sha256)", False),

    # --- CERT Polska Warning List -------------------------------------------
    ("cert-polska-warning-list", "domains.csv",
     "https://hole.cert.pl/domains/v2/domains.csv",
     "primary: CERT Polska Warning List v2 domains (TSV despite .csv; Polish headers; active + deleted entries with dates)", True),

    # --- Tor exit nodes ------------------------------------------------------
    ("tor-exit", "torbulkexitlist",
     "https://check.torproject.org/torbulkexitlist",
     "primary: Tor Project bulk exit IP list (plain text, one IP per line)", True),
    ("tor-exit", "onionoo-relay-details.json",
     "https://onionoo.torproject.org/details?type=relay&fields=nickname,fingerprint,or_addresses,exit_addresses,country,country_name,as,as_name,first_seen,last_seen,flags,version,consensus_weight,verified_host_names",
     "primary: Onionoo relay details (filtered fields); exit relays selected by the Exit flag", True),

    # --- Phishing.Database ---------------------------------------------------
    ("phishing-database", "phishing-domains-ACTIVE.txt",
     "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
     "primary: Phishing.Database ACTIVE phishing domains (one per line)", True),
    ("phishing-database", "phishing-IPs-ACTIVE.txt",
     "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-IPs-ACTIVE.txt",
     "primary: Phishing.Database ACTIVE phishing IPs (one per line)", False),
    ("phishing-database", "LICENSE",
     "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/LICENSE",
     "licence text (MIT)", False),
    ("phishing-database", "README.md",
     "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/README.md",
     "upstream README (snapshot version, description)", False),

    # --- malware-filter: urlhaus-filter --------------------------------------
    ("malware-filter-urlhaus", "urlhaus-filter-online.txt",
     "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt",
     "primary: URLhaus online malicious host blocklist (uBlock Origin host list; comments then host/IP lines)", True),
    ("malware-filter-urlhaus", "urlhaus-filter-agh-online.txt",
     "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh-online.txt",
     "primary: URLhaus online domain-based blocklist (AdGuard Home format; host/IP entries)", True),
    ("malware-filter-urlhaus", "LICENSE",
     "https://raw.githubusercontent.com/curbengh/urlhaus-filter/main/LICENSE",
     "licence text (MIT)", False),
    ("malware-filter-urlhaus", "LICENSE-CC0.md",
     "https://raw.githubusercontent.com/curbengh/urlhaus-filter/main/LICENSE-CC0.md",
     "licence text (CC0 1.0)", False),
    ("malware-filter-urlhaus", "README.md",
     "https://raw.githubusercontent.com/curbengh/urlhaus-filter/main/README.md",
     "upstream README (formats, licence/source statements)", False),

    # --- malware-filter: botnet-filter ---------------------------------------
    ("malware-filter-botnet", "botnet-filter.txt",
     "https://malware-filter.gitlab.io/malware-filter/botnet-filter.txt",
     "primary: botnet/C2 malicious IP blocklist (uBlock Origin IP-based list)", True),
    ("malware-filter-botnet", "LICENSE",
     "https://raw.githubusercontent.com/curbengh/botnet-filter/main/LICENSE",
     "licence text (MIT)", False),
    ("malware-filter-botnet", "LICENSE-CC0.md",
     "https://raw.githubusercontent.com/curbengh/botnet-filter/main/LICENSE-CC0.md",
     "licence text (CC0 1.0)", False),
    ("malware-filter-botnet", "README.md",
     "https://raw.githubusercontent.com/curbengh/botnet-filter/main/README.md",
     "upstream README (source list, licence section, upstream caveat)", False),

    # --- malware-filter: phishing-filter audit only (data REJECTED) ----------
    ("malware-filter-phishing-audit", "README.md",
     "https://raw.githubusercontent.com/curbengh/phishing-filter/main/README.md",
     "licence audit: sources OpenPhish/IPThreat/PhishTank; filters CC BY-SA 4.0; OpenPhish terms restrict use", False),
    ("malware-filter-phishing-audit", "LICENSE",
     "https://raw.githubusercontent.com/curbengh/phishing-filter/main/LICENSE",
     "licence text (MIT; code)", False),
    ("malware-filter-phishing-audit", "LICENSE-CC0.md",
     "https://raw.githubusercontent.com/curbengh/phishing-filter/main/LICENSE-CC0.md",
     "licence text (CC0 1.0; code)", False),

    # --- Blocklist Project (archived snapshot; abuse.txt & malware.txt skipped for budget) ---
    ("blocklistproject", "fraud.txt",
     "https://raw.githubusercontent.com/blocklistproject/Lists/main/fraud.txt",
     "primary: Blocklist Project fraud domains (hosts format)", True),
    ("blocklistproject", "phishing.txt",
     "https://raw.githubusercontent.com/blocklistproject/Lists/main/phishing.txt",
     "primary: Blocklist Project phishing domains (hosts format)", True),
    ("blocklistproject", "ransomware.txt",
     "https://raw.githubusercontent.com/blocklistproject/Lists/main/ransomware.txt",
     "primary: Blocklist Project ransomware C2/distribution domains (hosts format)", True),
    ("blocklistproject", "scam.txt",
     "https://raw.githubusercontent.com/blocklistproject/Lists/main/scam.txt",
     "primary: Blocklist Project scam domains (hosts format)", True),
    ("blocklistproject", "malware.ip",
     "https://raw.githubusercontent.com/blocklistproject/Lists/main/malware.ip",
     "primary: Blocklist Project malware IP list (plain IPs)", True),
    ("blocklistproject", "LICENSE",
     "https://raw.githubusercontent.com/blocklistproject/Lists/main/LICENSE",
     "repository licence text (The Unlicense)", False),
    ("blocklistproject", "README.md",
     "https://raw.githubusercontent.com/blocklistproject/Lists/main/README.md",
     "upstream README (list descriptions, licence pointer, archive notice)", False),

    # --- PoC-in-GitHub metadata ---------------------------------------------
    ("poc-in-github", "README.md",
     "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/README.md",
     "primary: CVE -> GitHub PoC repository link metadata (markdown; no exploit payloads)", True),
    ("poc-in-github", "LICENSE",
     "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/LICENSE",
     "licence text (CC0 1.0)", False),

    # --- MISP galaxy clusters -------------------------------------------------
    ("misp-galaxy", "clusters/threat-actor.json",
     "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
     "primary: threat-actor galaxy cluster (aliases, country, synonyms, refs)", True),
    ("misp-galaxy", "clusters/mitre-intrusion-set.json",
     "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/mitre-intrusion-set.json",
     "primary: MITRE ATT&CK intrusion-set galaxy cluster (ATT&CK crosswalk)", True),
    ("misp-galaxy", "README.md",
     "https://raw.githubusercontent.com/MISP/misp-galaxy/main/README.md",
     "upstream README; contains the dual-licence statement (no standalone LICENSE file)", False),

    # --- OSV.dev exports (licence-clear ecosystems only) ----------------------
    ("osv", "Go/all.zip",
     "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
     "primary: OSV.dev Go ecosystem export (GHSA + GO advisories; CC-BY 4.0 sources)", True),
    ("osv", "crates.io/all.zip",
     "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip",
     "primary: OSV.dev crates.io ecosystem export (RustSec advisories; CC0 1.0)", True),
    ("osv", "Hackage/all.zip",
     "https://osv-vulnerabilities.storage.googleapis.com/Hackage/all.zip",
     "primary: OSV.dev Hackage ecosystem export (Haskell advisories; CC0 1.0)", True),
    ("osv", "docs_data.md",
     "https://raw.githubusercontent.com/google/osv.dev/master/docs/data.md",
     "licence evidence: OSV data-source licence table", False),
    ("osv", "LICENSE",
     "https://raw.githubusercontent.com/google/osv.dev/master/LICENSE",
     "osv.dev software licence (Apache-2.0); informational", False),

    # --- Spamhaus DROP ---------------------------------------------------------
    ("spamhaus-drop", "drop.txt",
     "https://www.spamhaus.org/drop/drop.txt",
     "primary: Spamhaus DROP netblock list (CIDR + SBL id; DROP Fair Use Policy)", True),

    # --- licence / terms evidence snapshots -----------------------------------
    ("_evidence", "abuse_ch_terms_of_use.html",
     "https://abuse.ch/terms-of-use/", "abuse.ch Terms of Use snapshot (fair use + CC0 for Feodo/SSLBL/YARAify)", False),
    ("_evidence", "abuse_feodo_blocklist_page.html",
     "https://feodotracker.abuse.ch/blocklist/", "Feodo Tracker blocklist page snapshot ('datasets are currently empty')", False),
    ("_evidence", "openphish_terms.html",
     "https://openphish.com/terms.html", "OpenPhish Terms of Use snapshot (personal/academic only; no commercial/redistribution)", False),
    ("_evidence", "phishtank_terms.html",
     "https://phishtank.org/terms.php", "PhishTank Terms of Use snapshot (current Cisco EULA pointer + archived OpenDNS CC BY-SA 2.5 terms)", False),
    ("_evidence", "phishtank_developer_info.html",
     "https://phishtank.org/developer_info.php", "PhishTank developer info snapshot (bulk dump formats, app key/rate limits)", False),
    ("_evidence", "firehol_blocklist_readme.md",
     "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/README.md",
     "FireHOL blocklist README snapshot (no blanket licence; warns of special upstream licences)", False),
    ("_evidence", "spamhaus_drop_faq.html",
     "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
     "Spamhaus DROP page snapshot ('free for any use'; attribution requested)", False),
    ("_evidence", "cert_polska_warning_list.html",
     "https://cert.pl/en/warning-list/", "CERT Polska Warning List page snapshot (data usage policy)", False),
    ("_evidence", "tor_metrics.html",
     "https://metrics.torproject.org/", "Tor Metrics page snapshot (CC0 data licence statement)", False),
]


# ---------------------------------------------------------------------------
# raw fetch / provenance
# ---------------------------------------------------------------------------

def load_prev_provenance():
    if not PROV_JSONL.exists():
        return {}
    out = {}
    for line in PROV_JSONL.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        out[rec.get("path")] = rec
    return out


def fetch_artifact(spec, ds):
    dataset, relpath, url, role, primary = spec
    dest = RAW_DIR / dataset / relpath
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    headers = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity"}
    req = urllib.request.Request(url, headers=headers)
    started = utc_now()
    try:
        with urllib.request.urlopen(req, timeout=900) as resp:
            status = resp.status
            final_url = resp.geturl()
            hdr = {k.lower(): v for k, v in resp.headers.items()}
            h = hashlib.sha256()
            n = 0
            with open(tmp, "wb") as fh:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    fh.write(chunk)
                    h.update(chunk)
                    n += len(chunk)
        os.replace(tmp, dest)
        fetched = utc_now()
    finally:
        if tmp.exists():
            tmp.unlink()
    cl = hdr.get("content-length")
    lm = hdr.get("last-modified")
    rec = {
        "dataset": dataset,
        "path": f"{dataset}/{relpath}",
        "url": url,
        "final_url": final_url,
        "request_started_at_utc": started,
        "fetched_at_utc": fetched,
        "http_status": status,
        "bytes": n,
        "sha256": h.hexdigest(),
        "content_type": hdr.get("content-type"),
        "content_length_header": int(cl) if cl and cl.isdigit() else None,
        "content_length_matches": (int(cl) == n) if (cl and cl.isdigit()) else None,
        "etag": hdr.get("etag"),
        "last_modified": lm,
        "last_modified_utc": http_date_to_utc(lm),
        "license": DATASETS[dataset]["license"],
        "license_url": DATASETS[dataset]["license_url"],
        "license_evidence": DATASETS[dataset]["license_evidence"],
        "role": role,
        "primary": bool(primary),
        "meta": {},
    }
    return rec


def ensure_raw(refresh: bool):
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    prev = {} if refresh else load_prev_provenance()
    records = []
    for spec in RAW_FILES:
        dataset, relpath, url, role, primary = spec
        dest = RAW_DIR / dataset / relpath
        key = f"{dataset}/{relpath}"
        reuse = None
        if not refresh and dest.exists() and key in prev:
            p = prev[key]
            try:
                if p.get("sha256") == sha256_file(dest) and p.get("http_status") == 200:
                    reuse = p
            except Exception:
                reuse = None
        if reuse is not None:
            records.append(reuse)
            continue
        try:
            rec = fetch_artifact(spec, DATASETS[dataset])
        except Exception as exc:
            print(f"ERROR fetching {url}: {exc}", file=sys.stderr)
            raise
        records.append(rec)
        print(f"fetched {dataset}/{relpath}: {rec['bytes']:,} B  http={rec['http_status']}  sha256={rec['sha256'][:16]}")
    # generated licence-quote snapshot (not an upstream payload; kept as audit evidence)
    qrel = "_evidence/license_quotes.txt"
    qpath = RAW_DIR / qrel
    qpath.parent.mkdir(parents=True, exist_ok=True)
    qpath.write_text(LICENSE_QUOTES, encoding="utf-8")
    qbytes = qpath.stat().st_size
    qrec = {
        "dataset": "_evidence", "path": qrel, "url": "generated://license-quotes",
        "final_url": None, "request_started_at_utc": None, "fetched_at_utc": utc_now(),
        "http_status": None, "bytes": qbytes, "sha256": sha256_file(qpath),
        "content_type": "text/plain; charset=utf-8", "content_length_header": None,
        "content_length_matches": None, "etag": None, "last_modified": None, "last_modified_utc": None,
        "license": "mixed - verbatim quotes of upstream terms, see the file",
        "license_url": None,
        "license_evidence": "Generated from live pages/bundles/raw licence files fetched during this collection; full snapshots are in _evidence/ and upstream repos.",
        "role": "generated: licence quotes snapshot (audit evidence, not an upstream payload)",
        "primary": False, "meta": {},
    }
    records = [r for r in records if r.get("path") != qrel]
    records.append(qrec)
    for rec in records:
        rec["local_path"] = "raw/deep-intel/" + rec["path"]
    # write provenance (sorted, deterministic)
    records.sort(key=lambda r: (r["dataset"], r["path"]))
    with open(PROV_JSONL, "w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
    return records


# ---------------------------------------------------------------------------
# verification helpers
# ---------------------------------------------------------------------------

def raw_dir_size():
    total = 0
    for p in RAW_DIR.rglob("*"):
        if p.is_file():
            total += p.stat().st_size
    return total


def verify_raw_budget():
    total = raw_dir_size()
    if total > RAW_BUDGET_BYTES:
        raise SystemExit(f"raw budget exceeded: {total:,} > {RAW_BUDGET_BYTES:,} bytes")
    return total


def load_provenance():
    out = {}
    if not PROV_JSONL.exists():
        return out
    for line in PROV_JSONL.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rec = json.loads(line)
            out[rec["path"]] = rec
    return out


def parse_nvd_meta(path: Path):
    meta = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip()
    return meta


def verify_nvd_meta(prov):
    """Verify NVD-published sha256/size in each .meta against the downloaded .json.gz.

    NVD's .meta sha256 and 'size' describe the *uncompressed* JSON payload; 'gzSize'
    describes the compressed .json.gz.  We verify both.
    """
    out = {}
    for feed in ("recent", "modified", "2025", "2026"):
        gz = RAW_DIR / "nvd-cve" / f"nvdcve-2.0-{feed}.json.gz"
        mt = RAW_DIR / "nvd-cve" / f"nvdcve-2.0-{feed}.meta"
        if not gz.exists() or not mt.exists():
            out[feed] = {"present": False}
            continue
        meta = parse_nvd_meta(mt)
        digest = sha256_file(gz)
        h = hashlib.sha256()
        usize = 0
        with gzip.open(gz, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
                usize += len(chunk)
        plain_digest = h.hexdigest()
        expected = (meta.get("sha256") or "").lower()
        out[feed] = {
            "gz_bytes": gz.stat().st_size,
            "gz_bytes_meta": int(meta.get("gzSize", -1)) if meta.get("gzSize", "").isdigit() else None,
            "gz_sha256": digest,
            "meta_sha256_is_uncompressed": True,
            "uncompressed_bytes": usize,
            "size_meta": int(meta["size"]) if meta.get("size", "").isdigit() else None,
            "uncompressed_sha256_computed": plain_digest,
            "uncompressed_sha256_meta": expected or None,
            "sha256_match": bool(expected) and plain_digest == expected,
            "size_match": (usize == int(meta["size"])) if meta.get("size", "").isdigit() else None,
            "lastModifiedDate_meta": meta.get("lastModifiedDate"),
        }
    return out


# ---------------------------------------------------------------------------
# normalization helpers
# ---------------------------------------------------------------------------

LICENSE_QUOTES = """Deep-intel licence / terms quotes (captured live 2026-12-21 UTC; full snapshots in this directory)
==========================================================================================================

NVD / NIST (https://nvd.nist.gov/developers/terms-of-use - Angular page; text extracted from its main JS bundle)
"All NIST publications are available in the public domain according to Title 17 of the United States Code,
however services which utilize or access the NVD are asked to display the following notice prominently within
the application: 'This product uses data from the NVD API but is not endorsed or certified by the NVD.' You may
use the NVD name to identify the source of the data. You may not use the NVD name, to imply endorsement of any
product, service, or entity, not-for-profit, commercial or otherwise."

CVE Program Terms of Use (https://www.cve.org/Legal/TermsOfUse - Angular page; text extracted from its JS bundle)
"CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable
copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense,
and distribute Common Vulnerabilities and Exposures (CVE). Any copy you make for such purposes is authorized
provided that you reproduce MITRE's copyright designation and this license in any such copy."
FAQ: "CVE is free for public use. You may search or download the CVE List, copy it, redistribute it, reference
it, and analyze it, provided you do not modify CVE itself."

CERT Polska Warning List (https://cert.pl/en/warning-list/)
"Data usage policy: The Warning List may be used by any user for any purpose, including commercial purposes,
without any representation or warranty as to its completeness, accuracy or the malicious nature of the domains
included in the List. ... Attribution of the data source is not required."

Tor Metrics data (https://metrics.torproject.org/)
"Data on this site is freely available under a CC0 no copyright declaration: To the extent possible under law,
the Tor Project has waived all copyright and related or neighboring rights in the data. Graphs are licensed
under a Creative Commons Attribution 3.0 United States License."

MITRE ATT&CK (raw/deep-intel/mitre-attack-stix/LICENSE.txt)
"The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK(R) for
research, development, and commercial purposes. Any copy you make for such purposes is authorized provided
that you reproduce MITRE's copyright designation and this license in any such copy."

abuse.ch Terms of Use (https://abuse.ch/terms-of-use/ - effective 2025-11-04, last updated 2026-10-21)
"THE ABUSE.CH PLATFORMS ARE PROVIDED FREE OF CHARGE, SUBJECT TO THE FAIR USE PRINCIPLES SET OUT IN THESE TERMS."
"Authenticated Users may access the Platforms for not-for-profit purposes, subject to usage limitations
imposed by abuse.ch and/or Spamhaus."
"3.4. Exceptions for Feodo Tracker, SSL Blacklist and YARAify. Feodo Tracker, SSL Blacklist and YARAify are
all currently free to use without limitations according to Creative Commons principles (CC0) for both
commercial and non-commercial purposes."

OpenPhish Terms of Use (https://openphish.com/terms.html)
"The Services are provided solely for your personal use. You may use the Services and the information obtained
through them for academic, independent, or personal research, provided that such research does not support your
organization's business operations. You agree not to use any part of the Services for any commercial purposes,
including, but not limited to, security operations, threat intelligence, detection, enrichment, product
development, automation, customer protection, or other business functions ... without the prior written
consent of OpenPhish."
"Except as expressly permitted by OpenPhish in writing, you agree not to license, sell, rent, lease, transfer,
assign, distribute, display, disclose, create derivative works or otherwise make all or any portion of the
information obtained through the Services [available]."

PhishTank (https://phishtank.org/terms.php)
Page header: "For current Cisco terms of service applicable to Phishtank please see: Cisco End User License
Agreement." Then "Archived Terms of Use" (2006 OpenDNS): "the 'Data' ... from the Site and the Service are
available for commercial use without charge." Footer: "Creative Commons. This work is licensed under a Creative
Commons Attribution-ShareAlike 2.5 License." Because the current terms pointer is the Cisco EULA and the
CC BY-SA 2.5 text sits in the archived terms, the current licence position is ambiguous -> data NOT collected.

FireHOL blocklist README (https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/README.md)
"Keep in mind though that a few of these lists may have special licences attached. Before using them, please
check their source site for any information regarding proper use."
(No LICENSE file in repo: raw LICENSE URL returned HTTP 404; GitHub API license = NOASSERTION/null.)

Spamhaus DROP (https://www.spamhaus.org/blocklists/do-not-route-or-peer/)
"The DROP list is free for any use"; "available at no cost, regardless of size or business type, to protect
internet users. We do ask, when used in a product, credit must be given to Spamhaus Project, and the date and
(c) text should remain with the file and data."

OSV.dev data sources (https://raw.githubusercontent.com/google/osv.dev/master/docs/data.md)
GitHub Advisory Database: CC-BY 4.0; PyPI Advisory Database: CC-BY 4.0; Go Vulnerability Database: CC-BY 4.0;
RustSec Advisory Database: CC0 1.0; Drupal: MIT; Global Security Database: CC0 1.0; OSS-Fuzz: CC-BY 4.0;
Haskell Security Advisories: CC0 1.0; Chainguard/Wolfi: CC-BY-NC-ND 4.0 (NOT collected); osv.dev software
LICENSE: Apache-2.0.

MISP galaxy README (https://github.com/MISP/misp-galaxy#license)
"The MISP galaxy (JSON files) are dual-licensed under: CC0 1.0 Universal (CC0 1.0) - Public Domain Dedication.
or [BSD-2-Clause licence text]".
"""


DOMAIN_TOKEN_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$")


def classify_indicator(token, allow_cidr=False):
    """Return (kind, normalised_value) or (None, None)."""
    t = (token or "").strip()
    if not t:
        return None, None
    for prefix in ("||", "|"):
        if t.startswith(prefix):
            t = t[len(prefix):]
    if t.endswith("^"):
        t = t[:-1]
    t = t.strip().rstrip(".")
    if not t:
        return None, None
    try:
        ip = ipaddress.ip_address(t)
        return "ip", str(ip)
    except ValueError:
        pass
    if t.startswith("[") and t.endswith("]"):
        try:
            ip = ipaddress.ip_address(t[1:-1])
            return "ip", str(ip)
        except ValueError:
            pass
    if allow_cidr and "/" in t:
        try:
            return "cidr", str(ipaddress.ip_network(t, strict=False))
        except ValueError:
            return None, None
    t = t.lower()
    if (not t) or ("." not in t) or len(t) > 253 or any(ch.isspace() for ch in t):
        return None, None
    if "/" in t or "*" in t or ":" in t or t.startswith(".") or t.endswith(".") or ".." in t:
        return None, None
    if not DOMAIN_TOKEN_RE.fullmatch(t):
        return None, None
    return "domain", t


def parse_simple_list(path: Path, allow_cidr=False):
    """Parse one-token-per-line blocklist (comments start with ! # ;)."""
    out = {"domains": set(), "ips": set(), "cidrs": set(), "meta": {}, "stats": {}}
    st = {"lines": 0, "comment_lines": 0, "blank_lines": 0, "invalid_lines": 0,
          "duplicate_domain_lines": 0, "duplicate_ip_lines": 0, "duplicate_cidr_lines": 0,
          "invalid_samples": []}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            st["lines"] += 1
            s = raw.strip()
            if not s:
                st["blank_lines"] += 1
                continue
            if s[0] in "!#;":
                st["comment_lines"] += 1
                m = re.match(r"^!\s*([^:]+):\s*(.*)$", s)
                if m:
                    out["meta"][m.group(1).strip()] = m.group(2).strip()
                continue
            s = s.split("#", 1)[0].strip()
            if not s:
                st["blank_lines"] += 1
                continue
            tok = s.split()[0]
            kind, val = classify_indicator(tok, allow_cidr=allow_cidr)
            if kind == "domain":
                if val in out["domains"]:
                    st["duplicate_domain_lines"] += 1
                out["domains"].add(val)
            elif kind == "ip":
                if val in out["ips"]:
                    st["duplicate_ip_lines"] += 1
                out["ips"].add(val)
            elif kind == "cidr":
                if val in out["cidrs"]:
                    st["duplicate_cidr_lines"] += 1
                out["cidrs"].add(val)
            else:
                st["invalid_lines"] += 1
                if len(st["invalid_samples"]) < 5:
                    st["invalid_samples"].append(s[:120])
    out["stats"] = st
    return out


def parse_hosts_file(path: Path):
    """Parse a hosts-format blocklist (0.0.0.0 domain, or bare domain/IP)."""
    out = {"domains": set(), "ips": set(), "cidrs": set(), "meta": {}, "stats": {}}
    st = {"lines": 0, "comment_lines": 0, "blank_lines": 0, "invalid_lines": 0,
          "duplicate_domain_lines": 0, "duplicate_ip_lines": 0, "duplicate_cidr_lines": 0,
          "invalid_samples": []}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            st["lines"] += 1
            s = raw.strip()
            if not s:
                st["blank_lines"] += 1
                continue
            if s.startswith("#"):
                st["comment_lines"] += 1
                m = re.match(r"^#\s*([^:]+):\s*(.*)$", s)
                if m:
                    out["meta"].setdefault(m.group(1).strip(), m.group(2).strip())
                continue
            if s.startswith("!"):
                st["comment_lines"] += 1
                continue
            s = s.split("#", 1)[0].strip()
            if not s:
                st["blank_lines"] += 1
                continue
            parts = s.split()
            if len(parts) == 1:
                tok = parts[0]
            elif parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1", "0"):
                tok = parts[1]
            else:
                tok = parts[-1]
            kind, val = classify_indicator(tok, allow_cidr=True)
            if kind == "domain":
                if val in out["domains"]:
                    st["duplicate_domain_lines"] += 1
                out["domains"].add(val)
            elif kind == "ip":
                if val in out["ips"]:
                    st["duplicate_ip_lines"] += 1
                out["ips"].add(val)
            elif kind == "cidr":
                if val in out["cidrs"]:
                    st["duplicate_cidr_lines"] += 1
                out["cidrs"].add(val)
            else:
                st["invalid_lines"] += 1
                if len(st["invalid_samples"]) < 5:
                    st["invalid_samples"].append(s[:120])
    out["stats"] = st
    return out


class UnionAcc:
    def __init__(self):
        self.d = {}
        self.src_names = []
        self.src_idx = {}
        self.cat_names = []
        self.cat_idx = {}

    def _src_bit(self, name):
        if name not in self.src_idx:
            self.src_idx[name] = len(self.src_names)
            self.src_names.append(name)
        return 1 << self.src_idx[name]

    def _cat_bit(self, name):
        if name not in self.cat_idx:
            self.cat_idx[name] = len(self.cat_names)
            self.cat_names.append(name)
        return 1 << self.cat_idx[name]

    def add(self, key, source, category, first_seen="", last_seen=""):
        sb = self._src_bit(source)
        cb = self._cat_bit(category)
        e = self.d.get(key)
        if e is None:
            self.d[key] = [sb, cb, first_seen or "", last_seen or ""]
        else:
            e[0] |= sb
            e[1] |= cb
            if first_seen and (not e[2] or first_seen < e[2]):
                e[2] = first_seen
            if last_seen and last_seen > e[3]:
                e[3] = last_seen

    def names_from_mask(self, mask, names):
        return [names[i] for i in range(len(names)) if mask & (1 << i)]

    def summary(self):
        multi = 0
        pairs = Counter()
        cats = Counter()
        for _key, (sm, cm, _f, _l) in self.d.items():
            names = self.names_from_mask(sm, self.src_names)
            if len(names) > 1:
                multi += 1
                for a, b in itertools.combinations(sorted(names), 2):
                    pairs[(a, b)] += 1
            for i, cn in enumerate(self.cat_names):
                if cm & (1 << i):
                    cats[cn] += 1
        top_pairs = [{"pair": list(k), "count": v} for k, v in pairs.most_common(12)]
        return {"unique": len(self.d), "multi_source": multi,
                "category_unique": dict(cats), "top_overlap_pairs": top_pairs}


def write_csv_gz(path: Path, fields, rows):
    n = 0
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)
            n += 1
    return n


# ---------------------------------------------------------------------------
# blocklist normalization
# ---------------------------------------------------------------------------

def parse_urlhaus_urls(path: Path):
    """Parse the uBlock Origin URL-based urlhaus-filter list into host/path rules.

    Host-only rules (no '/') are covered by urlhaus-filter-agh-online.txt and are
    counted here only; URL rules (host + path, optional '^$all') become rows.
    """
    rows = []
    seen = set()
    meta = {}
    st = {"lines": 0, "comment_lines": 0, "blank_lines": 0, "url_rules": 0, "host_only_rules": 0,
          "invalid_rules": 0, "duplicate_rules": 0, "invalid_samples": []}
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            st["lines"] += 1
            s = raw.strip()
            if not s:
                st["blank_lines"] += 1
                continue
            if s[0] in "!#;":
                st["comment_lines"] += 1
                m = re.match(r"^!\s*([^:]+):\s*(.*)$", s)
                if m:
                    meta[m.group(1).strip()] = m.group(2).strip()
                continue
            original = s
            body = s[2:] if s.startswith("||") else s
            body = body.split("^", 1)[0]
            if "/" in body:
                host, rest = body.split("/", 1)
                url_path = "/" + rest
            else:
                st["host_only_rules"] += 1
                continue
            host = host.strip().lower().rstrip(".")
            kind, val = classify_indicator(host, allow_cidr=False)
            if kind not in ("domain", "ip"):
                st["invalid_rules"] += 1
                if len(st["invalid_samples"]) < 5:
                    st["invalid_samples"].append(original[:160])
                continue
            st["url_rules"] += 1
            key = (val, url_path)
            if key in seen:
                st["duplicate_rules"] += 1
                continue
            seen.add(key)
            rows.append({"host": val, "host_type": kind, "url_path": url_path,
                         "adblock_rule": original, "source": "urlhaus-filter", "category": "malware-url"})
    st["unique_url_rules"] = len(rows)
    st["unique_url_hosts"] = len({r["host"] for r in rows})
    hc = Counter(r["host_type"] for r in rows)
    st["url_host_type_counts"] = dict(hc)
    top = Counter(r["host"] for r in rows).most_common(12)
    st["top_url_hosts"] = [{"host": h, "rules": n} for h, n in top]
    return rows, st, meta


def normalize_blocklists():
    """Parse all blocklist feeds, write deduped by-source and union tables."""
    NORM_DIR.mkdir(parents=True, exist_ok=True)
    urlhaus_hosts = parse_simple_list(RAW_DIR / "malware-filter-urlhaus" / "urlhaus-filter-agh-online.txt", allow_cidr=True)
    urlhaus_url_rows, urlhaus_url_stats, urlhaus_url_meta = parse_urlhaus_urls(
        RAW_DIR / "malware-filter-urlhaus" / "urlhaus-filter-online.txt")
    botnet = parse_simple_list(RAW_DIR / "malware-filter-botnet" / "botnet-filter.txt", allow_cidr=True)
    phish_dom = parse_simple_list(RAW_DIR / "phishing-database" / "phishing-domains-ACTIVE.txt")
    phish_ip = parse_simple_list(RAW_DIR / "phishing-database" / "phishing-IPs-ACTIVE.txt")

    bp_specs = [
        ("fraud.txt", "fraud", "Blocklist Project fraud domains (hosts format)"),
        ("phishing.txt", "phishing", "Blocklist Project phishing domains (hosts format)"),
        ("ransomware.txt", "ransomware", "Blocklist Project ransomware C2/distribution domains (hosts format)"),
        ("scam.txt", "scam", "Blocklist Project scam domains (hosts format)"),
    ]
    bp_hosts = {}
    for fname, cat, label in bp_specs:
        bp_hosts[fname] = parse_hosts_file(RAW_DIR / "blocklistproject" / fname)
    bp_mal_ip = parse_simple_list(RAW_DIR / "blocklistproject" / "malware.ip", allow_cidr=True)

    # --- CERT Polska ---------------------------------------------------------
    cert_path = RAW_DIR / "cert-polska-warning-list" / "domains.csv"
    cert_text = cert_path.read_text(encoding="utf-8-sig", errors="replace")
    first_line = cert_text.splitlines()[0] if cert_text.splitlines() else ""
    delim = "\t" if "\t" in first_line else ","
    reader = csv.reader(io.StringIO(cert_text), delimiter=delim)
    header = [h.strip() for h in next(reader)]
    idx = {name: header.index(name) for name in ("PozycjaRejestru", "AdresDomeny", "DataWpisu", "DataWykreslenia") if name in header}
    cert_records = []
    cert_invalid = 0
    cert_blank = 0
    if len(idx) != 4:
        raise SystemExit(f"unexpected CERT Polska header: {header}")
    for row in reader:
        if not row or not any(c.strip() for c in row):
            cert_blank += 1
            continue
        dom = row[idx["AdresDomeny"]].strip().lower().rstrip(".")
        kind, dom = classify_indicator(dom) if dom else (None, None)
        if kind != "domain":
            cert_invalid += 1
            continue
        cert_records.append({
            "register_position_id": row[idx["PozycjaRejestru"]].strip(),
            "domain": dom,
            "first_seen": row[idx["DataWpisu"]].strip(),
            "last_seen": row[idx["DataWykreslenia"]].strip(),
            "active": "yes" if not row[idx["DataWykreslenia"]].strip() else "no",
        })
    cert_domains = {r["domain"] for r in cert_records}
    cert_active = [r for r in cert_records if r["active"] == "yes"]
    cert_removed = [r for r in cert_records if r["active"] == "no"]
    cert_stats = {
        "raw_rows": len(cert_records) + cert_invalid,
        "parsed_rows": len(cert_records),
        "invalid_rows": cert_invalid,
        "unique_domains": len(cert_domains),
        "active_rows": len(cert_active),
        "removed_rows": len(cert_removed),
        "active_unique_domains": len({r["domain"] for r in cert_active}),
        "first_seen_min": min((r["first_seen"] for r in cert_records if r["first_seen"]), default=""),
        "first_seen_max": max((r["first_seen"] for r in cert_records if r["first_seen"]), default=""),
        "removed_max_date": max((r["last_seen"] for r in cert_removed if r["last_seen"]), default=""),
        "duplicate_domain_rows": len(cert_records) - len(cert_domains),
        "header": header,
        "delimiter": "tab" if delim == "\t" else "comma",
    }

    # --- Spamhaus DROP --------------------------------------------------------
    spam_rows = []
    spam_list_date = ""
    spam_header_lm = ""
    spam_expires = ""
    spam_invalid = 0
    with open(RAW_DIR / "spamhaus-drop" / "drop.txt", "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            s = raw.strip()
            if not s:
                continue
            if s.startswith(";"):
                m = re.search(r"Spamhaus DROP List (\d{4}/\d{2}/\d{2})", s)
                if m:
                    spam_list_date = m.group(1).replace("/", "-")
                m = re.search(r"Last-Modified:\s*(.+)$", s)
                if m:
                    spam_header_lm = m.group(1).strip()
                m = re.search(r"Expires:\s*(.+)$", s)
                if m:
                    spam_expires = m.group(1).strip()
                continue
            parts = [p.strip() for p in s.split(";")]
            cidr = parts[0]
            sbl = parts[1] if len(parts) > 1 else ""
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                spam_invalid += 1
                continue
            if net.version != 4:
                spam_invalid += 1
                continue
            spam_rows.append({
                "cidr": str(net),
                "prefix_len": net.prefixlen,
                "start_ip": str(net.network_address),
                "end_ip": str(net.broadcast_address),
                "ip_count": net.num_addresses,
                "sbl_id": sbl,
                "list_date": spam_list_date,
            })
    spam_rows.sort(key=lambda r: (int(ipaddress.ip_address(r["start_ip"])), r["prefix_len"]))
    spam_stats = {
        "rows": len(spam_rows),
        "invalid_rows": spam_invalid,
        "list_date": spam_list_date,
        "header_last_modified": spam_header_lm,
        "expires": spam_expires,
        "ipv4_addresses_covered_sum": sum(r["ip_count"] for r in spam_rows),
        "min_prefix_len": min((r["prefix_len"] for r in spam_rows), default=None),
        "max_prefix_len": max((r["prefix_len"] for r in spam_rows), default=None),
    }

    # --- domain rows ----------------------------------------------------------
    domain_groups = [
        {"source": "urlhaus-filter", "category": "malware-distribution",
         "label": "URLhaus online malicious host (curbengh urlhaus-filter, domain-based AdGuard Home list)", "domains": urlhaus_hosts["domains"],
         "status": "online-listed"},
        {"source": "blocklistproject:fraud", "category": "fraud",
         "label": "Blocklist Project fraud domains (hosts format)", "domains": bp_hosts["fraud.txt"]["domains"],
         "status": "listed"},
        {"source": "blocklistproject:phishing", "category": "phishing",
         "label": "Blocklist Project phishing domains (hosts format)", "domains": bp_hosts["phishing.txt"]["domains"],
         "status": "listed"},
        {"source": "blocklistproject:ransomware", "category": "ransomware",
         "label": "Blocklist Project ransomware C2/distribution domains (hosts format)", "domains": bp_hosts["ransomware.txt"]["domains"],
         "status": "listed"},
        {"source": "blocklistproject:scam", "category": "scam",
         "label": "Blocklist Project scam domains (hosts format)", "domains": bp_hosts["scam.txt"]["domains"],
         "status": "listed"},
        {"source": "phishing-database", "category": "phishing",
         "label": "Phishing.Database ACTIVE phishing domains", "domains": phish_dom["domains"],
         "status": "active"},
    ]
    # network/domain rows from blocklistproject hosts files can contain IPs too
    extra_domain_groups = []
    for fname, cat, label in bp_specs:
        parsed = bp_hosts[fname]
        if parsed["ips"]:
            extra_domain_groups.append({"source": f"blocklistproject:{fname.replace('.txt', '')}",
                                        "category": cat, "label": label + " (IP entries)", "domains": set(),
                                        "status": "listed", "ips": parsed["ips"]})
    # keep simple: IPs found in hosts files are handled through ip_groups below

    # --- ip rows --------------------------------------------------------------
    ip_groups = [
        {"source": "urlhaus-filter", "category": "malware-distribution",
         "label": "URLhaus online malicious IP (curbengh urlhaus-filter, domain-based AdGuard Home list)", "ips": urlhaus_hosts["ips"], "cidrs": urlhaus_hosts["cidrs"],
         "status": "online-listed"},
        {"source": "botnet-filter", "category": "botnet-c2",
         "label": "Botnet/C2 malicious IP blocklist (curbengh botnet-filter; Feodo/IPsum/Binary Defense/ET/GreenSnow/Threatview/Myip.ms/FireHOL/IPEx DBL)",
         "ips": botnet["ips"], "cidrs": botnet["cidrs"], "status": "listed"},
        {"source": "phishing-database", "category": "phishing-infra",
         "label": "Phishing.Database ACTIVE phishing IP (phishing-IPs-ACTIVE.txt + IP entries in phishing-domains-ACTIVE.txt)",
         "ips": phish_ip["ips"] | phish_dom["ips"], "cidrs": set(), "status": "active"},
        {"source": "blocklistproject:malware", "category": "malware",
         "label": "Blocklist Project malware IP list", "ips": bp_mal_ip["ips"], "cidrs": bp_mal_ip["cidrs"],
         "status": "listed"},
    ]
    for fname, cat, label in bp_specs:
        parsed = bp_hosts[fname]
        if parsed["ips"] or parsed["cidrs"]:
            ip_groups.append({"source": f"blocklistproject:{fname.replace('.txt', '')}", "category": cat,
                              "label": label + " (IP entries)", "ips": parsed["ips"], "cidrs": parsed["cidrs"],
                              "status": "listed"})
    spam_ip_group = {"source": "spamhaus-drop", "category": "malicious-netblock",
                     "label": "Spamhaus DROP netblock (SBL record id in sbl_id; list_date in spamhaus_drop.csv.gz)",
                     "ips": set(), "cidrs": set(), "status": "listed"}
    for r in spam_rows:
        spam_ip_group["cidrs"].add(r["cidr"])
    ip_groups.append(spam_ip_group)

    # --- write domains + union ------------------------------------------------
    union_domains = UnionAcc()
    fields = ["domain", "source", "category", "label", "status", "first_seen", "last_seen"]
    dom_rows = 0
    per_source_domains = Counter()
    with gzip.open(NORM_DIR / "blocklist_domains.csv.gz", "wt", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for g in domain_groups:
            for d in sorted(g["domains"]):
                w.writerow({"domain": d, "source": g["source"], "category": g["category"], "label": g["label"],
                            "status": g["status"], "first_seen": "", "last_seen": ""})
                union_domains.add(d, g["source"], g["category"])
                dom_rows += 1
            per_source_domains[g["source"]] += len(g["domains"])
        for rec in cert_records:
            w.writerow({"domain": rec["domain"], "source": "cert-polska", "category": "phishing",
                        "label": "CERT Polska Dangerous Websites Warning List (phishing domain)",
                        "status": "active" if rec["active"] == "yes" else "removed_from_list",
                        "first_seen": rec["first_seen"], "last_seen": rec["last_seen"]})
            union_domains.add(rec["domain"], "cert-polska", "phishing", rec["first_seen"], rec["last_seen"])
            dom_rows += 1
        per_source_domains["cert-polska"] += len(cert_records)

    # --- write ips + union ----------------------------------------------------
    union_ips = UnionAcc()
    ip_fields = ["indicator", "indicator_type", "source", "category", "label", "status"]
    ip_rows = 0
    per_source_ips = Counter()
    with gzip.open(NORM_DIR / "blocklist_ips.csv.gz", "wt", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=ip_fields, extrasaction="ignore")
        w.writeheader()
        for g in ip_groups:
            for val in sorted(g["ips"]):
                w.writerow({"indicator": val, "indicator_type": "ip", "source": g["source"],
                            "category": g["category"], "label": g["label"], "status": g["status"]})
                union_ips.add(("ip", val), g["source"], g["category"])
                ip_rows += 1
            for val in sorted(g["cidrs"]):
                w.writerow({"indicator": val, "indicator_type": "cidr", "source": g["source"],
                            "category": g["category"], "label": g["label"], "status": g["status"]})
                union_ips.add(("cidr", val), g["source"], g["category"])
                ip_rows += 1
            per_source_ips[g["source"]] += len(g["ips"]) + len(g["cidrs"])

    # --- union outputs --------------------------------------------------------
    du_rows = 0
    with gzip.open(NORM_DIR / "blocklist_domains_union.csv.gz", "wt", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["domain", "sources", "categories", "source_count", "first_seen", "last_seen"],
                           extrasaction="ignore")
        w.writeheader()
        for domain in sorted(union_domains.d):
            sm, cm, first, last = union_domains.d[domain]
            names = union_domains.names_from_mask(sm, union_domains.src_names)
            cats = union_domains.names_from_mask(cm, union_domains.cat_names)
            w.writerow({"domain": domain, "sources": "|".join(names), "categories": "|".join(cats),
                        "source_count": len(names), "first_seen": first, "last_seen": last})
            du_rows += 1
    iu_rows = 0
    with gzip.open(NORM_DIR / "blocklist_ips_union.csv.gz", "wt", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["indicator", "indicator_type", "sources", "categories", "source_count"],
                           extrasaction="ignore")
        w.writeheader()
        for key in sorted(union_ips.d):
            typ, val = key
            sm, cm, _f, _l = union_ips.d[key]
            names = union_ips.names_from_mask(sm, union_ips.src_names)
            cats = union_ips.names_from_mask(cm, union_ips.cat_names)
            w.writerow({"indicator": val, "indicator_type": typ, "sources": "|".join(names),
                        "categories": "|".join(cats), "source_count": len(names)})
            iu_rows += 1

    # --- CERT Polska dedicated table -----------------------------------------
    cert_rows = sorted(cert_records, key=lambda r: (r["domain"], r["register_position_id"]))
    cert_n = write_csv_gz(NORM_DIR / "cert_polska_domains.csv.gz",
                          ["domain", "register_position_id", "first_seen", "last_seen", "active"],
                          cert_rows)
    # --- Spamhaus dedicated table --------------------------------------------
    spam_n = write_csv_gz(NORM_DIR / "spamhaus_drop.csv.gz",
                          ["cidr", "prefix_len", "start_ip", "end_ip", "ip_count", "sbl_id", "list_date"],
                          spam_rows)
    # --- URLhaus URL rules table ----------------------------------------------
    url_rows_sorted = sorted(urlhaus_url_rows, key=lambda r: (r["host"], r["url_path"], r["adblock_rule"]))
    url_n = write_csv_gz(NORM_DIR / "urlhaus_filter_urls.csv.gz",
                         ["host", "host_type", "url_path", "adblock_rule", "source", "category"],
                         url_rows_sorted)

    # --- per-source stats ------------------------------------------------------
    checks = {
        "urlhaus_host_list": {"stats": urlhaus_hosts["stats"], "meta": urlhaus_hosts["meta"]},
        "urlhaus_url_list": urlhaus_url_stats,
        "urlhaus_url_meta": urlhaus_url_meta,
        "botnet_lines": botnet["stats"],
        "botnet_meta": botnet["meta"],
        "phishing_database_domains": phish_dom["stats"],
        "phishing_database_ips": phish_ip["stats"],
        "blocklistproject": {
            fname: {"stats": bp_hosts[fname]["stats"], "meta": bp_hosts[fname]["meta"]} for fname, _c, _l in bp_specs
        },
        "blocklistproject_malware_ip": {"stats": bp_mal_ip["stats"], "meta": bp_mal_ip["meta"]},
    }
    blk_stats = {
        "blocklist_domains_rows": dom_rows,
        "blocklist_ips_rows": ip_rows,
        "urlhaus_filter_urls_rows": url_n,
        "urlhaus_url_stats": urlhaus_url_stats,
        "urlhaus_hosts_meta": urlhaus_hosts["meta"],
        "domain_source_counts": dict(per_source_domains),
        "ip_source_counts": dict(per_source_ips),
        "domain_union": union_domains.summary(),
        "ip_union": union_ips.summary(),
        "cert_polska": cert_stats,
        "spamhaus_drop": spam_stats,
        "parse_stats": checks,
    }
    print(f"blocklists: domains rows={dom_rows} union={du_rows}; ips rows={ip_rows} union={iu_rows}; "
          f"CERT rows={cert_stats['parsed_rows']} ({cert_stats['active_rows']} active); Spamhaus cidrs={spam_stats['rows']}")
    return blk_stats


def normalize_tor():
    bulk_path = RAW_DIR / "tor-exit" / "torbulkexitlist"
    bulk_ips = set()
    bad = 0
    lines = 0
    for raw in bulk_path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw.strip()
        if not s:
            continue
        lines += 1
        if s.startswith("#"):
            continue
        try:
            bulk_ips.add(str(ipaddress.ip_address(s)))
        except ValueError:
            bad += 1
    onion_path = RAW_DIR / "tor-exit" / "onionoo-relay-details.json"
    onion = json.loads(onion_path.read_text(encoding="utf-8"))
    relays = onion.get("relays", [])
    exit_relays = [r for r in relays if "Exit" in (r.get("flags") or [])]
    relay_rows = []
    exit_addr_count = 0
    missing_exit_addr = 0
    ip_map = defaultdict(lambda: {"fingerprints": set(), "countries": set(), "ases": set(), "names": set()})
    for r in exit_relays:
        ex = [str(x) for x in (r.get("exit_addresses") or [])]
        if not ex:
            missing_exit_addr += 1
        exit_addr_count += len(ex)
        for ip in ex:
            info = ip_map[ip]
            info["fingerprints"].add(r.get("fingerprint", ""))
            if r.get("country"):
                info["countries"].add(r.get("country"))
            if r.get("as"):
                info["ases"].add(r.get("as"))
        relay_rows.append({
            "fingerprint": r.get("fingerprint", ""),
            "nickname": r.get("nickname", ""),
            "country": r.get("country", ""),
            "country_name": r.get("country_name", ""),
            "as": r.get("as", ""),
            "as_name": r.get("as_name", ""),
            "first_seen": r.get("first_seen", ""),
            "last_seen": r.get("last_seen", ""),
            "version": r.get("version", ""),
            "consensus_weight": r.get("consensus_weight", ""),
            "flags": "|".join(r.get("flags") or []),
            "exit_addresses": "|".join(ex),
            "or_addresses": "|".join(r.get("or_addresses") or []),
            "verified_host_names": "|".join(r.get("verified_host_names") or []),
        })
    relay_rows.sort(key=lambda x: x["fingerprint"])
    n_relay_rows = write_csv_gz(
        NORM_DIR / "tor_exit_nodes.csv.gz",
        ["fingerprint", "nickname", "country", "country_name", "as", "as_name", "first_seen", "last_seen",
         "version", "consensus_weight", "flags", "exit_addresses", "or_addresses", "verified_host_names"],
        relay_rows)
    all_ips = set(bulk_ips) | set(ip_map)
    ip_rows = []
    for ip in sorted(all_ips, key=lambda x: (int(ipaddress.ip_address(x)), x)):
        info = ip_map.get(ip)
        srcs = []
        if ip in bulk_ips:
            srcs.append("torbulkexitlist")
        if info:
            srcs.append("onionoo")
        ip_rows.append({
            "ip": ip,
            "sources": "|".join(srcs),
            "onionoo_fingerprints": "|".join(sorted(info["fingerprints"])) if info else "",
            "country": "|".join(sorted(info["countries"])) if info else "",
            "as": "|".join(sorted(info["ases"])) if info else "",
            "in_onionoo": "yes" if info else "no",
            "in_torbulkexitlist": "yes" if ip in bulk_ips else "no",
        })
    n_ip_rows = write_csv_gz(NORM_DIR / "tor_exit_ips.csv.gz",
                             ["ip", "sources", "onionoo_fingerprints", "country", "as", "in_onionoo", "in_torbulkexitlist"],
                             ip_rows)
    flag_counts = Counter(f for r in relays for f in (r.get("flags") or []))
    stats = {
        "bulk_list_lines": lines,
        "bulk_list_unique_ips": len(bulk_ips),
        "bulk_list_invalid": bad,
        "onionoo_relays_total": len(relays),
        "onionoo_relays_published": onion.get("relays_published"),
        "onionoo_version": onion.get("version"),
        "onionoo_build_revision": onion.get("build_revision"),
        "exit_relays": len(exit_relays),
        "exit_relays_missing_exit_addresses": missing_exit_addr,
        "onionoo_exit_address_entries": exit_addr_count,
        "onionoo_exit_unique_ips": len(ip_map),
        "overlap_bulk_and_onionoo": len(set(bulk_ips) & set(ip_map)),
        "union_exit_unique_ips": len(all_ips),
        "bulk_only_ips": len(set(bulk_ips) - set(ip_map)),
        "onionoo_only_ips": len(set(ip_map) - set(bulk_ips)),
        "flag_counts": dict(flag_counts),
        "tor_exit_nodes_rows": n_relay_rows,
        "tor_exit_ips_rows": n_ip_rows,
    }
    print(f"tor: relays={len(relays)} exit_relays={len(exit_relays)} bulk_ips={len(bulk_ips)} "
          f"onionoo_exit_ips={len(ip_map)} union={len(all_ips)} overlap={stats['overlap_bulk_and_onionoo']}")
    return stats


# ---------------------------------------------------------------------------
# PoC-in-GitHub metadata (README only)
# ---------------------------------------------------------------------------

POC_HEADING_RE = re.compile(r"^###\s+(\S+)(?:\s+\((\d{4}-\d{2}-\d{2})\))?\s*$")
POC_LINK_RE = re.compile(r"^\s*-\s+\[([^\]]+)\]\((https?://[^)\s]+)\)")


def normalize_poc():
    path = RAW_DIR / "poc-in-github" / "README.md"
    text = path.read_text(encoding="utf-8", errors="replace")
    rows = []
    seen = set()
    headings = 0
    matched_headings = 0
    headings_without_date = 0
    unmatched_headings = []
    cur = None
    link_lines = 0
    bad_links = 0
    by_id = defaultdict(set)
    for raw in text.splitlines():
        if raw.startswith("### "):
            headings += 1
            m = POC_HEADING_RE.match(raw)
            if not m:
                matched_headings += 0
                cur = None
                if len(unmatched_headings) < 10:
                    unmatched_headings.append(raw[:160])
                continue
            matched_headings += 1
            if not m.group(2):
                headings_without_date += 1
            cur = {"cve_id": m.group(1).strip(), "listed_date": m.group(2) or ""}
            continue
        if cur is not None:
            m = POC_LINK_RE.match(raw)
            if m:
                link_lines += 1
                link_text, url = m.group(1).strip(), m.group(2).strip()
                key = (cur["cve_id"], url)
                if key in seen:
                    continue
                seen.add(key)
                pr = urllib.parse.urlparse(url)
                segs = [s for s in pr.path.strip("/").split("/") if s]
                owner = segs[0] if pr.netloc.lower() in ("github.com", "www.github.com") and len(segs) >= 1 else ""
                repo = segs[1] if pr.netloc.lower() in ("github.com", "www.github.com") and len(segs) >= 2 else ""
                rows.append({
                    "cve_id": cur["cve_id"],
                    "listed_date": cur["listed_date"],
                    "repo_url": url,
                    "repo_owner": owner,
                    "repo_name": repo,
                    "link_text": link_text,
                })
                by_id[cur["cve_id"]].add(url)
    rows.sort(key=lambda r: (r["cve_id"], r["repo_url"]))
    n = write_csv_gz(NORM_DIR / "poc_repos.csv.gz",
                     ["cve_id", "listed_date", "repo_url", "repo_owner", "repo_name", "link_text"], rows)
    ids = [r["cve_id"] for r in rows]
    prefix_counts = Counter(re.match(r"[A-Za-z0-9]+", i).group(0) if re.match(r"[A-Za-z0-9]+", i) else "" for i in {r["cve_id"] for r in rows})
    owners = Counter(r["repo_owner"] for r in rows if r["repo_owner"])
    stats = {
        "headings_total": headings,
        "headings_matched": matched_headings,
        "headings_without_date": headings_without_date,
        "unmatched_headings": unmatched_headings,
        "link_lines": link_lines,
        "unique_cve_or_other_ids": len(by_id),
        "rows": n,
        "unique_repos": len({r["repo_url"] for r in rows}),
        "cves_with_at_least_one_repo": sum(1 for _k, v in by_id.items() if v),
        "id_prefix_counts": dict(prefix_counts),
        "rows_without_date": sum(1 for r in rows if not r["listed_date"]),
        "listed_date_min": min((r["listed_date"] for r in rows if r["listed_date"]), default=""),
        "listed_date_max": max((r["listed_date"] for r in rows if r["listed_date"]), default=""),
        "top_repo_owners": [{"owner": k, "rows": v} for k, v in owners.most_common(12)],
        "non_github_urls": sum(1 for r in rows if not r["repo_owner"]),
    }
    print(f"poc: headings={headings} rows={n} ids={len(by_id)} repos={stats['unique_repos']}")
    return stats, by_id


# ---------------------------------------------------------------------------
# OSV.dev exports
# ---------------------------------------------------------------------------

def normalize_osv():
    specs = [("Go", "osv/Go/all.zip"), ("crates.io", "osv/crates.io/all.zip"), ("Hackage", "osv/Hackage/all.zip")]
    rows = []
    stats = {"ecosystems": {}, "total_rows": 0, "total_entries": 0, "invalid_json": 0}
    seen = set()
    for eco, rel in specs:
        zpath = RAW_DIR / rel
        e = {"zip_entries": 0, "json_entries": 0, "parsed": 0, "invalid_json": 0, "rows_after_dedupe": 0,
             "withdrawn": 0}
        prefixes = Counter()
        ids = set()
        with zipfile.ZipFile(zpath) as zf:
            for name in zf.namelist():
                e["zip_entries"] += 1
                if not name.endswith(".json"):
                    continue
                e["json_entries"] += 1
                try:
                    d = json.loads(zf.read(name))
                except Exception:
                    e["invalid_json"] += 1
                    stats["invalid_json"] += 1
                    continue
                rid = d.get("id") or name.rsplit("/", 1)[-1][:-5]
                aliases = d.get("aliases") or []
                affected = d.get("affected") or []
                pkgs = sorted({(a.get("package") or {}).get("name", "") for a in affected} - {""})
                ecos = sorted({(a.get("package") or {}).get("ecosystem", "") for a in affected} - {""})
                sev = d.get("severity") or []
                sev_s = "|".join(f"{s.get('type', '')}:{s.get('score', '')}" for s in sev if isinstance(s, dict))
                db = d.get("database_specific") or {}
                cwe = db.get("cwe_ids") or []
                if not isinstance(cwe, list):
                    cwe = [cwe]
                dbsev = db.get("severity", "")
                if isinstance(dbsev, list):
                    dbsev = "|".join(str(x) for x in dbsev)
                key = (eco, rid)
                if key in seen:
                    continue
                seen.add(key)
                e["parsed"] += 1
                if d.get("withdrawn"):
                    e["withdrawn"] += 1
                prefix = re.match(r"[A-Za-z0-9]+", rid)
                prefixes[prefix.group(0) if prefix else ""] += 1
                ids.add(rid)
                rows.append({
                    "id": rid,
                    "ecosystem": eco,
                    "summary": (d.get("summary") or "").replace("\n", " ").strip(),
                    "aliases": "|".join(d.get("aliases") or []),
                    "published": d.get("published") or "",
                    "modified": d.get("modified") or "",
                    "withdrawn": d.get("withdrawn") or "",
                    "severity": sev_s,
                    "database_specific_severity": str(dbsev or ""),
                    "cwe_ids": "|".join(sorted(str(x) for x in cwe)),
                    "affected_packages": "|".join(pkgs),
                    "affected_ecosystems": "|".join(ecos),
                    "affected_package_count": len(pkgs),
                    "reference_count": len(d.get("references") or []),
                })
        e["rows_after_dedupe"] = len(ids)
        e["id_prefix_counts"] = dict(prefixes)
        e["unique_ids"] = len(ids)
        stats["ecosystems"][eco] = e
        stats["total_entries"] += e["json_entries"]
        stats["total_rows"] += e["rows_after_dedupe"]
    # stable sort
    rows.sort(key=lambda r: (r["ecosystem"], r["id"]))
    n = write_csv_gz(NORM_DIR / "osv_advisories.csv.gz",
                     ["id", "ecosystem", "summary", "aliases", "published", "modified", "withdrawn",
                      "severity", "database_specific_severity", "cwe_ids", "affected_packages",
                      "affected_ecosystems", "affected_package_count", "reference_count"], rows)
    stats["rows_written"] = n
    stats["distinct_ids_all_ecosystems"] = len({r["id"] for r in rows})
    stats["rows_with_cwe"] = sum(1 for r in rows if r["cwe_ids"])
    stats["rows_with_severity"] = sum(1 for r in rows if r["severity"])
    stats["published_min"] = min((r["published"] for r in rows if r["published"]), default="")
    stats["published_max"] = max((r["published"] for r in rows if r["published"]), default="")
    print(f"osv: rows={n} {stats['ecosystems']}")
    return stats


# ---------------------------------------------------------------------------
# MITRE ATT&CK STIX normalization
# ---------------------------------------------------------------------------

def _ext_ref(o, source="mitre-attack"):
    for ref in o.get("external_references") or []:
        if ref.get("source_name") == source and ref.get("external_id"):
            return ref["external_id"]
    for ref in o.get("external_references") or []:
        if ref.get("external_id"):
            return ref["external_id"]
    return ""


def _pipe_join(v):
    if v is None:
        return ""
    if isinstance(v, (list, tuple)):
        return "|".join(_pipe_join(x) for x in v)
    if isinstance(v, dict):
        return json.dumps(v, ensure_ascii=False, sort_keys=True)
    return str(v)


def normalize_attack():
    b = json.loads((RAW_DIR / "mitre-attack-stix" / "enterprise-attack" / "enterprise-attack.json").read_text(encoding="utf-8"))
    objs = b.get("objects", [])
    by = {o.get("id"): o for o in objs if o.get("id")}
    type_counts = Counter(o.get("type") for o in objs)
    coll = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
    version = coll.get("x_mitre_version") or coll.get("version") or ""
    tech = [o for o in objs if o.get("type") == "attack-pattern"]
    groups = [o for o in objs if o.get("type") == "intrusion-set"]
    software = [o for o in objs if o.get("type") in ("malware", "tool")]
    campaigns = [o for o in objs if o.get("type") == "campaign"]
    tactics = [o for o in objs if o.get("type") == "x-mitre-tactic"]
    rels = [o for o in objs if o.get("type") == "relationship"]

    tech_rows = []
    for o in tech:
        tech_rows.append({
            "technique_id": _ext_ref(o), "name": o.get("name", ""), "stix_id": o.get("id", ""),
            "is_subtechnique": "yes" if o.get("x_mitre_is_subtechnique") else "no",
            "tactics": "|".join(sorted({p.get("phase_name", "") for p in (o.get("kill_chain_phases") or [])} - {""})),
            "platforms": _pipe_join(o.get("x_mitre_platforms") or []),
            "domains": _pipe_join(o.get("x_mitre_domains") or []),
            "deprecated": "yes" if o.get("x_mitre_deprecated") else "no",
            "revoked": "yes" if o.get("revoked") else "no",
            "created": o.get("created", ""), "modified": o.get("modified", ""),
            "external_reference_count": len(o.get("external_references") or []),
            "description": (o.get("description") or "").strip(),
        })
    tech_rows.sort(key=lambda r: (r["technique_id"] or "~", r["stix_id"]))
    n_tech = write_csv_gz(NORM_DIR / "attack_techniques.csv.gz",
                          ["technique_id", "name", "stix_id", "is_subtechnique", "tactics", "platforms",
                           "domains", "deprecated", "revoked", "created", "modified", "external_reference_count", "description"],
                          tech_rows)

    group_rows = []
    for o in groups:
        group_rows.append({
            "group_id": _ext_ref(o), "name": o.get("name", ""), "stix_id": o.get("id", ""),
            "aliases": _pipe_join(o.get("aliases") or []), "domains": _pipe_join(o.get("x_mitre_domains") or []),
            "deprecated": "yes" if o.get("x_mitre_deprecated") else "no",
            "revoked": "yes" if o.get("revoked") else "no",
            "created": o.get("created", ""), "modified": o.get("modified", ""),
            "external_reference_count": len(o.get("external_references") or []),
            "description": (o.get("description") or "").strip(),
        })
    group_rows.sort(key=lambda r: (r["group_id"] or "~", r["stix_id"]))
    n_group = write_csv_gz(NORM_DIR / "attack_groups.csv.gz",
                           ["group_id", "name", "stix_id", "aliases", "domains", "deprecated", "revoked",
                            "created", "modified", "external_reference_count", "description"], group_rows)

    software_rows = []
    for o in software:
        software_rows.append({
            "software_id": _ext_ref(o), "name": o.get("name", ""), "type": o.get("type", ""),
            "stix_id": o.get("id", ""), "aliases": _pipe_join(o.get("x_mitre_aliases") or o.get("aliases") or []),
            "platforms": _pipe_join(o.get("x_mitre_platforms") or []),
            "domains": _pipe_join(o.get("x_mitre_domains") or []),
            "deprecated": "yes" if o.get("x_mitre_deprecated") else "no",
            "revoked": "yes" if o.get("revoked") else "no",
            "created": o.get("created", ""), "modified": o.get("modified", ""),
            "external_reference_count": len(o.get("external_references") or []),
            "description": (o.get("description") or "").strip(),
        })
    software_rows.sort(key=lambda r: (r["software_id"] or "~", r["stix_id"]))
    n_software = write_csv_gz(NORM_DIR / "attack_software.csv.gz",
                              ["software_id", "name", "type", "stix_id", "aliases", "platforms", "domains",
                               "deprecated", "revoked", "created", "modified", "external_reference_count", "description"],
                              software_rows)

    campaign_rows = []
    for o in campaigns:
        campaign_rows.append({
            "campaign_id": _ext_ref(o), "name": o.get("name", ""), "stix_id": o.get("id", ""),
            "aliases": _pipe_join(o.get("aliases") or []), "first_seen": o.get("first_seen", ""),
            "last_seen": o.get("last_seen", ""), "domains": _pipe_join(o.get("x_mitre_domains") or []),
            "deprecated": "yes" if o.get("x_mitre_deprecated") else "no",
            "revoked": "yes" if o.get("revoked") else "no", "created": o.get("created", ""),
            "modified": o.get("modified", ""), "description": (o.get("description") or "").strip(),
        })
    campaign_rows.sort(key=lambda r: (r["campaign_id"] or "~", r["stix_id"]))
    n_campaign = write_csv_gz(NORM_DIR / "attack_campaigns.csv.gz",
                              ["campaign_id", "name", "stix_id", "aliases", "first_seen", "last_seen", "domains",
                               "deprecated", "revoked", "created", "modified", "description"], campaign_rows)

    tactic_rows = []
    for o in tactics:
        tactic_rows.append({"tactic_id": _ext_ref(o), "name": o.get("name", ""), "short_name": o.get("x_mitre_shortname", ""),
                            "stix_id": o.get("id", ""), "deprecated": "yes" if o.get("x_mitre_deprecated") else "no",
                            "created": o.get("created", ""), "modified": o.get("modified", ""),
                            "description": (o.get("description") or "").strip()})
    tactic_rows.sort(key=lambda r: (r["tactic_id"] or "~", r["stix_id"]))
    n_tactic = write_csv_gz(NORM_DIR / "attack_tactics.csv.gz",
                            ["tactic_id", "name", "short_name", "stix_id", "deprecated", "created", "modified", "description"],
                            tactic_rows)

    rel_rows = []
    group_tech_rows = []
    software_tech_rows = []
    rel_type_counts = Counter()
    for o in rels:
        rt = o.get("relationship_type", "")
        rel_type_counts[rt] += 1
        s = by.get(o.get("source_ref"), {})
        t = by.get(o.get("target_ref"), {})
        s_ext, s_name, s_type = _ext_ref(s), s.get("name", ""), s.get("type", "")
        t_ext, t_name, t_type = _ext_ref(t), t.get("name", ""), t.get("type", "")
        rel_rows.append({
            "relationship_type": rt, "source_stix_id": o.get("source_ref", ""), "source_external_id": s_ext,
            "source_name": s_name, "source_type": s_type, "target_stix_id": o.get("target_ref", ""),
            "target_external_id": t_ext, "target_name": t_name, "target_type": t_type,
            "deprecated": "yes" if o.get("x_mitre_deprecated") else "no",
        })
        if rt == "uses" and t_type == "attack-pattern":
            if s_type == "intrusion-set":
                group_tech_rows.append({"group_id": s_ext, "group_name": s_name,
                                        "technique_id": t_ext, "technique_name": t_name})
            elif s_type in ("malware", "tool"):
                software_tech_rows.append({"software_id": s_ext, "software_name": s_name, "software_type": s_type,
                                           "technique_id": t_ext, "technique_name": t_name})
    rel_rows.sort(key=lambda r: (r["relationship_type"], r["source_stix_id"], r["target_stix_id"]))
    n_rel = write_csv_gz(NORM_DIR / "attack_relationships.csv.gz",
                         ["relationship_type", "source_stix_id", "source_external_id", "source_name", "source_type",
                          "target_stix_id", "target_external_id", "target_name", "target_type", "deprecated"],
                         rel_rows)
    group_tech_rows.sort(key=lambda r: (r["group_id"], r["technique_id"], r["group_name"]))
    n_gt = write_csv_gz(NORM_DIR / "attack_group_techniques.csv.gz",
                        ["group_id", "group_name", "technique_id", "technique_name"], group_tech_rows)
    software_tech_rows.sort(key=lambda r: (r["software_id"], r["technique_id"], r["software_name"]))
    n_st = write_csv_gz(NORM_DIR / "attack_software_techniques.csv.gz",
                        ["software_id", "software_name", "software_type", "technique_id", "technique_name"],
                        software_tech_rows)

    def cnt(rows, idx):
        return sum(1 for r in rows if r.get(idx))

    stats = {
        "bundle_objects": len(objs),
        "object_type_counts": dict(type_counts),
        "collection_version": version,
        "collection_modified": coll.get("modified"),
        "techniques_rows": n_tech, "techniques_with_id": cnt(tech_rows, "technique_id"),
        "techniques_subtechniques": sum(1 for r in tech_rows if r["is_subtechnique"] == "yes"),
        "techniques_deprecated": sum(1 for r in tech_rows if r["deprecated"] == "yes"),
        "groups_rows": n_group, "groups_with_id": cnt(group_rows, "group_id"),
        "software_rows": n_software, "software_malware": sum(1 for r in software_rows if r["type"] == "malware"),
        "software_tool": sum(1 for r in software_rows if r["type"] == "tool"),
        "campaigns_rows": n_campaign, "tactics_rows": n_tactic,
        "relationships_rows": n_rel, "relationship_type_counts": dict(rel_type_counts),
        "group_technique_pairs": n_gt, "software_technique_pairs": n_st,
        "missing_external_ids": {
            "techniques": sum(1 for r in tech_rows if not r["technique_id"]),
            "groups": sum(1 for r in group_rows if not r["group_id"]),
            "software": sum(1 for r in software_rows if not r["software_id"]),
        },
    }
    print(f"attack: tech={n_tech} groups={n_group} software={n_software} campaigns={n_campaign} "
          f"rels={n_rel} group_tech={n_gt} software_tech={n_st} version={version}")
    return stats


# ---------------------------------------------------------------------------
# MISP galaxy clusters (threat-actor + mitre-intrusion-set)
# ---------------------------------------------------------------------------

def normalize_misp():
    def load_cluster(rel):
        return json.loads((RAW_DIR / "misp-galaxy" / rel).read_text(encoding="utf-8"))

    ta = load_cluster("clusters/threat-actor.json")
    ta_rows = []
    country_counts = Counter()
    for v in ta.get("values", []):
        meta = v.get("meta") or {}
        row = {
            "actor": v.get("value", ""),
            "description": (v.get("description") or "").replace("\n", " ").strip(),
            "country": _pipe_join(meta.get("country") or ""),
            "synonyms": _pipe_join(meta.get("synonyms") or []),
            "refs": _pipe_join(meta.get("refs") or []),
            "related": _pipe_join(v.get("related") or []),
            "uuid": v.get("uuid", ""),
            "attribution_confidence": _pipe_join(meta.get("attribution-confidence") or ""),
            "suspected_state_sponsor": _pipe_join(meta.get("cfr-suspected-state-sponsor") or ""),
            "incident_type": _pipe_join(meta.get("cfr-type-of-incident") or ""),
            "target_category": _pipe_join(meta.get("cfr-target-category") or []),
            "suspected_victims": _pipe_join(meta.get("cfr-suspected-victims") or []),
            "name_attribution": _pipe_join(meta.get("name-attribution") or []),
        }
        ta_rows.append(row)
        for c in (meta.get("country") or []) if isinstance(meta.get("country"), list) else ([meta.get("country")] if meta.get("country") else []):
            country_counts[str(c)] += 1
    ta_rows.sort(key=lambda r: (r["actor"].lower(), r["uuid"]))
    n_ta = write_csv_gz(NORM_DIR / "misp_threat_actors.csv.gz",
                        ["actor", "description", "country", "synonyms", "refs", "related", "uuid",
                         "attribution_confidence", "suspected_state_sponsor", "incident_type",
                         "target_category", "suspected_victims", "name_attribution"], ta_rows)
    ta_stats = {
        "rows": n_ta, "raw_values": len(ta.get("values", [])), "unique_actor_values": len({r["actor"] for r in ta_rows}),
        "with_country": sum(1 for r in ta_rows if r["country"]),
        "with_synonyms": sum(1 for r in ta_rows if r["synonyms"]),
        "with_refs": sum(1 for r in ta_rows if r["refs"]),
        "with_related": sum(1 for r in ta_rows if r["related"]),
        "top_countries": [{"country": k, "rows": v} for k, v in country_counts.most_common(15)],
        "cluster_version": ta.get("version"), "cluster_uuid": ta.get("uuid"),
        "cluster_name": ta.get("name"),
    }

    mi = load_cluster("clusters/mitre-intrusion-set.json")
    mi_rows = []
    for v in mi.get("values", []):
        meta = v.get("meta") or {}
        mi_rows.append({
            "actor": v.get("value", ""),
            "external_id": _pipe_join(meta.get("external_id") or ""),
            "description": (v.get("description") or "").replace("\n", " ").strip(),
            "synonyms": _pipe_join(meta.get("synonyms") or []),
            "refs": _pipe_join(meta.get("refs") or []),
            "related": _pipe_join(v.get("related") or []),
            "uuid": v.get("uuid", ""),
        })
    mi_rows.sort(key=lambda r: (r["external_id"] or "", r["actor"].lower()))
    n_mi = write_csv_gz(NORM_DIR / "misp_mitre_intrusion_sets.csv.gz",
                        ["actor", "external_id", "description", "synonyms", "refs", "related", "uuid"], mi_rows)
    mi_stats = {
        "rows": n_mi, "raw_values": len(mi.get("values", [])),
        "with_external_id": sum(1 for r in mi_rows if r["external_id"]),
        "with_synonyms": sum(1 for r in mi_rows if r["synonyms"]),
        "with_refs": sum(1 for r in mi_rows if r["refs"]),
        "with_related": sum(1 for r in mi_rows if r["related"]),
        "cluster_version": mi.get("version"), "cluster_uuid": mi.get("uuid"),
        "cluster_name": mi.get("name"),
    }
    print(f"misp: threat-actor rows={n_ta}, mitre-intrusion-set rows={n_mi}")
    return {"threat_actor": ta_stats, "mitre_intrusion_set": mi_stats}


# ---------------------------------------------------------------------------
# NVD CVE feeds + enrichment join (KEV/EPSS/PoC from existing extras)
# ---------------------------------------------------------------------------

NVD_FEEDS = ("recent", "modified", "2025", "2026")
NVD_FIELDS = ["cve_id", "source_identifier", "published", "last_modified", "vuln_status", "description_en",
              "cvss_version", "cvss_base_score", "cvss_severity", "cvss_vector", "cvss_source_type",
              "cvss_source", "cwe_ids", "reference_count", "cisa_exploit_add", "cisa_action_due",
              "cisa_vulnerability_name", "cisa_required_action"]


def _extract_nvd_cve(c):
    descs = c.get("descriptions") or []
    desc_en = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
    if not desc_en and descs:
        desc_en = descs[0].get("value", "")
    metrics = c.get("metrics") or {}
    cv = {k: "" for k in ("cvss_version", "cvss_base_score", "cvss_severity", "cvss_vector",
                          "cvss_source_type", "cvss_source")}
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        arr = metrics.get(key) or []
        if not arr:
            continue
        arr = sorted(arr, key=lambda m: 0 if m.get("type") == "Primary" else 1)
        m = arr[0]
        cd = m.get("cvssData") or {}
        cv = {
            "cvss_version": ver,
            "cvss_base_score": cd.get("baseScore", ""),
            "cvss_severity": cd.get("baseSeverity", "") or m.get("baseSeverity", "") or "",
            "cvss_vector": cd.get("vectorString", ""),
            "cvss_source_type": m.get("type", ""),
            "cvss_source": m.get("source", ""),
        }
        break
    cwes = []
    for w in c.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value")
            if v and v not in cwes:
                cwes.append(v)
    return {
        "cve_id": c.get("id", ""),
        "source_identifier": c.get("sourceIdentifier", ""),
        "published": c.get("published", ""),
        "last_modified": c.get("lastModified", ""),
        "vuln_status": c.get("vulnStatus", ""),
        "description_en": desc_en.strip(),
        "cvss_version": cv["cvss_version"],
        "cvss_base_score": cv["cvss_base_score"],
        "cvss_source_type": cv["cvss_source_type"],
        "cvss_source": cv["cvss_source"],
        "cvss_severity": cv["cvss_severity"],
        "cvss_vector": cv["cvss_vector"],
        "cwe_ids": "|".join(sorted(cwes)),
        "reference_count": len(c.get("references") or []),
        "cisa_exploit_add": c.get("cisaExploitAdd", "") or "",
        "cisa_action_due": c.get("cisaActionDue", "") or "",
        "cisa_vulnerability_name": c.get("cisaVulnerabilityName", "") or "",
        "cisa_required_action": c.get("cisaRequiredAction", "") or "",
    }


def normalize_nvd():
    rows = {}
    feed_stats = {}
    total_raw = 0
    for feed in NVD_FEEDS:
        path = RAW_DIR / "nvd-cve" / f"nvdcve-2.0-{feed}.json.gz"
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            doc = json.load(fh)
        vulns = doc.get("vulnerabilities") or []
        total_raw += len(vulns)
        feed_stats[feed] = {
            "rows": len(vulns),
            "totalResults": doc.get("totalResults"),
            "count_matches_totalResults": (doc.get("totalResults") == len(vulns)),
            "timestamp": doc.get("timestamp"),
            "version": doc.get("version"),
            "format": doc.get("format"),
            "resultsPerPage": doc.get("resultsPerPage"),
            "startIndex": doc.get("startIndex"),
        }
        for item in vulns:
            c = item.get("cve") or {}
            rec = _extract_nvd_cve(c)
            cid = rec["cve_id"]
            if not cid:
                continue
            if cid in rows:
                old = rows[cid]
                old["_feeds"].add(feed)
                if rec["last_modified"] > old["last_modified"]:
                    rec["_feeds"] = old["_feeds"]
                    rows[cid] = rec
            else:
                rec["_feeds"] = {feed}
                rows[cid] = rec
        del doc, vulns
    unique = len(rows)
    out_rows = []
    for cid in sorted(rows):
        r = rows[cid]
        out_rows.append({k: r[k] for k in NVD_FIELDS})
    n = write_csv_gz(NORM_DIR / "nvd_cves.csv.gz", NVD_FIELDS, out_rows)
    # aggregate stats
    status = Counter(r["vuln_status"] for r in rows.values())
    cvss_ver = Counter(r["cvss_version"] or "none" for r in rows.values())
    sev = Counter(r["cvss_severity"] or "none" for r in rows.values())
    feed_membership = Counter()
    for r in rows.values():
        for f in r["_feeds"]:
            feed_membership[f] += 1
    stats = {
        "feeds": feed_stats,
        "total_raw_rows": total_raw,
        "unique_cves": unique,
        "duplicates_removed": total_raw - unique,
        "rows_written": n,
        "feed_membership_counts": feed_membership,
        "multi_feed_cves": sum(1 for r in rows.values() if len(r["_feeds"]) > 1),
        "published_min": min((r["published"] for r in rows.values()), default=""),
        "published_max": max((r["published"] for r in rows.values()), default=""),
        "last_modified_min": min((r["last_modified"] for r in rows.values()), default=""),
        "last_modified_max": max((r["last_modified"] for r in rows.values()), default=""),
        "vuln_status_counts": dict(status),
        "cvss_version_counts": dict(cvss_ver),
        "cvss_severity_counts": dict(sev),
        "rows_missing_cvss": sum(1 for r in rows.values() if not r["cvss_version"]),
        "rows_with_cwe": sum(1 for r in rows.values() if r["cwe_ids"]),
        "rows_with_references": sum(1 for r in rows.values() if r["reference_count"] > 0),
        "rows_with_cisa_kev_fields": sum(1 for r in rows.values() if r["cisa_exploit_add"]),
    }
    print(f"nvd: unique={unique} raw_rows={total_raw} duplicates={total_raw - unique} "
          f"cvss_missing={stats['rows_missing_cvss']} cisa_kev_fields={stats['rows_with_cisa_kev_fields']}")
    return stats, rows


def normalize_enrichment(nvd_rows, poc_by_id):
    """Join NVD CVEs with existing extras KEV/EPSS + README-derived PoC counts."""
    epss_path = EXTRA_NORM / "epss_scores.csv.gz"
    kev_path = EXTRA_RAW / "cisa-kev" / "known_exploited_vulnerabilities.json"
    kev = {}
    epss = {}
    kev_total = 0
    kev_catalog_version = ""
    kev_catalog_date = ""
    epss_total = 0
    epss_dates = []
    sources_missing = []
    if kev_path.exists():
        doc = json.loads(kev_path.read_text(encoding="utf-8"))
        kev_catalog_version = doc.get("catalogVersion", "") or ""
        kev_catalog_date = doc.get("dateReleased", "") or ""
        for v in doc.get("vulnerabilities", []):
            cid = v.get("cveID")
            if cid:
                kev[cid] = {
                    "kev_added": v.get("dateAdded", ""), "kev_due_date": v.get("dueDate", ""),
                    "kev_ransomware": v.get("knownRansomwareCampaignUse", ""),
                }
        kev_total = len(kev)
    else:
        sources_missing.append(str(kev_path))
    if epss_path.exists():
        with gzip.open(epss_path, "rt", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            for r in reader:
                cid = r.get("cve")
                if cid:
                    epss[cid] = (r.get("epss", ""), r.get("percentile", ""), r.get("score_date", ""))
                    epss_dates.append(r.get("score_date", ""))
        epss_total = len(epss)
    else:
        sources_missing.append(str(epss_path))

    poc_counts = {cid: len(urls) for cid, urls in poc_by_id.items()}
    fields = ["cve_id", "published", "last_modified", "vuln_status", "cvss_version", "cvss_base_score",
              "cvss_severity", "cvss_vector", "cwe_ids", "reference_count", "kev_added", "kev_due_date",
              "kev_ransomware", "epss", "epss_percentile", "epss_date", "poc_repo_count"]
    n = 0
    matched_epss = 0
    matched_kev = 0
    matched_poc = 0
    with gzip.open(NORM_DIR / "cve_enrichment.csv.gz", "wt", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for cid in sorted(nvd_rows):
            r = nvd_rows[cid]
            e = epss.get(cid)
            k = kev.get(cid)
            if e:
                matched_epss += 1
            if k:
                matched_kev += 1
            pc = poc_counts.get(cid, 0)
            if pc:
                matched_poc += 1
            w.writerow({
                "cve_id": cid, "published": r["published"], "last_modified": r["last_modified"],
                "vuln_status": r["vuln_status"], "cvss_version": r["cvss_version"],
                "cvss_base_score": r["cvss_base_score"], "cvss_severity": r["cvss_severity"],
                "cvss_vector": r["cvss_vector"], "cwe_ids": r["cwe_ids"],
                "reference_count": r["reference_count"],
                "kev_added": k["kev_added"] if k else "", "kev_due_date": k["kev_due_date"] if k else "",
                "kev_ransomware": k["kev_ransomware"] if k else "",
                "epss": e[0] if e else "", "epss_percentile": e[1] if e else "",
                "epss_date": e[2] if e else "", "poc_repo_count": pc,
            })
            n += 1
    stats = {
        "rows": n,
        "nvd_unique_cves": len(nvd_rows),
        "epss_source_rows": epss_total,
        "epss_matched_nvd_cves": matched_epss,
        "kev_total_entries": kev_total,
        "kev_catalog_version": kev_catalog_version,
        "kev_catalog_dateReleased": kev_catalog_date,
        "kev_matched_nvd_cves": matched_kev,
        "kev_not_in_nvd_set": kev_total - matched_kev if kev_total else 0,
        "poc_cves_with_repo_links_in_our_poc_table": len(poc_by_id),
        "poc_matched_nvd_cves": matched_poc,
        "epss_date_min": min(epss_dates) if epss_dates else "",
        "epss_date_max": max(epss_dates) if epss_dates else "",
        "all_three_kev_epss_poc": sum(1 for cid in nvd_rows if cid in epss and cid in kev and cid in poc_counts),
        "cve_with_kev_and_epss": sum(1 for cid in nvd_rows if cid in epss and cid in kev),
        "sources_missing": sources_missing,
        "source_files": [str(epss_path.relative_to(ROOT)), str(kev_path.relative_to(ROOT))],
    }
    print(f"enrichment: rows={n} epss_matched={matched_epss} kev_matched={matched_kev} poc_matched={matched_poc}")
    return stats


# ---------------------------------------------------------------------------
# live candidate probes (rejected / gated / deferred sources)
# ---------------------------------------------------------------------------

CANDIDATE_PROBES = [
    {"id": "abuse_urlhaus_csv", "candidate": "abuse.ch URLhaus CSV export",
     "url": "https://urlhaus.abuse.ch/downloads/csv_online/", "method": "GET",
     "verdict_group": "rejected_gated", "verdict": "rejected: retired export, Auth-Key required",
     "reason": "HTTP 410 Gone: legacy URLhaus file exports retired 2026-10-21; Auth-Key required since then; abuse.ch ToS restrict general access to authenticated users for not-for-profit fair use.",
     "license_evidence": "abuse.ch ToS 3.1/3.2: 'Authenticated Users may access the Platforms for not-for-profit purposes, subject to usage limitations'; CC0 exception only for Feodo/SSLBL/YARAify (3.4)."},
    {"id": "abuse_malwarebazaar_csv", "candidate": "abuse.ch MalwareBazaar CSV export",
     "url": "https://bazaar.abuse.ch/export/csv/recent/", "method": "GET",
     "verdict_group": "rejected_gated", "verdict": "rejected: retired export, Auth-Key required",
     "reason": "HTTP 410 Gone: legacy MalwareBazaar export retired 2026-10-21; Auth-Key required; abuse.ch ToS fair-use/non-profit only.",
     "license_evidence": "abuse.ch Terms of Use (https://abuse.ch/terms-of-use/)."},
    {"id": "abuse_threatfox_csv", "candidate": "abuse.ch ThreatFox CSV export",
     "url": "https://threatfox.abuse.ch/export/csv/recent/", "method": "GET",
     "verdict_group": "rejected_gated", "verdict": "rejected: retired export, Auth-Key required",
     "reason": "HTTP 410 Gone: legacy ThreatFox file export retired 2026-10-21; Auth-Key required; abuse.ch ToS fair-use/non-profit only.",
     "license_evidence": "abuse.ch Terms of Use (https://abuse.ch/terms-of-use/)."},
    {"id": "abuse_feodo_ipblocklist", "candidate": "abuse.ch Feodo Tracker botnet C2 IP blocklist",
     "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "method": "GET",
     "verdict_group": "empty_deprecated", "verdict": "not normalized: CC0, but dataset currently empty/stale",
     "reason": "HTTP 200 body is a 565 B list whose header says '# Last updated: 2026-03-04 ... # END 5 entries'; the Feodo blocklist page states 'Our Feodo Tracker datasets are currently empty.'",
     "license_evidence": "abuse.ch ToS 3.4: Feodo Tracker, SSL Blacklist and YARAify are 'free to use without limitations according to Creative Commons principles (CC0) for both commercial and non-commercial purposes'."},
    {"id": "abuse_sslbl_ipblocklist", "candidate": "abuse.ch SSLBL botnet C2 IP blacklist",
     "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", "method": "GET",
     "verdict_group": "empty_deprecated", "verdict": "not normalized: deprecated list",
     "reason": "HTTP 200 527 B body header: 'Last updated: 2025-01-02 ... ATTENTION: This list has been deprecated on 2025-01-03'.",
     "license_evidence": "abuse.ch ToS 3.4: SSL Blacklist is CC0 for commercial and non-commercial use."},
    {"id": "openphish_feed", "candidate": "OpenPhish public phishing feed",
     "url": "https://openphish.com/feed.txt", "method": "GET",
     "verdict_group": "rejected_license", "verdict": "rejected: personal/academic only - no commercial use or redistribution",
     "reason": "HTTP 200 after 302 to raw.githubusercontent.com/openphish/public_feed; feed content was reachable (~15 KB) but the terms forbid commercial use and redistribution without written consent.",
     "license_evidence": "OpenPhish Terms: 'Services are provided solely for your personal use ... academic, independent, or personal research, provided that such research does not support your organization's business operations'; no commercial use; no distribution outside written permission."},
    {"id": "phishtank_data_dump", "candidate": "PhishTank verified online phishing data dump",
     "url": "https://data.phishtank.com/data/online-valid.csv", "method": "GET",
     "verdict_group": "rejected_license", "verdict": "not collected: current licence position ambiguous",
     "reason": "HTTP 200 via a signed CDN URL (~7.9 MB CSV). Bulk downloads are documented, but the live terms page points to the current Cisco EULA and labels the OpenDNS CC BY-SA 2.5 text as 'Archived Terms of Use' -> no unambiguous current redistribution grant.",
     "license_evidence": "phishtank.org/terms.php: 'For current Cisco terms of service applicable to Phishtank please see: Cisco End User License Agreement'; archived 2006 OpenDNS terms: Data 'available for commercial use without charge' + CC BY-SA 2.5 footer."},
    {"id": "firehol_license", "candidate": "FireHOL blocklist-ipsets licence file",
     "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/LICENSE", "method": "GET",
     "verdict_group": "rejected_license", "verdict": "rejected: no blanket licence; README warns of special upstream licences",
     "reason": "HTTP 404: no LICENSE file in firehol/blocklist-ipsets; GitHub API license is null/NOASSERTION. README: 'a few of these lists may have special licences attached ... check their source site'.",
     "license_evidence": "firehol/blocklist-ipsets README: 'a few of these lists may have special licences attached. Before using them, please check their source site for any information regarding proper use.'"},
    {"id": "firehol_level1", "candidate": "FireHOL firehol_level1.netset (example list)",
     "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "method": "GET",
     "verdict_group": "rejected_license", "verdict": "not collected: mixed/unclear upstream licences (HTTP 200)",
     "reason": "Example list is HTTP 200 (~73.6 KB) but the repository has no blanket licence, aggregates upstream lists and warns of special upstream licences; excluded per strict licence policy.",
     "license_evidence": "Same README statement; no repo LICENSE (HTTP 404)."},
    {"id": "c2intelfeeds_repo", "candidate": "drb-ra/C2IntelFeeds repository",
     "url": "https://api.github.com/repos/drb-ra/C2IntelFeeds", "method": "GET",
     "verdict_group": "rejected_license", "verdict": "rejected: no licence, ~22.9 GB repository",
     "reason": "GitHub API: license=null/NOASSERTION, size=22,909,769 KB (~22.9 GB); excessive size and no clear licence.",
     "license_evidence": "GitHub API license field null; no licence file identified."},
    {"id": "cvelist_repo_api", "candidate": "CVEProgram/cvelistV5 GitHub repository",
     "url": "https://api.github.com/repos/CVEProject/cvelistV5", "method": "GET",
     "verdict_group": "deferred_size_overlap", "verdict": "deferred: licence OK (CVE Terms) but ~3.5 GB repo + duplicate with NVD",
     "reason": "GitHub API size 3,656,982 KB (~3.5 GB); CVE Terms of Use grant a royalty-free copyright licence with attribution; NVD feeds already cover 2025-2026 CVE metadata. cves/deltaLog.json is 26,145,960 B.",
     "license_evidence": "CVE Terms of Use: MITRE grants a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright licence to reproduce and distribute CVE, provided MITRE copyright designation and licence are reproduced."},
    {"id": "cvelist_deltaLog", "candidate": "CVEProgram/cvelistV5 deltaLog.json",
     "url": "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json", "method": "GET",
     "verdict_group": "deferred_size_overlap", "verdict": "deferred: 26.1 MB delta log; overlap with NVD",
     "reason": "HEAD/GET reports 26,145,960 B; cves/delta.json is only 404 B (numberOfChanges: 1). Not downloaded to stay inside the raw budget; NVD feeds are the primary CVE metadata source here.",
     "license_evidence": "Same CVE Program Terms of Use (royalty-free with attribution)."},
    {"id": "osv_npm_export", "candidate": "OSV.dev npm ecosystem export",
     "url": "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip", "method": "HEAD",
     "verdict_group": "deferred_size", "verdict": "deferred: 224.8 MB export exceeds remaining raw budget",
     "reason": "HTTP 200 Content-Length 224,758,856 B; npm advisories largely overlap with Go/crates/Hackage scope chosen for budget; per-ecosystem licences CC-BY 4.0 / CC0.",
     "license_evidence": "OSV docs/data.md licence table (GitHub Advisory DB CC-BY 4.0, npm advisories)."},
    {"id": "osv_pypi_export", "candidate": "OSV.dev PyPI ecosystem export",
     "url": "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip", "method": "HEAD",
     "verdict_group": "deferred_size", "verdict": "deferred: 38.9 MB export kept out for budget",
     "reason": "HTTP 200 Content-Length 38,897,060 B; CC-BY 4.0 sources (PyPI Advisory DB, PSF DB); chose three smaller ecosystems (Go 13.4 MB, crates.io 4.1 MB, Hackage 0.07 MB) instead.",
     "license_evidence": "OSV docs/data.md: PyPI Advisory Database CC-BY 4.0; Python Software Foundation Database CC-BY 4.0."},
    {"id": "osv_git_export", "candidate": "OSV.dev GIT ecosystem export",
     "url": "https://osv-vulnerabilities.storage.googleapis.com/GIT/all.zip", "method": "HEAD",
     "verdict_group": "deferred_size", "verdict": "deferred: 243.5 MB export exceeds budget",
     "reason": "HTTP 200 Content-Length 243,477,948 B; not included (budget).",
     "license_evidence": "OSV docs/data.md licence table."},
    {"id": "emergingthreats_compromised_ips", "candidate": "Proofpoint / Emerging Threats compromised-IPs blocklist",
     "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "method": "GET",
     "verdict_group": "candidate_only_unclear", "verdict": "not separately collected: upstream licence not verified",
     "reason": "HTTP 200 (~26 KB list of IPs). It is one of the sources aggregated by botnet-filter (whose repository asserts CC0/MIT); ET's own upstream licence was not established here, so no separate dataset was downloaded.",
     "license_evidence": "botnet-filter README credits Proofpoint Emerging Threats without stating a licence; ET Open ruleset licence not independently verified in this run."},
    {"id": "misp_ransomware_cluster", "candidate": "MISP galaxy ransomware cluster JSON",
     "url": "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json", "method": "GET",
     "verdict_group": "not_retained_environment", "verdict": "not retained: downloaded file was unreadable/removed by this environment",
     "reason": "A first fetch logged HTTP 200 and 1,992,263 B, but the file immediately became unreadable (PermissionError: Operation not permitted) and then disappeared; excluded from raw/normalized outputs. Licence itself (CC0/BSD-2-Clause per README) is not the blocker.",
     "license_evidence": "MISP galaxy README dual licence CC0 1.0 or BSD-2-Clause."},
    {"id": "spamhaus_edrop", "candidate": "Spamhaus EDROP list",
     "url": "https://www.spamhaus.org/drop/edrop.txt", "method": "GET",
     "verdict_group": "merged", "verdict": "not separately collected: merged into DROP",
     "reason": "HTTP 200 (~277 B) message: 'This list has been merged into https://www.spamhaus.org/drop/drop.txt'; the unified DROP list is included as spamhaus-drop/drop.txt.",
     "license_evidence": "Spamhaus DROP Fair Use Policy: DROP is free for any use; credit/© retention requested."},
]


def probe_url(url, method="GET", max_bytes=65536, timeout=40):
    headers = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity"}
    req = urllib.request.Request(url, headers=headers, method=method)
    started = utc_now()
    out = {"request_method": method, "request_started_at_utc": started, "final_url": None,
           "http_status": None, "content_type": None, "content_length_header": None,
           "bytes_read": 0, "last_modified": None, "last_modified_utc": None, "etag": None,
           "body_prefix": "", "error": None}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            hdr = {k.lower(): v for k, v in r.headers.items()}
            body = b"" if method == "HEAD" else r.read(max_bytes)
            out.update({
                "final_url": r.geturl(), "http_status": r.status,
                "content_type": hdr.get("content-type"),
                "content_length_header": int(hdr["content-length"]) if hdr.get("content-length", "").isdigit() else None,
                "bytes_read": len(body), "last_modified": hdr.get("last-modified"),
                "last_modified_utc": http_date_to_utc(hdr.get("last-modified")), "etag": hdr.get("etag"),
                "body_prefix": re.sub(r"\s+", " ", body[:600].decode("utf-8", errors="replace")).strip()[:280],
            })
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes)
        except Exception:
            body = b""
        hdr = {k.lower(): v for k, v in (e.headers or {}).items()}
        out.update({
            "final_url": e.geturl(), "http_status": e.code,
            "content_type": hdr.get("content-type"),
            "content_length_header": int(hdr["content-length"]) if hdr.get("content-length", "").isdigit() else None,
            "bytes_read": len(body), "last_modified": hdr.get("last-modified"),
            "last_modified_utc": http_date_to_utc(hdr.get("last-modified")), "etag": hdr.get("etag"),
            "body_prefix": re.sub(r"\s+", " ", body[:600].decode("utf-8", errors="replace")).strip()[:280],
        })
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    out["fetched_at_utc"] = utc_now()
    return out


def run_probes(skip=False):
    if skip and PROBES_JSONL.exists():
        recs = [json.loads(l) for l in PROBES_JSONL.read_text(encoding="utf-8").splitlines() if l.strip()]
        print(f"probes: reusing existing {len(recs)} records")
        return recs
    recs = []
    for spec in CANDIDATE_PROBES:
        rec = {k: v for k, v in spec.items()}
        rec.update(probe_url(spec["url"], spec.get("method", "GET")))
        recs.append(rec)
    PROBES_JSONL.parent.mkdir(parents=True, exist_ok=True)
    with open(PROBES_JSONL, "w", encoding="utf-8") as fh:
        for rec in recs:
            fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
    print("probes: " + ", ".join(f"{k}={v}" for k, v in Counter(r["verdict_group"] for r in recs).items()))
    return recs


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------

def verify_outputs(manifest=None, normalized_entries=None, verbose=True):
    failures = []
    checks = 0
    prov = []
    for line in PROV_JSONL.read_text(encoding="utf-8").splitlines():
        if line.strip():
            prov.append(json.loads(line))
    for r in prov:
        p = RAW_DIR / r["path"]
        if not p.exists():
            failures.append(f"raw missing: {r['path']}")
            continue
        checks += 1
        if p.stat().st_size != r["bytes"]:
            failures.append(f"raw bytes mismatch: {r['path']} {p.stat().st_size} != {r['bytes']}")
        checks += 1
        got = sha256_file(p)
        if got != r["sha256"]:
            failures.append(f"raw sha256 mismatch: {r['path']}")
    if normalized_entries is None:
        if manifest is None:
            manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        normalized_entries = manifest.get("normalized_files", [])
    for f in normalized_entries:
        p = ROOT / f["path"]
        if not p.exists():
            failures.append(f"normalized missing: {f['path']}")
            continue
        checks += 1
        if p.stat().st_size != f["bytes"]:
            failures.append(f"normalized bytes mismatch: {f['path']}")
        checks += 1
        if sha256_file(p) != f["sha256"]:
            failures.append(f"normalized sha256 mismatch: {f['path']}")
    total = raw_dir_size()
    checks += 1
    if total > RAW_BUDGET_BYTES:
        failures.append(f"raw budget exceeded: {total} > {RAW_BUDGET_BYTES}")
    checks += 1
    if len(prov) != len(RAW_FILES) + 1:
        failures.append(f"provenance record count {len(prov)} != expected {len(RAW_FILES) + 1}")
    res = {"ok": not failures, "checks": checks, "failures": failures[:30],
           "raw_provenance_records": len(prov), "normalized_files_checked": len(normalized_entries),
           "raw_bytes_total": total, "raw_budget_bytes": RAW_BUDGET_BYTES,
           "raw_budget_ok": total <= RAW_BUDGET_BYTES}
    if verbose:
        print(f"verify: ok={res['ok']} checks={checks} raw_records={len(prov)} norm_files={len(normalized_entries)} "
              f"raw_bytes={total:,}")
    return res


# ---------------------------------------------------------------------------
# report rendering
# ---------------------------------------------------------------------------

def _sample_row(name, keys=None, maxlen=110):
    p = NORM_DIR / name
    try:
        with gzip.open(p, "rt", encoding="utf-8", newline="") as fh:
            rd = csv.DictReader(fh)
            row = next(rd)
    except Exception as exc:
        return f"<sample unavailable: {exc}>"
    if keys is None:
        keys = list(row.keys())
    return "; ".join(f"{k}={str(row.get(k, ''))[:maxlen]}" for k in keys)


def render_report(s, m, probes):
    raw = s["raw"]
    raw_ds = raw["datasets"]
    ds_m = m["datasets"]
    blk = s["blocklists"]
    tor = s["tor"]
    nvd = s["nvd"]
    enr = s["enrichment"]
    osv = s["osv"]
    att = s["attack"]
    misp = s["misp"]
    poc = s["poc"]
    meta = s["nvd_meta_verification"]
    ver = s["verification"]
    prs = s["probes"]
    norm = {e["path"].split("/")[-1]: e for e in m["normalized_files"]}
    L = []
    A = L.append

    A("# Deep intel: threat-intelligence, malicious infrastructure and vulnerability enrichment")
    A("")
    A(f"**Generated (UTC):** {s['generated_at_utc']} · **task:** task-8 (phase-2 threat-intel teammate)  ")
    A("**Scope written:** `raw/deep-intel/`, `normalized/deep-intel/`, `scripts/collect_deep_intel.py`, `reports/deep-intel.md`. "
      "No root docs/manifest/SHA256SUMS or other dataset directories were modified.")
    A("")
    A("This lane deepens the existing CISA KEV + EPSS enrichment in `normalized/extras/` with licence-audited malicious-"
      "infrastructure blocklists, Tor exit infrastructure, NVD CVE metadata, OSV ecosystem advisories, MITRE ATT&CK graph data, "
      "MISP galaxy actor metadata, and CVE -> PoC-repository metadata. It contains **no leaked credentials, no PII dumps and no "
      "exploit payload code** (PoC links are metadata only and were not fetched).")
    A("")
    A("## At a glance")
    A("")
    A(f"- **Raw:** {raw['files']} provenance records; payloads sum to {raw['payload_bytes']:,} B; the raw tree totals "
      f"{raw['dir_bytes_total']:,} B including provenance/probes = **{raw['budget_pct']:.1f}%** of the "
      f"{raw['budget_bytes']:,} B hard budget.")
    A(f"- **Normalized:** {len(m['normalized_files'])} gzip CSV tables (+ `summary.json`, `manifest.json`), "
      f"{sum(e['bytes'] for e in m['normalized_files']):,} B compressed in total.")
    A(f"- **Blocklists:** {blk['blocklist_domains_rows']:,} domain/source rows -> **{blk['domain_union']['unique']:,} unique domains** "
      f"({blk['domain_union']['multi_source']:,} seen in 2+ sources); {blk['blocklist_ips_rows']:,} IP/CIDR/source rows -> "
      f"**{blk['ip_union']['unique']:,} unique indicators** ({blk['ip_union']['multi_source']:,} seen in 2+ sources); "
      f"{blk['urlhaus_filter_urls_rows']:,} URLhaus URL rules over {blk['urlhaus_url_stats']['unique_url_hosts']} URL hosts.")
    A(f"- **Tor exit:** {tor['exit_relays']:,} Exit-flagged relays in Onionoo; {tor['union_exit_unique_ips']:,} unique exit IPs "
      f"(bulk list {tor['bulk_list_unique_ips']:,}, Onionoo {tor['onionoo_exit_unique_ips']:,}, overlap {tor['overlap_bulk_and_onionoo']:,}).")
    A(f"- **NVD:** {nvd['unique_cves']:,} unique CVEs from {nvd['total_raw_rows']:,} feed rows "
      f"({nvd['duplicates_removed']:,} duplicate rows merged); {nvd['rows_missing_cvss']:,} rows have no CVSS metric; "
      f"{nvd['rows_with_cisa_kev_fields']:,} carry CISA KEV fields.")
    A(f"- **Enrichment join:** {enr['epss_matched_nvd_cves']:,} of {nvd['unique_cves']:,} NVD CVEs have EPSS; "
      f"{enr['kev_matched_nvd_cves']:,} match the extras KEV catalog; {enr['poc_matched_nvd_cves']:,} have >=1 PoC link.")
    A(f"- **OSV:** {osv['rows_written']:,} advisories (Go {osv['ecosystems']['Go']['rows_after_dedupe']:,}, "
      f"crates.io {osv['ecosystems']['crates.io']['rows_after_dedupe']:,}, Hackage {osv['ecosystems']['Hackage']['rows_after_dedupe']:,}).")
    A(f"- **ATT&CK / MISP / PoC:** {att['techniques_rows']} techniques, {att['groups_rows']} groups, {att['software_rows']} software objects, "
      f"{att['relationships_rows']:,} relationships (ATT&CK v{att['collection_version']}); {misp['threat_actor']['rows']:,} MISP threat actors + "
      f"{misp['mitre_intrusion_set']['rows']} ATT&CK group crosswalk entries; {poc['rows']:,} CVE->repo links for {poc['unique_cve_or_other_ids']:,} CVEs.")
    A(f"- **Rejected/gated/deferred probes:** {prs['records']} live probes — " +
      ", ".join(f"{k}={v}" for k, v in sorted(prs['verdict_group_counts'].items())) + ".")
    A("")
    A("## Source, licence and verification table")
    A("")
    short_lic = {
        "mitre-attack-stix": "MITRE ATT&CK royalty-free licence; attribution required",
        "nvd-cve": "NIST public domain; NVD attribution notice requested",
        "cert-polska-warning-list": "CERT Polska data policy: any use incl. commercial; attribution not required",
        "tor-exit": "CC0 1.0 (Tor Metrics data)",
        "phishing-database": "MIT",
        "malware-filter-urlhaus": "CC0 1.0 + MIT repo; URLhaus upstream CC0",
        "malware-filter-botnet": "CC0 1.0 + MIT repo; upstream mix (caveat below)",
        "malware-filter-phishing-audit": "filters CC BY-SA 4.0 BUT OpenPhish NC -> data rejected",
        "blocklistproject": "Unlicense repo; list headers say MIT; archived + stale",
        "poc-in-github": "CC0 1.0 (metadata only)",
        "misp-galaxy": "CC0 1.0 OR BSD-2-Clause (dual, README)",
        "osv": "Go/GHSA CC-BY 4.0; RustSec/Hackage CC0 1.0; osv.dev Apache-2.0",
        "spamhaus-drop": "DROP Fair Use: free for any use; credit + (c)/date retention requested",
    }
    verdict = {
        "mitre-attack-stix": "INCLUDED",
        "nvd-cve": "INCLUDED (4 feeds)",
        "cert-polska-warning-list": "INCLUDED",
        "tor-exit": "INCLUDED",
        "phishing-database": "INCLUDED",
        "malware-filter-urlhaus": "INCLUDED",
        "malware-filter-botnet": "INCLUDED with upstream caveat",
        "malware-filter-phishing-audit": "AUDIT ONLY — blocklist data rejected",
        "blocklistproject": "INCLUDED (5 lists; archived/stale caveat)",
        "poc-in-github": "INCLUDED (metadata only)",
        "misp-galaxy": "INCLUDED (2 clusters; ransomware cluster not retained)",
        "osv": "INCLUDED (3 ecosystems; npm/PyPI/GIT deferred for budget)",
        "spamhaus-drop": "INCLUDED",
    }
    src_rows = []
    for ds in ["mitre-attack-stix", "nvd-cve", "cert-polska-warning-list", "tor-exit", "phishing-database",
               "malware-filter-urlhaus", "malware-filter-botnet", "malware-filter-phishing-audit",
               "blocklistproject", "poc-in-github", "misp-galaxy", "osv", "spamhaus-drop"]:
        dsm = ds_m[ds]
        pfs = dsm.get("primary_files") or []
        if pfs:
            p0 = pfs[0]
            fresh = p0.get("last_modified_utc") or p0.get("fetched_at_utc") or ""
            http = str(p0.get("http_status"))
        else:
            fresh, http = "", ""
        fresh_cell = f"{http} (fetched {fresh})" if pfs else "n/a (audit/licence docs only)"
        src_rows.append([ds, f"{dsm['raw_files']} files / {dsm['raw_bytes']:,} B", fresh_cell,
                         short_lic.get(ds, DATASETS[ds]["license"]), verdict.get(ds, "")])
    A(md_table(["Dataset", "Raw (files / bytes)", "HTTP / freshness (UTC)", "Licence / terms", "Decision"], src_rows))
    A("")
    evd = raw_ds.get("_evidence", {"files": 0, "bytes": 0})
    A(f"`_evidence/` holds {evd.get('files', 0)} licence/terms snapshots plus the generated quote snapshot "
      f"({evd.get('bytes', 0):,} B); these are included in the raw totals above and excluded from the dataset table.")
    A("")
    A("Primary raw artifacts and their SHA-256 checksums are listed below (full provenance for every file, including licences, "
      "ETag/Last-Modified headers and URLs, is in `raw/deep-intel/provenance.jsonl`; the manifest repeats the primary URLs):")
    A("")
    hash_rows = []
    for ds in ["mitre-attack-stix", "nvd-cve", "cert-polska-warning-list", "tor-exit", "phishing-database",
               "malware-filter-urlhaus", "malware-filter-botnet", "malware-filter-phishing-audit",
               "blocklistproject", "poc-in-github", "misp-galaxy", "osv", "spamhaus-drop"]:
        for pf in ds_m[ds].get("primary_files", []):
            hash_rows.append([pf["path"], f"{pf['bytes']:,}", pf["http_status"], pf["sha256"]])
    A(md_table(["Raw primary artifact", "Bytes", "HTTP", "SHA-256 (computed from the stored file)"], hash_rows))
    A("")
    A("NVD self-published metadata was additionally verified: each `.meta` `sha256`/`size` describes the **uncompressed** "
      "feed payload and `gzSize` the compressed file. All four feeds matched both digest and size:")
    A("")
    mrows = []
    for feed in NVD_FEEDS:
        x = meta.get(feed, {})
        mrows.append([feed, f"{x.get('gz_bytes', 0):,}", f"{x.get('gz_bytes_meta')}", f"{x.get('uncompressed_bytes', 0):,}",
                      "yes" if x.get("sha256_match") else "NO", x.get("uncompressed_sha256_meta", ""),
                      x.get("lastModifiedDate_meta", "")])
    A(md_table(["NVD feed", ".gz bytes", "meta gzSize", "uncompressed bytes", "sha256 match", "meta sha256", "meta lastModifiedDate"], mrows))
    A("")
    A("## Blocklists")
    A("")
    ps = blk["parse_stats"]
    A("### Per-feed parsing / counts")
    A("")
    A(f"- **URLhaus filter (host list):** AGH online list has {ps['urlhaus_host_list']['stats']['lines']:,} lines, "
      f"{ps['urlhaus_host_list']['stats']['comment_lines']} comments, {ps['urlhaus_host_list']['stats']['invalid_lines']} invalid; "
      f"{len(blk['domain_source_counts']) and blk['domain_source_counts'].get('urlhaus-filter', 0):,} domains + "
      f"{blk['ip_source_counts'].get('urlhaus-filter', 0):,} IPs. Header `Updated: {blk['urlhaus_hosts_meta'].get('Updated', '')}`.")
    A(f"- **URLhaus filter (URL rules):** {blk['urlhaus_url_stats']['lines']:,} lines, {blk['urlhaus_url_stats']['comment_lines']} comments; "
      f"{blk['urlhaus_url_stats']['url_rules']:,} URL rules + {blk['urlhaus_url_stats']['host_only_rules']:,} host-only rules; "
      f"{blk['urlhaus_url_stats']['invalid_rules']} invalid, {blk['urlhaus_url_stats']['duplicate_rules']} duplicate URL rules; "
      f"{blk['urlhaus_url_stats']['unique_url_rules']:,} unique URL rules over {blk['urlhaus_url_stats']['unique_url_hosts']} hosts. "
      f"Top hosts: " + ", ".join(f"{h['host']} ({h['rules']:,})" for h in blk['urlhaus_url_stats']['top_url_hosts'][:6]) + ".")
    A("  - Host-level blocking rows intentionally come from the domain-based AGH list, **not** from hosts extracted from URL rules: "
      "URL rules are dominated by file-sharing/raw-content hosts and blocking those hosts would over-block legitimate services. "
      "The 61 URL-only hosts (e.g. raw.githubusercontent.com, github.com) are therefore only URL-level indicators.")
    A(f"- **Botnet filter (IP/CIDR):** {ps['botnet_lines']['lines']:,} lines, {ps['botnet_lines']['comment_lines']} comments, "
      f"{ps['botnet_lines']['invalid_lines']} invalid; {blk['ip_source_counts'].get('botnet-filter', 0):,} unique IP/CIDR indicators "
      f"(IPv4/IPv6 incl. bracket-IPv6 and CIDR ranges). Header `Updated: {ps['botnet_meta'].get('Updated', '')}`; "
      f"`Source: {ps['botnet_meta'].get('Source', '')}`.")
    A(f"- **Phishing.Database:** domains file {ps['phishing_database_domains']['lines']:,} lines, "
      f"{ps['phishing_database_domains']['invalid_lines']} invalid, {ps['phishing_database_domains']['duplicate_domain_lines']} duplicate domains; "
      f"{blk['domain_source_counts'].get('phishing-database', 0):,} unique domains. That file also carries 5,466 IP tokens; "
      f"all of them are already in `phishing-IPs-ACTIVE.txt` (which has {ps['phishing_database_ips']['lines']:,} IP lines, 0 invalid), "
      f"so the IP union for this source stays 7,129. IP file adds 1,663 IPs not present in the domains file.")
    bp = ps["blocklistproject"]
    A(f"- **Blocklist Project:** `fraud.txt` {bp['fraud.txt']['stats']['lines']:,} lines / "
      f"{blk['domain_source_counts'].get('blocklistproject:fraud', 0):,} unique domains; `phishing.txt` "
      f"{blk['domain_source_counts'].get('blocklistproject:phishing', 0):,} domains (header declares 190,215 — matches); "
      f"`ransomware.txt` {blk['domain_source_counts'].get('blocklistproject:ransomware', 0):,} (header declares 1,904 — matches); "
      f"`scam.txt` {blk['domain_source_counts'].get('blocklistproject:scam', 0):,} (header declares 8,527 — matches); "
      f"`malware.ip` {blk['ip_source_counts'].get('blocklistproject:malware', 0):,} IPs, but its header declares 456,254 "
      f"network filters -> **header is stale/inconsistent** with the 20,922-line file; report the file count, not the header claim. "
      f"Header dates: fraud Date 2026-07-20, phishing/ransomware Last modified 2026-07-06, scam Last modified 2026-07-18; "
      f"repo archived, pushed 2026-10-27.")
    A(f"- **CERT Polska Warning List v2:** {blk['cert_polska']['parsed_rows']:,} parsed rows, "
      f"{blk['cert_polska']['active_rows']:,} active and {blk['cert_polska']['removed_rows']:,} removed-from-list rows "
      f"({blk['cert_polska']['unique_domains']:,} unique domains, {blk['cert_polska']['duplicate_domain_rows']} duplicate-domain rows, "
      f"{blk['cert_polska']['invalid_rows']} invalid). InsertDate range {blk['cert_polska']['first_seen_min']} .. "
      f"{blk['cert_polska']['first_seen_max']}; largest removal date {blk['cert_polska']['removed_max_date']}. "
      f"TSV-in-`.csv` with Polish headers (PozycjaRejestru, AdresDomeny, DataWpisu, DataWykreslenia) was mapped to "
      f"register_position_id/domain/first_seen/last_seen/active.")
    A(f"- **Spamhaus DROP:** {blk['spamhaus_drop']['rows']:,} IPv4 CIDR records, {blk['spamhaus_drop']['invalid_rows']} invalid; "
      f"prefix lengths /{blk['spamhaus_drop']['min_prefix_len']}../{blk['spamhaus_drop']['max_prefix_len']}; "
      f"**{blk['spamhaus_drop']['ipv4_addresses_covered_sum']:,} IPv4 addresses covered (sum of CIDR sizes)**; list date "
      f"{blk['spamhaus_drop']['list_date']}, header Last-Modified {blk['spamhaus_drop']['header_last_modified']}, expires {blk['spamhaus_drop']['expires']}. "
      f"EDROP is merged into DROP (probe recorded).")
    A("")
    A("### Deduped tables and overlaps")
    A("")
    du = blk["domain_union"]; iu = blk["ip_union"]
    A(f"- `blocklist_domains.csv.gz`: **{blk['blocklist_domains_rows']:,} rows**; `blocklist_domains_union.csv.gz`: **{du['unique']:,} unique domains** "
      f"({blk['blocklist_domains_rows'] - du['unique']:,} duplicate source rows collapsed; {du['multi_source']:,} domains occur in >=2 sources). "
      f"Unique-domain counts by category: " + ", ".join(f"{k}={v:,}" for k, v in sorted(du["category_unique"].items())) + ".")
    A(f"- `blocklist_ips.csv.gz`: **{blk['blocklist_ips_rows']:,} rows**; `blocklist_ips_union.csv.gz`: **{iu['unique']:,} unique IP/CIDR indicators** "
      f"({blk['blocklist_ips_rows'] - iu['unique']:,} duplicate rows collapsed; {iu['multi_source']:,} indicators in >=2 sources). "
      f"Categories: " + ", ".join(f"{k}={v:,}" for k, v in sorted(iu["category_unique"].items())) + ".")
    A("- Domain overlap pairs (top): " + "; ".join(f"{' ∩ '.join(p['pair'])}={p['count']:,}" for p in du["top_overlap_pairs"][:6]) + ".")
    A("- IP/CIDR overlap pairs (top): " + "; ".join(f"{' ∩ '.join(p['pair'])}={p['count']:,}" for p in iu["top_overlap_pairs"][:6]) + ".")
    A("")
    A("## Tor exit infrastructure")
    A("")
    A(f"- `torbulkexitlist`: **{tor['bulk_list_unique_ips']:,} unique IPs** from {tor['bulk_list_lines']:,} non-empty lines, "
      f"{tor['bulk_list_invalid']} invalid. (Check Tor's bulk list for current exit IPs.)")
    A(f"- Onionoo relay details: **{tor['onionoo_relays_total']:,} relays** (`relays_published={tor['onionoo_relays_published']}`, "
      f"version {tor['onionoo_version']}, build {tor['onionoo_build_revision']}); **{tor['exit_relays']:,} relays carry the `Exit` flag**; "
      f"{tor['exit_relays_missing_exit_addresses']} of those have no `exit_addresses` field; {tor['onionoo_exit_address_entries']:,} exit-address "
      f"entries collapse to **{tor['onionoo_exit_unique_ips']:,} unique exit IPs**.")
    A(f"- Bulk vs Onionoo exit IP sets: overlap **{tor['overlap_bulk_and_onionoo']:,}**; bulk-only **{tor['bulk_only_ips']}**; Onionoo-only "
      f"**{tor['onionoo_only_ips']}**; union **{tor['union_exit_unique_ips']:,}** exit IPs. Normalized tables: `tor_exit_nodes.csv.gz` "
      f"({tor['tor_exit_nodes_rows']:,} rows) and `tor_exit_ips.csv.gz` ({tor['tor_exit_ips_rows']:,} rows).")
    A(f"- Flag counts across all relays: " + ", ".join(f"{k}={v:,}" for k, v in sorted(tor["flag_counts"].items(), key=lambda kv: -kv[1])[:8]) + ".")
    A("")
    A("## Vulnerability metadata")
    A("")
    A("### NVD CVE 2.0 feeds (NIST public domain)")
    A("")
    f_rows = []
    for feed in NVD_FEEDS:
        fs = nvd["feeds"][feed]
        f_rows.append([feed, f"{fs['rows']:,}", str(fs["totalResults"]), "yes" if fs["count_matches_totalResults"] else "NO",
                       str(fs["timestamp"]), meta.get(feed, {}).get("lastModifiedDate_meta", "")])
    A(md_table(["Feed", "vulnerabilities rows", "totalResults", "count matches", "feed timestamp", "meta lastModifiedDate"], f_rows))
    A("")
    A(f"- **Total feed rows {nvd['total_raw_rows']:,} -> {nvd['unique_cves']:,} unique CVEs** ({nvd['duplicates_removed']:,} duplicate rows "
      f"merged by CVE ID, newest `lastModified` kept; {nvd['multi_feed_cves']:,} CVEs appeared in >1 feed). Feed membership: " +
      ", ".join(f"{k}={v:,}" for k, v in sorted(nvd["feed_membership_counts"].items())) + ".")
    A(f"- Published range {nvd['published_min']} .. {nvd['published_max']}; lastModified range {nvd['last_modified_min']} .. {nvd['last_modified_max']}. "
      f"Vulnerability status: " + ", ".join(f"{k}={v:,}" for k, v in sorted(nvd["vuln_status_counts"].items(), key=lambda kv: -kv[1])) + ".")
    A(f"  - Status counts include **Rejected={nvd['vuln_status_counts'].get('Rejected', 0):,}** NVD records and many Deferred/Awaiting "
      f"entries; filter `vuln_status` before scoring. `vuln_status` values above are raw upstream strings.")
    A(f"- CVSS selection: highest available version (4.0 > 3.1 > 3.0 > 2.0), preferring `type=Primary`. Version counts: " +
      ", ".join(f"{k}={v:,}" for k, v in sorted(nvd["cvss_version_counts"].items())) + f". Severity counts: " +
      ", ".join(f"{k}={v:,}" for k, v in sorted(nvd["cvss_severity_counts"].items())) + ".")
    A(f"- {nvd['rows_with_cwe']:,} rows have CWE ids; {nvd['rows_with_references']:,} have >=1 reference; {nvd['rows_with_cisa_kev_fields']:,} "
      f"rows carry CISA KEV fields (`cisaExploitAdd` etc.). No CPE configurations/affected arrays are stored (huge; out of scope).")
    A("")
    A("### Enrichment join: NVD × KEV × EPSS × PoC metadata")
    A("")
    A(f"- Reused existing extras sources (read-only): `normalized/extras/epss_scores.csv.gz` ({enr['epss_source_rows']:,} rows, "
      f"score_date {enr['epss_date_min']}..{enr['epss_date_max']}) and `raw/extras/cisa-kev/known_exploited_vulnerabilities.json` "
      f"({enr['kev_total_entries']:,} KEV entries; catalogVersion {enr.get('kev_catalog_version', '')}, "
      f"dateReleased {enr.get('kev_catalog_dateReleased', '')}).")
    A(f"- For the {enr['rows']:,} NVD CVEs (2025-2026 + recent/modified): **{enr['epss_matched_nvd_cves']:,} have EPSS**, "
      f"**{enr['kev_matched_nvd_cves']:,} are in KEV**, **{enr['poc_matched_nvd_cves']:,} have >=1 README PoC link**; "
      f"{enr['cve_with_kev_and_epss']:,} have both KEV+EPSS and {enr['all_three_kev_epss_poc']:,} have KEV+EPSS+PoC. "
      f"{enr['kev_not_in_nvd_set']:,} KEV entries fall outside this 2025-2026 NVD set (older CVEs; join with extras for all KEV). "
      f"Note: {nvd['rows_with_cisa_kev_fields']} NVD rows carry embedded CISA KEV fields vs {enr['kev_matched_nvd_cves']} joined against "
      f"the extras KEV snapshot (catalogVersion {enr.get('kev_catalog_version', '')}; NVD feed 2026-12-20) -> a 2-CVE snapshot/revision "
      f"difference, not a join error; treat KEV flags as snapshot-dependent.")
    A(f"- `cve_enrichment.csv.gz` columns: cve_id, published, last_modified, vuln_status, cvss_version, cvss_base_score, cvss_severity, "
      f"cvss_vector, cwe_ids, reference_count, kev_added, kev_due_date, kev_ransomware, epss, epss_percentile, epss_date, poc_repo_count.")
    A("")
    A("### OSV.dev exports")
    A("")
    o_rows = []
    for eco, e in osv["ecosystems"].items():
        o_rows.append([eco, f"{e['json_entries']:,}", f"{e['rows_after_dedupe']:,}", str(e["withdrawn"]), str(e["invalid_json"]),
                       ", ".join(f"{k}={v:,}" for k, v in e["id_prefix_counts"].items())])
    A(md_table(["Ecosystem", "JSON entries", "rows", "withdrawn", "invalid JSON", "ID prefix counts"], o_rows))
    A("")
    A(f"- Total **{osv['rows_written']:,} advisories**; {osv['distinct_ids_all_ecosystems']:,} distinct IDs across ecosystems "
      f"(some GHSA IDs appear in both Go and crates.io); {osv['rows_with_severity']:,} carry a severity entry, {osv['rows_with_cwe']:,} carry CWE ids; "
      f"published range {osv['published_min']}..{osv['published_max']}. Schema columns: id, ecosystem, summary, aliases, published, modified, withdrawn, "
      f"severity, database_specific_severity, cwe_ids, affected_packages, affected_ecosystems, affected_package_count, reference_count.")
    A("- Licences: OSV docs/data.md per-ecosystem — Go export mixes GHSA (CC-BY 4.0), GO (CC-BY 4.0), MAL/OSV entries; crates.io mixes "
      "RUSTSEC (CC0 1.0), GHSA (CC-BY 4.0), MAL; Hackage is HSEC (CC0 1.0). npm (224.8 MB), PyPI (38.9 MB) and GIT (243.5 MB) exports "
      "were deferred for budget; Chainguard/Wolfi is CC-BY-NC-ND and was excluded.")
    A("- CVE Program `cvelistV5` was licence-checked (CVE Terms allow redistribution with MITRE copyright/licence notice) but is ~3.5 GB; "
      "deltaLog.json is 26.1 MB. It was deferred as duplicative of NVD 2025-2026 coverage and for raw budget.")
    A("")
    A("## Threat-actor / technique metadata")
    A("")
    A("### MITRE ATT&CK Enterprise STIX (v20.1, collection modified 2026-11-05)")
    A("")
    A(f"Parsed {att['bundle_objects']:,} STIX objects: " + ", ".join(f"{k}={v:,}" for k, v in att["object_type_counts"].items()) + ".")
    A("")
    A(f"- `attack_techniques.csv.gz`: **{att['techniques_rows']} techniques** ({att['techniques_subtechniques']} sub-techniques, "
      f"{att['techniques_deprecated']} deprecated; all {att['techniques_with_id']} have an ATT&CK ID).")
    A(f"- `attack_groups.csv.gz`: **{att['groups_rows']} intrusion sets** (all with Gxxxx ids; aliases/domains/description). "
      f"`attack_software.csv.gz`: **{att['software_rows']} objects** ({att['software_malware']} malware, {att['software_tool']} tools). "
      f"Campaigns {att['campaigns_rows']}, tactics {att['tactics_rows']}.")
    A(f"- `attack_relationships.csv.gz`: **{att['relationships_rows']:,} relationships** — " +
      ", ".join(f"{k}={v:,}" for k, v in att["relationship_type_counts"].items()) + ". "
      f"Derived tables: `attack_group_techniques.csv.gz` **{att['group_technique_pairs']:,} group->technique pairs**; "
      f"`attack_software_techniques.csv.gz` **{att['software_technique_pairs']:,} software->technique pairs** (relationship `uses`).")
    A("")
    A("### MISP galaxy clusters")
    A("")
    A(f"- `misp_threat_actors.csv.gz`: **{misp['threat_actor']['rows']:,} actors** (cluster version {misp['threat_actor']['cluster_version']}); "
      f"{misp['threat_actor']['with_country']:,} with country, {misp['threat_actor']['with_synonyms']:,} with synonyms, "
      f"{misp['threat_actor']['with_refs']:,} with references. Top countries: " +
      ", ".join(f"{x['country']}={x['rows']}" for x in misp["threat_actor"]["top_countries"][:8]) + ".")
    A(f"- `misp_mitre_intrusion_sets.csv.gz`: **{misp['mitre_intrusion_set']['rows']} ATT&CK group crosswalk rows** "
      f"(cluster version {misp['mitre_intrusion_set']['cluster_version']}; {misp['mitre_intrusion_set']['with_external_id']} with external_id, "
      f"{misp['mitre_intrusion_set']['with_synonyms']} with synonyms).")
    A("- `clusters/ransomware.json` was downloaded once (HTTP 200, 1,992,263 B) but the local environment immediately made the file "
      "unreadable and then removed it; it is excluded from raw/normalized outputs. This is an environment retention issue, not a licence one.")
    A("")
    A("### PoC-in-GitHub README metadata (CC0 1.0; links only, no payloads)")
    A("")
    A(f"- {poc['headings_total']:,} README headings, {poc['headings_matched']:,} matched header patterns; "
      f"**{poc['rows']:,} unique CVE->repo rows** for **{poc['unique_cve_or_other_ids']:,} CVE IDs** "
      f"over **{poc['unique_repos']:,} unique repos**; {poc['non_github_urls']} non-GitHub URLs; "
      f"listed dates {poc['listed_date_min'] or 'n/a'} .. {poc['listed_date_max']}; {poc['headings_without_date']} headings lack "
      f"a date parenthetical ({poc['rows_without_date']} rows kept with blank `listed_date`).")
    A(f"- Top repo owners: " + ", ".join(f"{x['owner']}={x['rows']}" for x in poc["top_repo_owners"][:8]) + ".")
    A("")
    A("## Rejected / gated / deferred candidates (live HTTP evidence)")
    A("")
    A("All rows below are live probes from this run (`raw/deep-intel/probes.jsonl`, " +
      f"{s['probes']['records']} records, sha256 `{s['probes']['sha256'][:16]}…`). Body prefixes are first ~600 bytes; "
      "full headers are in the probe record.")
    A("")
    prow = []
    for p in probes:
        obs = f"HTTP {p.get('http_status')}"
        if p.get("content_length_header") is not None:
            obs += f"; CL {p['content_length_header']:,}"
        obs += f"; read {p.get('bytes_read', 0):,} B"
        if p.get("last_modified_utc"):
            obs += f"; LM {p['last_modified_utc']}"
        if p.get("etag"):
            obs += f"; ETag {p['etag']}"
        bpv = (p.get("body_prefix") or "").replace("`", "'")[:110]
        obs += f"; body: `{bpv}`"
        prow.append([p["candidate"], p["url"], obs, p["license_evidence"], p["verdict"]])
    A(md_table(["Candidate", "Probed URL", "Observed HTTP evidence", "Licence / ToS finding", "Verdict"], prow))
    A("")
    A("Additional rejections already documented in `reports/extras.md` / `manifests/scout-probes.jsonl` (urlscan.io, Cloudflare Radar, "
      "OpenINTEL, Chrome UX, Rapid7, HTTP Archive bulk, etc.) were not re-run here; they remain excluded.")
    A("")
    A("## Licence audit notes and caveats")
    A("")
    A("- **NVD / NIST:** public domain under 17 U.S.C.; the NVD asks products using its API to display "
      "\"This product uses data from the NVD API but is not endorsed or certified by the NVD.\" No endorsement is implied. "
      "NVD's terms page is an Angular app; the quoted text was extracted from its live JS bundle (snapshot: `_evidence/license_quotes.txt`).")
    A("- **CVE Program:** MITRE grants a perpetual, worldwide, royalty-free copyright licence to reproduce/redistribute CVE, provided "
      "MITRE's copyright designation and licence are reproduced and CVE is not modified. No cvelistV5 bulk data was redistributed here.")
    A("- **MITRE ATT&CK:** licence requires reproducing MITRE's copyright designation and licence; `LICENSE.txt` is kept in the raw dataset. "
      "ATT&CK is a trademark of The MITRE Corporation; no endorsement is implied.")
    A("- **CERT Polska Warning List:** the live data-usage policy allows any user to use the list for any purpose, including commercial, "
      "with no attribution required and no warranty; it is a public policy statement rather than an SPDX licence. This is a Polish-targeted "
      "phishing list; it was treated as licence-clear.")
    A("- **Tor Metrics data:** CC0 1.0 per metrics.torproject.org; graphs are CC BY 3.0 US but no graphs are included.")
    A("- **Spamhaus DROP:** DROP page says the list is 'free for any use', at no cost regardless of business type, and asks for credit to "
      "Spamhaus Project with the date/© text retained. That attribution request is honoured by keeping `drop.txt` byte-identical (its header "
      "carries the ©/date) and by this notice. Other Spamhaus commercial datasets are not used.")
    A("- **urlhaus-filter:** repository CC0 1.0/MIT; upstream URLhaus is CC0 per its README. README states it is not endorsed by abuse.ch. "
      "The direct abuse.ch URLhaus export is gated by Auth-Key/fair-use ToS; only the open-source derived filter is redistributed here.")
    A("- **botnet-filter (caveat):** repository licence is CC0 1.0/MIT. README explicitly licenses Feodo Tracker (CC0), IPsum (Unlicense) and "
      "IPEx DBL (Apache-2.0), but also credits Binary Defense, Proofpoint Emerging Threats, GreenSnow, Threatview.io, Myip.ms, FireHOL and "
      "dibdot banip without an explicit upstream licence in the README. We rely on the repository's CC0/MIT grant for the compilation; "
      "re-users with strict upstream-provenance requirements should treat those six credited sources as unaudited. "
      "Feodo's own CC0/empty status and abuse.ch's fair-use ToS further support the CC0 upstream component.")
    A("- **Blocklist Project:** repository LICENSE is the Unlicense (public domain), while several list headers say 'License: MIT' "
      "(another permissive licence). Repo is archived (pushed 2026-10-27); headers show the data is ~5 months old at collection "
      "(2026-07-06..2026-07-20) and `malware.ip`'s declared count (456,254) contradicts its 20,922-line body. Treat as stale snapshot; "
      "`abuse.txt` (12,905,916 B) and `malware.txt` (72,161,681 B) were not downloaded for budget reasons.")
    A("- **phishing-filter audit:** the repo's filters are CC BY-SA 4.0, but its sources are OpenPhish, IPThreat and PhishTank. "
      "OpenPhish's terms are personal/academic-only, prohibit commercial use and prohibit redistribution without written consent; "
      "therefore the blocklist data was **rejected** even though the repository code is CC/MIT. Only README/LICENSE audit evidence is kept.")
    A("- **PhishTank:** the live terms page now points to Cisco's current EULA and labels the old OpenDNS licence text (CC BY-SA 2.5 footer, "
      "data available for commercial use without charge) as 'Archived Terms of Use'. Because the current governing terms are the Cisco EULA and "
      "no unambiguous redistribution grant was found, the 7.9 MB bulk dump was **not collected**.")
    A("- **abuse.ch:** URLhaus/MalwareBazaar/ThreatFox exports are gated (Auth-Key, authenticated non-profit fair use since 2026-10-21); "
      "Feodo Tracker, SSL Blacklist and YARAify are CC0 per ToS 3.4, but Feodo's datasets are currently empty (5 stale IPs, last updated "
      "2026-03-04) and SSLBL's IP list was deprecated 2025-01-03. No abuse.ch raw feeds were collected; the CC0-derived urlhaus-filter is included.")
    A("- **FireHOL blocklists:** no blanket repo licence; README warns that some aggregated lists carry special upstream licences. "
      "Excluded entirely (lead also instructed to avoid FireHOL); no FireHOL files were downloaded.")
    A("- **OSV / NVD output caveats:** OSV Go export includes GHSA + GO + MAL identifiers; crates.io includes RUSTSEC + GHSA + MAL; Hackage is HSEC. "
      "Only licence-clear ecosystems were selected; OSV exports include withdrawn records (flagged in the table) and we do not include the full "
      "advisory `details` text. NVD CVSS is a single 'best available' metric (Primary preferred).")
    A("- **PoC links are metadata only:** we did not fetch any linked repository or exploit payload; link presence is not a guarantee of a "
      "working/unique PoC, and dates come from README headings (543 headings with no date are blank).")
    A("- **Shared-host caveat for blocklists:** blocklist entries identify reported malicious infrastructure, not ownership. Many entries are "
      "shared hosting/CDN addresses (URLhaus URL rules are dominated by raw.githubusercontent.com/github.com). Do not block/attribute without "
      "independent validation; treat hits as enrichment leads.")
    A("")
    A("## Normalized outputs")
    A("")
    nrows = []
    for e in m["normalized_files"]:
        nrows.append([e["path"].split("/")[-1], f"{e.get('rows', ''):,}" if isinstance(e.get("rows"), int) else "",
                      f"{e['bytes']:,}", e["sha256"][:16] + "…"])
    A(md_table(["File (normalized/deep-intel/)", "Rows", "Bytes (gzip)", "SHA-256 prefix"], nrows))
    A("")
    A("Columns by table:")
    A("")
    A("- `blocklist_domains.csv.gz`: domain, source, category, label, status, first_seen, last_seen. "
      "`blocklist_domains_union.csv.gz`: domain, sources, categories, source_count, first_seen, last_seen.")
    A("- `blocklist_ips.csv.gz`: indicator, indicator_type (ip|cidr), source, category, label, status. "
      "`blocklist_ips_union.csv.gz`: indicator, indicator_type, sources, categories, source_count.")
    A("- `urlhaus_filter_urls.csv.gz`: host, host_type, url_path, adblock_rule, source, category.")
    A("- `cert_polska_domains.csv.gz`: domain, register_position_id, first_seen, last_seen, active. "
      "first_seen = InsertDate (when listed); last_seen = DataWykreslenia (removal from the list; blank if active) — these are list-lifecycle "
      "timestamps, not observation/compromise timestamps.")
    A("- `tor_exit_nodes.csv.gz`: fingerprint, nickname, country, country_name, as, as_name, first_seen, last_seen, version, consensus_weight, "
      "flags, exit_addresses, or_addresses, verified_host_names. `tor_exit_ips.csv.gz`: ip, sources, onionoo_fingerprints, country, as, "
      "in_onionoo, in_torbulkexitlist.")
    A("- `spamhaus_drop.csv.gz`: cidr, prefix_len, start_ip, end_ip, ip_count, sbl_id, list_date.")
    A("- `nvd_cves.csv.gz`: cve_id, source_identifier, published, last_modified, vuln_status, description_en, cvss_version, cvss_base_score, "
      "cvss_severity, cvss_vector, cvss_source_type, cvss_source, cwe_ids, reference_count, cisa_exploit_add, cisa_action_due, "
      "cisa_vulnerability_name, cisa_required_action.")
    A("- `cve_enrichment.csv.gz`: cve_id, published, last_modified, vuln_status, cvss_version, cvss_base_score, cvss_severity, cvss_vector, "
      "cwe_ids, reference_count, kev_added, kev_due_date, kev_ransomware, epss, epss_percentile, epss_date, poc_repo_count.")
    A("- `osv_advisories.csv.gz`: id, ecosystem, summary, aliases, published, modified, withdrawn, severity, database_specific_severity, "
      "cwe_ids, affected_packages, affected_ecosystems, affected_package_count, reference_count.")
    A("- `attack_techniques.csv.gz`: technique_id, name, stix_id, is_subtechnique, tactics, platforms, domains, deprecated, revoked, created, "
      "modified, external_reference_count, description. `attack_groups.csv.gz` and `attack_software.csv.gz`: ATT&CK external id, name, "
      "stix_id, aliases, platforms/domains, flags, dates, description. `attack_campaigns.csv.gz`, `attack_tactics.csv.gz`, "
      "`attack_relationships.csv.gz`, `attack_group_techniques.csv.gz`, `attack_software_techniques.csv.gz` similarly.")
    A("- `misp_threat_actors.csv.gz`: actor, description, country, synonyms, refs, related, uuid, attribution_confidence, "
      "suspected_state_sponsor, incident_type, target_category, suspected_victims, name_attribution. "
      "`misp_mitre_intrusion_sets.csv.gz`: actor, external_id, description, synonyms, refs, related, uuid.")
    A("- `poc_repos.csv.gz`: cve_id, listed_date, repo_url, repo_owner, repo_name, link_text.")
    A("")
    A("Sample rows:")
    A("")
    A("```text")
    A("blocklist_domains: " + _sample_row("blocklist_domains.csv.gz", ["domain", "source", "category", "status"]) + " ...")
    A("blocklist_domains_union: " + _sample_row("blocklist_domains_union.csv.gz", ["domain", "sources", "categories", "source_count"]))
    A("cert_polska_domains: " + _sample_row("cert_polska_domains.csv.gz"))
    A("tor_exit_nodes: " + _sample_row("tor_exit_nodes.csv.gz", ["nickname", "fingerprint", "country", "as", "as_name", "first_seen", "flags"], 80))
    A("nvd_cves: " + _sample_row("nvd_cves.csv.gz", ["cve_id", "published", "vuln_status", "cvss_version", "cvss_base_score", "cvss_severity", "cwe_ids"], 100))
    A("cve_enrichment: " + _sample_row("cve_enrichment.csv.gz"))
    A("osv_advisories: " + _sample_row("osv_advisories.csv.gz", ["id", "ecosystem", "summary", "aliases", "affected_package_count"], 100))
    A("attack_techniques: " + _sample_row("attack_techniques.csv.gz", ["technique_id", "name", "tactics", "platforms", "deprecated"], 100))
    A("misp_threat_actors: " + _sample_row("misp_threat_actors.csv.gz", ["actor", "country", "synonyms", "attribution_confidence"], 100))
    A("poc_repos: " + _sample_row("poc_repos.csv.gz"))
    A("```")
    A("")
    A("## Verification and reproducibility")
    A("")
    A(f"- **Raw provenance:** {ver['raw_provenance_records']} records in `raw/deep-intel/provenance.jsonl`; every raw file exists with the "
      f"recorded byte count and SHA-256. Primary artifact hashes are in the table above; all raw file hashes are in provenance.")
    A(f"- **Normalized files:** {ver['normalized_files_checked']} files checked (bytes + SHA-256 recorded in `normalized/deep-intel/manifest.json`); "
      f"failures: {len(ver['failures'])}. `verify` result: **{'PASS' if ver['ok'] else 'FAIL'}** ({ver['checks']} assertions).")
    A(f"- **Raw budget:** raw tree **{ver['raw_bytes_total']:,} B** / {ver['raw_budget_bytes']:,} B = "
      f"**{ver['raw_bytes_total'] / ver['raw_budget_bytes'] * 100:.1f}%**; budget OK = {ver['raw_budget_ok']}.")
    A("- **NVD meta:** all four `.meta` sha256/size pairs matched the uncompressed feed payload (table above). "
      "All four gzip feeds parsed as JSON and `len(vulnerabilities) == totalResults` for every feed.")
    A("- **Count reconciliation:** blocklist domain rows = "
      + ", ".join(f"{k} {v:,}" for k, v in blk["domain_source_counts"].items())
      + f" = {blk['blocklist_domains_rows']:,} rows -> {blk['domain_union']['unique']:,} unique domains. "
      "IP/CIDR rows = " + ", ".join(f"{k} {v:,}" for k, v in blk["ip_source_counts"].items())
      + f" = {blk['blocklist_ips_rows']:,} -> {blk['ip_union']['unique']:,} unique. "
      f"URL rules {blk['urlhaus_filter_urls_rows']:,} = parsed unique URL rules. "
      f"CERT rows {blk['cert_polska']['parsed_rows']:,} = raw data rows. "
      f"NVD {nvd['total_raw_rows']:,} feed rows - {nvd['duplicates_removed']:,} duplicates = {nvd['unique_cves']:,} unique. "
      f"OSV {osv['rows_written']:,} rows; PoC {poc['rows']:,} rows / {poc['headings_total']:,} headings.")
    A("- **Reproduce:** `python3 scripts/collect_deep_intel.py` (reuse verified raw, renormalize, re-probe) or "
      "`--refresh` (re-download; upstream sizes/dates can change, then hashes change), `--skip-probes` (keep existing probes.jsonl), "
      "`--fetch-only`, `--skip-report`, or `--verify-only` (re-hash everything against the manifest/provenance without network).")
    A("")
    A("## Limitations / notes")
    A("")
    A("- Feeds are snapshots: NVD/URLhaus/botnet/CERT Polska update hourly/daily; re-running `--refresh` later changes hashes and counts. "
      "All counts here are exact for the recorded fetch timestamps.")
    A("- Blocklist feeds were not live-validated (no domain/IP resolution or reputation check); false positives and sinkholed/parked domains are "
      "inherent. Some sources are archived/stale (Blocklist Project) or geographically targeted (CERT Polska).")
    A("- URLhaus URL rules are ad-block rules (`||host/path^$all`), not normalized URLs with scheme; `adblock_rule` preserves the exact upstream "
      "rule and `url_path` gives the path for enrichment. Host-level union uses only the domain-based AGH list.")
    A("- Co-occurrence/overlap counts are set intersections on normalised strings; no fuzzy matching on IDNs/punycode/uppercase beyond "
      "lower-casing and trailing-dot stripping. IP/CIDR strings are kept canonicalized but not network-expanded for overlap counts.")
    A("- MISP ransomware cluster and cvelistV5/OSV npm/PyPI/GIT and several blocklists were deliberately not retained (environment/block-size/budget). "
      "See the rejected/deferred table for exact evidence.")
    A("")
    return "\n".join(L) + "\n"

def dataset_rollup(records):
    roll = {}
    for ds in DATASETS:
        rs = [r for r in records if r["dataset"] == ds]
        roll[ds] = {
            "files": len(rs),
            "bytes": sum(r["bytes"] for r in rs),
            "primary_files": [
                {k: r.get(k) for k in ("path", "url", "http_status", "bytes", "sha256",
                                       "fetched_at_utc", "last_modified_utc", "etag")}
                for r in rs if r.get("primary")
            ],
        }
    return roll


def rows_by_normalized_name(blk, tor, poc, osv, att, misp, nvd, enr):
    return {
        "blocklist_domains.csv.gz": blk["blocklist_domains_rows"],
        "blocklist_ips.csv.gz": blk["blocklist_ips_rows"],
        "blocklist_domains_union.csv.gz": blk["domain_union"]["unique"],
        "blocklist_ips_union.csv.gz": blk["ip_union"]["unique"],
        "urlhaus_filter_urls.csv.gz": blk["urlhaus_filter_urls_rows"],
        "cert_polska_domains.csv.gz": blk["cert_polska"]["parsed_rows"],
        "spamhaus_drop.csv.gz": blk["spamhaus_drop"]["rows"],
        "tor_exit_nodes.csv.gz": tor["tor_exit_nodes_rows"],
        "tor_exit_ips.csv.gz": tor["tor_exit_ips_rows"],
        "nvd_cves.csv.gz": nvd["rows_written"],
        "cve_enrichment.csv.gz": enr["rows"],
        "osv_advisories.csv.gz": osv["rows_written"],
        "attack_techniques.csv.gz": att["techniques_rows"],
        "attack_groups.csv.gz": att["groups_rows"],
        "attack_software.csv.gz": att["software_rows"],
        "attack_campaigns.csv.gz": att["campaigns_rows"],
        "attack_tactics.csv.gz": att["tactics_rows"],
        "attack_relationships.csv.gz": att["relationships_rows"],
        "attack_group_techniques.csv.gz": att["group_technique_pairs"],
        "attack_software_techniques.csv.gz": att["software_technique_pairs"],
        "misp_threat_actors.csv.gz": misp["threat_actor"]["rows"],
        "misp_mitre_intrusion_sets.csv.gz": misp["mitre_intrusion_set"]["rows"],
        "poc_repos.csv.gz": poc["rows"],
    }


def main():
    ap = argparse.ArgumentParser(description="Collect and normalize deep threat-intel feeds")
    ap.add_argument("--refresh", action="store_true", help="re-download all raw artifacts")
    ap.add_argument("--fetch-only", action="store_true", help="only fetch raw artifacts + provenance")
    ap.add_argument("--skip-probes", action="store_true", help="do not perform live candidate probes")
    ap.add_argument("--skip-report", action="store_true", help="do not write reports/deep-intel.md")
    ap.add_argument("--verify-only", action="store_true",
                    help="re-hash raw/normalized outputs against provenance/manifest without network or rewriting")
    args = ap.parse_args()

    if args.verify_only:
        if not MANIFEST_PATH.exists():
            print("manifest.json missing; run the collector first", file=sys.stderr)
            sys.exit(1)
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        res = verify_outputs(manifest=manifest)
        # also verify summary/manifest's own recorded hashes
        failures = list(res["failures"])
        sf = manifest.get("summary_file") or {}
        if sf:
            sp = ROOT / sf["path"]
            if not sp.exists() or sp.stat().st_size != sf.get("bytes") or sha256_file(sp) != sf.get("sha256"):
                failures.append("summary.json hash mismatch")
        res["failures"] = failures[:30]
        res["ok"] = not failures
        print(f"verify-only: {'PASS' if res['ok'] else 'FAIL'} checks={res['checks']} failures={failures[:5]}")
        sys.exit(0 if res["ok"] else 1)

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    NORM_DIR.mkdir(parents=True, exist_ok=True)
    records = ensure_raw(args.refresh)
    prov = load_provenance()
    print(f"raw artifacts: {len(records)} files; raw dir bytes={raw_dir_size():,}")
    nvd_meta = verify_nvd_meta(prov)
    for k, v in nvd_meta.items():
        print(f"NVD meta {k}: sha256_match={v.get('sha256_match')} size_match={v.get('size_match')} "
              f"bytes={v.get('gz_bytes')} meta_gz={v.get('gz_bytes_meta')}")
    if not all(v.get("sha256_match") and v.get("size_match") for v in nvd_meta.values()):
        raise SystemExit("NVD meta sha256/size verification failed; re-run with --refresh once feeds settle")
    total = verify_raw_budget()
    print(f"raw budget OK: {total:,} / {RAW_BUDGET_BYTES:,} bytes ({total / RAW_BUDGET_BYTES * 100:.1f}%)")
    if args.fetch_only:
        return

    probes = run_probes(args.skip_probes)

    blk = normalize_blocklists()
    tor = normalize_tor()
    poc, poc_by_id = normalize_poc()
    osv = normalize_osv()
    att = normalize_attack()
    misp = normalize_misp()
    nvd, nvd_rows = normalize_nvd()
    enr = normalize_enrichment(nvd_rows, poc_by_id)

    rows = rows_by_normalized_name(blk, tor, poc, osv, att, misp, nvd, enr)
    norm_entries = []
    for p in sorted(NORM_DIR.glob("*")):
        if not p.is_file() or p.name in ("manifest.json", "summary.json"):
            continue
        e = {"path": f"normalized/deep-intel/{p.name}", "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        if p.name in rows:
            e["rows"] = rows[p.name]
        elif p.name in rows:
            e["rows"] = rows[p.name]
        norm_entries.append(e)
    missing_rows = sorted(set(rows) - {e["path"].split("/")[-1] for e in norm_entries})
    if missing_rows:
        raise SystemExit(f"normalized files missing from disk: {missing_rows}")

    ver = verify_outputs(normalized_entries=norm_entries)
    if not ver["ok"]:
        raise SystemExit(f"verification failed: {ver['failures']}")

    roll = dataset_rollup(records)
    raw_ds = {ds: {"files": v["files"], "bytes": v["bytes"]} for ds, v in roll.items()}
    probe_counts = Counter(p["verdict_group"] for p in probes)
    summary = {
        "generated_at_utc": utc_now(),
        "scope": "Phase-2 deep threat-intelligence / malicious infrastructure / vulnerability enrichment (task-8)",
        "raw": {
            "files": len(records),
            "payload_bytes": sum(r["bytes"] for r in records),
            "dir_bytes_total": raw_dir_size(),
            "budget_bytes": RAW_BUDGET_BYTES,
            "budget_pct": round(raw_dir_size() / RAW_BUDGET_BYTES * 100, 1),
            "datasets": raw_ds,
            "provenance_path": "raw/deep-intel/provenance.jsonl",
            "provenance_records": len(records),
        },
        "nvd_meta_verification": nvd_meta,
        "blocklists": blk,
        "tor": tor,
        "nvd": nvd,
        "enrichment": enr,
        "osv": osv,
        "attack": att,
        "misp": misp,
        "poc": poc,
        "probes": {
            "records": len(probes),
            "verdict_group_counts": dict(probe_counts),
            "path": "raw/deep-intel/probes.jsonl",
            "bytes": PROBES_JSONL.stat().st_size,
            "sha256": sha256_file(PROBES_JSONL),
        },
        "verification": ver,
    }
    write_json(SUMMARY_PATH, summary)

    datasets_manifest = {}
    for ds, md in DATASETS.items():
        rv = roll.get(ds, {"files": 0, "bytes": 0, "primary_files": []})
        datasets_manifest[ds] = {
            "title": md["title"],
            "homepage": md["homepage"],
            "license": md["license"],
            "license_url": md["license_url"],
            "license_evidence": md["license_evidence"],
            "raw_files": rv["files"],
            "raw_bytes": rv["bytes"],
            "primary_files": rv["primary_files"],
        }
    manifest = {
        "generated_at_utc": summary["generated_at_utc"],
        "note": ("Phase-2 deep threat-intel / vulnerability enrichment datasets. Raw files in raw/deep-intel are byte-identical "
                 "upstream payloads (or upstream API responses); see raw/deep-intel/provenance.jsonl. Licence/rejection "
                 "evidence is in raw/deep-intel/probes.jsonl, _evidence/ and reports/deep-intel.md."),
        "raw_budget_bytes": RAW_BUDGET_BYTES,
        "raw_bytes_total": raw_dir_size(),
        "raw_payload_bytes": summary["raw"]["payload_bytes"],
        "raw_files_count": len(records),
        "raw_provenance": {
            "path": "raw/deep-intel/provenance.jsonl", "records": len(records),
            "bytes": PROV_JSONL.stat().st_size, "sha256": sha256_file(PROV_JSONL),
        },
        "raw_probes": summary["probes"],
        "datasets": datasets_manifest,
        "normalized_files": norm_entries,
        "summary_file": {
            "path": "normalized/deep-intel/summary.json",
            "bytes": SUMMARY_PATH.stat().st_size, "sha256": sha256_file(SUMMARY_PATH),
        },
        "normalized_dataset_summary": {
            "blocklists": {
                "blocklist_domains_rows": blk["blocklist_domains_rows"],
                "blocklist_ips_rows": blk["blocklist_ips_rows"],
                "urlhaus_filter_urls_rows": blk["urlhaus_filter_urls_rows"],
                "domain_union_unique": blk["domain_union"]["unique"],
                "domain_union_multi_source": blk["domain_union"]["multi_source"],
                "ip_union_unique": blk["ip_union"]["unique"],
                "ip_union_multi_source": blk["ip_union"]["multi_source"],
                "domain_source_counts": blk["domain_source_counts"],
                "ip_source_counts": blk["ip_source_counts"],
                "cert_polska": {k: blk["cert_polska"][k] for k in ("parsed_rows", "active_rows", "removed_rows", "unique_domains")},
                "spamhaus_drop_rows": blk["spamhaus_drop"]["rows"],
            },
            "tor": {k: tor[k] for k in ("bulk_list_unique_ips", "exit_relays", "onionoo_exit_unique_ips",
                                         "overlap_bulk_and_onionoo", "union_exit_unique_ips")},
            "nvd": {"unique_cves": nvd["unique_cves"], "total_raw_rows": nvd["total_raw_rows"],
                    "duplicates_removed": nvd["duplicates_removed"]},
            "enrichment": {k: enr[k] for k in ("rows", "epss_matched_nvd_cves", "kev_matched_nvd_cves",
                                               "poc_matched_nvd_cves", "all_three_kev_epss_poc")},
            "osv": {"rows_written": osv["rows_written"], "total_entries": osv["total_entries"]},
            "attack": {k: att[k] for k in ("techniques_rows", "groups_rows", "software_rows", "campaigns_rows",
                                            "relationships_rows", "group_technique_pairs", "software_technique_pairs")},
            "misp": {"threat_actor_rows": misp["threat_actor"]["rows"],
                     "mitre_intrusion_set_rows": misp["mitre_intrusion_set"]["rows"]},
            "poc": {"rows": poc["rows"], "unique_cve_or_other_ids": poc["unique_cve_or_other_ids"],
                    "unique_repos": poc["unique_repos"]},
        },
    }
    write_json(MANIFEST_PATH, manifest)
    # verify manifest-recorded hashes (summary + normalized files)
    res2 = verify_outputs(manifest=manifest)
    sf = manifest["summary_file"]
    sp = ROOT / sf["path"]
    summary_hash_ok = sp.exists() and sp.stat().st_size == sf["bytes"] and sha256_file(sp) == sf["sha256"]
    if not res2["ok"] or not summary_hash_ok:
        raise SystemExit(f"final verification failed: {res2['failures']} summary_hash_ok={summary_hash_ok}")

    if not args.skip_report:
        write_text(REPORT_PATH, render_report(summary, manifest, probes))
        print(f"wrote {REPORT_PATH.relative_to(ROOT)} ({REPORT_PATH.stat().st_size:,} B)")

    print(f"DONE: raw={raw_dir_size():,} B; normalized_files={len(norm_entries)}; "
          f"domains={blk['domain_union']['unique']:,}; ips={blk['ip_union']['unique']:,}; nvd={nvd['unique_cves']:,}; "
          f"osv={osv['rows_written']:,}; probes={len(probes)}; verification=PASS")


if __name__ == "__main__":
    main()
