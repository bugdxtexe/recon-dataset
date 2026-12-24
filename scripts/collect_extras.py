#!/usr/bin/env python3
"""Collect, verify and normalize additional open recon datasets ("extras").

Scope: raw/extras/, normalized/extras/, reports/extras.md, manifests/scout-probes.jsonl
Only Python stdlib is used.

Usage:
    python3 scripts/collect_extras.py                 # reuse verified raw files, regenerate normalized outputs + probes
    python3 scripts/collect_extras.py --refresh       # re-download every raw artifact (updates provenance/fetched_at)
    python3 scripts/collect_extras.py --skip-probes   # skip live probes of rejected/alternative candidates

Raw files are byte-identical upstream payloads. Provenance is written to
raw/extras/provenance.jsonl and raw/extras/<dataset>/PROVENANCE.json.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import email.utils
import gzip
import hashlib
import ipaddress
import json
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = ROOT / "raw" / "extras"
NORM_DIR = ROOT / "normalized" / "extras"
MAN_DIR = ROOT / "manifests"
PROV_JSONL = RAW_DIR / "provenance.jsonl"
PROBES_JSONL = MAN_DIR / "scout-probes.jsonl"

UA = "recon-dataset-extras-scout/1.0 (local research; stdlib urllib)"

# ---------------------------------------------------------------------------
# Upstream sources
# ---------------------------------------------------------------------------

PD = "https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/"
DIODB = "https://raw.githubusercontent.com/disclose/diodb/master/"
SECLISTS = "https://raw.githubusercontent.com/danielmiessler/SecLists/master/"
ASSETNOTE = "https://raw.githubusercontent.com/assetnote/wordlists/master/"
ASSETNOTE_CDN = "https://wordlists-cdn.assetnote.io/data/"
BLS = "https://raw.githubusercontent.com/blacklanternsecurity/public-dns-servers/master/"

# (dataset key, path relative to raw/extras/<dataset>/, URL, role, expected primary)
RAW_SPECS = [
    # --- alternative scope / program registries -----------------------------
    ("projectdiscovery-public-bugbounty-programs", "dist/data.json",
     PD + "dist/data.json", "primary: generated program scope registry (JSON, 150 KB)", True),
    ("projectdiscovery-public-bugbounty-programs", "src/data.yaml",
     PD + "src/data.yaml", "upstream YAML source for dist/data.json", False),
    ("projectdiscovery-public-bugbounty-programs", "LICENSE.md",
     PD + "LICENSE.md", "license text (MIT)", False),
    ("projectdiscovery-public-bugbounty-programs", "README.md",
     PD + "README.md", "upstream README (schema + provenance notes)", False),
    ("disclose-diodb", "program-list.json",
     DIODB + "program-list.json", "primary: disclose.io diodb program list (JSON, 2,433 programs)", True),
    ("disclose-diodb", "program-list-schema.json",
     DIODB + "program-list-schema.json", "JSON Schema for program-list.json", False),
    ("disclose-diodb", "LICENSE",
     DIODB + "LICENSE", "license text (CC0 1.0)", False),
    ("disclose-diodb", "README.md",
     DIODB + "README.md", "upstream README (dataset description, CC0 statement)", False),
    # --- DNS / subdomain wordlists ------------------------------------------
    ("seclists-dns", "Discovery/DNS/subdomains-top1million-110000.txt",
     SECLISTS + "Discovery/DNS/subdomains-top1million-110000.txt", "primary: SecLists 110k DNS labels", True),
    ("seclists-dns", "Discovery/DNS/subdomains-top1million-5000.txt",
     SECLISTS + "Discovery/DNS/subdomains-top1million-5000.txt", "SecLists 5k DNS labels (short/quick list)", False),
    ("seclists-dns", "LICENSE",
     SECLISTS + "LICENSE", "license text (MIT)", False),
    ("assetnote-wordlists", "data/automated/httparchive_subdomains_2026_02_27.txt",
     ASSETNOTE_CDN + "automated/httparchive_subdomains_2026_02_27.txt",
     "primary: Assetnote HTTP-Archive-derived subdomain labels, 2026-02-27", True),
    ("assetnote-wordlists", "data/automated.json",
     ASSETNOTE + "data/automated.json", "Assetnote automated-wordlist metadata (line counts, sizes, dates, URLs)", False),
    ("assetnote-wordlists", "LICENSE",
     ASSETNOTE + "LICENSE", "license text (Apache-2.0)", False),
    ("assetnote-wordlists", "README.md",
     ASSETNOTE + "README.md", "upstream README (wordlist generation + license statement)", False),
    # --- RIR delegated / extended statistics ---------------------------------
    ("rir-delegated", "delegated-ripencc-latest",
     "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest",
     "primary: RIPE NCC delegated stats, non-extended (7 fields, no opaque id; 8.3 MB)", True),
    ("rir-delegated", "delegated-apnic-extended-latest",
     "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest",
     "APNIC extended delegated stats (includes opaque record id)", False),
    ("rir-delegated", "delegated-afrinic-extended-latest",
     "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
     "AFRINIC extended delegated stats (fetched from RIPE mirror: origin ftp.afrinic.net was flaky/RemoteDisconnected; same size 1,014,875 B + Last-Modified)", False),
    ("rir-delegated", "delegated-lacnic-extended-latest",
     "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest",
     "LACNIC extended delegated stats", False),
    ("rir-delegated", "delegated-arin-extended-latest",
     "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest",
     "ARIN extended delegated stats (ARIN publishes only extended-form data)", False),
    ("rir-delegated", "docs/ripencc__README.txt",
     "https://ftp.ripe.net/pub/stats/ripencc/_README", "RIPE stats README (format/terms pointer)", False),
    ("rir-delegated", "docs/ripencc__README-ripe-stats.txt",
     "https://ftp.ripe.net/pub/stats/ripencc/_README-ripe-stats.txt", "RIPE stats README (directory/format notes)", False),
    ("rir-delegated", "docs/apnic__README.TXT",
     "https://ftp.apnic.net/stats/apnic/README.TXT", "APNIC README including 'Conditions of use'", False),
    ("rir-delegated", "docs/lacnic__README",
     "https://ftp.lacnic.net/pub/stats/lacnic/README", "LACNIC stats README", False),
    ("rir-delegated", "docs/arin__README",
     "https://ftp.arin.net/pub/stats/arin/README", "ARIN stats README", False),
    # --- public DNS resolver list (CI-verified, AGPL-3.0) --------------------
    ("public-dns-servers", "nameservers.txt",
     BLS + "nameservers.txt", "primary: CI-verified public DNS resolver IPs (derived from public-dns.info)", True),
    ("public-dns-servers", "LICENSE",
     BLS + "LICENSE", "license text (AGPL-3.0)", False),
    ("public-dns-servers", "README.md",
     BLS + "README.md", "upstream README (method, weekly CI)", False),
    # --- vulnerability enrichment (CC0 / free-use) --------------------------
    ("cisa-kev", "known_exploited_vulnerabilities.json",
     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
     "primary: CISA Known Exploited Vulnerabilities catalog (JSON, 1,861 CVEs)", True),
    ("cisa-kev", "known_exploited_vulnerabilities_schema.json",
     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json",
     "JSON Schema for the KEV catalog", False),
    ("cisa-kev", "license.txt",
     "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
     "KEV license text (CC0 1.0; quoted first line says KEV database distributed under CC0 1.0)", False),
    ("epss", "epss_scores-current.csv.gz",
     "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
     "primary: FIRST EPSS daily scores CSV (gzip, current-day snapshot; redirects to dated file)", True),
    # --- TLD universe (PSL is covered by task-2; this is the IANA root list) ---
    ("iana-tld", "tlds-alpha-by-domain.txt",
     "https://data.iana.org/TLD/tlds-alpha-by-domain.txt", "primary: IANA root-zone TLD list (ASCII/punycode)", True),
]

# Per-dataset licence / provenance metadata. License strings are kept conservative:
# where upstream has no formal licence, that is stated rather than guessed.
DATASETS = {
    "projectdiscovery-public-bugbounty-programs": {
        "title": "ProjectDiscovery public-bugbounty-programs (scope registry)",
        "homepage": "https://github.com/projectdiscovery/public-bugbounty-programs",
        "license": "MIT",
        "license_url": PD + "LICENSE.md",
        "license_evidence": "LICENSE.md in repo is MIT; README badge says MIT. Repo is the program-scope registry that feeds Chaos; it contains NO Chaos subdomain records.",
        "why": "alternative scope registry: 805 program records / 4,113 unique root domains (name,url,bounty,swag,domains); source registry behind Chaos, not the Chaos subdomain index.",
    },
    "disclose-diodb": {
        "title": "disclose.io diodb public program / VDP directory",
        "homepage": "https://github.com/disclose/diodb",
        "license": "CC0 1.0",
        "license_url": DIODB + "LICENSE",
        "license_evidence": "LICENSE = CC0 1.0 Universal; README calls it 'the open, version-controlled, CC0 dataset'.",
        "why": "2,433 VDP/bug-bounty programs with policy_url, safe_harbor, contact_email, securitytxt_url, policy_url_status; complementary to bounty-targets (name overlap low).",
    },
    "seclists-dns": {
        "title": "SecLists Discovery/DNS subdomain wordlists",
        "homepage": "https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS",
        "license": "MIT",
        "license_url": SECLISTS + "LICENSE",
        "license_evidence": "LICENSE = MIT (Copyright 2018 Daniel Miessler).",
        "why": "two widely used DNS brute-force label lists: 110,000 and 5,000 labels; MIT; lightweight and canonical.",
    },
    "assetnote-wordlists": {
        "title": "Assetnote Wordlists automated HTTP-Archive-derived subdomain labels (2026-02-27)",
        "homepage": "https://wordlists.assetnote.io/",
        "license": "Apache-2.0",
        "license_url": ASSETNOTE + "LICENSE",
        "license_evidence": "Assetnote/wordlists README has an Apache License 2.0 block; repo LICENSE is Apache-2.0. NOTE: wordlist is derived from HTTP Archive crawl data; HTTP Archive's own dataset licence was not separately verified.",
        "why": "3,244,386 non-empty label lines (metadata says 3,244,387 lines; raw has 1 trailing blank line) generated 2026-02-27 from HTTP Archive data (i.e. a usable HTTP-crawl-derived wordlist, since direct HTTP Archive bulk download is BigQuery-account-only). 48.35 MB.",
    },
    "rir-delegated": {
        "title": "RIR delegated / extended IP-ASN allocation statistics (RIPE, APNIC, AFRINIC, LACNIC, ARIN)",
        "homepage": "https://www.aso.icann.org/stats/index.html",
        "license": "RIR public registry statistics (no single SPDX licence; see README notes)",
        "license_url": "https://ftp.apnic.net/stats/apnic/README.TXT",
        "license_evidence": "APNIC README section 2 'Conditions of use': files are freely available for download and use provided APNIC is not held responsible for loss/damage; no warranty. RIPE README points to _README-ripe-stats.txt; LACNIC/ARIN READMEs describe reports; AFRINIC README not reachable during probe. Public RIR registry data; attribution recommended; re-check each RIR's terms for commercial redistribution.",
        "why": "all five RIRs: 685,942 allocation/assignment records (168,511 RIPE; 192,200 APNIC; 20,103 AFRINIC; 98,440 LACNIC; 206,688 ARIN) with registry, country, type, start, value, date, status + opaque record id where extended. Useful for IP ownership blocks / country / allocation grouping. RIPE is non-extended (8.34 MB) instead of extended (18.17 MB) to stay within the raw-download budget; all other RIRs are extended. ARIN publishes only extended-form data (delegated-arin-latest is 404).",
    },
    "public-dns-servers": {
        "title": "blacklanternsecurity/public-dns-servers (CI-verified public DNS resolvers)",
        "homepage": "https://github.com/blacklanternsecurity/public-dns-servers",
        "license": "AGPL-3.0",
        "license_url": BLS + "LICENSE",
        "license_evidence": "Repo LICENSE is GNU AGPL v3.0; README says the list is sourced from public-dns.info and CI-verified weekly. AGPL is copyleft: keep LICENSE with redistributed copies; normalized derivative is likewise AGPL-3.0.",
        "why": "62 KB list of 4,608 unique IPv4 CI-verified public resolvers (no IPv6 in this snapshot) for DNS brute-force/mass resolution; chosen instead of direct public-dns.info lists because the latter has no explicit licence statement. nameservers_by_asn.json exists in repo but is 0 bytes (empty) in probe.",
    },
    "cisa-kev": {
        "title": "CISA Known Exploited Vulnerabilities (KEV) catalog",
        "homepage": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "license": "CC0 1.0",
        "license_url": "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
        "license_evidence": "CISA KEV license.txt first line: 'The KEV database is distributed under the Creative Commons 0 1.0 License.' (full CC0 text included).",
        "why": "1,861 known-exploited CVEs (catalog 2026.12.18) for vulnerability/exploit prioritisation enrichment; CC0.",
    },
    "epss": {
        "title": "FIRST EPSS daily exploit-prediction scores",
        "homepage": "https://www.first.org/epss/data",
        "license": "Free to use; attribution requested (no formal SPDX licence stated)",
        "license_url": "https://www.first.org/epss/faq",
        "license_evidence": "FIRST EPSS FAQ: 'Is EPSS free to use? Yes. EPSS scores are published freely via CSV download and API with no registration required. Attribution is requested when EPSS data is used in publications or products.' No formal CC/SPDX licence found on /epss/data; attribution requested, not mandated.",
        "why": "daily EPSS probability + percentile for CVEs (score_date 2026-12-20T12:00:21Z, model v2026.06.15); complements KEV for exploit-likelihood enrichment.",
    },
    "iana-tld": {
        "title": "IANA root-zone TLD list (tlds-alpha-by-domain.txt)",
        "homepage": "https://data.iana.org/TLD/",
        "license": "IANA public registry file (no explicit licence file found)",
        "license_url": "https://www.iana.org/help/licensing-terms",
        "license_evidence": "IANA licensing-terms page says Protocol Registries may be freely used for any purpose; TLD list is an IANA public root-zone registry file without a separate licence file. Treated as public factual registry data; attribute IANA.",
        "why": "1,435 TLDs incl. punycode IDN TLDs; small complement to task-2's Public Suffix List (PSL contains suffixes/private domains; this is the root-zone TLD universe).",
    },
}


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_httpdate(value: str | None) -> str | None:
    if not value:
        return None
    try:
        d = email.utils.parsedate_to_datetime(value)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return None


def _int_or_none(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value.strip())
    except Exception:
        return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _fetch_once(url: str, dest: Path, timeout: int) -> dict:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.parent / (dest.name + ".part")
    started = utcnow()
    req = urllib.request.Request(
        url, headers={"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status = int(r.status)
            final_url = r.geturl()
            hdrs = r.headers
            h = hashlib.sha256()
            n = 0
            with tmp.open("wb") as f:
                while True:
                    b = r.read(1 << 20)
                    if not b:
                        break
                    f.write(b)
                    h.update(b)
                    n += len(b)
            tmp.replace(dest)
    finally:
        if tmp.exists():
            tmp.unlink()

    lm = hdrs.get("Last-Modified")
    clh = _int_or_none(hdrs.get("Content-Length"))
    rec = {
        "url": url,
        "final_url": final_url,
        "http_status": status,
        "fetched_at_utc": utcnow(),
        "request_started_at_utc": started,
        "content_type": (hdrs.get("Content-Type") or "").split(";")[0].strip() or None,
        "content_length_header": clh,
        "last_modified": lm,
        "last_modified_utc": _iso_httpdate(lm),
        "etag": hdrs.get("ETag"),
        "bytes": n,
        "sha256": h.hexdigest(),
        "content_length_matches": (clh is None or clh == n),
    }
    return rec


def fetch_to_file(url: str, dest: Path, timeout: int = 240, attempts: int = 3) -> dict:
    """GET url -> byte-identical file, with retries for flaky registry servers."""
    last = None
    for attempt in range(1, attempts + 1):
        try:
            return _fetch_once(url, dest, timeout)
        except Exception as e:
            last = e
            print(f"  WARN fetch attempt {attempt}/{attempts} failed for {url}: {type(e).__name__}: {e}")
            if attempt < attempts:
                time.sleep(2 * attempt)
    raise RuntimeError(f"failed to fetch {url}: {type(last).__name__}: {last}")


def probe_url(url: str, method: str = "HEAD", timeout: int = 30, max_bytes: int = 65536) -> dict:
    """Live probe used for candidate / licence evidence. Never raises for HTTP errors."""
    method = method.upper()
    started = utcnow()
    out = {
        "url": url,
        "method": method,
        "requested_at_utc": started,
        "http_status": None,
        "final_url": None,
        "content_type": None,
        "content_length_header": None,
        "last_modified": None,
        "last_modified_utc": None,
        "etag": None,
        "observed_bytes": None,
        "truncated": False,
        "error": None,
        "sample": None,
    }
    req = urllib.request.Request(
        url, method=method,
        headers={"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity"},
    )
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        resp = e
    except Exception as e:  # timeout, DNS, TLS, ...
        out["error"] = f"{type(e).__name__}: {e}"
        out["completed_at_utc"] = utcnow()
        return out

    try:
        status = int(getattr(resp, "status", None) or resp.getcode())
        hdrs = resp.headers
        final_url = resp.geturl() if hasattr(resp, "geturl") else getattr(resp, "url", url)
        body = b""
        if method != "HEAD":
            try:
                body = resp.read(max_bytes)
                if len(body) >= max_bytes:
                    out["truncated"] = True
            except Exception:
                body = b""
        lm = hdrs.get("Last-Modified")
        out.update({
            "http_status": status,
            "final_url": final_url,
            "content_type": (hdrs.get("Content-Type") or "").split(";")[0].strip() or None,
            "content_length_header": _int_or_none(hdrs.get("Content-Length")),
            "last_modified": lm,
            "last_modified_utc": _iso_httpdate(lm),
            "etag": hdrs.get("ETag"),
            "observed_bytes": len(body) if method != "HEAD" else _int_or_none(hdrs.get("Content-Length")),
        })
        if body:
            try:
                txt = body.decode("utf-8", errors="replace")
                txt = re.sub(r"\s+", " ", txt).strip()
                out["sample"] = txt[:240]
            except Exception:
                pass
    finally:
        try:
            resp.close()
        except Exception:
            pass
    out["completed_at_utc"] = utcnow()
    return out


# ---------------------------------------------------------------------------
# Raw downloads + provenance
# ---------------------------------------------------------------------------

def load_existing_provenance() -> dict:
    m = {}
    if PROV_JSONL.exists():
        for line in PROV_JSONL.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                m[rec["path"]] = rec
            except Exception:
                pass
    return m


def collect_raw(refresh: bool) -> list[dict]:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    MAN_DIR.mkdir(parents=True, exist_ok=True)
    existing = load_existing_provenance()
    prov: list[dict] = []
    for ds, rel, url, role, _primary in RAW_SPECS:
        dest = RAW_DIR / ds / rel
        prev = existing.get(f"{ds}/{rel}")
        rec = None
        if dest.exists() and not refresh:
            sha = sha256_file(dest)
            if prev and prev.get("sha256") == sha and prev.get("url") == url:
                rec = prev
            else:
                # file exists but provenance is missing/stale: re-fetch to capture headers
                rec = None
        if rec is None:
            fetched = fetch_to_file(url, dest)
            rec = {"dataset": ds, "path": f"{ds}/{rel}", "role": role,
                   "license": DATASETS[ds]["license"], "license_url": DATASETS[ds]["license_url"]}
            rec.update(fetched)
        else:
            rec = dict(rec)
            rec["dataset"] = ds
            rec["path"] = f"{ds}/{rel}"
            rec["role"] = role
            rec["license"] = DATASETS[ds]["license"]
            rec["license_url"] = DATASETS[ds]["license_url"]
        prov.append(rec)
        # incremental save so an interrupted run can resume without re-downloading
        PROV_JSONL.write_text(
            "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in prov),
            encoding="utf-8",
        )
        if rec.get("content_length_matches") is False:
            print(f"  WARN content-length mismatch for {ds}/{rel}: header={rec.get('content_length_header')} bytes={rec.get('bytes')}")
        print(f"  raw  {ds}/{rel}: {rec['bytes']:,} B  sha256={rec['sha256'][:12]}…  status={rec['http_status']}")
    # provenance: consolidated jsonl + per-dataset sidecars
    PROV_JSONL.write_text(
        "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in prov),
        encoding="utf-8",
    )
    by_ds: dict[str, list] = {}
    for r in prov:
        by_ds.setdefault(r["dataset"], []).append(r)
    for ds, recs in by_ds.items():
        side = RAW_DIR / ds / "PROVENANCE.json"
        envelope = {
            "dataset": ds,
            "title": DATASETS[ds]["title"],
            "homepage": DATASETS[ds]["homepage"],
            "license": DATASETS[ds]["license"],
            "license_url": DATASETS[ds]["license_url"],
            "license_evidence": DATASETS[ds]["license_evidence"],
            "generated_at_utc": utcnow(),
            "files": recs,
        }
        side.write_text(json.dumps(envelope, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return prov


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

def _write_json(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _write_jsonl(path: Path, recs: list) -> None:
    path.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in recs), encoding="utf-8")


def norm_projectdiscovery() -> dict:
    ds = "projectdiscovery-public-bugbounty-programs"
    src = RAW_DIR / ds / "dist/data.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    programs = data["programs"]

    prog_out = NORM_DIR / "projectdiscovery_programs.jsonl"
    _write_jsonl(prog_out, programs)

    raw_domains = [d for p in programs for d in (p.get("domains") or []) if isinstance(d, str) and d.strip()]
    lowered = [d.strip().lower() for d in raw_domains]
    uniq = sorted(set(lowered))
    dom_out = NORM_DIR / "projectdiscovery_scope_domains.txt"
    dom_out.write_text("\n".join(uniq) + "\n", encoding="utf-8")

    bounty_counts = Counter(str(p.get("bounty", "<missing>")).lower() for p in programs)
    swag_counts = Counter(str(p.get("swag", "<missing>")).lower() for p in programs)
    stats = {
        "dataset": ds,
        "source_file": "raw/extras/projectdiscovery-public-bugbounty-programs/dist/data.json",
        "source_schema": "{\"programs\": [{name,url,bounty,domains[,swag]}]}",
        "programs_total": len(programs),
        "programs_with_domains": sum(1 for p in programs if p.get("domains")),
        "programs_without_domains": sum(1 for p in programs if not p.get("domains")),
        "bounty_value_counts": dict(bounty_counts),
        "swag_value_counts": dict(swag_counts),
        "domains_including_duplicates": len(raw_domains),
        "domains_unique_lowercased": len(uniq),
        "domains_duplicate_count": len(raw_domains) - len(set(lowered)),
        "domains_case_changed_by_lowercasing": sum(1 for a, b in zip(raw_domains, lowered) if a != b),
        "field_names": sorted({k for p in programs for k in p}),
        "outputs": ["normalized/extras/projectdiscovery_programs.jsonl",
                    "normalized/extras/projectdiscovery_scope_domains.txt"],
        "sample_program": programs[0],
        "notes": "Scope-only program registry; NOT the Chaos subdomain index (lead owns raw/chaos). domains were stripped/lowercased/deduplicated in the scope file; programs.jsonl preserves each original object verbatim.",
    }
    _write_json(NORM_DIR / "projectdiscovery_stats.json", stats)
    return {"dataset": ds, "outputs": [
        "normalized/extras/projectdiscovery_programs.jsonl",
        "normalized/extras/projectdiscovery_scope_domains.txt",
        "normalized/extras/projectdiscovery_stats.json",
    ], "counts": {k: stats[k] for k in ("programs_total", "programs_with_domains",
                                          "domains_including_duplicates", "domains_unique_lowercased",
                                          "bounty_value_counts", "swag_value_counts")},
        "sample": json.dumps(programs[0], ensure_ascii=False)[:260]}


def _cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    return str(v)


def norm_diodb() -> dict:
    ds = "disclose-diodb"
    src = RAW_DIR / ds / "program-list.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    keys = sorted({k for x in data for k in x})
    out = NORM_DIR / "diodb_programs.csv.gz"
    with gzip.open(out, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(keys)
        for x in data:
            w.writerow([_cell(x.get(k)) for k in keys])
    safe_lower = Counter(str(x.get("safe_harbor", "<missing>")).lower() for x in data)
    bounty = Counter(str(x.get("offers_bounty", "<missing>")).lower() for x in data)
    status = Counter(str(x.get("policy_url_status", "<missing>")).lower() for x in data)
    names = [x.get("program_name", "") for x in data]
    stats = {
        "dataset": ds,
        "source_file": "raw/extras/disclose-diodb/program-list.json",
        "programs_total": len(data),
        "field_names": keys,
        "offers_bounty_counts": dict(bounty),
        "safe_harbor_counts_lowercased": dict(safe_lower),
        "policy_url_status_counts": dict(status),
        "securitytxt_url_nonempty": sum(1 for x in data if _cell(x.get("securitytxt_url")).strip()),
        "contact_email_nonempty": sum(1 for x in data if _cell(x.get("contact_email")).strip()),
        "contact_url_nonempty": sum(1 for x in data if _cell(x.get("contact_url")).strip()),
        "pgp_key_nonempty": sum(1 for x in data if _cell(x.get("pgp_key")).strip()),
        "duplicate_program_names": len(names) - len(set(names)),
        "outputs": ["normalized/extras/diodb_programs.csv.gz"],
        "sample_record": {k: data[0].get(k) for k in keys},
        "notes": "CSV values are stringified (booleans -> true/false, null -> empty). Upstream has mixed types (e.g. offers_swag bool|string|null, safe_harbor case variants); raw JSON kept verbatim, CSV preserves values as strings. No coercion beyond null/bool/list serialization.",
    }
    _write_json(NORM_DIR / "diodb_stats.json", stats)
    return {"dataset": ds,
            "outputs": ["normalized/extras/diodb_programs.csv.gz", "normalized/extras/diodb_stats.json"],
            "counts": {"programs_total": len(data),
                       "offers_bounty_counts": dict(bounty),
                       "safe_harbor_counts_lowercased": dict(safe_lower),
                       "securitytxt_url_nonempty": stats["securitytxt_url_nonempty"]},
            "sample": json.dumps(data[0], ensure_ascii=False)[:260]}


RIR_FILES = [
    "delegated-ripencc-latest",
    "delegated-apnic-extended-latest",
    "delegated-afrinic-extended-latest",
    "delegated-lacnic-extended-latest",
    "delegated-arin-extended-latest",
]

RIR_COLS = ["rir", "cc", "type", "start", "value", "date", "status",
            "opaque_id", "extensions", "start_int", "end_int", "prefixlen", "source_file"]


def _range_ints(rtype: str, start: str, value: str):
    """Return (start_int, end_int, prefixlen) where computable; never raises."""
    try:
        if rtype == "ipv4":
            i = int(ipaddress.IPv4Address(start))
            v = int(value)
            return i, i + v - 1, ""
        if rtype == "ipv6":
            i = int(ipaddress.IPv6Address(start))
            p = int(value)
            return i, i + (1 << (128 - p)) - 1, p
        if rtype == "asn":
            s = int(start)
            v = int(value)
            return s, s + v - 1, ""
    except Exception:
        pass
    return "", "", ""


def norm_rir() -> dict:
    ds = "rir-delegated"
    combined = NORM_DIR / "rir_delegated_combined.csv.gz"
    per_file = {}
    total_rows = 0
    total_summary_rows = 0
    first_sample = None
    with gzip.open(combined, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(RIR_COLS)
        for fname in RIR_FILES:
            path = RAW_DIR / ds / fname
            headers, comments, summary_rows, bad = [], [], [], []
            by_type = Counter()
            by_status = Counter()
            field_counts = Counter()
            rows = 0
            with path.open("r", encoding="utf-8", errors="replace") as src:
                for lineno, rawline in enumerate(src, 1):
                    line = rawline.strip()
                    if not line:
                        continue
                    if line.startswith("#"):
                        comments.append(line[:240])
                        continue
                    f = line.split("|")
                    if len(f) >= 6 and f[-1] == "summary":
                        # summary line: registry|cc|type|start|value|summary
                        summary_rows.append({"registry": f[0], "cc": f[1], "type": f[2],
                                             "start": f[3], "value": f[4], "status": f[5]})
                        continue
                    if len(f) >= 6 and re.fullmatch(r"\d+(?:\.\d+)?", f[0]) and len(headers) < 3:
                        headers.append({"version": f[0], "registry": f[1] if len(f) > 1 else None,
                                        "serial": f[2] if len(f) > 2 else None,
                                        "records": f[3] if len(f) > 3 else None,
                                        "startdate": f[4] if len(f) > 4 else None,
                                        "enddate": f[5] if len(f) > 5 else None,
                                        "utc_offset": f[6] if len(f) > 6 else None,
                                        "raw": line})
                        continue
                    if len(f) < 7:
                        bad.append({"line": lineno, "raw": line[:200]})
                        continue
                    rir, cc, rtype, start, value, date, status = f[:7]
                    rest = f[7:]
                    opaque_id = rest[0] if rest else ""
                    extensions = "|".join(rest[1:]) if len(rest) > 1 else ""
                    field_counts[len(f)] += 1
                    si, ei, pl = _range_ints(rtype, start, value)
                    w.writerow([rir, cc, rtype, start, value, date, status,
                                opaque_id, extensions, si, ei, pl, fname])
                    rows += 1
                    by_type[rtype] += 1
                    by_status[status] += 1
                    if first_sample is None:
                        first_sample = {"rir": rir, "cc": cc, "type": rtype, "start": start,
                                        "value": value, "date": date, "status": status,
                                        "opaque_id": opaque_id}
            total_rows += rows
            total_summary_rows += len(summary_rows)
            per_file[fname] = {
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
                "headers": headers,
                "comment_lines": len(comments),
                "comment_excerpt": comments[0] if comments else None,
                "summary_rows": summary_rows,
                "allocation_rows": rows,
                "by_type": dict(by_type),
                "by_status": dict(by_status),
                "field_count_distribution": {str(k): v for k, v in sorted(field_counts.items())},
                "malformed_lines": bad[:10],
                "malformed_count": len(bad),
                "extended": any(k >= 8 for k in field_counts),
            }
            print(f"  rir  {fname}: {rows:,} allocation rows, {len(summary_rows)} summary rows, {len(bad)} malformed")

    stats = {
        "dataset": ds,
        "source_files": [f"raw/extras/rir-delegated/{fn}" for fn in RIR_FILES],
        "combined_output": "normalized/extras/rir_delegated_combined.csv.gz",
        "columns": RIR_COLS,
        "rows_total": total_rows,
        "summary_rows_total": total_summary_rows,
        "per_file": per_file,
        "notes": "Parsed from RIR stats exchange format. Summary lines kept only in this stats JSON (not in the combined CSV). value semantics: ipv4 = number of addresses; ipv6 = prefix length; asn = number of ASNs. start_int/end_int computed for ipv4/asn as start..start+value-1 and for ipv6 as prefix range; empty if unparseable. RIPE file is non-extended (no opaque_id); APNIC/AFRINIC/LACNIC/ARIN are extended. RIR README/licence docs are in raw/extras/rir-delegated/docs/.",
        "sample": first_sample,
    }
    _write_json(NORM_DIR / "rir_stats.json", stats)
    return {"dataset": ds,
            "outputs": ["normalized/extras/rir_delegated_combined.csv.gz", "normalized/extras/rir_stats.json"],
            "counts": {"rows_total": total_rows, "summary_rows_total": total_summary_rows,
                       "by_rir_rows": {k: v["allocation_rows"] for k, v in per_file.items()},
                       "by_rir_type": {k: v["by_type"] for k, v in per_file.items()}},
            "sample": json.dumps(first_sample, ensure_ascii=False)[:260]}


def norm_kev() -> dict:
    ds = "cisa-kev"
    data = json.loads((RAW_DIR / ds / "known_exploited_vulnerabilities.json").read_text(encoding="utf-8"))
    vulns = data["vulnerabilities"]
    cols = ["cve_id", "vendor_project", "product", "vulnerability_name", "date_added",
            "due_date", "known_ransomware_campaign_use", "forensic_triage", "required_action",
            "short_description", "notes", "cwes"]
    src_map = [("cve_id", "cveID"), ("vendor_project", "vendorProject"), ("product", "product"),
               ("vulnerability_name", "vulnerabilityName"), ("date_added", "dateAdded"),
               ("due_date", "dueDate"), ("known_ransomware_campaign_use", "knownRansomwareCampaignUse"),
               ("forensic_triage", "forensicTriage"), ("required_action", "requiredAction"),
               ("short_description", "shortDescription"), ("notes", "notes"), ("cwes", "cwes")]
    out = NORM_DIR / "cisa_kev.csv.gz"
    with gzip.open(out, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for v in vulns:
            row = []
            for _c, src in src_map:
                val = v.get(src)
                if isinstance(val, list):
                    val = ";".join(str(x) for x in val)
                row.append(_cell(val))
            w.writerow(row)
    dates = [v.get("dateAdded") for v in vulns if v.get("dateAdded")]
    stats = {
        "dataset": ds,
        "catalog_title": data.get("title"),
        "catalogVersion": data.get("catalogVersion"),
        "dateReleased": data.get("dateReleased"),
        "declared_count": data.get("count"),
        "rows": len(vulns),
        "count_matches_declared": data.get("count") == len(vulns),
        "date_added_min": min(dates) if dates else None,
        "date_added_max": max(dates) if dates else None,
        "known_ransomware_counts": dict(Counter(str(v.get("knownRansomwareCampaignUse")) for v in vulns)),
        "forensic_triage_counts": dict(Counter(str(v.get("forensicTriage")) for v in vulns)),
        "cves_with_cwes": sum(1 for v in vulns if v.get("cwes")),
        "columns": cols,
        "outputs": ["normalized/extras/cisa_kev.csv.gz"],
        "sample_record": {k: vulns[0].get(k) for k in ("cveID", "vendorProject", "product", "dateAdded", "dueDate")},
        "notes": "CSV gzip; list field cwes joined with ';'. New field forensicTriage is present in the 2026-12-18 catalog and is carried through.",
    }
    _write_json(NORM_DIR / "cisa_kev_stats.json", stats)
    return {"dataset": ds,
            "outputs": ["normalized/extras/cisa_kev.csv.gz", "normalized/extras/cisa_kev_stats.json"],
            "counts": {"rows": len(vulns), "catalogVersion": data.get("catalogVersion"),
                       "dateReleased": data.get("dateReleased")},
            "sample": json.dumps(stats["sample_record"], ensure_ascii=False)[:260]}


def norm_epss() -> dict:
    ds = "epss"
    raw = RAW_DIR / ds / "epss_scores-current.csv.gz"
    meta = ""
    rows = []
    with gzip.open(raw, "rt", encoding="utf-8", newline="") as f:
        first = f.readline().strip()
        meta = first.lstrip("#")
        header = f.readline().strip()
        fieldnames = [h.strip() for h in header.split(",") if h.strip()]
        rdr = csv.DictReader(f, fieldnames=fieldnames)
        for r in rdr:
            rows.append({k: (v or "") for k, v in r.items() if k is not None})
    mv = re.search(r"model_version:([^,]+)", meta)
    sd = re.search(r"score_date:([^,\s]+)", meta)
    model = mv.group(1) if mv else ""
    score_date = sd.group(1) if sd else ""
    out = NORM_DIR / "epss_scores.csv.gz"
    with gzip.open(out, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["cve", "epss", "percentile", "score_date", "model_version"])
        for r in rows:
            w.writerow([r.get("cve", ""), r.get("epss", ""), r.get("percentile", ""), score_date, model])
    scores = []
    for r in rows:
        try:
            scores.append(float(r.get("epss")))
        except Exception:
            pass
    top = sorted(rows, key=lambda r: float(r.get("epss") or 0), reverse=True)[:5]
    cves = [r.get("cve", "") for r in rows]
    stats = {
        "dataset": ds,
        "raw_file": "raw/extras/epss/epss_scores-current.csv.gz (gzip CSV snapshot; current-day URL redirect)",
        "model_version": model,
        "score_date": score_date,
        "rows": len(rows),
        "unique_cves": len(set(cves)),
        "duplicate_cve_rows": len(cves) - len(set(cves)),
        "epss_min": min(scores) if scores else None,
        "epss_max": max(scores) if scores else None,
        "epss_mean": round(sum(scores) / len(scores), 6) if scores else None,
        "top_5_by_epss": [{"cve": r.get("cve"), "epss": r.get("epss"), "percentile": r.get("percentile")} for r in top],
        "columns": ["cve", "epss", "percentile", "score_date", "model_version"],
        "outputs": ["normalized/extras/epss_scores.csv.gz"],
        "raw_header_comment_line": first,
        "raw_csv_header": header,
        "sample_row": {"cve": rows[0].get("cve"), "epss": rows[0].get("epss"),
                       "percentile": rows[0].get("percentile"), "score_date": score_date, "model_version": model},
        "license_note": DATASETS[ds]["license_evidence"],
        "notes": "EPSS raw snapshot date/model captured from the leading '#model_version:...,score_date:...' comment. The stable current-day URL redirected to the dated file in provenance.final_url.",
    }
    _write_json(NORM_DIR / "epss_stats.json", stats)
    return {"dataset": ds,
            "outputs": ["normalized/extras/epss_scores.csv.gz", "normalized/extras/epss_stats.json"],
            "counts": {"rows": len(rows), "score_date": score_date, "model_version": model},
            "sample": json.dumps(stats["sample_row"], ensure_ascii=False)[:260]}


def norm_tld() -> dict:
    ds = "iana-tld"
    lines = (RAW_DIR / ds / "tlds-alpha-by-domain.txt").read_text(encoding="utf-8").splitlines()
    header = lines[0].strip() if lines and lines[0].startswith("#") else ""
    ver = re.search(r"Version\s+(\S+?),", header)
    upd = re.search(r"Last Updated\s+(.+)$", header)
    records = []
    invalid = []
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if not re.fullmatch(r"[A-Za-z0-9-]+", s):
            invalid.append(s)
            continue
        t = s.lower()
        is_idn = t.startswith("xn--")
        uni = ""
        if is_idn:
            try:
                uni = t.encode("ascii").decode("idna")
            except Exception:
                uni = ""
        records.append({"tld": t, "is_idn": "true" if is_idn else "false", "unicode": uni})
    out = NORM_DIR / "iana_tlds.csv.gz"
    with gzip.open(out, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["tld", "is_idn", "unicode"])
        for r in records:
            w.writerow([r["tld"], r["is_idn"], r["unicode"]])
    stats = {
        "dataset": ds,
        "header": header,
        "version": ver.group(1) if ver else None,
        "last_updated_text": upd.group(1) if upd else None,
        "lines_total": len(lines),
        "tlds": len(records),
        "idn_punycode_tlds": sum(1 for r in records if r["is_idn"] == "true"),
        "unicode_decoded": sum(1 for r in records if r["unicode"]),
        "invalid_or_unparsed": invalid,
        "columns": ["tld", "is_idn", "unicode"],
        "outputs": ["normalized/extras/iana_tlds.csv.gz"],
        "sample_rows": [r["tld"] for r in records[:6]],
        "notes": "TLD list lowercased; punycode TLDs flagged and unicode attempted via Python idna codec. 1435 TLD records from 1436 lines (1 comment header).",
    }
    _write_json(NORM_DIR / "iana_tlds_stats.json", stats)
    return {"dataset": ds,
            "outputs": ["normalized/extras/iana_tlds.csv.gz", "normalized/extras/iana_tlds_stats.json"],
            "counts": {"tlds": len(records), "idn_punycode_tlds": stats["idn_punycode_tlds"]},
            "sample": ", ".join(r["tld"] for r in records[:8]) + " ..."}


def norm_dns_resolvers() -> dict:
    ds = "public-dns-servers"
    raw = RAW_DIR / ds / "nameservers.txt"
    lines = raw.read_text(encoding="utf-8", errors="replace").splitlines()
    parsed, invalid = [], []
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        try:
            ip = ipaddress.ip_address(s)
            parsed.append(ip)
        except Exception:
            invalid.append(s)
    uniq = sorted(set(parsed), key=lambda x: (x.version, int(x)))
    out = NORM_DIR / "dns_resolvers.csv.gz"
    with gzip.open(out, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "family"])
        for ip in uniq:
            w.writerow([str(ip), f"ipv{ip.version}"])
    stats = {
        "dataset": ds,
        "source_file": "raw/extras/public-dns-servers/nameservers.txt",
        "lines_total": len(lines),
        "valid_ip_lines": len(parsed),
        "unique_ips": len(uniq),
        "ipv4": sum(1 for x in uniq if x.version == 4),
        "ipv6": sum(1 for x in uniq if x.version == 6),
        "duplicate_lines": len(parsed) - len(set(parsed)),
        "invalid_lines": invalid[:10],
        "invalid_count": len(invalid),
        "columns": ["ip", "family"],
        "outputs": ["normalized/extras/dns_resolvers.csv.gz"],
        "sample_ips": [str(x) for x in uniq[:5]],
        "license_note": DATASETS[ds]["license_evidence"],
        "notes": "Derived from AGPL-3.0 nameservers.txt; normalized (validated IPs, deduplicated, sorted numerically). Keep raw LICENSE with redistributed copies.",
    }
    _write_json(NORM_DIR / "dns_resolvers_stats.json", stats)
    return {"dataset": ds,
            "outputs": ["normalized/extras/dns_resolvers.csv.gz", "normalized/extras/dns_resolvers_stats.json"],
            "counts": {"unique_ips": len(uniq), "ipv4": stats["ipv4"], "ipv6": stats["ipv6"]},
            "sample": ", ".join(stats["sample_ips"])}


def _read_label_list(path: Path):
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    labels, blank, comments, changed = [], 0, 0, 0
    for ln in lines:
        s = ln.strip()
        if not s:
            blank += 1
            continue
        if s.startswith("#"):
            comments += 1
            continue
        low = s.lower()
        if low != s:
            changed += 1
        labels.append(low)
    return labels, {"total_lines": len(lines), "blank_lines": blank, "comment_lines": comments,
                    "labels": len(labels), "lowercased": changed, "unique": len(set(labels)),
                    "duplicates": len(labels) - len(set(labels)),
                    "min_len": min((len(x) for x in labels), default=0),
                    "max_len": max((len(x) for x in labels), default=0)}


def norm_wordlists() -> dict:
    ds = "seclists-dns+assetnote-wordlists"
    specs = [
        ("seclists_110000", RAW_DIR / "seclists-dns/Discovery/DNS/subdomains-top1million-110000.txt"),
        ("seclists_5000", RAW_DIR / "seclists-dns/Discovery/DNS/subdomains-top1million-5000.txt"),
        ("assetnote_httparchive_2026_02_27", RAW_DIR / "assetnote-wordlists/data/automated/httparchive_subdomains_2026_02_27.txt"),
    ]
    sets = {}
    stats = {}
    for key, p in specs:
        labels, st = _read_label_list(p)
        sets[key] = set(labels)
        stats[key] = st
        stats[key]["file"] = str(p.relative_to(ROOT))
        print(f"  wordlist {key}: {st['labels']:,} labels, {st['unique']:,} unique")
    union = set().union(*sets.values())
    out = NORM_DIR / "subdomain_labels_union.txt.gz"
    with gzip.open(out, "wt", encoding="utf-8", compresslevel=9, newline="\n") as f:
        for lab in sorted(union):
            f.write(lab + "\n")
    seclists_union = sets["seclists_110000"] | sets["seclists_5000"]
    stats["union"] = {
        "labels": len(union),
        "output": "normalized/extras/subdomain_labels_union.txt.gz",
        "components": list(sets.keys()),
    }
    stats["overlaps"] = {
        "seclists_110000_vs_seclists_5000": len(sets["seclists_110000"] & sets["seclists_5000"]),
        "seclists_union": len(seclists_union),
        "assetnote_vs_seclists_union": len(sets["assetnote_httparchive_2026_02_27"] & seclists_union),
        "assetnote_only": len(sets["assetnote_httparchive_2026_02_27"] - seclists_union),
        "seclists_only": len(seclists_union - sets["assetnote_httparchive_2026_02_27"]),
    }
    stats["notes"] = ("Union of lowercased, stripped, non-empty labels from SecLists 110k, SecLists 5k and Assetnote's "
                      "HTTP-Archive-derived 2026-02-27 list; sorted + deduplicated; blank lines and '#' comment lines skipped. "
                      "Raw lists remain verbatim in raw/extras/. Individual list counts are pre-dedup line counts.")
    stats["samples"] = {
        "seclists_110000_first5": sorted(sets["seclists_110000"])[:5],
        "assetnote_first5_sorted": sorted(sets["assetnote_httparchive_2026_02_27"])[:5],
        "union_membership": len(union),
    }
    _write_json(NORM_DIR / "subdomain_wordlists_stats.json", stats)
    return {"dataset": ds,
            "outputs": ["normalized/extras/subdomain_labels_union.txt.gz", "normalized/extras/subdomain_wordlists_stats.json"],
            "counts": {"seclists_110000_labels": stats["seclists_110000"]["labels"],
                       "seclists_5000_labels": stats["seclists_5000"]["labels"],
                       "assetnote_labels": stats["assetnote_httparchive_2026_02_27"]["labels"],
                       "union_unique_labels": len(union),
                       "overlaps": stats["overlaps"]},
            "sample": ", ".join(sorted(union)[:8]) + " ..."}


def compare_with_bounty_targets(pd_domains: list[str], diodb_names: list[str]) -> dict | None:
    bt = ROOT / "normalized" / "bounty-targets" / "scope_domains.txt"
    btp = ROOT / "normalized" / "bounty-targets" / "programs.jsonl"
    if not bt.exists() or not btp.exists():
        return None
    bts = {ln.strip().lower() for ln in bt.read_text(encoding="utf-8").splitlines() if ln.strip()}
    bt_names = set()
    bt_program_count = 0
    with btp.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except Exception:
                continue
            bt_program_count += 1
            if isinstance(o.get("name"), str):
                bt_names.add(o["name"].strip().lower())
    pds = set(pd_domains)
    inter = pds & bts
    out = {
        "generated_at_utc": utcnow(),
        "bounty_targets_scope_domains": len(bts),
        "bounty_targets_programs": bt_program_count,
        "projectdiscovery_programs": 805,
        "projectdiscovery_unique_domains": len(pds),
        "projectdiscovery_domains_also_in_bounty_targets": len(inter),
        "projectdiscovery_domains_not_in_bounty_targets": len(pds) - len(inter),
        "projectdiscovery_domain_overlap_pct": round(100.0 * len(inter) / len(pds), 2) if pds else None,
        "projectdiscovery_program_name_exact_overlap": None,
        "diodb_program_name_exact_overlap": len({n.strip().lower() for n in diodb_names if isinstance(n, str)} & bt_names),
        "diodb_programs": 2433,
        "notes": "Exact-string comparison (lowercased) against teammate task-1 output present at run time. Approximate indicator only: bounty-targets includes wildcards/URL-derived hosts and platform program names that may differ in punctuation.",
    }
    return out


def normalize_all() -> tuple[dict, list[str]]:
    NORM_DIR.mkdir(parents=True, exist_ok=True)
    summary = {}
    summary["projectdiscovery"] = norm_projectdiscovery()
    summary["diodb"] = norm_diodb()
    summary["rir"] = norm_rir()
    summary["kev"] = norm_kev()
    summary["epss"] = norm_epss()
    summary["tld"] = norm_tld()
    summary["dns_resolvers"] = norm_dns_resolvers()
    summary["wordlists"] = norm_wordlists()

    # optional teammate-overlap comparison
    pd_domains = (NORM_DIR / "projectdiscovery_scope_domains.txt").read_text(encoding="utf-8").splitlines()
    diodb = json.loads((RAW_DIR / "disclose-diodb/program-list.json").read_text(encoding="utf-8"))
    diodb_names = [x.get("program_name", "") for x in diodb]
    pd = json.loads((RAW_DIR / "projectdiscovery-public-bugbounty-programs/dist/data.json").read_text(encoding="utf-8"))
    pd_names = [x.get("name", "").strip().lower() for x in pd["programs"]]
    cmp = compare_with_bounty_targets(pd_domains, diodb_names)
    if cmp is not None:
        cmp["projectdiscovery_program_name_exact_overlap"] = None
        bt_names = set()
        with (ROOT / "normalized/bounty-targets/programs.jsonl").open(encoding="utf-8") as f:
            for line in f:
                try:
                    o = json.loads(line)
                except Exception:
                    continue
                if isinstance(o.get("name"), str):
                    bt_names.add(o["name"].strip().lower())
        cmp["projectdiscovery_program_name_exact_overlap"] = len(set(pd_names) & bt_names)
        _write_json(NORM_DIR / "overlap_with_bounty_targets.json", cmp)
        summary["overlap"] = cmp

    # build normalized manifest (includes output sizes/sha256)
    norm_files = sorted(p for p in NORM_DIR.iterdir() if p.is_file() and p.name not in {"manifest.json"})
    norm_manifest = {
        "generated_at_utc": utcnow(),
        "note": "Extra open recon datasets beyond core scope/domain/ipasn/CT sets. Raw files in raw/extras are byte-identical upstream payloads; see raw/extras/provenance.jsonl.",
        "datasets": {
            "projectdiscovery-public-bugbounty-programs": DATASETS["projectdiscovery-public-bugbounty-programs"],
            "disclose-diodb": DATASETS["disclose-diodb"],
            "seclists-dns": DATASETS["seclists-dns"],
            "assetnote-wordlists": DATASETS["assetnote-wordlists"],
            "rir-delegated": DATASETS["rir-delegated"],
            "public-dns-servers": DATASETS["public-dns-servers"],
            "cisa-kev": DATASETS["cisa-kev"],
            "epss": DATASETS["epss"],
            "iana-tld": DATASETS["iana-tld"],
        },
        "normalized_files": [
            {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
            for p in norm_files
        ],
        "normalized_dataset_summary": summary,
    }
    _write_json(NORM_DIR / "manifest.json", norm_manifest)
    return summary, [str(p.relative_to(ROOT)) for p in norm_files]


# ---------------------------------------------------------------------------
# Candidate / rejected probes
# ---------------------------------------------------------------------------

# These are candidates that were NOT downloaded (or are alternative/redundant
# artifacts). Each is probed live so the verdict is evidence-based.
CANDIDATE_PROBES = [
    {
        "id": "cand:assetnote-2m-subdomains",
        "candidate": "Assetnote Wordlists — 2m-subdomains.txt (alternative DNS list)",
        "url": "https://wordlists-cdn.assetnote.io/data/manual/2m-subdomains.txt",
        "method": "HEAD",
        "verdict": "not_downloaded (alternative)",
        "license": "Apache-2.0 (Assetnote/wordlists repo)",
        "license_url": ASSETNOTE + "LICENSE",
        "why": "29.4 MB / 2,167,059 lines; 2023 snapshot; available alternative but superseded by the fresher 2026 HTTP Archive-derived list under the size budget.",
    },
    {
        "id": "cand:assetnote-best-dns-wordlist",
        "candidate": "Assetnote Wordlists — best-dns-wordlist.txt",
        "url": "https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt",
        "method": "HEAD",
        "verdict": "rejected (size)",
        "license": "Apache-2.0 (Assetnote/wordlists repo)",
        "license_url": ASSETNOTE + "LICENSE",
        "why": "139 MB / 9,996,122 lines; exceeds the ~100 MB total raw budget.",
    },
    {
        "id": "cand:seclists-dns-jhaddix",
        "candidate": "SecLists — dns-Jhaddix.txt",
        "url": SECLISTS + "Discovery/DNS/dns-Jhaddix.txt",
        "method": "HEAD",
        "verdict": "not_downloaded (budget / overlap)",
        "license": "MIT (SecLists)",
        "license_url": SECLISTS + "LICENSE",
        "why": "26.5 MB; not selected because SecLists 110k/5k + Assetnote 2026 list already cover labels and raw budget is ~93 MB.",
    },
    {
        "id": "cand:http-archive-home",
        "candidate": "HTTP Archive — bulk crawl data",
        "url": "https://httparchive.org/",
        "method": "GET",
        "verdict": "rejected (no direct bulk download / account)",
        "license": "HTTP Archive site/README does not state a data licence; bulk access via Google BigQuery / offline download",
        "license_url": "https://httparchive.org/",
        "why": "Home page says data can be downloaded for offline analysis or queried as a public BigQuery dataset; /downloads returns 404; no direct lightweight bulk file and a Google Cloud/BigQuery account is required. Skipped; Assetnote's HTTP-Archive-derived wordlist covers the lightweight use case.",
    },
    {
        "id": "cand:http-archive-downloads",
        "candidate": "HTTP Archive — /downloads page",
        "url": "https://httparchive.org/downloads",
        "method": "GET",
        "verdict": "rejected (404)",
        "license": "n/a",
        "license_url": "https://httparchive.org/",
        "why": "404 at probe time; no download page at this path.",
    },
    {
        "id": "cand:urlscan-api",
        "candidate": "urlscan.io public search API",
        "url": "https://urlscan.io/api/v1/search/?q=domain%3Aexample.com&size=1",
        "method": "GET",
        "verdict": "rejected (ToS)",
        "license": "urlscan.io Terms of Service: personal, non-commercial; systematic retrieval/compiling database prohibited without written permission; third-party data remains third-party IP",
        "license_url": "https://urlscan.io/terms/",
        "license_probe_url": "https://urlscan.io/terms/",
        "why": "API responds (size=1) but ToS §'Rules of Conduct' forbids systematic retrieval / compiling a database / commercial use without written permission; not bulk-redistributable.",
    },
    {
        "id": "cand:chrome-ux-report",
        "candidate": "Chrome UX Report (CrUX) API / BigQuery",
        "url": "https://developer.chrome.com/docs/crux/api/",
        "method": "GET",
        "verdict": "rejected (API key / BigQuery required)",
        "license": "Google APIs / CrUX documentation; bulk data via BigQuery (Google Cloud account); no bulk file download",
        "license_url": "https://developer.chrome.com/docs/crux/api/",
        "why": "API requires an API key; bulk CrUX data is accessed through BigQuery; not a lightweight keyless download and redistribution terms not clear.",
    },
    {
        "id": "cand:rapid7-sonardata",
        "candidate": "Rapid7 Sonar Data (ex Open Data)",
        "url": "https://opendata.rapid7.com/",
        "method": "GET",
        "verdict": "rejected (commercial / sign-in)",
        "license": "Rapid7 commercial Sonar Data licence; sign-in / request access",
        "license_url": "https://sonardata.rapid7.com/",
        "why": "opendata.rapid7.com redirects to sonardata.rapid7.com, which describes 'commercial Sonar Data'; page says sign-in (existing accounts only)/request access. No bulk download without account.",
    },
    {
        "id": "cand:openintel-data",
        "candidate": "OpenINTEL active DNS measurement data",
        "url": "https://openintel.nl/data/",
        "method": "GET",
        "verdict": "rejected (CC BY-NC-SA 4.0 — non-commercial)",
        "license": "CC BY-NC-SA 4.0",
        "license_url": "https://openintel.nl/download/terms/",
        "license_probe_url": "https://openintel.nl/download/terms/",
        "why": "OpenINTEL download terms: open access datasets are CC BY-NC-SA 4.0 (non-commercial, share-alike, attribution, include terms document). Excluded from pack (NC not suitable for general redistribution).",
    },
    {
        "id": "cand:cloudflare-radar",
        "candidate": "Cloudflare Radar ranking API",
        "url": "https://api.cloudflare.com/client/v4/radar/ranking/top?limit=1",
        "method": "GET",
        "verdict": "rejected (token required / NC)",
        "license": "Cloudflare Radar: free account API token required; prior research notes CC BY-NC 4.0 (not re-verified here)",
        "license_url": "https://developers.cloudflare.com/radar/",
        "why": "Unauthenticated API returned 400 (token/auth required); not keyless. Prior notes flag CC BY-NC 4.0. Not downloaded.",
    },
    {
        "id": "cand:urlhaus-csv",
        "candidate": "URLhaus CSV export / API",
        "url": "https://urlhaus.abuse.ch/downloads/csv_online/",
        "method": "GET",
        "verdict": "rejected (auth-key required / export retired)",
        "license": "abuse.ch Auth-Key required; legacy export retired",
        "license_url": "https://urlhaus.abuse.ch/",
        "why": "Legacy CSV export returned 410 Gone; abuse.ch now requires Auth-Key (account) for exports/API. Not keyless.",
    },
    {
        "id": "cand:openphish-feed",
        "candidate": "OpenPhish phishing feed",
        "url": "https://openphish.com/feed.txt",
        "method": "GET",
        "verdict": "rejected (personal/academic use only; no redistribution)",
        "license": "OpenPhish Terms of Use: personal/academic/independent research only; no commercial use; no redistribution to third parties without written permission",
        "license_url": "https://openphish.com/terms.html",
        "license_probe_url": "https://openphish.com/terms.html",
        "why": "feed returns 302 -> raw.githubusercontent.com public_feed (200, ~13 KB) but Terms of Use forbid commercial use and redistribution; academic use requires application. Not suitable for pack.",
    },
    {
        "id": "cand:public-dns-info",
        "candidate": "public-dns.info direct nameserver downloads",
        "url": "https://public-dns.info/nameservers-all.txt",
        "method": "HEAD",
        "verdict": "not_downloaded (no explicit licence found)",
        "license": "No explicit licence/ToS statement found on public-dns.info homepage in probe",
        "license_url": "https://public-dns.info/",
        "why": "125,531 B nameservers-all.txt (and nameservers.csv 728,772 B) live, but no licence statement found; used the AGPL-3.0 CI-verified derivative blacklanternsecurity/public-dns-servers instead.",
    },
    {
        "id": "cand:dnscrypt-public-resolvers",
        "candidate": "DNSCrypt/dnscrypt-resolvers public-resolvers.md",
        "url": "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md",
        "method": "HEAD",
        "verdict": "rejected (no explicit licence; DoH/DoT not classic DNS)",
        "license": "No LICENSE file in DNSCrypt/dnscrypt-resolvers repo (raw LICENSE 404); README describes lists only",
        "license_url": "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/LICENSE",
        "license_probe_url": "https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/LICENSE",
        "why": "307,783 B public-resolvers.md (DoH/DoT/DoQ/DNSCrypt servers with metadata) is live; no explicit licence file found (LICENSE 404), so not licence-clear. Blacklantern's standard DNS resolver list chosen instead.",
    },
    {
        "id": "cand:dbip-asn-lite",
        "candidate": "DB-IP ASN Lite database (free)",
        "url": "https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz",
        "method": "HEAD",
        "verdict": "not_downloaded (overlaps task-3; licence not verified)",
        "license": "DB-IP free database terms on db-ip.com (not separately verified in this probe)",
        "license_url": "https://db-ip.com/",
        "why": "7,207,610 B gz (2026-12, last-modified 2026-12-01); IP->ASN data overlaps task-3 ip2asn/ASN coverage; skipped to avoid duplication; licence link not found at guessed /license path.",
    },
    {
        "id": "cand:peeringdb-net-api",
        "candidate": "PeeringDB net API (ASN names/org)",
        "url": "https://www.peeringdb.com/api/net?fields=asn,name,org_id&limit=1",
        "method": "GET",
        "verdict": "not_downloaded (overlap task-3; licence not established)",
        "license": "No explicit open data licence established from probes (legal page content is JS-rendered; API README not read)",
        "license_url": "https://www.peeringdb.com/legal",
        "why": "API responds 200 (small JSON); ASN name/org enrichment overlaps task-3 iptoasn/asn-name work, and licence was not established from live probes. Not downloaded.",
    },
    {
        "id": "cand:azure-service-tags",
        "candidate": "Azure IP Ranges and Service Tags – Public Cloud (2026-12-14)",
        "url": "https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261214.json",
        "method": "HEAD",
        "verdict": "candidate only — not downloaded (licence not explicit)",
        "license": "Microsoft Download Center page: no explicit open-data licence found (generic Microsoft Terms of Use); public cloud range JSON",
        "license_url": "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
        "why": "4,511,266 B, last-modified 2026-12-16; would fill Azure cloud ranges not in task-3 (AWS/GCP/Cloudflare). Not downloaded because no explicit redistribution licence was found on the Microsoft Download Center page; note as candidate for lead if acceptable under Microsoft terms.",
    },
    {
        "id": "cand:maxmind-geolite2",
        "candidate": "MaxMind GeoLite2 databases",
        "url": "https://www.maxmind.com/en/geolite2/eula",
        "method": "GET",
        "verdict": "rejected (account + EULA)",
        "license": "MaxMind GeoLite2 EULA; account/sign-up required for download",
        "license_url": "https://www.maxmind.com/en/geolite/eula",
        "why": "EULA page live (redirects /en/geolite2/eula -> /en/geolite/eula); downloads need a MaxMind account and CC BY-SA-style attribution/share-alike terms; not keyless/lightweight. Skipped.",
    },
]


def run_candidate_probes(skip: bool) -> list[dict]:
    records: list[dict] = []
    if skip:
        # preserve candidate probes from the previous manifest rather than dropping them
        if PROBES_JSONL.exists():
            for line in PROBES_JSONL.read_text(encoding="utf-8").splitlines():
                try:
                    o = json.loads(line)
                except Exception:
                    continue
                if o.get("event_type") == "candidate_probe":
                    records.append(o)
        return records
    for spec in CANDIDATE_PROBES:
        r = probe_url(spec["url"], spec.get("method", "HEAD"), timeout=30,
                      max_bytes=spec.get("max_bytes", 65536))
        rec = {
            "probe_id": spec["id"],
            "event_type": "candidate_probe",
            "candidate": spec["candidate"],
            **r,
            "verdict": spec["verdict"],
            "license": spec["license"],
            "license_url": spec["license_url"],
            "why": spec["why"],
        }
        if spec.get("license_probe_url"):
            lp = probe_url(spec["license_probe_url"], "GET", timeout=30, max_bytes=65536)
            rec["license_probe"] = {
                "url": spec["license_probe_url"],
                "http_status": lp.get("http_status"),
                "final_url": lp.get("final_url"),
                "content_type": lp.get("content_type"),
                "last_modified_utc": lp.get("last_modified_utc"),
                "observed_bytes": lp.get("observed_bytes"),
                "error": lp.get("error"),
            }
        records.append(rec)
        print(f"  probe {spec['id']}: {rec.get('http_status')} obs={rec.get('observed_bytes')} {rec.get('error') or ''}")
    return records


def build_manifest(prov: list[dict], summary: dict, candidates: list[dict]) -> list[dict]:
    """One JSONL line per downloaded file + one per candidate probe."""
    records: list[dict] = []
    sample_done = set()
    for rec in prov:
        ds = rec["dataset"]
        key_map = {
            "projectdiscovery-public-bugbounty-programs": "projectdiscovery",
            "disclose-diodb": "diodb",
            "seclists-dns": "wordlists",
            "assetnote-wordlists": "wordlists",
            "rir-delegated": "rir",
            "public-dns-servers": "dns_resolvers",
            "cisa-kev": "kev",
            "epss": "epss",
            "iana-tld": "tld",
        }
        skey = key_map.get(ds)
        sample = None
        if skey and skey in summary and ds not in sample_done:
            sample = summary[skey].get("sample")
            sample_done.add(ds)
        records.append({
            "probe_id": f"download:{rec['dataset']}/{rec['path'].split('/', 1)[1]}",
            "event_type": "download",
            "candidate": DATASETS[ds]["title"],
            "dataset": ds,
            "path": rec["path"],
            "role": rec.get("role"),
            "url": rec["url"],
            "method": "GET",
            "http_status": rec["http_status"],
            "final_url": rec.get("final_url"),
            "fetched_at_utc": rec["fetched_at_utc"],
            "content_type": rec.get("content_type"),
            "content_length_header": rec.get("content_length_header"),
            "last_modified": rec.get("last_modified"),
            "last_modified_utc": rec.get("last_modified_utc"),
            "etag": rec.get("etag"),
            "bytes": rec["bytes"],
            "sha256": rec["sha256"],
            "verdict": "downloaded",
            "license": rec.get("license"),
            "license_url": rec.get("license_url"),
            "why": DATASETS[ds]["why"],
            "sample": sample,
        })
    records.extend(candidates)
    return records


def main() -> int:
    ap = argparse.ArgumentParser(description="Collect and normalize extra open recon datasets")
    ap.add_argument("--refresh", action="store_true", help="re-download all raw files (updates fetched_at/provenance)")
    ap.add_argument("--skip-probes", action="store_true", help="skip live probes of rejected/alternative candidates")
    args = ap.parse_args()

    RAW_DIR.mkdir(parents=True, exist_ok=True)
    NORM_DIR.mkdir(parents=True, exist_ok=True)
    MAN_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/3] raw downloads / provenance")
    prov = collect_raw(refresh=args.refresh)

    print("[2/3] normalization")
    summary, norm_files = normalize_all()
    print(f"  normalized files: {len(norm_files)}; raw files: {len(prov)}; raw bytes: {sum(r['bytes'] for r in prov):,}")

    print("[3/3] candidate probes")
    candidates = run_candidate_probes(args.skip_probes)
    manifest = build_manifest(prov, summary, candidates)
    PROBES_JSONL.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in manifest),
                            encoding="utf-8")
    print(f"  wrote {PROBES_JSONL.relative_to(ROOT)} ({len(manifest)} records)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
