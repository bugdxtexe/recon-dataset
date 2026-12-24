#!/usr/bin/env python3
"""Phase-2 cloud/crawler/geo range collection and normalization.

Collected without accounts or API keys:
  - Oracle Cloud public IP ranges JSON
  - Fastly public IP list + Fastly agent-relay geofeed (not part of the CDN list)
  - Linode and DigitalOcean self-published geofeeds (RFC 8805)
  - GitHub meta IP ranges
  - Googlebot / Google special crawlers / Bingbot / OpenAI GPTBot, SearchBot,
    ChatGPT-User / DuckDuckBot crawler IP ranges
  - DB-IP Country Lite (CC BY 4.0; attribution required)
  - DB-IP ASN Lite (CC BY 4.0; attribution required) -- ASN number + organisation per range

Raw bytes stay under raw/deep-cloud/; outputs go to normalized/deep-cloud/.
No target scanning; probes are one GET per candidate for license/availability evidence.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-cloud"
NORM = ROOT / "normalized" / "deep-cloud"
UA = "recon-dataset-collector/2.0"

SOURCES = [
    {
        "id": "oracle_public_ip_ranges",
        "filename": "oracle_public_ip_ranges.json",
        "url": "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
        "kind": "provider_ranges",
        "license": "Oracle public operational range file; no explicit open-data license found; Oracle terms apply",
        "license_url": "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
    },
    {
        "id": "fastly_public_ip_list",
        "filename": "fastly_public_ip_list.json",
        "url": "https://api.fastly.com/public-ip-list",
        "kind": "provider_ranges",
        "license": "Fastly public operational IP list; no explicit open-data license found; Fastly terms apply",
        "license_url": "https://api.fastly.com/public-ip-list",
    },
    {
        "id": "fastly_agent_relay",
        "filename": "fastly_agent_relay.csv",
        "url": "https://ip-geolocation.fastly.com/agent-relay",
        "kind": "provider_ranges",
        "license": "Fastly agent-relay operational geofeed; no explicit open-data license found; Fastly terms apply",
        "license_url": "https://www.fastly.com/documentation/guides/getting-started/concepts/fastly-ip-address-ranges/",
    },
    {
        "id": "linode_geoip",
        "filename": "linode_geoip.csv",
        "url": "https://geoip.linode.com/",
        "kind": "provider_ranges",
        "license": "Linode/Akamai self-published RFC 8805 geofeed; no explicit open-data license found; provider terms apply",
        "license_url": "https://geoip.linode.com/",
    },
    {
        "id": "digitalocean_geo",
        "filename": "digitalocean_geo.csv",
        "url": "https://www.digitalocean.com/geo/google.csv",
        "kind": "provider_ranges",
        "license": "DigitalOcean self-published geofeed; no explicit open-data license found; DigitalOcean terms apply",
        "license_url": "https://www.digitalocean.com/geo/google.csv",
    },
    {
        "id": "github_meta",
        "filename": "github_meta.json",
        "url": "https://api.github.com/meta",
        "kind": "bot_ranges",
        "license": "GitHub public meta API; no explicit open-data license found; GitHub terms apply",
        "license_url": "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-githubs-ip-addresses",
    },
    {
        "id": "googlebot",
        "filename": "googlebot.json",
        "url": "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
        "kind": "bot_ranges",
        "license": "Google Search crawler IP range JSON; public operational file; Google terms apply",
        "license_url": "https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot",
    },
    {
        "id": "google_special_crawlers",
        "filename": "google_special_crawlers.json",
        "url": "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json",
        "kind": "bot_ranges",
        "license": "Google Search special crawlers IP range JSON; public operational file; Google terms apply",
        "license_url": "https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot",
    },
    {
        "id": "bingbot",
        "filename": "bingbot.json",
        "url": "https://www.bing.com/toolbox/bingbot.json",
        "kind": "bot_ranges",
        "license": "Bing crawler IP range JSON; public operational file; Microsoft terms apply",
        "license_url": "https://www.bing.com/toolbox/bingbot.json",
    },
    {
        "id": "openai_gptbot",
        "filename": "openai_gptbot.json",
        "url": "https://openai.com/gptbot.json",
        "kind": "bot_ranges",
        "license": "OpenAI GPTBot IP range JSON; public operational file; OpenAI terms apply",
        "license_url": "https://openai.com/gptbot.json",
    },
    {
        "id": "openai_searchbot",
        "filename": "openai_searchbot.json",
        "url": "https://openai.com/searchbot.json",
        "kind": "bot_ranges",
        "license": "OpenAI SearchBot IP range JSON; public operational file; OpenAI terms apply",
        "license_url": "https://openai.com/searchbot.json",
    },
    {
        "id": "openai_chatgpt_user",
        "filename": "openai_chatgpt_user.json",
        "url": "https://openai.com/chatgpt-user.json",
        "kind": "bot_ranges",
        "license": "OpenAI ChatGPT-User IP range JSON; public operational file; OpenAI terms apply",
        "license_url": "https://openai.com/chatgpt-user.json",
    },
    {
        "id": "duckduckbot",
        "filename": "duckduckbot.json",
        "url": "https://duckduckgo.com/duckduckbot.json",
        "kind": "bot_ranges",
        "license": "DuckDuckBot IP range JSON; public operational file; DuckDuckGo terms apply",
        "license_url": "https://duckduckgo.com/duckduckbot.json",
    },
    {
        "id": "dbip_country_lite",
        "filename": "dbip_country_lite_2026_12.csv.gz",
        "url": "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
        "kind": "country_ranges",
        "license": "CC BY 4.0 International (DB-IP IP to Country Lite); attribution to DB-IP.com required; link back in web applications",
        "license_url": "https://db-ip.com/db/download/ip-to-country-lite",
    },
    {
        "id": "dbip_asn_lite",
        "filename": "dbip_asn_lite_2026_12.csv.gz",
        "url": "https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz",
        "kind": "asn_ranges",
        "license": "CC BY 4.0 International (DB-IP IP to ASN Lite); attribution to DB-IP.com required; link back in web applications",
        "license_url": "https://db-ip.com/db/download/ip-to-asn-lite",
    },
]

PROBE_CANDIDATES = [
    ("fly_io_ips_v4", "https://debug.fly.io/ips-v4"),
    ("fly_io_ips_v6", "https://debug.fly.io/ips-v6"),
    ("fly_io_api_ips", "https://api.fly.io/ips"),
    ("akamai_origin_ip_acl", "https://techdocs.akamai.com/origin-ip-acl/docs/update-your-origin-allowlist"),
    ("caida_as_organizations", "https://data.caida.org/datasets/as-organizations/"),
    ("peeringdb_net_api", "https://www.peeringdb.com/api/net?fields=asn,name,org_id&limit=2"),
    ("peeringdb_legal", "https://www.peeringdb.com/legal"),
    ("peeringdb_aup", "https://www.peeringdb.com/aup"),
    ("peeringdb_public_snapshot", "https://public.peeringdb.com/"),
    ("bgp_tools", "https://bgp.tools/"),
    ("bgp_tools_table_csv", "https://bgp.tools/table.csv"),
    ("bgp_tools_asns_csv", "https://bgp.tools/asns.csv"),
    ("bgp_tools_kb_api", "https://bgp.tools/kb/api"),
    ("google_common_crawlers", "https://developers.google.com/static/search/apis/ipranges/common-crawlers.json"),
    ("google_user_triggered_crawlers", "https://developers.google.com/static/search/apis/ipranges/user-triggered-crawlers.json"),
    ("google_goog_json", "https://www.gstatic.com/ipranges/goog.json"),
    ("applebot_json", "https://www.apple.com/applebot.json"),
    ("anthropic_claude_crawler_json", "https://www.anthropic.com/claude-crawler.json"),
    ("microsoft365_worldwide_endpoints", "https://endpoints.office.com/endpoints/worldwide?clientrequestid=0b5f9a55-3a1f-4c5e-9b16-2a7d5e4f8c11"),
    ("microsoft365_ip_web_service_docs", "https://learn.microsoft.com/en-us/microsoft-365/enterprise/office-365-ip-web-service"),
    ("dbip_asn_lite_terms", "https://db-ip.com/db/download/ip-to-asn-lite"),
]


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fetch(url: str, timeout: int = 120):
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read()
                h = {k.lower(): v for k, v in r.headers.items()}
                return r.status, data, h, r.geturl(), None
        except urllib.error.HTTPError as e:
            body = b""
            try:
                body = e.read(65536)
            except Exception:
                pass
            return e.code, body, {k.lower(): v for k, v in (e.headers or {}).items()}, url, f"HTTP {e.code} {e.reason}"
        except Exception as e:
            last = repr(e)
            time.sleep(1.5 * (attempt + 1))
    return None, b"", {}, url, last


def probe(url: str) -> dict:
    status, body, headers, final, err = fetch(url, timeout=25)
    return {
        "url": url, "final_url": final, "http_status": status,
        "bytes_read": len(body), "content_type": headers.get("content-type"),
        "last_modified": headers.get("last-modified"), "error": err,
    }


def ensure_raw(refresh: bool) -> list[dict]:
    RAW.mkdir(parents=True, exist_ok=True)
    prov_path = RAW / "provenance.jsonl"
    old = {}
    if prov_path.exists():
        for line in prov_path.read_text().splitlines():
            if line.strip():
                r = json.loads(line)
                old[r["id"]] = r
    records = []
    for src in SOURCES:
        p = RAW / src["filename"]
        if refresh or not p.exists():
            status, data, headers, final, err = fetch(src["url"])
            if status != 200 or err:
                raise SystemExit(f"download failed {src['id']}: {status} {err} {data[:200]!r}")
            p.write_bytes(data)
            rec = {
                "id": src["id"], "filename": src["filename"], "source_url": src["url"],
                "final_url": final, "fetched_at_utc": utcnow(), "http_status": status,
                "bytes": len(data), "sha256": sha256(data),
                "last_modified": headers.get("last-modified"), "etag": headers.get("etag"),
                "content_type": headers.get("content-type"),
                "license": src["license"], "license_url": src["license_url"],
            }
        else:
            data = p.read_bytes()
            prev = old.get(src["id"], {})
            rec = {
                "id": src["id"], "filename": src["filename"], "source_url": src["url"],
                "final_url": prev.get("final_url", src["url"]),
                "fetched_at_utc": prev.get("fetched_at_utc"),
                "http_status": prev.get("http_status", 200),
                "bytes": len(data), "sha256": sha256(data),
                "last_modified": prev.get("last_modified"), "etag": prev.get("etag"),
                "content_type": prev.get("content_type"),
                "license": src["license"], "license_url": src["license_url"],
            }
        records.append(rec)
    prov_path.write_text("\n".join(json.dumps(r, ensure_ascii=True) for r in records) + "\n")
    return records


def load_json_source(fname: str):
    return json.loads((RAW / fname).read_text())


def parse_provider_ranges():
    rows = []
    invalid = 0
    # Oracle
    d = load_json_source("oracle_public_ip_ranges.json")
    o_regions = d.get("regions") or []
    o_count = 0
    for reg in o_regions:
        region = reg.get("region") or ""
        for item in reg.get("cidrs") or []:
            c = item.get("cidr")
            try:
                net = ipaddress.ip_network(c, strict=False)
            except Exception:
                invalid += 1
                continue
            rows.append({
                "provider": "oracle", "source_group": "regions",
                "cidr": str(net), "ip_version": f"IPv{net.version}",
                "region": region, "country": "", "city": "", "postal_code": "",
                "tags": ";".join(item.get("tags") or []),
            })
            o_count += 1
    # Fastly
    f = load_json_source("fastly_public_ip_list.json")
    fastly_cidrs = []
    for c in (f.get("addresses") or []) + (f.get("ipv6_addresses") or []):
        try:
            net = ipaddress.ip_network(c, strict=False)
        except Exception:
            invalid += 1
            continue
        fastly_cidrs.append(net)
        rows.append({
            "provider": "fastly", "source_group": "public-ip-list",
            "cidr": str(net), "ip_version": f"IPv{net.version}",
            "region": "", "country": "", "city": "", "postal_code": "", "tags": "",
        })
    # Fastly agent-relay geofeed: subnets dedicated to Fastly's agent relay
    # (ASN 394192), documented as NOT part of the CDN public IP list above.
    # Format: ip_prefix,country,region,city,postal_code (no header row).
    relay_rows = relay_v4 = relay_v6 = 0
    relay_countries = Counter()
    for line in (RAW / "fastly_agent_relay.csv").read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = next(csv.reader([s]))
        if len(parts) < 5:
            invalid += 1
            continue
        try:
            net = ipaddress.ip_network(parts[0].strip(), strict=False)
        except Exception:
            invalid += 1
            continue
        country = parts[1].strip()
        relay_countries[country] += 1
        rows.append({
            "provider": "fastly", "source_group": "agent-relay",
            "cidr": str(net), "ip_version": f"IPv{net.version}",
            "region": parts[2].strip(), "country": country,
            "city": parts[3].strip(), "postal_code": parts[4].strip(), "tags": "",
        })
        relay_rows += 1
        if net.version == 4:
            relay_v4 += 1
        else:
            relay_v6 += 1
    # Linode geofeed
    linode_lines = 0
    for line in (RAW / "linode_geoip.csv").read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = next(csv.reader([s]))
        if len(parts) < 2:
            invalid += 1
            continue
        try:
            net = ipaddress.ip_network(parts[0], strict=False)
        except Exception:
            invalid += 1
            continue
        rows.append({
            "provider": "linode", "source_group": "geoip",
            "cidr": str(net), "ip_version": f"IPv{net.version}",
            "region": parts[2].strip() if len(parts) > 2 else "",
            "country": "" if parts[1].strip() in ("None", "") else parts[1].strip(),
            "city": parts[3].strip() if len(parts) > 3 else "",
            "postal_code": parts[4].strip() if len(parts) > 4 else "", "tags": "",
        })
        linode_lines += 1
    # DigitalOcean geofeed
    do_lines = 0
    for line in (RAW / "digitalocean_geo.csv").read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = next(csv.reader([s]))
        if len(parts) < 2:
            invalid += 1
            continue
        try:
            net = ipaddress.ip_network(parts[0], strict=False)
        except Exception:
            invalid += 1
            continue
        rows.append({
            "provider": "digitalocean", "source_group": "geo/google.csv",
            "cidr": str(net), "ip_version": f"IPv{net.version}",
            "region": parts[2].strip() if len(parts) > 2 else "",
            "country": "" if parts[1].strip() in ("None", "") else parts[1].strip(),
            "city": parts[3].strip() if len(parts) > 3 else "",
            "postal_code": parts[4].strip() if len(parts) > 4 else "", "tags": "",
        })
        do_lines += 1
    return rows, {
        "oracle": {"regions": len(o_regions), "cidr_rows": o_count,
                   "last_updated_timestamp": d.get("last_updated_timestamp")},
        "fastly": {"cidr_rows": len(fastly_cidrs), "ipv4_rows": sum(n.version == 4 for n in fastly_cidrs),
                   "ipv6_rows": sum(n.version == 6 for n in fastly_cidrs),
                   "agent_relay": {"rows": relay_rows, "ipv4_rows": relay_v4, "ipv6_rows": relay_v6,
                                   "countries": dict(relay_countries)}},
        "linode": {"geofeed_rows": linode_lines},
        "digitalocean": {"geofeed_rows": do_lines},
        "invalid_cidrs": invalid,
    }


def parse_bot_ranges():
    rows = []
    invalid = 0
    github = load_json_source("github_meta.json")
    gh_groups = ["hooks", "web", "shared_ingress", "api", "git", "github_enterprise_importer",
                 "packages", "pages", "importer", "actions", "actions_macos", "codespaces", "copilot"]
    gh_count = 0
    for group in gh_groups:
        for c in github.get(group) or []:
            if not isinstance(c, str):
                continue
            try:
                net = ipaddress.ip_network(c, strict=False)
            except Exception:
                invalid += 1
                continue
            rows.append({"provider": "github", "crawler": "github-meta", "source_group": group,
                         "cidr": str(net), "ip_version": f"IPv{net.version}"})
            gh_count += 1
    bots = []
    for fname, provider, crawler in [
        ("googlebot.json", "google", "googlebot"),
        ("google_special_crawlers.json", "google", "google-special-crawlers"),
        ("bingbot.json", "bing", "bingbot"),
        ("openai_gptbot.json", "openai", "gptbot"),
        ("openai_searchbot.json", "openai", "searchbot"),
        ("openai_chatgpt_user.json", "openai", "chatgpt-user"),
        ("duckduckbot.json", "duckduckgo", "duckduckbot"),
    ]:
        d = load_json_source(fname)
        n = 0
        for item in d.get("prefixes") or []:
            c = item.get("ipv4Prefix") or item.get("ipv6Prefix")
            if not c:
                continue
            try:
                net = ipaddress.ip_network(c, strict=False)
            except Exception:
                invalid += 1
                continue
            rows.append({"provider": provider, "crawler": crawler,
                         "source_group": "prefixes", "cidr": str(net),
                         "ip_version": f"IPv{net.version}"})
            n += 1
        bots.append({"crawler": crawler, "file": fname, "prefix_rows": n,
                     "creationTime": d.get("creationTime")})
    return rows, {"github": {"cidr_rows": gh_count, "keys": gh_groups}, "bots": bots,
                  "invalid_cidrs": invalid}


def parse_dbip():
    rows = []
    invalid = 0
    v4 = v6 = 0
    countries = Counter()
    v4_addrs = 0
    v6_addrs = 0
    with gzip.open(RAW / "dbip_country_lite_2026_12.csv.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            p = line.rstrip("\n").split(",")
            if len(p) < 3:
                invalid += 1
                continue
            try:
                a = ipaddress.ip_address(p[0].strip())
                b = ipaddress.ip_address(p[1].strip())
                if a.version != b.version or int(a) > int(b):
                    invalid += 1
                    continue
            except Exception:
                invalid += 1
                continue
            country = p[2].strip()
            if a.version == 4:
                v4 += 1
                v4_addrs += int(b) - int(a) + 1
            else:
                v6 += 1
                v6_addrs += int(b) - int(a) + 1
            countries[country] += 1
            rows.append({"start_ip": str(a), "end_ip": str(b), "country": country,
                         "ip_version": f"IPv{a.version}"})
    return rows, {"rows": len(rows), "ipv4_rows": v4, "ipv6_rows": v6,
                  "invalid_rows": invalid, "unique_countries": len(countries),
                  "ipv4_address_sum": v4_addrs, "ipv6_address_sum": v6_addrs,
                  "top_countries_by_ranges": [{"country": k, "ranges": n} for k, n in countries.most_common(10)]}


def parse_dbip_asn():
    """DB-IP ASN Lite: start_ip,end_ip,asn,organisation (CSV gzip, no header)."""
    rows = []
    invalid = 0
    v4 = v6 = 0
    asns = Counter()
    orgs = set()
    with gzip.open(RAW / "dbip_asn_lite_2026_12.csv.gz", "rt", encoding="utf-8", newline="") as fh:
        for line in fh:
            parts = next(csv.reader([line]))
            if len(parts) != 4:
                invalid += 1
                continue
            try:
                a = ipaddress.ip_address(parts[0].strip())
                b = ipaddress.ip_address(parts[1].strip())
                asn = int(parts[2].strip())
                if a.version != b.version or int(a) > int(b):
                    raise ValueError("range")
            except Exception:
                invalid += 1
                continue
            org = parts[3].strip()
            asns[asn] += 1
            orgs.add(org)
            if a.version == 4:
                v4 += 1
            else:
                v6 += 1
            rows.append({"start_ip": str(a), "end_ip": str(b), "asn": asn,
                         "organization": org, "ip_version": f"IPv{a.version}"})
    return rows, {"rows": len(rows), "ipv4_rows": v4, "ipv6_rows": v6, "invalid_rows": invalid,
                  "unique_asns": len(asns), "unique_organizations": len(orgs),
                  "top_asns_by_ranges": [{"asn": k, "ranges": n} for k, n in asns.most_common(10)]}


def write_gz_csv(path: Path, header: list[str], rows: list[dict]) -> None:
    with gzip.open(path, "wt", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=header)
        w.writeheader()
        w.writerows(rows)


def main() -> int:
    NORM.mkdir(parents=True, exist_ok=True)
    prov = ensure_raw(refresh=False)

    provider_rows, provider_stats = parse_provider_ranges()
    bot_rows, bot_stats = parse_bot_ranges()
    dbip_rows, dbip_stats = parse_dbip()
    dbip_asn_rows, dbip_asn_stats = parse_dbip_asn()
    write_gz_csv(NORM / "provider_ranges.csv.gz",
                 ["provider", "source_group", "cidr", "ip_version", "region", "country", "city", "postal_code", "tags"],
                 provider_rows)
    write_gz_csv(NORM / "bot_ranges.csv.gz",
                 ["provider", "crawler", "source_group", "cidr", "ip_version"], bot_rows)
    write_gz_csv(NORM / "dbip_country_lite.csv.gz",
                 ["start_ip", "end_ip", "country", "ip_version"], dbip_rows)
    write_gz_csv(NORM / "dbip_asn_lite.csv.gz",
                 ["start_ip", "end_ip", "asn", "organization", "ip_version"], dbip_asn_rows)

    # Live candidate probes (single GET each; evidence only).
    probes = []
    for name, url in PROBE_CANDIDATES:
        r = probe(url)
        r["name"] = name
        r["probed_at_utc"] = utcnow()
        probes.append(r)
    (RAW / "probes.jsonl").write_text("\n".join(json.dumps(r, ensure_ascii=True) for r in probes) + "\n")

    summary = {
        "generated_at_utc": utcnow(),
        "sources": prov,
        "provider_ranges": provider_stats,
        "provider_rows_total": len(provider_rows),
        "provider_rows_by_provider": dict(Counter(r["provider"] for r in provider_rows)),
        "provider_ip_versions": dict(Counter(r["ip_version"] for r in provider_rows)),
        "bot_ranges": bot_stats,
        "bot_rows_total": len(bot_rows),
        "bot_rows_by_provider": dict(Counter(r["provider"] for r in bot_rows)),
        "dbip_country_lite": dbip_stats,
        "dbip_asn_lite": dbip_asn_stats,
        "probes": probes,
        "license_notes": {
            "dbip_country_lite": "CC BY 4.0 International; attribution to DB-IP.com required; link back in web applications per https://db-ip.com/db/download/ip-to-country-lite",
            "dbip_asn_lite": "CC BY 4.0 International; attribution to DB-IP.com required; link back in web applications per https://db-ip.com/db/download/ip-to-asn-lite",
            "operational_ranges": "Oracle/Fastly (CDN + agent-relay)/Linode/DigitalOcean/GitHub/Google/Bing/OpenAI/DuckDuckGo feeds are publicly published operational data; no explicit open-data license grant was found in the files/pages; attribute provider and verify terms before redistribution/commercial use.",
            "tor": "Tor exit data is collected in raw/deep-intel/ by the intel lane, not duplicated here.",
        },
        "notes": [
            "Provider geofeed records are self-published; geolocation is approximate and may include empty city/postal fields.",
            "Crawler/bot ranges are declared by the operators and may change; verify before relying on them for allow/deny decisions.",
            "DB-IP Country Lite covers both IPv4 and IPv6 ranges; mapping accuracy is reduced versus paid DB-IP databases.",
            "Fastly agent-relay prefixes are dedicated relay ranges (ASN 394192) and are documented as separate from the Fastly CDN public IP list; they are labelled provider=fastly, source_group=agent-relay.",
            "DB-IP ASN Lite supplies ASN number and organisation name per prefix range; it complements iptoasn data but uses DB-IP's own aggregation.",
        ],
    }
    (NORM / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    manifest = {
        "generated_at_utc": utcnow(),
        "raw_provenance": "raw/deep-cloud/provenance.jsonl",
        "raw_probes": "raw/deep-cloud/probes.jsonl",
        "normalized_files": [
            "provider_ranges.csv.gz", "bot_ranges.csv.gz", "dbip_country_lite.csv.gz",
            "dbip_asn_lite.csv.gz", "summary.json",
        ],
        "license": "Mixed: DB-IP Country Lite CC BY 4.0; operational range/crawler files have no explicit open-data license; attribute providers and verify terms",
    }
    (NORM / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps({
        "provider_rows": len(provider_rows), "providers": summary["provider_rows_by_provider"],
        "provider_stats": provider_stats, "bot_rows": len(bot_rows), "bot_stats": bot_stats,
        "dbip": dbip_stats, "probes": [{k: p.get(k) for k in ["name", "http_status", "bytes_read", "error"]} for p in probes],
    }, indent=2)[:5000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
