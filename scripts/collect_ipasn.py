#!/usr/bin/env python3
"""Normalize IP-to-ASN, IANA, RDAP bootstrap, and cloud-provider range data.

Raw inputs live under raw/ipasn/ and remain byte-identical. Outputs go under
normalized/ipasn/. Pure standard library; re-runnable and polite.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "ipasn"
NORM = ROOT / "normalized" / "ipasn"
UA = {"User-Agent": "recon-dataset-collector/1.0"}

SOURCES = [
    ("ip2asn-v4-u32.tsv.gz", "https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz"),
    ("ip2asn-v6.tsv.gz", "https://iptoasn.com/data/ip2asn-v6.tsv.gz"),
    ("iptoasn_homepage.html", "https://iptoasn.com/"),
    ("iana_ipv4_address_space.csv", "https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv"),
    ("iana_as_numbers_1.csv", "https://www.iana.org/assignments/as-numbers/as-numbers-1.csv"),
    ("iana_as_numbers_2.csv", "https://www.iana.org/assignments/as-numbers/as-numbers-2.csv"),
    ("rdap_dns.json", "https://data.iana.org/rdap/dns.json"),
    ("rdap_ipv4.json", "https://data.iana.org/rdap/ipv4.json"),
    ("rdap_ipv6.json", "https://data.iana.org/rdap/ipv6.json"),
    ("rdap_asn.json", "https://data.iana.org/rdap/asn.json"),
    ("aws_ip_ranges.json", "https://ip-ranges.amazonaws.com/ip-ranges.json"),
    ("gcp_cloud.json", "https://www.gstatic.com/ipranges/cloud.json"),
    ("cloudflare_ips_v4.txt", "https://www.cloudflare.com/ips-v4"),
    ("cloudflare_ips_v6.txt", "https://www.cloudflare.com/ips-v6"),
    ("azure_service_tags.json", "https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261214.json"),
]

PDDL_NOTE = ("Footer of https://iptoasn.com/ states 'Licensed under Public Domain (PDDL v1.0)' "
             "and links the PDDL 1.0 deed. The site offers no standalone ASN-name download; "
             "the AS_description column embedded in the ip2asn files supplies AS names/descriptions.")
IANA_NOTE = ("IANA registry data. IANA's statement on copyright in protocol registries is not "
             "a clear open-data license for the IANA Numbers registries; verify IANA terms before "
             "bulk redistribution.")
PROVIDER_NOTE = ("Publicly served provider operational range file; no explicit open-data license "
                 "was found in the file or its download/landing page. Attribute the provider and "
                 "verify current provider terms before redistribution or commercial use.")

LICENSE_NOTES = {
    "ip2asn-v4-u32.tsv.gz": (PDDL_NOTE, "https://opendatacommons.org/licenses/pddl/1.0/"),
    "ip2asn-v6.tsv.gz": (PDDL_NOTE, "https://opendatacommons.org/licenses/pddl/1.0/"),
    "iptoasn_homepage.html": (PDDL_NOTE, "https://opendatacommons.org/licenses/pddl/1.0/"),
    "iana_ipv4_address_space.csv": (IANA_NOTE, "https://www.iana.org/help/licensing-terms"),
    "iana_as_numbers_1.csv": (IANA_NOTE, "https://www.iana.org/help/licensing-terms"),
    "iana_as_numbers_2.csv": (IANA_NOTE, "https://www.iana.org/help/licensing-terms"),
    "rdap_dns.json": (IANA_NOTE, "https://www.iana.org/help/licensing-terms"),
    "rdap_ipv4.json": (IANA_NOTE, "https://www.iana.org/help/licensing-terms"),
    "rdap_ipv6.json": (IANA_NOTE, "https://www.iana.org/help/licensing-terms"),
    "rdap_asn.json": (IANA_NOTE, "https://www.iana.org/help/licensing-terms"),
    "aws_ip_ranges.json": ("AWS " + PROVIDER_NOTE, None),
    "gcp_cloud.json": ("Google Cloud " + PROVIDER_NOTE, None),
    "cloudflare_ips_v4.txt": ("Cloudflare " + PROVIDER_NOTE, None),
    "cloudflare_ips_v6.txt": ("Cloudflare " + PROVIDER_NOTE, None),
    "azure_service_tags.json": ("Microsoft Azure Service Tags: " + PROVIDER_NOTE, None),
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fetch(url: str) -> tuple[bytes, dict]:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=180) as r:
        data = r.read()
        h = {k.lower(): v for k, v in r.headers.items()}
        return data, {"http_status": r.status, "final_url": r.geturl(),
                      "content_type": h.get("content-type"),
                      "last_modified": h.get("last-modified"), "etag": h.get("etag")}


def ensure_raw(refresh: bool) -> list[dict]:
    prior = {}
    pp = RAW / "provenance.json"
    if pp.exists():
        prior = {r.get("source_url"): r for r in json.loads(pp.read_text())}
    out = []
    for name, url in SOURCES:
        path = RAW / name
        license_note, license_url = LICENSE_NOTES.get(name, ("", None))
        if refresh or not path.exists():
            data, info = fetch(url)
            path.write_bytes(data)
            rec = {"source_url": url, "local_path": str(path.relative_to(ROOT)),
                   "fetched_at_utc": utcnow(), **info, "bytes": len(data), "sha256": sha256(data)}
        else:
            data = path.read_bytes()
            old = prior.get(url, {})
            rec = {"source_url": url, "local_path": str(path.relative_to(ROOT)),
                   "fetched_at_utc": old.get("fetched_at_utc"),
                   "http_status": old.get("http_status", 200),
                   "final_url": old.get("final_url", url),
                   "content_type": old.get("content_type"),
                   "last_modified": old.get("last_modified"),
                   "etag": old.get("etag"),
                   "bytes": len(data), "sha256": sha256(data)}
        rec["license_note"] = license_note
        if license_url:
            rec["license_url"] = license_url
        out.append(rec)
    pp.write_text(json.dumps(out, indent=2) + "\n")
    return out


def cidrs_for(a, b) -> str:
    return ";".join(str(n) for n in ipaddress.summarize_address_range(a, b))


def parse_ipasn_v4(path: Path, out_path: Path) -> dict:
    rows = 0
    allocated_rows = unallocated_rows = 0
    bad = out_of_order = overlaps = gaps = 0
    allocated_addrs = unallocated_addrs = gap_addrs = 0
    prev_end = None
    first_start = None
    max_end = 0
    asns = set()
    countries = Counter()
    country_asns = defaultdict(set)
    asn_addrs = Counter()
    asn_names = {}
    country_asn_sets = defaultdict(set)
    asn_countries = defaultdict(set)
    org_addrs = Counter()
    org_asns = defaultdict(set)
    with gzip.open(path, "rt", encoding="utf-8") as fh, gzip.open(out_path, "wt", encoding="utf-8", newline="") as out:
        out.write("start_u32\tend_u32\tstart_ip\tend_ip\tcidrs\tasn\tcountry\tas_name\n")
        for line in fh:
            p = line.rstrip("\n").split("\t")
            if len(p) < 5:
                bad += 1
                continue
            try:
                s = int(p[0]); e = int(p[1]); asn = int(p[2]); country = p[3]; as_name = "\t".join(p[4:]).strip()
                if s > e or s < 0 or e >= 2 ** 32:
                    bad += 1
                    continue
                sa = ipaddress.IPv4Address(s); ea = ipaddress.IPv4Address(e)
                cidrs = cidrs_for(sa, ea)
            except Exception:
                bad += 1
                continue
            rows += 1
            if first_start is None:
                first_start = s
            if prev_end is not None:
                if s <= prev_end:
                    overlaps += 1
                elif s > prev_end + 1:
                    gaps += 1
                    gap_addrs += s - prev_end - 1
            prev_end = e
            max_end = max(max_end, e)
            size = e - s + 1
            if asn:
                allocated_rows += 1
                allocated_addrs += size
                asns.add(asn)
                asn_addrs[asn] += size
                asn_names.setdefault(asn, as_name)
                asn_countries[asn].add(country)
                org_addrs[as_name] += size
                org_asns[as_name].add(asn)
                if country and country != "None":
                    countries[country] += size
                    country_asns[country].add(asn)
            else:
                unallocated_rows += 1
                unallocated_addrs += size
            out.write(f"{s}\t{e}\t{sa}\t{ea}\t{cidrs}\t{asn}\t{country}\t{as_name}\n")
    space = 2 ** 32
    return {
        "rows": rows, "bad_rows": bad, "out_of_order_or_overlap": overlaps,
        "gaps_between_ranges": gaps, "gap_addresses": gap_addrs,
        "first_start_u32": first_start, "max_end_u32": max_end,
        "total_range_addresses": allocated_addrs + unallocated_addrs,
        "coverage_of_ipv4_space_pct": round((allocated_addrs + unallocated_addrs) / space * 100, 4),
        "allocated_ranges": allocated_rows, "unallocated_asn0_ranges": unallocated_rows,
        "allocated_addresses": allocated_addrs, "unallocated_asn0_addresses": unallocated_addrs,
        "allocated_pct_of_ipv4_space": round(allocated_addrs / space * 100, 4),
        "unique_nonzero_asns": len(asns), "unique_countries_with_allocated_space": len(countries),
        "top_countries_by_allocated_addresses": [
            {"country": c, "addresses": n, "asns": len(country_asns[c])} for c, n in countries.most_common(15)
        ],
        "top_asns_by_allocated_addresses": [
            {"asn": a, "addresses": n, "as_name": asn_names.get(a), "countries": sorted(asn_countries[a])}
            for a, n in asn_addrs.most_common(15)
        ],
        "top_orgs_by_allocated_addresses": [
            {"as_name": name, "addresses": n, "asns": len(org_asns[name])}
            for name, n in org_addrs.most_common(15)
        ],
    }


def parse_ipasn_v6(path: Path, out_path: Path) -> dict:
    rows = allocated_rows = unallocated_rows = bad = overlaps = gaps = 0
    allocated_addrs = unallocated_addrs = gap_addrs = 0
    prev_end = None
    asns = set()
    countries = Counter()
    country_asns = defaultdict(set)
    asn_addrs = Counter()
    asn_names = {}
    org_addrs = Counter()
    org_asns = defaultdict(set)
    asn_countries = defaultdict(set)
    first_start = None
    with gzip.open(path, "rt", encoding="utf-8") as fh, gzip.open(out_path, "wt", encoding="utf-8", newline="") as out:
        out.write("start_ip\tend_ip\tcidrs\tasn\tcountry\tas_name\n")
        for line in fh:
            p = line.rstrip("\n").split("\t")
            if len(p) < 5:
                bad += 1
                continue
            try:
                sa = ipaddress.IPv6Address(p[0].strip())
                ea = ipaddress.IPv6Address(p[1].strip())
                asn = int(p[2]); country = p[3]; as_name = "\t".join(p[4:]).strip()
                if sa > ea:
                    bad += 1
                    continue
                cidrs = cidrs_for(sa, ea)
            except Exception:
                bad += 1
                continue
            rows += 1
            if first_start is None:
                first_start = int(sa)
            s_int, e_int = int(sa), int(ea)
            if prev_end is not None:
                if s_int <= prev_end:
                    overlaps += 1
                elif s_int > prev_end + 1:
                    gaps += 1
                    gap_addrs += s_int - prev_end - 1
            prev_end = e_int
            size = e_int - s_int + 1
            if asn:
                allocated_rows += 1
                allocated_addrs += size
                asns.add(asn)
                asn_addrs[asn] += size
                asn_names.setdefault(asn, as_name)
                asn_countries[asn].add(country)
                org_addrs[as_name] += size
                org_asns[as_name].add(asn)
                if country and country != "None":
                    countries[country] += size
                    country_asns[country].add(asn)
            else:
                unallocated_rows += 1
                unallocated_addrs += size
            out.write(f"{sa}\t{ea}\t{cidrs}\t{asn}\t{country}\t{as_name}\n")
    space = 2 ** 128
    return {
        "rows": rows, "bad_rows": bad, "out_of_order_or_overlap": overlaps,
        "gaps_between_ranges": gaps, "gap_addresses": gap_addrs,
        "first_start": str(ipaddress.IPv6Address(first_start)) if first_start is not None else None,
        "total_range_addresses": allocated_addrs + unallocated_addrs,
        "coverage_of_ipv6_space_pct": round((allocated_addrs + unallocated_addrs) / space * 100, 10),
        "allocated_ranges": allocated_rows, "unallocated_asn0_ranges": unallocated_rows,
        "allocated_addresses": allocated_addrs, "unallocated_asn0_addresses": unallocated_addrs,
        "allocated_pct_of_ipv6_space": round(allocated_addrs / space * 100, 10),
        "unique_nonzero_asns": len(asns), "unique_countries_with_allocated_space": len(countries),
        "top_countries_by_allocated_addresses": [
            {"country": c, "addresses": n, "asns": len(country_asns[c])} for c, n in countries.most_common(10)
        ],
        "top_asns_by_allocated_addresses": [
            {"asn": a, "addresses": n, "as_name": asn_names.get(a), "countries": sorted(asn_countries[a])}
            for a, n in asn_addrs.most_common(10)
        ],
        "top_orgs_by_allocated_addresses": [
            {"as_name": name, "addresses": n, "asns": len(org_asns[name])}
            for name, n in org_addrs.most_common(10)
        ],
    }


def parse_iana() -> dict:
    # IPv4 address space CSV
    out = {}
    p = RAW / "iana_ipv4_address_space.csv"
    with p.open(newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh))
    out["ipv4_address_space"] = {
        "rows": len(rows), "status_counts": dict(Counter((r.get("Status [1]") or "").strip() for r in rows)),
        "first": rows[0] if rows else None,
    }
    with gzip.open(NORM / "iana_ipv4_prefixes.csv.gz", "wt", encoding="utf-8", newline="") as gz:
        w = csv.writer(gz)
        w.writerow(["prefix", "designation", "date", "whois", "rdap", "status", "note"])
        for r in rows:
            vals = list(r.values())
            w.writerow([(v or "").replace("\n", " ").strip() for v in
                        [vals[0], vals[1], vals[2], vals[3], vals[4], vals[5], vals[6] if len(vals) > 6 else ""]])

    # IANA publishes the AS-number registry as two CSVs: 16-bit (as-numbers-1.csv)
    # and 32-bit (as-numbers-2.csv). Both are read and emitted as one normalized
    # table with a `registry` column, parsed numeric range bounds, and flattened
    # multi-line RDAP fields.
    as_rows = []
    as_stats = {}
    for registry, filename in [("16-bit", "iana_as_numbers_1.csv"),
                                ("32-bit", "iana_as_numbers_2.csv")]:
        with (RAW / filename).open(newline="", encoding="utf-8-sig") as fh:
            arows = list(csv.DictReader(fh))
        reg_rows = []
        bad = 0
        for r in arows:
            number = (r.get("Number") or "").strip()
            start = end = ""
            try:
                if "-" in number:
                    a, b = (int(x) for x in number.split("-", 1))
                else:
                    a = b = int(number)
                if a < 0 or b < a or b > 4294967295:
                    raise ValueError(number)
                start, end = str(a), str(b)
            except Exception:
                bad += 1
            reg_rows.append({
                "registry": registry,
                "number": number,
                "range_start": start,
                "range_end": end,
                "description": (r.get("Description") or "").replace("\n", " ").strip(),
                "whois": (r.get("WHOIS") or "").replace("\n", " ").strip(),
                "rdap": (r.get("RDAP") or "").replace("\n", " ").strip(),
                "reference": (r.get("Reference") or "").replace("\n", " ").strip(),
                "registration_date": (r.get("Registration Date") or "").replace("\n", " ").strip(),
            })
        as_rows.extend(reg_rows)
        parsed = [x for x in reg_rows if x["range_start"]]
        as_stats[registry] = {
            "file": filename,
            "rows": len(reg_rows),
            "bad_ranges": bad,
            "description_nonempty": sum(bool(x["description"]) for x in reg_rows),
            "registration_date_nonempty": sum(bool(x["registration_date"]) for x in reg_rows),
            "range_start": min(int(x["range_start"]) for x in parsed) if parsed else None,
            "range_end": max(int(x["range_end"]) for x in parsed) if parsed else None,
        }
    out["as_number_assignments"] = {
        "rows": len(as_rows),
        "rows_by_registry": {k: v["rows"] for k, v in as_stats.items()},
        "bad_ranges": sum(v["bad_ranges"] for v in as_stats.values()),
        "description_nonempty": sum(bool(x["description"]) for x in as_rows),
        "registration_date_nonempty": sum(bool(x["registration_date"]) for x in as_rows),
        "registries": as_stats,
        "notes": ("Rows mirror the two IANA tables. The 32-bit table's first row "
                  "(0-65535) points to the 16-bit sub-registry; keep that in mind "
                  "when joining ASN ranges to RIR responsibility."),
    }
    as_fields = ["registry", "number", "range_start", "range_end", "description",
                 "whois", "rdap", "reference", "registration_date"]
    with gzip.open(NORM / "iana_as_assignments.csv.gz", "wt", encoding="utf-8", newline="") as gz:
        w = csv.DictWriter(gz, fieldnames=as_fields)
        w.writeheader()
        w.writerows(as_rows)
    return out


def normalize_rdap() -> dict:
    out = {}
    for name, kind in [("dns", "dns"), ("ipv4", "ipv4"), ("ipv6", "ipv6"), ("asn", "asn")]:
        d = json.loads((RAW / f"rdap_{name}.json").read_text())
        svcs = d.get("services") or []
        resources = sum(len(s[0]) for s in svcs if len(s) >= 2)
        endpoints = sum(len(s[1]) for s in svcs if len(s) >= 2)
        out[name] = {
            "version": d.get("version"), "publication": d.get("publication"),
            "description": d.get("description"), "service_groups": len(svcs),
            "resource_keys_in_groups": resources, "endpoint_urls": endpoints,
            "groups_sample": svcs[:2],
        }
    return out


def normalize_cloud() -> dict:
    rows = []
    aws = json.loads((RAW / "aws_ip_ranges.json").read_text())
    for x in aws.get("prefixes") or []:
        rows.append(("aws", "aws_prefixes", x.get("ip_prefix"), "IPv4", "", x.get("service"), x.get("region"), x.get("network_border_group")))
    for x in aws.get("ipv6_prefixes") or []:
        rows.append(("aws", "aws_ipv6_prefixes", x.get("ipv6_prefix"), "IPv6", "", x.get("service"), x.get("region"), x.get("network_border_group")))
    gcp = json.loads((RAW / "gcp_cloud.json").read_text())
    for x in gcp.get("prefixes") or []:
        cidr = x.get("ipv4Prefix") or x.get("ipv6Prefix")
        rows.append(("gcp", "prefixes", cidr, "IPv4" if x.get("ipv4Prefix") else "IPv6", x.get("scope") or "", x.get("service") or "", "", ""))
    cf_v4 = [x.strip() for x in (RAW / "cloudflare_ips_v4.txt").read_text().splitlines() if x.strip()]
    cf_v6 = [x.strip() for x in (RAW / "cloudflare_ips_v6.txt").read_text().splitlines() if x.strip()]
    for cidr in cf_v4:
        rows.append(("cloudflare", "ips-v4", cidr, "IPv4", "", "", "", ""))
    for cidr in cf_v6:
        rows.append(("cloudflare", "ips-v6", cidr, "IPv6", "", "", "", ""))

    # Validate every CIDR and count address coverage.
    stats = {}
    for prov in ("aws", "gcp", "cloudflare"):
        subset = [r for r in rows if r[0] == prov]
        sizes = {"IPv4": 0, "IPv6": 0}
        for r in subset:
            net = ipaddress.ip_network(r[2], strict=False)
            sizes["IPv4" if net.version == 4 else "IPv6"] += net.num_addresses
        stats[prov] = {
            "rows": len(subset),
            "ipv4_rows": sum(r[3] == "IPv4" for r in subset),
            "ipv6_rows": sum(r[3] == "IPv6" for r in subset),
            "ipv4_addresses_covered": sizes["IPv4"],
            "ipv6_addresses_covered": sizes["IPv6"],
            "distinct_cidrs": len({r[2] for r in subset}),
        }
    with gzip.open(NORM / "cloud_ranges.csv.gz", "wt", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["provider", "source_group", "cidr", "ip_version", "scope", "service", "region", "network_border_group"])
        w.writerows(rows)
    return {
        "rows": len(rows), "providers": stats,
        "aws_syncToken": aws.get("syncToken"), "aws_createDate": aws.get("createDate"),
        "aws_service_counts": dict(Counter(r[5] for r in rows if r[0] == "aws").most_common()),
        "gcp_creationTime": gcp.get("creationTime"), "gcp_syncToken": gcp.get("syncToken"),
        "gcp_service_counts": dict(Counter(r[5] for r in rows if r[0] == "gcp").most_common()),
    }


def normalize_azure() -> dict:
    data = json.loads((RAW / "azure_service_tags.json").read_text())
    rows = []
    invalid = 0
    empty_tags = 0
    for tag in data.get("values") or []:
        props = tag.get("properties") or {}
        prefixes = props.get("addressPrefixes") or []
        name = tag.get("name")
        if not prefixes:
            empty_tags += 1
        for raw in prefixes:
            try:
                net = ipaddress.ip_network(raw, strict=False)
            except Exception:
                invalid += 1
                continue
            rows.append({
                "tag_name": name, "region": props.get("region") or "",
                "region_id": props.get("regionId", ""), "platform": props.get("platform") or "",
                "system_service": props.get("systemService") or "",
                "ip_version": f"IPv{net.version}", "cidr": str(net),
                "change_number": props.get("changeNumber", ""),
            })
    with gzip.open(NORM / "azure_ranges.csv.gz", "wt", encoding="utf-8", newline="") as fh:
        fields = ["tag_name", "region", "region_id", "platform", "system_service", "ip_version", "cidr", "change_number"]
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    sizes = {"IPv4": 0, "IPv6": 0}
    for r in rows:
        net = ipaddress.ip_network(r["cidr"])
        sizes[f"IPv{net.version}"] += net.num_addresses
    tags = Counter(r["tag_name"] for r in rows)
    return {
        "changeNumber": data.get("changeNumber"), "cloud": data.get("cloud"),
        "service_tag_objects": len(data.get("values") or []),
        "rows": len(rows), "invalid_prefixes": invalid, "empty_tags": empty_tags,
        "ipv4_rows": sum(r["ip_version"] == "IPv4" for r in rows),
        "ipv6_rows": sum(r["ip_version"] == "IPv6" for r in rows),
        "distinct_cidrs": len({r["cidr"] for r in rows}),
        "ipv4_addresses_covered": sizes["IPv4"], "ipv6_addresses_covered": sizes["IPv6"],
        "top_tags_by_rows": [{"tag_name": k, "rows": v} for k, v in tags.most_common(12)],
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true")
    args = ap.parse_args()
    NORM.mkdir(parents=True, exist_ok=True)
    prov = ensure_raw(args.refresh)
    summary = {}
    summary["ipasn_v4"] = parse_ipasn_v4(RAW / "ip2asn-v4-u32.tsv.gz", NORM / "ipasn_v4.tsv.gz")
    summary["ipasn_v6"] = parse_ipasn_v6(RAW / "ip2asn-v6.tsv.gz", NORM / "ipasn_v6.tsv.gz")
    summary["iana"] = parse_iana()
    summary["rdap_bootstrap"] = normalize_rdap()
    summary["cloud_ranges"] = normalize_cloud()
    summary["azure_service_tags"] = normalize_azure()
    summary["generated_at_utc"] = utcnow()
    (NORM / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (NORM / "manifest.json").write_text(json.dumps({
        "generated_at_utc": utcnow(), "raw": prov,
        "normalized": ["ipasn_v4.tsv.gz", "ipasn_v6.tsv.gz", "iana_ipv4_prefixes.csv.gz",
                       "iana_as_assignments.csv.gz", "cloud_ranges.csv.gz",
                       "azure_ranges.csv.gz", "summary.json"],
    }, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
