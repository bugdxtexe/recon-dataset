#!/usr/bin/env python3
"""Build deep-rir-delegated lane: five RIR delegated statistics snapshots (IP/ASN allocations)."""
from __future__ import annotations
import csv, gzip, hashlib, ipaddress, json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-rir-delegated"
OUT = ROOT / "normalized" / "deep-rir-delegated"

SOURCES = [
    ("afrinic", "delegated-afrinic-latest", "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest"),
    ("apnic", "delegated-apnic-latest", "https://ftp.apnic.net/stats/apnic/delegated-apnic-latest"),
    ("arin", "delegated-arin-latest", "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"),
    ("lacnic", "delegated-lacnic-latest", "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest"),
    ("ripencc", "delegated-ripe-latest", "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest"),
]


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(p: Path, obj) -> None:
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def prefix_len_for_count(n: int) -> str:
    if n > 0 and (n & (n - 1)) == 0:
        return str(32 - (n.bit_length() - 1))
    return ""


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    prov = []
    headers = {}
    for rir, name, url in SOURCES:
        p = RAW / name
        prov.append({"path": name, "source_url": url, "bytes": p.stat().st_size, "sha256": sha256_file(p), "fetched_at_utc": utcnow()})
        headers[rir] = next(l for l in p.read_text(errors="ignore").splitlines() if l and not l.startswith("#"))
    with (RAW / "provenance.jsonl").open("w", encoding="utf-8") as f:
        for r in prov:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_json(RAW / "source_meta.json", {"generated_at_utc": utcnow(), "lane": "deep-rir-delegated", "sources": [u for _, _, u in SOURCES], "raw_records": len(prov), "headers": headers})

    records = []
    for rir, name, _ in SOURCES:
        for line in (RAW / name).read_text(errors="ignore").splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("|")
            if len(parts) < 7 or parts[2] not in ("asn", "ipv4", "ipv6"):
                continue
            rir_s, country, typ, start, value, date, status = parts[:7]
            opaque_id = parts[7] if len(parts) > 7 else ""
            value_i = int(value)
            if typ == "ipv4":
                ipaddress.IPv4Address(start)
                count = value_i
                plen = prefix_len_for_count(count)
                start_u32 = int(ipaddress.IPv4Address(start))
                end_u32 = start_u32 + count - 1
                address_count = count
                asn = ""
                range_size = count
            elif typ == "ipv6":
                ipaddress.IPv6Address(start)
                plen = str(value_i)
                address_count = 1 << (128 - value_i)
                start_u32 = ""
                end_u32 = ""
                asn = ""
                range_size = address_count
            else:
                asn = str(int(start))
                plen = ""
                address_count = ""
                start_u32 = ""
                end_u32 = ""
                range_size = value_i
            records.append({
                "rir": rir_s, "country": country, "type": typ, "start": start, "value": value,
                "prefix_len": plen, "address_count": address_count, "asn": asn,
                "range_size": range_size, "start_u32": start_u32, "end_u32": end_u32,
                "date": date, "status": status, "opaque_id": opaque_id,
            })

    type_order = {"ipv4": 0, "ipv6": 1, "asn": 2}
    def sort_key(r):
        if r["type"] == "ipv4":
            return (0, r["start_u32"])
        if r["type"] == "ipv6":
            return (1, int(ipaddress.IPv6Address(r["start"])))
        return (2, int(r["asn"]))

    records.sort(key=sort_key)
    all_fields = ["rir", "country", "type", "start", "value", "prefix_len", "address_count", "asn", "range_size", "date", "status", "opaque_id"]
    with gzip.open(OUT / "rir_delegated_all.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=all_fields, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(records)

    alloc = [r for r in records if r["status"] in ("allocated", "assigned")]
    v4 = [r for r in alloc if r["type"] == "ipv4"]
    v6 = [r for r in alloc if r["type"] == "ipv6"]
    asn_recs = [r for r in alloc if r["type"] == "asn"]

    with gzip.open(OUT / "rir_ipv4_allocations.csv.gz", "wt", encoding="utf-8", newline="") as f:
        fields = ["rir", "country", "start", "end_u32", "start_u32", "address_count", "prefix_len", "date", "status", "opaque_id"]
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        for r in v4:
            w.writerow({"rir": r["rir"], "country": r["country"], "start": r["start"], "end_u32": r["end_u32"], "start_u32": r["start_u32"], "address_count": r["address_count"], "prefix_len": r["prefix_len"], "date": r["date"], "status": r["status"], "opaque_id": r["opaque_id"]})

    with gzip.open(OUT / "rir_ipv6_allocations.csv.gz", "wt", encoding="utf-8", newline="") as f:
        fields = ["rir", "country", "start", "prefix_len", "address_count", "date", "status", "opaque_id"]
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        for r in v6:
            w.writerow({"rir": r["rir"], "country": r["country"], "start": r["start"], "prefix_len": r["prefix_len"], "address_count": r["address_count"], "date": r["date"], "status": r["status"], "opaque_id": r["opaque_id"]})

    asn_map = {}
    for r in asn_recs:
        start = int(r["asn"])
        count = int(r["range_size"])
        for asn in range(start, start + count):
            if asn not in asn_map:
                asn_map[asn] = {"asn": asn, "rir": r["rir"], "country": r["country"], "date": r["date"], "status": r["status"], "block_start": start, "block_size": count}
    asn_rows = [asn_map[a] for a in sorted(asn_map)]
    with gzip.open(OUT / "rir_asn_allocations.csv.gz", "wt", encoding="utf-8", newline="") as f:
        fields = ["asn", "rir", "country", "date", "status", "block_start", "block_size"]
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(asn_rows)

    existing = set()
    for fn in ["normalized/ipasn/ipasn_v4.tsv.gz", "normalized/ipasn/ipasn_v6.tsv.gz"]:
        with gzip.open(ROOT / fn, "rt", encoding="utf-8") as f:
            next(f)
            for line in f:
                p = line.rstrip("\n").split("\t")
                if len(p) >= 6 and p[5].isdigit() and int(p[5]) > 0:
                    existing.add(int(p[5]))
    new_asns = [a for a in asn_map if a not in existing]
    with gzip.open(OUT / "new_asns_vs_ipasn.txt.gz", "wt", encoding="utf-8", newline="") as f:
        for a in new_asns:
            f.write(f"{a}\n")
    with gzip.open(OUT / "new_asns_vs_ipasn.csv.gz", "wt", encoding="utf-8", newline="") as f:
        fields = ["asn", "rir", "country", "date", "status", "block_start", "block_size"]
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        for a in new_asns:
            w.writerow(asn_map[a])

    counts_by_rir = Counter(r["rir"] for r in records)
    counts_by_type = Counter(r["type"] for r in records)
    counts_by_status = Counter(r["status"] for r in records)
    counts_by_type_status = Counter(f"{r['type']}:{r['status']}" for r in records)
    v4_all = [r for r in records if r["type"] == "ipv4"]
    v6_all = [r for r in records if r["type"] == "ipv6"]
    v4_addrs = sum(int(r["address_count"]) for r in v4)
    v4_all_addrs = sum(int(r["address_count"]) for r in v4_all)
    v6_addrs = sum(int(r["address_count"]) for r in v6)
    files = []
    for p in sorted(OUT.glob("*")):
        if p.name in ("manifest.json", "summary.json"):
            continue
        files.append({"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    summary = {
        "generated_at_utc": utcnow(),
        "lane": "deep-rir-delegated",
        "title": "RIR delegated statistics snapshot: IPv4/IPv6 allocations and ASN assignments (AFRINIC, APNIC, ARIN, LACNIC, RIPE NCC)",
        "sources": {rir: {"file": name, "url": url, "bytes": (RAW / name).stat().st_size} for rir, name, url in SOURCES},
        "raw_records": len(prov),
        "raw_bytes": sum(r["bytes"] for r in prov),
        "headers": headers,
        "total_records": len(records),
        "records_by_rir": dict(counts_by_rir),
        "records_by_type": dict(counts_by_type),
        "records_by_status": dict(counts_by_status),
        "records_by_type_status": dict(counts_by_type_status),
        "countries": len({r["country"] for r in records if r["country"]}),
        "ipv4": {
            "all_records": len(v4_all),
            "allocated_assigned_records": len(v4),
            "allocated_assigned_addresses": v4_addrs,
            "allocated_assigned_pct_ipv4_space": round(v4_addrs / (2 ** 32) * 100, 4),
            "all_records_addresses": v4_all_addrs,
            "non_power_of_two_records": sum(1 for r in v4_all if not r["prefix_len"]),
        },
        "ipv6": {
            "all_records": len(v6_all),
            "allocated_assigned_records": len(v6),
            "allocated_assigned_addresses": str(v6_addrs),
            "allocated_assigned_prefixes": len(v6),
        },
        "asn": {
            "all_records": counts_by_type.get("asn", 0),
            "allocated_assigned_records": len(asn_recs),
            "allocated_assigned_asns": len(asn_map),
            "existing_ipasn_unique_asns": len(existing),
            "overlap_with_ipasn": len(asn_map) - len(new_asns),
            "new_asns_vs_ipasn": len(new_asns),
        },
        "files": files,
    }
    write_json(OUT / "summary.json", summary)
    write_json(OUT / "manifest.json", {"generated_at_utc": utcnow(), "lane": "deep-rir-delegated", "raw_dir": "raw/deep-rir-delegated", "normalized_dir": "normalized/deep-rir-delegated", "raw_provenance": "raw/deep-rir-delegated/provenance.jsonl", "normalized_files": files})
    print(f"records {len(records)}; v4 alloc {len(v4)} addrs {v4_addrs}; v6 alloc {len(v6)}; asn alloc {len(asn_map)}; new asns {len(new_asns)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
