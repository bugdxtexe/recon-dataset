#!/usr/bin/env python3
"""Build deep-resolvers lane: DNS resolver lists refresh (Trickest resolvers + public-dns.info)."""
from __future__ import annotations
import csv, gzip, hashlib, ipaddress, json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-resolvers"
OUT = ROOT / "normalized" / "deep-resolvers"

def utcnow(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()
def write_json(p: Path, obj): p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    sources = {
        "resolvers.txt": "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers.txt",
        "resolvers-extended.txt": "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-extended.txt",
        "resolvers-trusted.txt": "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt",
        "resolvers-community.txt": "https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-community.txt",
        "public_dns_nameservers.csv": "https://public-dns.info/nameservers.csv",
    }
    prov = []
    for name, url in sources.items():
        p = RAW / name
        prov.append({"path": name, "source_url": url, "bytes": p.stat().st_size, "sha256": sha256_file(p), "fetched_at_utc": utcnow()})
    with (RAW / "provenance.jsonl").open("w", encoding="utf-8") as f:
        for r in prov: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_json(RAW / "source_meta.json", {"generated_at_utc": utcnow(), "lane": "deep-resolvers", "sources": list(sources), "raw_records": len(prov)})

    # existing extras resolvers
    old = set()
    try:
        with gzip.open(ROOT / "normalized/extras/dns_resolvers.csv.gz", "rt", encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                ip = (r.get("ip") or "").strip()
                if ip: old.add(ip)
    except Exception:
        pass

    records = {}
    for name in ["resolvers.txt", "resolvers-extended.txt", "resolvers-trusted.txt", "resolvers-community.txt"]:
        for line in (RAW / name).read_text(errors="ignore").splitlines():
            ip = line.strip()
            if not ip or ip.startswith("#"): continue
            try: ipaddress.ip_address(ip)
            except ValueError: continue
            rec = records.setdefault(ip, {"ip": ip, "family": "ipv6" if ":" in ip else "ipv4", "sources": set()})
            rec["sources"].add("trickest")
    with (RAW / "public_dns_nameservers.csv").open(encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            ip = (r.get("ip_address") or "").strip()
            if not ip: continue
            try: ipaddress.ip_address(ip)
            except ValueError: continue
            rec = records.setdefault(ip, {"ip": ip, "family": "ipv6" if ":" in ip else "ipv4", "sources": set()})
            rec["sources"].add("public-dns.info")
            rec.update({"name": r.get("name", ""), "as_number": r.get("as_number", ""), "as_org": r.get("as_org", ""), "country_code": r.get("country_code", ""), "city": r.get("city", ""), "dnssec": r.get("dnssec", ""), "reliability": r.get("reliability", ""), "checked_at": r.get("checked_at", "")})
    rows = []
    for ip in sorted(records, key=lambda x: (ipaddress.ip_address(x).version, ipaddress.ip_address(x))):
        rec = records[ip]
        rows.append({"ip": ip, "family": rec["family"], "sources": ";".join(sorted(rec["sources"])), "name": rec.get("name", ""), "as_number": rec.get("as_number", ""), "as_org": rec.get("as_org", ""), "country_code": rec.get("country_code", ""), "city": rec.get("city", ""), "dnssec": rec.get("dnssec", ""), "reliability": rec.get("reliability", ""), "checked_at": rec.get("checked_at", ""), "new_vs_pack": "1" if ip not in old else "0"})
    with gzip.open(OUT / "resolvers_union.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n"); w.writeheader(); w.writerows(rows)
    new_n = sum(1 for r in rows if r["new_vs_pack"] == "1")
    print(f"resolvers union {len(rows)}; new vs extras {new_n}", flush=True)

    files = []
    for p in sorted(OUT.glob("*")):
        if p.name in ("manifest.json", "summary.json"): continue
        files.append({"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    write_json(OUT / "manifest.json", {"generated_at_utc": utcnow(), "lane": "deep-resolvers", "raw_dir": "raw/deep-resolvers", "normalized_dir": "normalized/deep-resolvers", "raw_provenance": "raw/deep-resolvers/provenance.jsonl", "normalized_files": files})
    summary = {
        "generated_at_utc": utcnow(), "lane": "deep-resolvers",
        "title": "DNS resolver lists refresh: Trickest resolvers + public-dns.info nameservers",
        "sources": sources, "raw_records": len(prov),
        "resolvers_union": len(rows), "new_vs_pack": new_n,
        "ipv4": sum(1 for r in rows if r["family"] == "ipv4"), "ipv6": sum(1 for r in rows if r["family"] == "ipv6"),
        "sources_counts": {"trickest": sum(1 for r in rows if "trickest" in r["sources"]), "public-dns.info": sum(1 for r in rows if "public-dns.info" in r["sources"])},
        "files": files,
    }
    write_json(OUT / "summary.json", summary)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
