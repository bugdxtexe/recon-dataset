#!/usr/bin/env python3
"""Build deep-domains lane: Tranco top 1M, Majestic Million, Cisco Umbrella top domains + scope overlap."""
from __future__ import annotations
import csv, gzip, hashlib, io, json, zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-domains"
OUT = ROOT / "normalized" / "deep-domains"
REPORT = ROOT / "reports" / "deep-domains.md"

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
        "tranco_top-1m.csv.zip": "https://tranco-list.eu/download/daily/top-1m.csv.zip",
        "majestic_million.csv": "https://downloads.majestic.com/majestic_million.csv",
        "umbrella_top_domains.txt": "https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt",
    }
    prov = []
    for name, url in sources.items():
        p = RAW / name
        prov.append({"path": name, "source_url": url, "bytes": p.stat().st_size, "sha256": sha256_file(p), "fetched_at_utc": utcnow()})
    with (RAW / "provenance.jsonl").open("w", encoding="utf-8") as f:
        for r in prov: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_json(RAW / "source_meta.json", {"generated_at_utc": utcnow(), "lane": "deep-domains", "sources": list(sources), "raw_records": len(prov)})

    # tranco
    tranco = []
    with zipfile.ZipFile(RAW / "tranco_top-1m.csv.zip") as zf:
        with zf.open("top-1m.csv") as fh:
            for line in io.TextIOWrapper(fh, encoding="utf-8"):
                line = line.strip()
                if not line: continue
                rank, _, dom = line.partition(",")
                tranco.append((rank, dom.strip().lower()))
    with gzip.open(OUT / "tranco_top1m.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n"); w.writerow(["rank", "domain"]); w.writerows(tranco)
    print("tranco", len(tranco), flush=True)

    # majestic
    maj = []
    with (RAW / "majestic_million.csv").open(encoding="utf-8", newline="") as fh:
        rd = csv.DictReader(fh)
        for r in rd:
            maj.append((r.get("GlobalRank", ""), r.get("Domain", "").lower(), r.get("TLD", ""), r.get("RefSubNets", ""), r.get("RefIPs", ""), r.get("PrevGlobalRank", "")))
    with gzip.open(OUT / "majestic_million.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n"); w.writerow(["global_rank", "domain", "tld", "ref_subnets", "ref_ips", "prev_global_rank"]); w.writerows(maj)
    print("majestic", len(maj), flush=True)

    # umbrella
    umb = [l.strip().lower() for l in (RAW / "umbrella_top_domains.txt").read_text().splitlines() if l.strip()]
    with gzip.open(OUT / "umbrella_top_domains.txt.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(umb) + ("\n" if umb else ""))
    print("umbrella", len(umb), flush=True)

    # scope overlap
    scope_domains = set(l.strip().lower() for l in (ROOT / "normalized/bounty-targets/scope_domains.txt").read_text().splitlines() if l.strip())
    scope_wildcards = [l.strip().lower() for l in (ROOT / "normalized/bounty-targets/scope_wildcards.txt").read_text().splitlines() if l.strip()]
    wild_bases = set()
    for w in scope_wildcards:
        if w.startswith("*.") and "*" not in w[2:]: wild_bases.add(w[2:].rstrip("."))
    in_scope_roots = set()
    with gzip.open(ROOT / "normalized/bugbounty/by_root.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f): in_scope_roots.add(r["root_domain"].lower())

    def match(domain: str) -> bool:
        if domain in scope_domains or domain in in_scope_roots: return True
        parts = domain.split(".")
        for i in range(1, len(parts)):
            if ".".join(parts[i:]) in wild_bases: return True
        return False

    def overlap(domains):
        hit = [d for d in domains if match(d)]
        return {"total": len(domains), "in_scope_exact_or_wildcard": len(hit), "sample": hit[:20]}

    # unique domain union across lists
    all_dom = sorted(set([d for _, d in tranco] + [d for _, d, *_ in maj] + umb))
    new_vs_scope = [d for d in all_dom if not match(d)]
    with gzip.open(OUT / "scope_overlap_domains.txt.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(sorted(set([d for d in all_dom if match(d)]))) + "\n")
    print("union", len(all_dom), "scope hit", len(all_dom) - len(new_vs_scope), flush=True)

    files = []
    for p in sorted(OUT.glob("*")):
        if p.name in ("manifest.json", "summary.json"): continue
        files.append({"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    write_json(OUT / "manifest.json", {"generated_at_utc": utcnow(), "lane": "deep-domains", "raw_dir": "raw/deep-domains", "normalized_dir": "normalized/deep-domains", "raw_provenance": "raw/deep-domains/provenance.jsonl", "normalized_files": files})

    summary = {
        "generated_at_utc": utcnow(), "lane": "deep-domains",
        "title": "Domain ranking lists: Tranco top 1M, Majestic Million, Cisco Umbrella top domains + scope overlap",
        "sources": sources, "raw_records": len(prov),
        "tranco": {"rows": len(tranco), "overlap": overlap([d for _, d in tranco])},
        "majestic": {"rows": len(maj), "overlap": overlap([d for _, d, *_ in maj])},
        "umbrella": {"rows": len(umb), "overlap": overlap(umb)},
        "union_unique_domains": len(all_dom),
        "union_in_scope": len(all_dom) - len(new_vs_scope),
        "union_new_vs_scope": len(new_vs_scope),
        "files": files,
    }
    write_json(OUT / "summary.json", summary)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
