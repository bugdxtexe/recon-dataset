#!/usr/bin/env python3
"""Build deep-chaos refresh lane: new/changed ProjectDiscovery Chaos programme zips (2026-12-31)."""
from __future__ import annotations
import csv, gzip, hashlib, json, zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-chaos"
OUT = ROOT / "normalized" / "deep-chaos"

def utcnow(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()
def write_json(p: Path, obj): p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    index = json.loads((RAW / "chaos_index_2026-12-31.json").read_text())
    # existing chaos unique hostnames
    old_unique = set()
    with gzip.open(ROOT / "normalized/chaos/unique_hostnames.txt.gz", "rt", encoding="utf-8") as f:
        for line in f:
            h = line.strip()
            if h: old_unique.add(h)
    # scope matcher (existing snapshot)
    scope_domains = set(l.strip().lower() for l in (ROOT / "normalized/bounty-targets/scope_domains.txt").read_text().splitlines() if l.strip())
    wild_bases = set()
    for l in (ROOT / "normalized/bounty-targets/scope_wildcards.txt").read_text().splitlines():
        w = l.strip().lower()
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

    zdir = RAW / "zips"
    zips = sorted(zdir.glob("*.zip"))
    by_url = {x.get("URL", "").rsplit("/", 1)[-1]: x for x in index}
    prov = []
    rows = []
    sub_rows = []
    new_hosts = set()
    matched_new = set()
    for zp in zips:
        meta = by_url.get(zp.name, {})
        prov.append({"path": f"zips/{zp.name}", "source_url": meta.get("URL", ""), "bytes": zp.stat().st_size, "sha256": sha256_file(zp), "fetched_at_utc": utcnow()})
        hosts = set()
        try:
            with zipfile.ZipFile(zp) as zf:
                for n in zf.namelist():
                    if not n.endswith(".txt"): continue
                    try:
                        for line in zf.read(n).decode("utf-8", errors="ignore").splitlines():
                            h = line.strip().lower()
                            if h and " " not in h and "*" not in h:
                                hosts.add(h)
                    except Exception:
                        pass
        except Exception:
            pass
        for h in sorted(hosts):
            sub_rows.append((meta.get("name", zp.stem), h))
            if h not in old_unique:
                new_hosts.add(h)
                if match(h): matched_new.add(h)
        rows.append({
            "name": meta.get("name", zp.stem), "platform": meta.get("platform", ""), "program_url": meta.get("program_url", ""),
            "bounty": meta.get("bounty", ""), "index_count": meta.get("count", 0), "index_change": meta.get("change", 0),
            "index_is_new": meta.get("is_new", False), "last_updated": meta.get("last_updated", ""),
            "zip_file": zp.name, "zip_bytes": zp.stat().st_size, "hostnames": len(hosts),
        })
    with (RAW / "provenance.jsonl").open("w", encoding="utf-8") as f:
        for r in prov: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_json(RAW / "source_meta.json", {"generated_at_utc": utcnow(), "lane": "deep-chaos", "index_url": "https://chaos-data.projectdiscovery.io/index.json", "selected_programmes": len(zips), "raw_records": len(prov)})

    with gzip.open(OUT / "programs_refresh.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n"); w.writeheader(); w.writerows(rows)
    with gzip.open(OUT / "subdomains_refresh.tsv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n"); w.writerow(["programme", "hostname"]); w.writerows(sub_rows)
    with gzip.open(OUT / "new_hostnames_vs_pack.txt.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(sorted(new_hosts)) + ("\n" if new_hosts else ""))
    with gzip.open(OUT / "scope_matched_new_hostnames.txt.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(sorted(matched_new)) + ("\n" if matched_new else ""))

    files = []
    for p in sorted(OUT.glob("*")):
        if p.name in ("manifest.json", "summary.json"): continue
        files.append({"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    write_json(OUT / "manifest.json", {"generated_at_utc": utcnow(), "lane": "deep-chaos", "raw_dir": "raw/deep-chaos", "normalized_dir": "normalized/deep-chaos", "raw_provenance": "raw/deep-chaos/provenance.jsonl", "normalized_files": files})
    summary = {
        "generated_at_utc": utcnow(), "lane": "deep-chaos",
        "title": "Chaos public bug-bounty subdomain dataset refresh (new/changed programmes, 2026-12-31)",
        "source": "https://chaos-data.projectdiscovery.io/index.json",
        "index_total_programmes": len(index),
        "selected_programmes": len(zips),
        "rows": len(sub_rows),
        "unique_hostnames": len(set(h for _, h in sub_rows)),
        "new_hostnames_vs_pack": len(new_hosts),
        "scope_matched_new_hostnames": len(matched_new),
        "programs_new_in_index": sum(1 for x in rows if x["index_is_new"]),
        "raw_records": len(prov),
        "files": files,
    }
    write_json(OUT / "summary.json", summary)
    print(json.dumps({k: summary[k] for k in ["selected_programmes", "rows", "unique_hostnames", "new_hostnames_vs_pack", "scope_matched_new_hostnames"]}))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
