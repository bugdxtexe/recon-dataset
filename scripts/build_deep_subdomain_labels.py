#!/usr/bin/env python3
"""Build deep-subdomain-labels lane: nyuuzyou/subdomains monthly label statistics (2024-09)."""
from __future__ import annotations
import csv, gzip, hashlib, json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-subdomain-labels"
OUT = ROOT / "normalized" / "deep-subdomain-labels"

def utcnow(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()
def write_json(p: Path, obj): p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    src = RAW / "subdomains_2024_09.csv"
    prov = [{"path": "subdomains_2024_09.csv", "source_url": "https://huggingface.co/datasets/nyuuzyou/subdomains/resolve/main/subdomains_2024_09.csv", "bytes": src.stat().st_size, "sha256": sha256_file(src), "fetched_at_utc": utcnow()}]
    with (RAW / "provenance.jsonl").open("w", encoding="utf-8") as f:
        for r in prov: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_json(RAW / "source_meta.json", {"generated_at_utc": utcnow(), "lane": "deep-subdomain-labels", "source": "nyuuzyou/subdomains (scanner.ducks.party monthly subdomain statistics, CC0-1.0)", "raw_records": len(prov)})

    old = set()
    try:
        with gzip.open(ROOT / "normalized/extras/subdomain_labels_union.txt.gz", "rt", encoding="utf-8", errors="ignore") as f:
            for line in f:
                x = line.strip()
                if x: old.add(x)
    except Exception:
        pass

    rows = []
    new_labels = []
    total_count = 0
    with src.open(encoding="utf-8", errors="ignore", newline="") as f:
        rd = csv.reader(f)
        header = next(rd, None)
        for r in rd:
            if len(r) < 2: continue
            label = r[0].strip()
            if not label: continue
            try: cnt = int(r[1])
            except ValueError: cnt = 0
            total_count += cnt
            is_new = label not in old
            if is_new: new_labels.append(label)
            rows.append({"label": label, "count": cnt, "new_vs_pack": "1" if is_new else "0"})
    with gzip.open(OUT / "subdomain_labels_2024_09.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["label", "count", "new_vs_pack"], lineterminator="\n"); w.writeheader(); w.writerows(rows)
    with gzip.open(OUT / "new_labels_vs_pack.txt.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(sorted(new_labels)) + ("\n" if new_labels else ""))
    print(f"labels {len(rows)}; new vs extras {len(new_labels)}; total_count {total_count}", flush=True)

    files = []
    for p in sorted(OUT.glob("*")):
        if p.name in ("manifest.json", "summary.json"): continue
        files.append({"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    write_json(OUT / "manifest.json", {"generated_at_utc": utcnow(), "lane": "deep-subdomain-labels", "raw_dir": "raw/deep-subdomain-labels", "normalized_dir": "normalized/deep-subdomain-labels", "raw_provenance": "raw/deep-subdomain-labels/provenance.jsonl", "normalized_files": files})
    top = sorted(rows, key=lambda r: -r["count"])[:20]
    summary = {
        "generated_at_utc": utcnow(), "lane": "deep-subdomain-labels",
        "title": "Subdomain label statistics from scanner.ducks.party (nyuuzyou/subdomains, 2024-09, CC0)",
        "source_url": prov[0]["source_url"], "raw_records": len(prov),
        "labels_total": len(rows), "new_vs_pack": len(new_labels), "total_count": total_count,
        "existing_pack_labels": len(old), "top_labels": [[r["label"], r["count"]] for r in top],
        "files": files,
    }
    write_json(OUT / "summary.json", summary)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
