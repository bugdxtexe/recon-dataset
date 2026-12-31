#!/usr/bin/env python3
"""Build deep-payloads lane: nuclei-templates index + PayloadsAllTheThings index."""
from __future__ import annotations
import csv, gzip, hashlib, json, os, re, shutil, tarfile, time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-payloads"
OUT = ROOT / "normalized" / "deep-payloads"
REPORT = ROOT / "reports" / "deep-payloads.md"
EXTRACT = Path("/tmp/deep-payloads-extract")

def utcnow(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()
def write_json(p: Path, obj): p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def main() -> int:
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    if EXTRACT.exists(): shutil.rmtree(EXTRACT)
    EXTRACT.mkdir(parents=True)
    sources = {
        "nuclei_templates.tar.gz": "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main",
        "payloads_all_the_things.tar.gz": "https://codeload.github.com/swisskyrepo/PayloadsAllTheThings/tar.gz/refs/heads/master",
    }
    prov = []
    for name, url in sources.items():
        p = RAW / name
        prov.append({"path": name, "source_url": url, "bytes": p.stat().st_size, "sha256": sha256_file(p), "fetched_at_utc": utcnow()})
        with tarfile.open(p, "r:gz") as tf:
            tf.extractall(EXTRACT)
    with (RAW / "provenance.jsonl").open("w", encoding="utf-8") as f:
        for r in prov: f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_json(RAW / "source_meta.json", {"generated_at_utc": utcnow(), "lane": "deep-payloads", "sources": list(sources), "raw_records": len(prov)})

    # nuclei
    nuc_root = next(EXTRACT.glob("nuclei-templates-*"))
    nuc_rows = []
    for p in sorted(nuc_root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in (".yaml", ".yml"): continue
        rel = p.relative_to(nuc_root).as_posix()
        parts = rel.split("/")
        category = parts[0] if len(parts) > 1 else ""
        subcategory = parts[1] if len(parts) > 2 else ""
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
            doc = yaml.safe_load(text)
            if not isinstance(doc, dict): doc = {}
        except Exception:
            doc = {}
        info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
        tags = info.get("tags")
        if isinstance(tags, list): tags = ",".join(str(x) for x in tags)
        refs = info.get("reference")
        nrefs = len(refs) if isinstance(refs, list) else (1 if refs else 0)
        cls = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        cves = cls.get("cve-id") or cls.get("cve_id") or []
        if isinstance(cves, str): cves = [cves]
        cwes = cls.get("cwe-id") or cls.get("cwe_id") or []
        if isinstance(cwes, str): cwes = [cwes]
        cvss = cls.get("cvss-score") or cls.get("cvss_score") or ""
        nuc_rows.append({
            "template_id": str(doc.get("id") or p.stem), "name": str(info.get("name") or ""),
            "severity": str(info.get("severity") or ""), "category": category, "subcategory": subcategory,
            "tags": str(tags or ""), "cve_ids": ";".join(str(x) for x in cves), "cwe_ids": ";".join(str(x) for x in cwes),
            "cvss_score": str(cvss or ""), "references": nrefs, "path": rel, "bytes": p.stat().st_size, "lines": text.count("\n") + 1,
        })
    fields = list(nuc_rows[0].keys()) if nuc_rows else ["template_id"]
    with gzip.open(OUT / "nuclei_templates.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n"); w.writeheader(); w.writerows(nuc_rows)
    print(f"nuclei templates: {len(nuc_rows)}", flush=True)

    # payloads index
    pat_root = next(EXTRACT.glob("PayloadsAllTheThings-*"))
    pat_rows = []
    for p in sorted(pat_root.rglob("*")):
        if not p.is_file() or p.is_symlink(): continue
        try:
            st = p.stat()
        except OSError:
            continue
        rel = p.relative_to(pat_root).as_posix()
        parts = rel.split("/")
        category = parts[0] if len(parts) > 1 else ""
        ext = p.suffix.lower()
        lines = 0
        if ext in (".md", ".txt", ".csv", ".json", ".xml", ".yml", ".yaml", ".py", ".sh", ".php", ".js", ".html"):
            try:
                data = p.read_text(encoding="utf-8", errors="ignore")
                lines = data.count("\n") + 1
            except Exception:
                lines = 0
        pat_rows.append({"path": rel, "category": category, "extension": ext, "bytes": st.st_size, "lines": lines})
    with gzip.open(OUT / "payloads_index.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["path", "category", "extension", "bytes", "lines"], lineterminator="\n"); w.writeheader(); w.writerows(pat_rows)
    print(f"payloads files: {len(pat_rows)}", flush=True)

    files = []
    for p in sorted(OUT.glob("*")):
        if p.name in ("manifest.json", "summary.json"): continue
        files.append({"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    write_json(OUT / "manifest.json", {"generated_at_utc": utcnow(), "lane": "deep-payloads", "raw_dir": "raw/deep-payloads", "normalized_dir": "normalized/deep-payloads", "raw_provenance": "raw/deep-payloads/provenance.jsonl", "normalized_files": files})

    sev = Counter(r["severity"] for r in nuc_rows)
    cats = Counter(r["category"] for r in nuc_rows)
    cves = set()
    for r in nuc_rows:
        for c in r["cve_ids"].split(";"):
            if c: cves.add(c)
    summary = {
        "generated_at_utc": utcnow(), "lane": "deep-payloads",
        "title": "Nuclei templates index + PayloadsAllTheThings index",
        "sources": sources, "raw_records": len(prov),
        "nuclei": {"templates": len(nuc_rows), "unique_ids": len(set(r["template_id"] for r in nuc_rows)), "severities": dict(sev), "categories": dict(cats.most_common(20)), "unique_cves": len(cves), "templates_with_cve": sum(1 for r in nuc_rows if r["cve_ids"])},
        "payloads": {"files": len(pat_rows), "categories": dict(Counter(r["category"] for r in pat_rows).most_common(20)), "total_bytes": sum(r["bytes"] for r in pat_rows)},
        "files": files,
    }
    write_json(OUT / "summary.json", summary)
    print(f"done in {time.time()-t0:.0f}s", flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
