#!/usr/bin/env python3
"""Build the deep-bounty lane: refreshed bug-bounty scope snapshot + disclosed HackerOne reports."""
from __future__ import annotations
import csv, gzip, hashlib, json, time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-bounty"
OUT = ROOT / "normalized" / "deep-bounty"
REPORT = ROOT / "reports" / "deep-bounty.md"

SOURCES = {
    "diodb_program_list.json": "https://raw.githubusercontent.com/disclose/diodb/master/program-list.json",
    "diodb_program_list_schema.json": "https://raw.githubusercontent.com/disclose/diodb/master/program-list-schema.json",
    "diodb_program_list.sqlite": "https://raw.githubusercontent.com/disclose/diodb/master/program-list.sqlite",
    "hackerone_reports_data.csv": "https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/data.csv",
    "hackerone_reports_README.md": "https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/README.md",
    "bounty_targets_domains.txt": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/domains.txt",
    "bounty_targets_wildcards.txt": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/wildcards.txt",
    "bounty_targets_hackerone_data.json": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
    "bounty_targets_bugcrowd_data.json": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
    "bounty_targets_intigriti_data.json": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json",
    "bounty_targets_yeswehack_data.json": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json",
    "pd_public_bugbounty_programs.json": "https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/dist/data.json",
}

def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def write_json(p: Path, obj):
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def main() -> int:
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    # raw provenance
    prov = []
    for name, url in SOURCES.items():
        p = RAW / name
        if not p.exists():
            continue
        prov.append({"path": name, "source_url": url, "bytes": p.stat().st_size, "sha256": sha256_file(p), "fetched_at_utc": utcnow()})
    with (RAW / "provenance.jsonl").open("w", encoding="utf-8") as f:
        for r in prov:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    write_json(RAW / "source_meta.json", {"generated_at_utc": utcnow(), "lane": "deep-bounty", "sources": list(SOURCES), "raw_records": len(prov)})

    # old snapshot sets
    old_report_ids = set()
    try:
        with gzip.open(ROOT / "normalized/deep-web/hackerone_report_index.csv.gz", "rt", encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                old_report_ids.add(str(r.get("report_id", "")))
    except Exception:
        pass
    old_domains = set(l.strip().lower() for l in (ROOT / "normalized/bounty-targets/scope_domains.txt").read_text().splitlines() if l.strip())
    old_wildcards = set(l.strip().lower() for l in (ROOT / "normalized/bounty-targets/scope_wildcards.txt").read_text().splitlines() if l.strip())
    old_programs = set()
    with (ROOT / "normalized/bounty-targets/programs.jsonl").open("r", encoding="utf-8") as fh:
        for l in fh:
            if not l.strip():
                continue
            p = json.loads(l)
            old_programs.add((p.get("platform"), str(p.get("program_id"))))

    # 1. hackerone reports
    reports = list(csv.DictReader((RAW / "hackerone_reports_data.csv").open(encoding="utf-8", newline="")))
    new_reports = 0
    out_rows = []
    for r in reports:
        rid = str(r.get("link", "")).rstrip("/").split("/")[-1]
        is_new = rid not in old_report_ids
        if is_new:
            new_reports += 1
        out_rows.append({
            "report_id": rid, "program": r.get("program", ""), "title": r.get("title", ""),
            "url": r.get("link", ""), "upvotes": r.get("upvotes", ""), "bounty": r.get("bounty", ""),
            "vuln_type": r.get("vuln_type", ""), "is_new_vs_pack": "1" if is_new else "0",
        })
    with gzip.open(OUT / "hackerone_reports.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out_rows[0].keys()), lineterminator="\n")
        w.writeheader(); w.writerows(out_rows)
    print(f"hackerone reports: {len(out_rows)} rows, new vs pack: {new_reports}", flush=True)

    # 2. refreshed scope snapshot
    new_domains = set(l.strip().lower() for l in (RAW / "bounty_targets_domains.txt").read_text().splitlines() if l.strip())
    new_wildcards = set(l.strip().lower() for l in (RAW / "bounty_targets_wildcards.txt").read_text().splitlines() if l.strip())
    for name, lines in [("bounty_targets_domains_new.txt.gz", sorted(new_domains - old_domains)), ("bounty_targets_wildcards_new.txt.gz", sorted(new_wildcards - old_wildcards))]:
        with gzip.open(OUT / name, "wt", encoding="utf-8") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))

    programs = []
    platform_files = [("hackerone", "bounty_targets_hackerone_data.json", lambda p: str(p.get("handle") or p.get("id") or "")),
                      ("bugcrowd", "bounty_targets_bugcrowd_data.json", lambda p: str(p.get("url") or "")),
                      ("intigriti", "bounty_targets_intigriti_data.json", lambda p: str(p.get("id") or p.get("handle") or "")),
                      ("yeswehack", "bounty_targets_yeswehack_data.json", lambda p: str(p.get("id") or ""))]
    new_programs = 0
    for plat, fname, keyfn in platform_files:
        data = json.loads((RAW / fname).read_text())
        for p in data:
            pid = keyfn(p)
            t = p.get("targets") or {}
            insc = t.get("in_scope") or []
            outsc = t.get("out_of_scope") or []
            is_new = (plat, pid) not in old_programs
            if is_new:
                new_programs += 1
            programs.append({
                "platform": plat, "program_id": pid, "name": p.get("name", ""), "url": p.get("url", ""),
                "state": p.get("state") or p.get("status") or "", "in_scope_count": len(insc), "out_of_scope_count": len(outsc),
                "offers_bounty": p.get("offers_bounty", p.get("offers_bounties", "")),
                "min_bounty": p.get("min_bounty", ""), "max_bounty": p.get("max_bounty", p.get("max_payout", "")),
                "is_new_vs_pack": "1" if is_new else "0",
            })
    with gzip.open(OUT / "bounty_targets_programs.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(programs[0].keys()), lineterminator="\n")
        w.writeheader(); w.writerows(programs)
    print(f"scope programs: {len(programs)} rows, new vs pack: {new_programs}; domains new: {len(new_domains-old_domains)}, wildcards new: {len(new_wildcards-old_wildcards)}", flush=True)

    # 3. ProjectDiscovery public-bugbounty-programs metadata
    pd = json.loads((RAW / "pd_public_bugbounty_programs.json").read_text())
    pd_progs = pd.get("programs", []) if isinstance(pd, dict) else []
    pd_rows = []
    for p in pd_progs:
        doms = p.get("domains") or []
        pd_rows.append({"name": p.get("name", ""), "url": p.get("url", ""), "bounty": p.get("bounty", ""), "swag": p.get("swag", ""), "domains_count": len(doms), "domains": ";".join(str(x) for x in doms)})
    with gzip.open(OUT / "pd_programs.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["name", "url", "bounty", "swag", "domains_count", "domains"], lineterminator="\n"); w.writeheader(); w.writerows(pd_rows)
    print(f"pd programs: {len(pd_rows)}", flush=True)

    # 4. diodb summary (already in extras, but keep stats in lane summary for convenience)
    diodb = json.loads((RAW / "diodb_program_list.json").read_text())
    # manifest
    files = []
    for p in sorted(OUT.glob("*")):
        if p.name in ("manifest.json", "summary.json"):
            continue
        files.append({"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)})
    write_json(OUT / "manifest.json", {"generated_at_utc": utcnow(), "lane": "deep-bounty", "raw_dir": "raw/deep-bounty", "normalized_dir": "normalized/deep-bounty", "raw_provenance": "raw/deep-bounty/provenance.jsonl", "normalized_files": files})

    summary = {
        "generated_at_utc": utcnow(), "lane": "deep-bounty",
        "title": "Bug-bounty scope refresh + disclosed HackerOne reports",
        "sources": {
            "hackerone_reports": "https://github.com/reddelexc/hackerone-reports (master data.csv)",
            "bounty_targets_data": "https://github.com/arkadiyt/bounty-targets-data (main data/, fetched 2026-12-31)",
            "diodb": "https://github.com/disclose/diodb (master program-list.json; also normalized/extras/diodb_programs.csv.gz)",
        },
        "raw_records": len(prov),
        "hackerone_reports": {"rows": len(out_rows), "programs": len(set(r["program"] for r in out_rows)), "new_vs_pack": new_reports, "total_bounty_usd": round(sum(float(r["bounty"] or 0) for r in out_rows), 2)},
        "scope_snapshot": {"programs": len(programs), "new_programs_vs_pack": new_programs, "domains_total": len(new_domains), "domains_new_vs_pack": len(new_domains - old_domains), "wildcards_total": len(new_wildcards), "wildcards_new_vs_pack": len(new_wildcards - old_wildcards)},
        "diodb": {"programs": len(diodb), "offers_bounty_yes": sum(1 for x in diodb if x.get("offers_bounty") == "yes")},
        "pd_programs": {"programs": len(pd_rows), "domains": sum(x["domains_count"] for x in pd_rows), "bounty_programs": sum(1 for x in pd_rows if x["bounty"] is True)},
        "files": files,
    }
    write_json(OUT / "summary.json", summary)
    print(f"done in {time.time()-t0:.0f}s", flush=True)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
