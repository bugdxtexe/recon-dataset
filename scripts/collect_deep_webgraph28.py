#!/usr/bin/env python3
"""Phase-33 deep web graphs: Common Crawl 2020 host-level web graph release cc-main-2020-jul-aug-sep.

Adds host-level web graph vertices from Common Crawl 2020 release cc-main-2020-jul-aug-sep to the
running hostname union (phase 1-32 = 2,935,595,983 unique hostnames).  Vertices are converted from
Common Crawl's reverse-domain notation and validated with the phase-3 hostname rules;
new names are computed by exact sorted comparison against the full prior union.

Stages:
  python3 scripts/collect_deep_webgraph.py --stage provenance
  python3 scripts/collect_deep_webgraph.py --stage extract
  python3 scripts/collect_deep_webgraph.py --stage candidates [--candidate-workers N]
  python3 scripts/collect_deep_webgraph.py --stage report
  python3 scripts/collect_deep_webgraph.py --stage all
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-webgraph28"
NORM = ROOT / "normalized" / "deep-webgraph28"
REPORT = ROOT / "reports" / "deep-webgraph28.md"
WORK = Path("/tmp/deep-webgraph28-work")
SORTTMP = "/tmp/sorttmp"
CC_BASE = "https://data.commoncrawl.org/"

sys.path.insert(0, str(ROOT / "scripts"))
import collect_deep_hidden as cdh
import collect_deep_hostnames as cdh5

# Release metadata (node counts from each release's index page / graphinfo.json).
RELEASES = [
    {
        "id": "cc-main-2020-jul-aug-sep",
        "nodes": 538570861,
        "crawls": ["CC-MAIN-2020-34", "CC-MAIN-2020-40", "CC-MAIN-2020-45"],
        "vertices_files": 12,
        "short": "cc_2020_jul_aug_sep",
    },
]

PRIOR = [
    "normalized/hostname_universe.tsv.gz",
    "normalized/deep-hidden/ct_archive_new_hostnames.txt.gz",
    "normalized/deep-cloudcerts/trickest_new_hostnames.txt.gz",
    "normalized/deep-hostnames/phase5_new_hostnames.txt.gz",
    "normalized/deep-webgraph/phase6_new_hostnames.txt.gz",
    "normalized/deep-webgraph2/phase7_new_hostnames.txt.gz",
    "normalized/deep-webgraph3/phase8_new_hostnames.txt.gz",
    "normalized/deep-webgraph4/phase9_new_hostnames.txt.gz",
    "normalized/deep-webgraph5/phase10_new_hostnames.txt.gz",
    "normalized/deep-webgraph6/phase11_new_hostnames.txt.gz",
    "normalized/deep-webgraph7/phase12_new_hostnames.txt.gz",
    "normalized/deep-webgraph8/phase13_new_hostnames.txt.gz",
    "normalized/deep-webgraph9/phase14_new_hostnames.txt.gz",
    "normalized/deep-webgraph10/phase15_new_hostnames.txt.gz",
    "normalized/deep-webgraph11/phase16_new_hostnames.txt.gz",
    "normalized/deep-webgraph12/phase17_new_hostnames.txt.gz",
    "normalized/deep-webgraph13/phase18_new_hostnames.txt.gz",
    "normalized/deep-webgraph27/phase32_new_hostnames.txt.gz",
    "normalized/deep-webgraph15/phase20_new_hostnames.txt.gz",
    "normalized/deep-webgraph16/phase21_new_hostnames.txt.gz",
    "normalized/deep-webgraph17/phase22_new_hostnames.txt.gz",
    "normalized/deep-webgraph18/phase23_new_hostnames.txt.gz",
    "normalized/deep-webgraph19/phase24_new_hostnames.txt.gz",
    "normalized/deep-webgraph20/phase25_new_hostnames.txt.gz",
    "normalized/deep-webgraph21/phase26_new_hostnames.txt.gz",
    "normalized/deep-webgraph22/phase27_new_hostnames.txt.gz",
    "normalized/deep-webgraph23/phase28_new_hostnames.txt.gz",
    "normalized/deep-webgraph24/phase29_new_hostnames.txt.gz",
    "normalized/deep-webgraph25/phase30_new_hostnames.txt.gz",
    "normalized/deep-webgraph26/phase31_new_hostnames.txt.gz",
    "normalized/deep-webgraph27/phase32_new_hostnames.txt.gz",
]
PRIOR_COUNT = 2935595983

_ENV_C = dict(os.environ, LC_ALL="C")
_GSORT = "/opt/homebrew/opt/coreutils/libexec/gnubin/sort"
if os.path.exists(_GSORT):
    SORT_BASE = [_GSORT, "--parallel=4", "-S", "2G"]
else:
    SORT_BASE = ["sort", "-S", "2G"]
SORT_BASE_SHELL = " ".join(SORT_BASE)

_LAB = re.compile(rb"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(p: Path, obj) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def count_lines(p: Path, gz: bool = False) -> int:
    op = gzip.open if gz else open
    n = 0
    with op(p, "rb") as f:
        for _ in f:
            n += 1
    return n


def valid_b(h: bytes) -> bool:
    if not h or len(h) > 253 or b"*" in h:
        return False
    parts = h.split(b".")
    if len(parts) < 2:
        return False
    return all(1 <= len(x) <= 63 and _LAB.match(x) for x in parts)


# ----------------------------------------------------------------------------- provenance
def stage_provenance() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    recs = []
    for rel in RELEASES:
        rid = rel["id"]
        cdir = RAW / "cc-webgraph" / rid
        files = [
            ("index.html", f"{CC_BASE}projects/hyperlinkgraph/{rid}/index.html", "release_index"),
            ("host/" + f"{rid}-host-vertices.paths.gz", f"{CC_BASE}projects/hyperlinkgraph/{rid}/host/{rid}-host-vertices.paths.gz", "host_vertices_paths"),
        ]
        for name, url, kind in files:
            p = cdir / name
            if not p.exists():
                raise SystemExit(f"missing {p}")
            recs.append({
                "dataset": "commoncrawl-webgraph",
                "release": rid,
                "kind": kind,
                "path": str(p.relative_to(RAW)),
                "url": url,
                "bytes": p.stat().st_size,
                "sha256": sha256_file(p),
                "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html)",
            })
        paths_gz = cdir / "host" / f"{rid}-host-vertices.paths.gz"
        relpaths = [l.strip() for l in gzip.decompress(paths_gz.read_bytes()).decode().splitlines() if l.strip()]
        vdir = cdir / "host" / "vertices"
        for rp in relpaths:
            p = vdir / Path(rp).name
            if not p.exists():
                raise SystemExit(f"missing {p}")
            recs.append({
                "dataset": "commoncrawl-webgraph",
                "release": rid,
                "kind": "host_vertices",
                "path": str(p.relative_to(RAW)),
                "url": CC_BASE + rp,
                "bytes": p.stat().st_size,
                "sha256": sha256_file(p),
                "license": "Common Crawl Terms of Use (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html)",
            })
    (RAW / "provenance.jsonl").write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in recs) + "\n", encoding="utf-8")
    write_json(RAW / "source_meta.json", {
        "generated_at_utc": utcnow(),
        "lane": "deep-webgraph28",
        "releases": [{k: r[k] for k in ("id", "nodes", "crawls", "vertices_files")} for r in RELEASES],
        "release_documentation": "https://data.commoncrawl.org/projects/hyperlinkgraph/<release>/index.html",
        "license": "Common Crawl Terms of Use, last updated 2024-03-07 (limited licence; snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html)",
        "note": "Older Common Crawl host-level web graph releases (2025), host vertices only (no edges/graph files).",
        "raw_records": len(recs),
    })
    print(f"provenance records: {len(recs)}", flush=True)


# ----------------------------------------------------------------------------- extract
def _conv_worker(args):
    f, outp = args
    raw = bad = 0
    with gzip.open(f, "rb") as fi, open(outp, "wb") as fo:
        for ln in fi:
            raw += 1
            parts = ln.rstrip(b"\n").split(b"\t", 1)
            if len(parts) != 2:
                bad += 1
                continue
            rev = parts[1].strip()
            if not rev:
                bad += 1
                continue
            h = b".".join(rev.split(b".")[::-1]).lower()
            if not valid_b(h):
                bad += 1
                continue
            fo.write(h + b"\n")
    return raw, bad, outp


def _wc(p: Path) -> int:
    return int(subprocess.check_output(["wc", "-l", str(p)]).split()[0])


def stage_extract() -> None:
    import multiprocessing as mp
    WORK.mkdir(parents=True, exist_ok=True)
    NORM.mkdir(parents=True, exist_ok=True)
    os.makedirs(SORTTMP, exist_ok=True)
    t0 = time.time()
    prior = WORK / "prior_union.txt"
    if not prior.exists():
        parts = []
        for i, x in enumerate(PRIOR):
            p = str(ROOT / x)
            parts.append(f"gzip -cd '{p}' | tail -n +2 | cut -f1" if i == 0 else f"gzip -cd '{p}'")
        cmd = "(" + "; ".join(parts) + f") | LC_ALL=C {SORT_BASE_SHELL} -u -T {SORTTMP} > '{prior}'"
        r = subprocess.run(["bash", "-lc", cmd], env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit("prior union build failed")
    prior_n = _wc(prior)
    ok_prior = prior_n == PRIOR_COUNT
    print(f"prior union: {prior_n:,} (expected {PRIOR_COUNT:,}: {ok_prior})", flush=True)

    rel_stats = []
    uniq_paths = []
    for rel in RELEASES:
        rid = rel["id"]
        short = rel["short"]
        vdir = RAW / "cc-webgraph" / rid / "host" / "vertices"
        vfiles = sorted(vdir.glob("*.txt.gz"))
        if len(vfiles) != rel["vertices_files"]:
            raise SystemExit(f"{rid}: expected {rel['vertices_files']} vertex files, found {len(vfiles)}")
        tmp = WORK / f"{short}.all.txt"
        uniq = WORK / f"{short}.uniq.txt"
        raw_n = bad = 0
        t1 = time.time()
        if not uniq.exists():
            jobs = [(str(f), str(WORK / f"{short}.part-{i:03d}.txt")) for i, f in enumerate(vfiles)]
            ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context()
            with ctx.Pool(8) as pool:
                for i, (r, b, outp) in enumerate(pool.imap_unordered(_conv_worker, jobs), 1):
                    raw_n += r
                    bad += b
                    if i % 4 == 0:
                        print(f"  {rid}: {i}/{len(jobs)} files, raw={raw_n:,} bad={bad:,} ({time.time()-t1:.0f}s)", flush=True)
            with tmp.open("wb") as fo:
                for _, outp in jobs:
                    with open(outp, "rb") as fi:
                        shutil.copyfileobj(fi, fo, length=1 << 24)
                    os.unlink(outp)
            t2 = time.time()
            with uniq.open("wb") as fo:
                r = subprocess.run([*SORT_BASE, "-u", "-T", SORTTMP, str(tmp)], stdout=fo, env=_ENV_C)
                if r.returncode != 0:
                    raise SystemExit(f"sort failed for {rid}")
            tmp.unlink()
            t3 = time.time()
        else:
            t2 = t3 = time.time()
        uniq_n = _wc(uniq)
        newp = WORK / f"{short}.new_vs_prior.txt"
        with newp.open("wb") as fo:
            r = subprocess.run(["bash", "-c", f"LC_ALL=C comm -13 '{prior}' '{uniq}'"], stdout=fo, env=_ENV_C)
            if r.returncode != 0:
                raise SystemExit("comm prior failed")
        new_n = _wc(newp)
        rel_stats.append({
            "id": rid, "nodes_declared": rel["nodes"], "crawls": rel["crawls"],
            "vertices_files": len(vfiles), "vertex_lines": raw_n,
            "invalid_or_skipped": bad, "unique_valid_hostnames": uniq_n,
            "new_vs_prior": new_n, "seconds": round(t3 - t1, 1),
        })
        uniq_paths.append(uniq)
        print(f"{rid}: raw={raw_n:,} invalid={bad} unique={uniq_n:,} new_vs_prior={new_n:,} ({time.time()-t1:.0f}s)", flush=True)

    all_uniq = WORK / "all_releases.uniq.txt"
    with all_uniq.open("wb") as fo:
        r = subprocess.run([*SORT_BASE, "-m", "-u", "-T", SORTTMP, *[str(x) for x in uniq_paths]], stdout=fo, env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit("union merge failed")
    all_uniq_n = _wc(all_uniq)
    phase_new = WORK / "phase33_new.txt"
    with phase_new.open("wb") as fo:
        r = subprocess.run(["bash", "-c", f"LC_ALL=C comm -13 '{prior}' '{all_uniq}'"], stdout=fo, env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit("comm global failed")
    phase_n = _wc(phase_new)
    with gzip.open(NORM / "phase33_new_hostnames.txt.gz", "wb", compresslevel=6) as fo, phase_new.open("rb") as fi:
        shutil.copyfileobj(fi, fo, length=1 << 24)
    stats = {
        "generated_at_utc": utcnow(),
        "prior_union_hostnames": prior_n,
        "prior_union_expected": PRIOR_COUNT,
        "prior_union_matches": ok_prior,
        "prior_union_sources": PRIOR,
        "releases": rel_stats,
        "all_release_unique_hostnames": all_uniq_n,
        "phase33_new_hostnames": phase_n,
        "running_total": prior_n + phase_n,
        "note": "new = lowercased hostname not present in the phase-1..32 union. Releases are unioned first, then compared; per-release new_vs_prior counts may overlap across releases.",
    }
    write_json(NORM / "extract_stats.json", stats)
    print(f"phase33 new union: {phase_n:,} (prior {prior_n:,} -> running total {prior_n + phase_n:,}); {time.time()-t0:.0f}s", flush=True)


# ----------------------------------------------------------------------------- candidates
def stage_candidates(workers: int = 8) -> None:
    import multiprocessing as mp
    NORM.mkdir(parents=True, exist_ok=True)
    p5 = WORK / "phase33_new.txt"
    if not p5.exists():
        raise SystemExit("run --stage extract first")
    outdir = WORK / "candparts"
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir(parents=True)
    t0 = time.time()
    size = p5.stat().st_size
    bounds = [0]
    with p5.open("rb") as f:
        for i in range(1, workers):
            f.seek(size * i // workers)
            f.readline()
            bounds.append(f.tell())
    bounds.append(size)
    bounds = sorted(set(bounds))
    jobs = [(str(p5), bounds[i], bounds[i + 1], i, str(outdir)) for i in range(len(bounds) - 1) if bounds[i] < bounds[i + 1]]
    print(f"candidate scan: {len(jobs)} chunks over {size:,} bytes", flush=True)
    ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context()
    results = []
    with ctx.Pool(processes=min(workers, len(jobs))) as pool:
        for r in pool.imap_unordered(cdh5._cand_chunk, jobs):
            results.append(r)
    results.sort(key=lambda x: x["wid"])
    totals = Counter()
    scope_rules = Counter()
    root_counts = Counter()
    for r in results:
        totals.update(r["counts"])
        scope_rules.update(r["scope_rule_counts"])
        root_counts.update(r["root_counts"])

    in_path = NORM / "in_scope_candidates.csv.gz"
    reg_path = NORM / "registry_candidates.csv.gz"
    hs_path = NORM / "high_signal_candidates.csv.gz"

    def merge(prefix: str, header: list[str], outpath: Path):
        with gzip.open(outpath, "wt", encoding="utf-8", newline="") as fo:
            w = csv.writer(fo, lineterminator="\n")
            w.writerow(header)
            for r in results:
                pp = outdir / f"{prefix}_{r['wid']}.csv"
                if pp.exists():
                    with pp.open("r", encoding="utf-8", newline="") as fi:
                        shutil.copyfileobj(fi, fo, length=1 << 22)

    merge("inscope", cdh5._CAND_COLS_INSCOPE, in_path)
    merge("registry", cdh5._CAND_COLS_REG, reg_path)
    merge("highsignal", cdh5._CAND_COLS_HS, hs_path)

    def rcount(p: Path) -> int:
        n = 0
        with gzip.open(p, "rt", encoding="utf-8") as f:
            for _ in f:
                n += 1
        return n - 1

    assert rcount(in_path) == totals.get("in_scope", 0), (rcount(in_path), totals.get("in_scope", 0))
    assert rcount(reg_path) == totals.get("in_registry", 0)
    assert rcount(hs_path) == totals.get("high_signal", 0)

    out = {
        "generated_at_utc": utcnow(),
        "scanned_new_hostnames": totals.get("scanned_new_hostnames", 0),
        "seconds": round(time.time() - t0, 1),
        "counts": dict(totals),
        "registry_domains": len(cdh.load_registry()),
        "top_scope_rules": scope_rules.most_common(40),
        "top_in_scope_roots": root_counts.most_common(50),
        "files": {
            "in_scope": {"path": str(in_path.relative_to(ROOT)), "bytes": in_path.stat().st_size, "rows": totals.get("in_scope", 0)},
            "registry": {"path": str(reg_path.relative_to(ROOT)), "bytes": reg_path.stat().st_size, "rows": totals.get("in_registry", 0)},
            "high_signal": {"path": str(hs_path.relative_to(ROOT)), "bytes": hs_path.stat().st_size, "rows": totals.get("high_signal", 0)},
        },
        "definitions": {
            "in_scope": "same 2026-12-21 scope snapshot rules via collect_deep_hidden.load_scope(); exact string suffix/wildcard matching; candidates only, not authorization.",
            "in_registry": "registrable domain (PSL) in normalized/deep-web/program_registry_domain_union.csv.gz.",
            "high_signal": "non-wildcard valid hostname whose first label is an INTERESTING_LABEL and not a default cpanel/mail label.",
        },
    }
    write_json(NORM / "candidate_stats.json", out)
    print(json.dumps({"counts": dict(totals), "seconds": out["seconds"]}, indent=1), flush=True)


# ----------------------------------------------------------------------------- report
def stage_report() -> None:
    ex = json.loads((NORM / "extract_stats.json").read_text())
    cs = json.loads((NORM / "candidate_stats.json").read_text()) if (NORM / "candidate_stats.json").exists() else None
    probes = [json.loads(l) for l in (RAW / "probes.jsonl").read_text().splitlines() if l.strip()] if (RAW / "probes.jsonl").exists() else []
    meta = json.loads((RAW / "source_meta.json").read_text())

    files = []
    for p in sorted(NORM.iterdir()):
        if not p.is_file() or p.name in ("manifest.json", "summary.json"):
            continue
        f = {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        if p.name.endswith(".csv.gz"):
            with gzip.open(p, "rt", encoding="utf-8", newline="") as fh:
                f["rows"] = sum(1 for _ in csv.reader(fh)) - 1
        elif p.name.endswith(".txt.gz"):
            f["rows"] = count_lines(p, gz=True)
        files.append(f)

    summary = {
        "generated_at_utc": utcnow(),
        "lane": "deep-webgraph28",
        "title": "Phase-33 deep web graphs: additional Common Crawl 2025 host-level web graph releases (host vertices)",
        "source": meta,
        "extract": ex,
        "candidates": cs,
        "probes": {"records": len(probes), "by_verdict": dict(Counter(p.get("verdict", "") for p in probes))},
        "files": files,
    }
    write_json(NORM / "summary.json", summary)
    manifest = {
        "generated_at_utc": utcnow(),
        "lane": "deep-webgraph28",
        "raw_dir": "raw/deep-webgraph28",
        "normalized_dir": "normalized/deep-webgraph28",
        "raw_provenance": "raw/deep-webgraph28/provenance.jsonl",
        "raw_probes": "raw/deep-webgraph28/probes.jsonl",
        "normalized_files": files,
        "summary_file": {"path": "normalized/deep-webgraph28/summary.json", "bytes": (NORM / "summary.json").stat().st_size, "sha256": sha256_file(NORM / "summary.json")},
        "report": "reports/deep-webgraph4.md",
        "license": "Common Crawl host-level web graph under Common Crawl Terms of Use (limited licence); snapshot raw/deep-hostnames/cc-webgraph/terms-of-use.html. Candidate tables inherit registry upstream licences where matched.",
    }
    write_json(NORM / "manifest.json", manifest)

    L = []
    A = L.append
    A("# Phase-33 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `deep-webgraph28` · **script:** `scripts/collect_deep_webgraph28.py`")
    A("")
    A("Adds host vertices from Common Crawl 2020 host-level web graph release cc-main-2020-jul-aug-sep to the phase-1..32 hostname union (2,935,595,983 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.")
    A("")
    A("| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..32 union |")
    A("|---|---:|---:|---:|---:|---:|")
    for r in ex["releases"]:
        A(f"| `{r['id']}` | {r['nodes_declared']:,} | {r['vertex_lines']:,} | {r['invalid_or_skipped']:,} | {r['unique_valid_hostnames']:,} | {r['new_vs_prior']:,} |")
    A("")
    A(f"- All releases unioned: **{ex['all_release_unique_hostnames']:,}** unique hostnames.")
    A(f"- **Phase-33 new hostnames vs phase-1..32 union: {ex['phase33_new_hostnames']:,}** → running total **{ex['running_total']:,} unique hostnames**.")
    A("")
    if cs:
        c = cs["counts"]
        A("## Candidate tables over the phase-33 new hostnames")
        A("")
        A(f"Scanned **{cs['scanned_new_hostnames']:,}** new hostnames in {cs.get('seconds','?')} s.")
        A("")
        A("| Candidate class | Unique hostnames | File |")
        A("|---|---:|---|")
        A(f"| In-scope (2026-12-21 scope snapshot) | **{c.get('in_scope',0):,}** | `in_scope_candidates.csv.gz` |")
        A(f"| Registry | {c.get('in_registry',0):,} | `registry_candidates.csv.gz` |")
        A(f"| High-signal first label | {c.get('high_signal',0):,} | `high_signal_candidates.csv.gz` |")
        A(f"| in-scope ∩ registry | {c.get('in_scope_and_registry',0):,} | |")
        A(f"| high-signal ∩ registry | {c.get('high_signal_and_registry',0):,} | |")
        A(f"| high-signal ∩ in-scope | {c.get('high_signal_and_in_scope',0):,} | |")
        A("")
        A("Top matched scope rules: " + ", ".join(f"`{r}` {n:,}" for r, n in cs["top_scope_rules"][:20]) + ".")
        A("")
        A("Top in-scope roots: " + ", ".join(f"`{r}` {n:,}" for r, n in cs["top_in_scope_roots"][:20]) + ".")
        A("")
    A("## Caveats")
    A("")
    A("- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 33.")
    A("- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.")
    A("- Per-release `new_vs_prior` counts compare each release with the phase-1..32 union only and can overlap across releases; the phase-33 new union count is the global union after dedupe.")
    REPORT.write_text("\n".join(L) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", default="all", choices=["provenance", "extract", "candidates", "report", "all"])
    ap.add_argument("--candidate-workers", type=int, default=8)
    a = ap.parse_args()
    if a.stage in ("provenance", "all"):
        stage_provenance()
    if a.stage in ("extract", "all"):
        stage_extract()
    if a.stage in ("candidates", "all"):
        stage_candidates(workers=a.candidate_workers)
    if a.stage in ("report", "all"):
        stage_report()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
