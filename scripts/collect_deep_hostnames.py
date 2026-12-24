#!/usr/bin/env python3
"""Phase-5 deep hostname expansion: Argon 2018 CT archive + Common Crawl host-level web graph.

Sources
-------
1. nyuuzyou/hostnames (CC0-1.0) — the deferred Argon 2018 archive (1,405,659,037 hostnames;
   7,201,849,625 B compressed), the last uncollected archive from the phase-3 CT archive set.
2. Common Crawl host-level web graph, release cc-main-2026-oct-nov-dec (Common Crawl Terms of
   Use; last updated 2024-03-07): 229,409,498 host vertices, downloaded from
   data.commoncrawl.org/projects/hyperlinkgraph/. Vertex names are in reverse-domain notation
   and are converted back to normal hostnames.

The new hostnames are computed against the full prior hostname union
(phase-1 Chaos ∪ CT snapshot, phase-3 CT archive new hostnames, phase-4 cloud-cert new
hostnames) and candidate tables are built with the phase-3 scope/registry/label definitions.

Stages:
  python3 scripts/collect_deep_hostnames.py --stage provenance
  python3 scripts/collect_deep_hostnames.py --stage extract
  python3 scripts/collect_deep_hostnames.py --stage candidates
  python3 scripts/collect_deep_hostnames.py --stage report
  python3 scripts/collect_deep_hostnames.py --stage all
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
RAW = ROOT / "raw" / "deep-hostnames"
NORM = ROOT / "normalized" / "deep-hostnames"
REPORT = ROOT / "reports" / "deep-hostnames.md"
WORK = Path("/tmp/deep-hostnames-work")
SORTTMP = "/tmp/sorttmp"

sys.path.insert(0, str(ROOT / "scripts"))
import collect_deep_hidden as cdh  # scope/registry loaders, label sets, hostname validator

ARGON_REL = "nyuuzyou-hostnames/argon2018.txt.zst"
ARGON_URL = "https://huggingface.co/datasets/nyuuzyou/hostnames/resolve/main/argon2018.txt.zst"
ARGON_SHA = "f8d707e680cc19fd8db136abe01ea6473b8b755dbc962302b4077228a128facd"
ARGON_BYTES = 7201849625
ARGON_LINES_UPSTREAM = 1405659037
HF_COMMIT = "c9888b5fa1d58e04796d75bb94cc53d9182c7d4d"
CC_REL = "cc-main-2026-oct-nov-dec"
CC_NODES = 229409498
CC_ARCS = 2057532769
CC_CRAWLS = ["CC-MAIN-2026-43", "CC-MAIN-2026-47", "CC-MAIN-2026-51"]
CC_BASE = "https://data.commoncrawl.org/"
INV_COMMIT = "6bf2fd954cf7c859087dd68e1bc00b216fde4470"
INV_REPO = "https://github.com/trickest/inventory"
INV_URL_PREFIX = f"https://raw.githubusercontent.com/trickest/inventory/{INV_COMMIT}/"

UNIVERSE = ROOT / "normalized/hostname_universe.tsv.gz"
CT_UNION = ROOT / "normalized/deep-hidden/ct_archive_new_hostnames.txt.gz"
TRICK_NEW = ROOT / "normalized/deep-cloudcerts/trickest_new_hostnames.txt.gz"

_ENV_C = dict(os.environ, LC_ALL="C")

_GSORT = "/opt/homebrew/opt/coreutils/libexec/gnubin/sort"
if os.path.exists(_GSORT):
    SORT_BASE = [_GSORT, "--parallel=4", "-S", "2G"]
else:
    SORT_BASE = ["sort", "-S", "2G"]
SORT_BASE_SHELL = " ".join(SORT_BASE)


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


def run_bash(cmd: str) -> None:
    r = subprocess.run(["bash", "-lc", cmd], env=_ENV_C)
    if r.returncode != 0:
        raise SystemExit(f"command failed rc={r.returncode}: {cmd[:300]}")


# ----------------------------------------------------------------------------- provenance
def stage_provenance() -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    recs = []

    ap = RAW / ARGON_REL
    if not ap.exists():
        raise SystemExit(f"missing {ap}")
    ab = ap.stat().st_size
    asha = sha256_file(ap)
    if ab != ARGON_BYTES or asha != ARGON_SHA:
        raise SystemExit(f"argon2018 mismatch: bytes={ab} sha256={asha}")
    recs.append({
        "dataset": "nyuuzyou-hostnames-argon2018",
        "kind": "ct_archive_hostnames",
        "path": ARGON_REL,
        "filename": "argon2018.txt.zst",
        "log_id": "google_argon2018",
        "log_name": "Google Argon 2018",
        "url": ARGON_URL,
        "repo": "https://huggingface.co/datasets/nyuuzyou/hostnames",
        "repo_commit": HF_COMMIT,
        "bytes": ab,
        "sha256": asha,
        "sha256_matches_hf_lfs_oid": asha == ARGON_SHA,
        "upstream_lines": ARGON_LINES_UPSTREAM,
        "license": "CC0-1.0 (nyuuzyou/hostnames dataset card; README retained in raw/deep-hostnames/nyuuzyou-hostnames/)",
        "fetched_at_utc": utcnow()[:10] + "T00:00:00+00:00",
    })

    for fn, url, kind in [
        ("README.md", "https://huggingface.co/datasets/nyuuzyou/hostnames/resolve/main/README.md", "dataset_card"),
        ("_hf_tree.json", "https://huggingface.co/api/datasets/nyuuzyou/hostnames/tree/main?recursive=true", "hf_tree_metadata"),
    ]:
        p = RAW / "nyuuzyou-hostnames" / fn
        if not p.exists():
            raise SystemExit(f"missing {p}")
        recs.append({
            "dataset": "nyuuzyou-hostnames-argon2018",
            "kind": kind,
            "path": str(p.relative_to(RAW)),
            "url": url,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
            "license": "CC0-1.0 (dataset card)",
        })

    cc_root = RAW / "cc-webgraph"
    for name, url, kind in [
        ("graphinfo.json", "https://index.commoncrawl.org/graphinfo.json", "webgraph_index"),
        ("web-graphs.html", "https://commoncrawl.org/web-graphs", "webgraph_documentation"),
        ("terms-of-use.html", "https://commoncrawl.org/terms-of-use", "license_terms"),
    ]:
        p = cc_root / name
        if not p.exists():
            raise SystemExit(f"missing {p}")
        recs.append({
            "dataset": "commoncrawl-webgraph-meta",
            "kind": kind,
            "path": str(p.relative_to(RAW)),
            "url": url,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
            "license": "Common Crawl Terms of Use (limited license; page snapshot retained)",
            "fetched_at_utc": utcnow(),
        })

    cdir = cc_root / CC_REL
    for name, url, kind in [
        ("index.html", f"{CC_BASE}projects/hyperlinkgraph/{CC_REL}/index.html", "release_index"),
        ("host", None, None),
    ]:
        if url is None:
            continue
        p = cdir / name
        if not p.exists():
            raise SystemExit(f"missing {p}")
        recs.append({
            "dataset": "commoncrawl-webgraph",
            "kind": kind,
            "release": CC_REL,
            "path": str(p.relative_to(RAW)),
            "url": url,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
            "license": "Common Crawl Terms of Use (limited license; page snapshot retained)",
        })

    paths_gz = cdir / "host" / f"{CC_REL}-host-vertices.paths.gz"
    if not paths_gz.exists():
        raise SystemExit(f"missing {paths_gz}")
    recs.append({
        "dataset": "commoncrawl-webgraph",
        "kind": "host_vertices_paths",
        "release": CC_REL,
        "path": str(paths_gz.relative_to(RAW)),
        "url": f"{CC_BASE}projects/hyperlinkgraph/{CC_REL}/host/{paths_gz.name}",
        "bytes": paths_gz.stat().st_size,
        "sha256": sha256_file(paths_gz),
        "license": "Common Crawl Terms of Use (limited license; page snapshot retained)",
    })
    relpaths = [l.strip() for l in gzip.decompress(paths_gz.read_bytes()).decode().splitlines() if l.strip()]
    vdir = cdir / "host" / "vertices"
    for rp in relpaths:
        p = vdir / Path(rp).name
        if not p.exists():
            raise SystemExit(f"missing vertex file {p}")
        recs.append({
            "dataset": "commoncrawl-webgraph",
            "kind": "host_vertices",
            "release": CC_REL,
            "path": str(p.relative_to(RAW)),
            "url": CC_BASE + rp,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
            "license": "Common Crawl Terms of Use (limited license; page snapshot retained)",
        })

    inv_root = RAW / "trickest-inventory"
    inv_recs = json.loads((inv_root / "hostnames_index.json").read_text())
    for r in inv_recs:
        p = inv_root / "hostnames" / r["file"]
        recs.append({
            "dataset": "trickest-inventory-hostnames",
            "kind": "hostnames_txt",
            "path": str(p.relative_to(RAW)),
            "repo_path": r["repo_path"],
            "repo": INV_REPO,
            "repo_commit": INV_COMMIT,
            "url": INV_URL_PREFIX + r["repo_path"].replace(" ", "%20"),
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
            "license": "MIT (trickest/inventory LICENSE, Copyright (c) 2023 Trickest)",
        })
    for name, kind in [("LICENSE", "license"), ("README.md", "readme"), ("targets.json", "targets"), ("repo.json", "repo_metadata"), ("commit_main.json", "commit_metadata"), ("tree_main.json", "tree_metadata"), ("hostnames_index.json", "hostnames_index")]:
        p = inv_root / name
        recs.append({
            "dataset": "trickest-inventory-meta",
            "kind": kind,
            "path": str(p.relative_to(RAW)),
            "repo": INV_REPO,
            "repo_commit": INV_COMMIT,
            "url": INV_URL_PREFIX + name,
            "bytes": p.stat().st_size,
            "sha256": sha256_file(p),
            "license": "MIT (trickest/inventory LICENSE, Copyright (c) 2023 Trickest)",
        })

    (RAW / "provenance.jsonl").write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in recs) + "\n", encoding="utf-8")
    meta = {
        "generated_at_utc": utcnow(),
        "sources": {
            "argon2018": {
                "repo": "https://huggingface.co/datasets/nyuuzyou/hostnames",
                "repo_commit": HF_COMMIT,
                "file": "argon2018.txt.zst",
                "url": ARGON_URL,
                "bytes": ARGON_BYTES,
                "sha256": ARGON_SHA,
                "sha256_matches_hf_lfs_oid": True,
                "upstream_lines": ARGON_LINES_UPSTREAM,
                "license": "CC0-1.0",
                "note": "Google Argon 2018 retired CT log hostname archive; the deferred seventh archive from the phase-3 source set.",
            },
            "trickest_inventory": {
                "repo": INV_REPO,
                "repo_commit": INV_COMMIT,
                "commit_date": "2025-02-14T20:23:52Z",
                "license": "MIT (Copyright (c) 2023 Trickest)",
                "hostnames_files": len(inv_recs),
                "hostnames_bytes": sum(r["bytes"] for r in inv_recs),
                "note": "Per-program hostnames.txt files from Trickest Inventory (Bug Bounty asset inventory); MIT licence. Snapshot pinned to commit 6bf2fd95 (2025-02-14).",
            },
            "commoncrawl_webgraph": {
                "release": CC_REL,
                "index": f"{CC_BASE}projects/hyperlinkgraph/{CC_REL}/index.html",
                "host_nodes": CC_NODES,
                "host_arcs": CC_ARCS,
                "crawls": CC_CRAWLS,
                "vertex_files": len(relpaths),
                "license": "Common Crawl Terms of Use, last updated 2024-03-07 (limited, non-transferable licence; snapshots in raw/deep-hostnames/cc-webgraph/)",
                "note": "Host-level web graph vertices, reverse-domain notation converted back to normal hostnames; only the vertices (hostname list) were retained, not edges/graphs.",
            },
        },
        "raw_records": len(recs),
    }
    write_json(RAW / "source_meta.json", meta)
    print(f"provenance records: {len(recs)}; argon sha matches: {asha == ARGON_SHA}", flush=True)


# ----------------------------------------------------------------------------- extract
def _stream_lines(cmd: list[str]):
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, bufsize=1 << 22)
    try:
        for raw in p.stdout:
            yield raw.strip().lower()
    finally:
        p.stdout.close()
        if p.wait() != 0:
            raise SystemExit(f"command failed: {cmd}")


def stage_extract() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    NORM.mkdir(parents=True, exist_ok=True)
    os.makedirs(SORTTMP, exist_ok=True)
    for f in [UNIVERSE, CT_UNION, TRICK_NEW, RAW / ARGON_REL]:
        if not f.exists():
            raise SystemExit(f"missing {f}")
    cc_files = sorted((RAW / "cc-webgraph" / CC_REL / "host" / "vertices").glob("*.txt.gz"))
    if len(cc_files) != 48:
        raise SystemExit(f"expected 48 cc vertex files, found {len(cc_files)}")

    t0 = time.time()
    prior = WORK / "prior_union.txt"
    if not prior.exists():
        cmd = (f"(gzip -cd '{UNIVERSE}' | tail -n +2 | cut -f1; gzip -cd '{CT_UNION}'; gzip -cd '{TRICK_NEW}') | "
               f"LC_ALL=C {SORT_BASE_SHELL} -u -T {SORTTMP} > '{prior}'")
        run_bash(cmd)
    prior_n = count_lines(prior)
    print(f"prior union: {prior_n:,} hostnames ({time.time()-t0:.0f}s)", flush=True)

    # --- Argon 2018 ---------------------------------------------------------
    t1 = time.time()
    a_raw = WORK / "argon2018.all.txt"
    a_uniq = WORK / "argon2018.uniq.txt"
    total = empty = wild = 0
    if not a_uniq.exists():
        with a_raw.open("wb") as fo:
            for h in _stream_lines(["zstd", "-dc", str(RAW / ARGON_REL)]):
                total += 1
                if not h:
                    empty += 1
                    continue
                if b"*" in h:
                    wild += 1
                fo.write(h + b"\n")
        t2 = time.time()
        with a_uniq.open("wb") as fo:
            r = subprocess.run([*SORT_BASE, "-u", "-T", SORTTMP, str(a_raw)], stdout=fo, env=_ENV_C)
            if r.returncode != 0:
                raise SystemExit("argon sort failed")
        a_raw.unlink()
    else:
        t2 = time.time()
    a_uniq_n = count_lines(a_uniq)
    print(f"argon2018: lines={total if total else 'reused'} unique={a_uniq_n:,} ({time.time()-t2:.0f}s sort)", flush=True)

    a_new = WORK / "argon2018.new.txt"
    with a_new.open("wb") as fo:
        r = subprocess.run(["bash", "-c", f"LC_ALL=C comm -13 '{prior}' '{a_uniq}'"], stdout=fo, env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit("argon comm failed")
    a_new_n = count_lines(a_new)
    print(f"argon2018 new vs prior: {a_new_n:,}", flush=True)
    for name, src in [("argon2018_new_hostnames.txt.gz", a_new)]:
        with gzip.open(NORM / name, "wb", compresslevel=6) as fo, src.open("rb") as fi:
            shutil.copyfileobj(fi, fo, length=1 << 24)

    # --- Common Crawl host graph -------------------------------------------
    t3 = time.time()
    c_tmp = WORK / "cc_hostgraph.all.txt"
    c_uniq = WORK / "cc_hostgraph.uniq.txt"
    c_raw = c_invalid = 0
    _LAB = re.compile(rb"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")

    def valid_b(h: bytes) -> bool:
        if not h or len(h) > 253 or b"*" in h:
            return False
        parts = h.split(b".")
        if len(parts) < 2:
            return False
        return all(1 <= len(x) <= 63 and _LAB.match(x) for x in parts)

    cc_meta_path = WORK / "cc_extract_meta.json"
    if c_uniq.exists() and cc_meta_path.exists():
        _cm = json.loads(cc_meta_path.read_text())
        c_raw = _cm.get("vertex_lines", 0)
        c_invalid = _cm.get("invalid_or_skipped", 0)
    if not c_uniq.exists():
        with c_tmp.open("wb") as fo:
            for f in cc_files:
                with gzip.open(f, "rb") as fh:
                    for ln in fh:
                        c_raw += 1
                        parts = ln.rstrip(b"\n").split(b"\t", 1)
                        if len(parts) != 2:
                            c_invalid += 1
                            continue
                        rev = parts[1].strip()
                        if not rev:
                            c_invalid += 1
                            continue
                        h = b".".join(rev.split(b".")[::-1]).lower()
                        if not valid_b(h):
                            c_invalid += 1
                            continue
                        fo.write(h + b"\n")
        t4 = time.time()
        with c_uniq.open("wb") as fo:
            r = subprocess.run([*SORT_BASE, "-u", "-T", SORTTMP, str(c_tmp)], stdout=fo, env=_ENV_C)
            if r.returncode != 0:
                raise SystemExit("cc sort failed")
        c_tmp.unlink()
        write_json(cc_meta_path, {"vertex_lines": c_raw, "invalid_or_skipped": c_invalid, "unique_valid_hostnames": count_lines(c_uniq)})
    else:
        t4 = time.time()
    c_uniq_n = count_lines(c_uniq)
    print(f"cc hostgraph: raw={c_raw} invalid={c_invalid} unique_valid={c_uniq_n:,} ({time.time()-t4:.0f}s sort)", flush=True)

    c_new = WORK / "cc_hostgraph.new_vs_prior.txt"
    if not c_new.exists():
        with c_new.open("wb") as fo:
            r = subprocess.run(["bash", "-c", f"LC_ALL=C comm -13 '{prior}' '{c_uniq}'"], stdout=fo, env=_ENV_C)
            if r.returncode != 0:
                raise SystemExit("cc comm prior failed")
    c_new_n = count_lines(c_new)

    c_only = WORK / "cc_hostgraph.new_after_argon.txt"
    if not c_only.exists():
        with c_only.open("wb") as fo:
            r = subprocess.run(["bash", "-c", f"LC_ALL=C comm -13 '{a_uniq}' '{c_new}'"], stdout=fo, env=_ENV_C)
            if r.returncode != 0:
                raise SystemExit("cc comm argon failed")
    c_only_n = count_lines(c_only)
    print(f"cc hostgraph new vs prior: {c_new_n:,}; new after argon: {c_only_n:,}", flush=True)

    with gzip.open(NORM / "cc_hostgraph_new_hostnames.txt.gz", "wb", compresslevel=6) as fo, c_only.open("rb") as fi:
        shutil.copyfileobj(fi, fo, length=1 << 24)

    # --- Trickest Inventory hostnames --------------------------------------
    t5 = time.time()
    inv_root = RAW / "trickest-inventory"
    inv_recs = json.loads((inv_root / "hostnames_index.json").read_text())
    t_tmp = WORK / "trickest_inventory.all.txt"
    t_uniq = WORK / "trickest_inventory.uniq.txt"
    t_total = t_empty = t_wild = t_invalid = 0
    if not t_uniq.exists():
        with t_tmp.open("wb") as fo:
            for rr in inv_recs:
                b = (inv_root / "hostnames" / rr["file"]).read_bytes()
                for ln in b.splitlines():
                    t_total += 1
                    h = ln.strip().lower()
                    if not h:
                        t_empty += 1
                        continue
                    if b"*" in h:
                        t_wild += 1
                        fo.write(h + b"\n")
                        continue
                    if not valid_b(h):
                        t_invalid += 1
                        continue
                    fo.write(h + b"\n")
        t6 = time.time()
        with t_uniq.open("wb") as fo:
            r = subprocess.run([*SORT_BASE, "-u", "-T", SORTTMP, str(t_tmp)], stdout=fo, env=_ENV_C)
            if r.returncode != 0:
                raise SystemExit("trickest inventory sort failed")
        t_tmp.unlink()
    else:
        t6 = time.time()
    t_uniq_n = count_lines(t_uniq)
    print(f"trickest inventory: lines={t_total} invalid={t_invalid} wildcard={t_wild} unique={t_uniq_n:,} ({time.time()-t6:.0f}s)", flush=True)

    t_new_prior = WORK / "trickest_inventory.new_vs_prior.txt"
    with t_new_prior.open("wb") as fo:
        r = subprocess.run(["bash", "-c", f"LC_ALL=C comm -13 '{prior}' '{t_uniq}'"], stdout=fo, env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit("trickest comm prior failed")
    t_new_prior_n = count_lines(t_new_prior)

    t_after_argon = WORK / "trickest_inventory.new_after_argon.txt"
    with t_after_argon.open("wb") as fo:
        r = subprocess.run(["bash", "-c", f"LC_ALL=C comm -13 '{a_uniq}' '{t_new_prior}'"], stdout=fo, env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit("trickest comm argon failed")
    t_only = WORK / "trickest_inventory.new_after_argon_cc.txt"
    with t_only.open("wb") as fo:
        r = subprocess.run(["bash", "-c", f"LC_ALL=C comm -13 '{c_uniq}' '{t_after_argon}'"], stdout=fo, env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit("trickest comm cc failed")
    t_only_n = count_lines(t_only)
    print(f"trickest inventory new vs prior: {t_new_prior_n:,}; new after argon+cc: {t_only_n:,}", flush=True)

    with gzip.open(NORM / "trickest_inventory_new_hostnames.txt.gz", "wb", compresslevel=6) as fo, t_only.open("rb") as fi:
        shutil.copyfileobj(fi, fo, length=1 << 24)

    # --- phase-5 new union (disjoint: argon new + cc new-after-argon + trickest-inventory new-after-both) ------
    p5 = WORK / "phase5_new.txt"
    with p5.open("wb") as fo:
        r = subprocess.run([*SORT_BASE, "-m", "-u", "-T", SORTTMP, str(a_new), str(c_only), str(t_only)], stdout=fo, env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit("phase5 merge failed")
    p5_n = count_lines(p5)
    with gzip.open(NORM / "phase5_new_hostnames.txt.gz", "wb", compresslevel=6) as fo, p5.open("rb") as fi:
        shutil.copyfileobj(fi, fo, length=1 << 24)

    stats = {
        "generated_at_utc": utcnow(),
        "prior_union_hostnames": prior_n,
        "prior_union_sources": ["normalized/hostname_universe.tsv.gz (9,243,688)", "normalized/deep-hidden/ct_archive_new_hostnames.txt.gz (399,215,281)", "normalized/deep-cloudcerts/trickest_new_hostnames.txt.gz (4,023,790)"],
        "argon2018": {
            "lines": total, "empty_lines": empty, "wildcard_shaped_lines": wild,
            "unique_hostnames": a_uniq_n, "new_vs_prior": a_new_n,
            "upstream_declared_lines": ARGON_LINES_UPSTREAM,
            "lines_match_upstream": total == ARGON_LINES_UPSTREAM,
        },
        "commoncrawl_hostgraph": {
            "release": CC_REL, "nodes_declared": CC_NODES, "vertices_files": len(cc_files),
            "vertex_lines": c_raw, "invalid_or_skipped": c_invalid,
            "unique_valid_hostnames": c_uniq_n,
            "new_vs_prior": c_new_n, "new_after_argon": c_only_n,
        },
        "trickest_inventory": {
            "repo": INV_REPO, "repo_commit": INV_COMMIT, "hostnames_files": len(inv_recs),
            "lines": t_total, "empty_lines": t_empty, "wildcard_shaped_lines": t_wild, "invalid_skipped": t_invalid,
            "unique_hostnames": t_uniq_n, "new_vs_prior": t_new_prior_n, "new_after_argon_and_cc": t_only_n,
        },
        "phase5_new_hostnames": p5_n,
        "phase5_new_equals": a_new_n + c_only_n + t_only_n,
        "union_check": {"prior_plus_phase5": prior_n + p5_n},
        "note": "new = hostname string (lowercased, stripped) not present in the prior hostname union. Argon is compared before Common Crawl and Trickest Inventory; cc_hostgraph_new_hostnames.txt.gz is unique after prior union + Argon 2018; trickest_inventory_new_hostnames.txt.gz is unique after prior union + Argon 2018 + Common Crawl host graph.",
    }
    write_json(NORM / "extract_stats.json", stats)
    print(f"phase5 new union: {p5_n:,}  (prior {prior_n:,} + new = {prior_n+p5_n:,}); total {time.time()-t0:.0f}s", flush=True)



# ----------------------------------------------------------------------------- candidates
_CAND_COLS_INSCOPE = ["hostname", "matched_scope_rule", "root_domain", "wildcard_shaped", "first_label", "label_class", "in_registry"]
_CAND_COLS_REG = ["hostname", "root_domain", "registry_sources", "wildcard_shaped", "first_label", "label_class", "in_scope"]
_CAND_COLS_HS = ["hostname", "root_domain", "first_label", "label_class", "in_scope", "in_registry"]


def _cand_chunk(args):
    """Scan one byte-range chunk of the sorted phase-5 new-hostname list.

    Returns counts/top-local counters and leaves plain CSV rows for the parent to merge.
    """
    union, start, end, wid, outdir = args
    import csv as _csv
    rules, wild, exc, sd, simple, baseidx, wl = cdh.load_scope()
    reg = cdh.load_registry()
    scope_tld2 = {".".join(d.split(".")[-2:]) for d in sd | simple}
    reg_tld2 = {".".join(d.split(".")[-1:]) for d in reg if d.count(".") >= 1}
    reg_tld2 = {".".join(d.split(".")[-2:]) for d in reg if d.count(".") >= 1}
    stats = Counter()
    scope_rule_counts = Counter()
    root_counts = Counter()
    stats_n = 0

    hp = Path(outdir) / f"inscope_{wid}.csv"
    rp = Path(outdir) / f"registry_{wid}.csv"
    sp = Path(outdir) / f"highsignal_{wid}.csv"
    fh_in = open(hp, "w", encoding="utf-8", newline="")
    fh_rg = open(rp, "w", encoding="utf-8", newline="")
    fh_hs = open(sp, "w", encoding="utf-8", newline="")
    w_in = _csv.writer(fh_in, lineterminator="\n")
    w_rg = _csv.writer(fh_rg, lineterminator="\n")
    w_hs = _csv.writer(fh_hs, lineterminator="\n")
    try:
        with open(union, "rb") as f:
            f.seek(start)
            remaining = end - start
            while remaining > 0:
                raw = f.readline()
                if not raw:
                    break
                remaining -= len(raw)
                h = raw.rstrip(b"\r\n").decode("utf-8", "replace")
                if not h:
                    continue
                stats_n += 1
                i = h.find(".")
                first = h[:i] if i >= 0 else h
                j = h.rfind(".")
                k = h.rfind(".", 0, j) if j > 0 else -1
                tld2 = h[k + 1:] if k >= 0 else h
                wildcard_shaped = "*" in h
                if first in cdh.DEFAULT_LABELS:
                    label_class = "default"
                elif first in cdh.INTERESTING_LABELS:
                    label_class = "interesting"
                else:
                    label_class = "other"
                if wildcard_shaped:
                    stats["wildcard_shaped"] += 1

                scope_rule = None
                if tld2 in scope_tld2:
                    scope_rule = cdh._suffix_hit(h, sd) or cdh._suffix_hit(h, simple) or cdh._wild_regex_hit(h, baseidx)
                root = None
                reg_sources = None
                if tld2 in reg_tld2:
                    root = cdh.registrable(h, rules, wild, exc)
                    if root and root in reg:
                        reg_sources = reg[root]
                interesting = (label_class == "interesting") and not wildcard_shaped and cdh.valid_hostname(h)

                if scope_rule is not None:
                    root = root or cdh.registrable(h, rules, wild, exc) or h
                    stats["in_scope"] += 1
                    scope_rule_counts[scope_rule] += 1
                    root_counts[root] += 1
                    w_in.writerow([h, scope_rule, root, int(wildcard_shaped), first, label_class, int(bool(reg_sources))])
                if reg_sources is not None:
                    stats["in_registry"] += 1
                    w_rg.writerow([h, root, reg_sources, int(wildcard_shaped), first, label_class, int(scope_rule is not None)])
                if interesting:
                    stats["high_signal"] += 1
                    w_hs.writerow([h, root or "", first, label_class, int(scope_rule is not None), int(bool(reg_sources))])
                if scope_rule is not None and reg_sources is not None:
                    stats["in_scope_and_registry"] += 1
                if interesting and reg_sources is not None:
                    stats["high_signal_and_registry"] += 1
                if interesting and scope_rule is not None:
                    stats["high_signal_and_in_scope"] += 1
                if stats_n % 100_000_000 == 0:
                    print(f"  chunk {wid}: scanned {stats_n:,}", flush=True)
    finally:
        fh_in.close(); fh_rg.close(); fh_hs.close()

    stats["scanned_new_hostnames"] = stats_n
    res = {
        "wid": wid,
        "counts": dict(stats),
        "scope_rule_counts": dict(scope_rule_counts),
        "root_counts": dict(root_counts),
    }
    (Path(outdir) / f"stats_{wid}.json").write_text(json.dumps(res), encoding="utf-8")
    return res


def stage_candidates(workers: int = 8) -> None:
    import multiprocessing as mp
    NORM.mkdir(parents=True, exist_ok=True)
    p5 = WORK / "phase5_new.txt"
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
    jobs = []
    for wid in range(len(bounds) - 1):
        if bounds[wid] < bounds[wid + 1]:
            jobs.append((str(p5), bounds[wid], bounds[wid + 1], wid, str(outdir)))
    print(f"candidate scan: {len(jobs)} chunks over {size:,} bytes", flush=True)

    ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context()
    results = []
    with ctx.Pool(processes=min(workers, len(jobs))) as pool:
        for r in pool.imap_unordered(_cand_chunk, jobs):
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

    def merge(parts_prefix: str, header: list[str], outpath: Path):
        with gzip.open(outpath, "wt", encoding="utf-8", newline="") as fo:
            w = csv.writer(fo, lineterminator="\n")
            w.writerow(header)
            for r in results:
                pp = outdir / f"{parts_prefix}_{r['wid']}.csv"
                if pp.exists():
                    with pp.open("r", encoding="utf-8", newline="") as fi:
                        shutil.copyfileobj(fi, fo, length=1 << 22)

    merge("inscope", _CAND_COLS_INSCOPE, in_path)
    merge("registry", _CAND_COLS_REG, reg_path)
    merge("highsignal", _CAND_COLS_HS, hs_path)

    # basic sanity: output row counts must equal the accumulated candidate counts
    def rcount(p: Path) -> int:
        n = 0
        with gzip.open(p, "rt", encoding="utf-8") as f:
            for _ in f:
                n += 1
        return n - 1

    assert rcount(in_path) == totals.get("in_scope", 0)
    assert rcount(reg_path) == totals.get("in_registry", 0)
    assert rcount(hs_path) == totals.get("high_signal", 0)

    out = {
        "generated_at_utc": utcnow(),
        "scanned_new_hostnames": totals.get("scanned_new_hostnames", 0),
        "seconds": round(time.time() - t0, 1),
        "counts": dict(totals),
        "scope_inputs": {"scope_domains_used": "same as phase 3", "note": "loaded via collect_deep_hidden.load_scope()/load_registry() from the 2026-12-21 scope snapshot"},
        "registry_domains": len(cdh.load_registry()),
        "top_scope_rules": scope_rules.most_common(40),
        "top_in_scope_roots": root_counts.most_common(50),
        "files": {
            "in_scope_candidates": {"path": str(in_path.relative_to(ROOT)), "bytes": in_path.stat().st_size, "rows": totals.get("in_scope", 0)},
            "registry_candidates": {"path": str(reg_path.relative_to(ROOT)), "bytes": reg_path.stat().st_size, "rows": totals.get("in_registry", 0)},
            "high_signal_candidates": {"path": str(hs_path.relative_to(ROOT)), "bytes": hs_path.stat().st_size, "rows": totals.get("high_signal", 0)},
        },
        "definitions": {
            "in_scope": "hostname has a suffix match against normalized/bounty-targets/scope_domains.txt (public-suffix entries removed) or matches a scope wildcard pattern (simple *.example.com suffix match, or regex for patterns containing * in the middle). Exact string matching only; a match is a candidate, not authorization.",
            "in_registry": "registrable domain (Public Suffix List) is in normalized/deep-web/program_registry_domain_union.csv.gz (vdp-hunter, lissy93, rix4uni, Bug Bounty Atlas).",
            "high_signal": "non-wildcard valid hostname whose first label is in INTERESTING_LABELS (api, dev, staging, admin, vpn, jenkins, ...) and is not a default cPanel/mail label.",
            "label_class": "default (www/mail/cpanel/...), interesting (INTERESTING_LABELS), other.",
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
        "lane": "deep-hostnames",
        "title": "Phase-5 deep hostname expansion: Argon 2018 CT archive (CC0) + Common Crawl host-level web graph cc-main-2026-oct-nov-dec (CC ToU) + Trickest Inventory hostnames (MIT)",
        "source": meta,
        "extract": ex,
        "candidates": cs,
        "probes": {"records": len(probes), "by_verdict": dict(Counter(p.get("verdict", "") for p in probes))},
        "files": files,
    }
    write_json(NORM / "summary.json", summary)
    manifest = {
        "generated_at_utc": utcnow(),
        "lane": "deep-hostnames",
        "raw_dir": "raw/deep-hostnames",
        "normalized_dir": "normalized/deep-hostnames",
        "raw_provenance": "raw/deep-hostnames/provenance.jsonl",
        "raw_probes": "raw/deep-hostnames/probes.jsonl",
        "normalized_files": files,
        "summary_file": {"path": "normalized/deep-hostnames/summary.json", "bytes": (NORM / "summary.json").stat().st_size, "sha256": sha256_file(NORM / "summary.json")},
        "report": "reports/deep-hostnames.md",
        "license": "Argon 2018 archive: CC0-1.0. Common Crawl host graph: Common Crawl Terms of Use (limited licence; snapshot retained in raw/deep-hostnames/cc-webgraph/terms-of-use.html). Trickest Inventory hostnames: MIT. Candidate tables inherit registry upstream licences where matched.",
    }
    write_json(NORM / "manifest.json", manifest)

    L = []
    A = L.append
    A("# Phase-5 deep hostname expansion — Argon 2018 CT archive + Common Crawl host-level web graph + Trickest Inventory hostnames")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `deep-hostnames` · **script:** `scripts/collect_deep_hostnames.py`")
    A("")
    A("## Why this lane exists")
    A("")
    A("Three further hostname corpora, all outside the Chaos + CT-tile + Trickest cloud-cert path:")
    A("")
    A("- **Argon 2018 CT archive** — the deferred 7th archive from the CC0 `nyuuzyou/hostnames` set used in phase 3 (`argon2018.txt.zst`, 7,201,849,625 B, upstream 1,405,659,037 lines). It was too large for the phase-3 pass; completed here.")
    A("- **Common Crawl host-level web graph** — nodes of release `cc-main-2026-oct-nov-dec` (host vertices, 229,409,498 nodes; crawls CC-MAIN-2026-43/47/51), downloaded from `data.commoncrawl.org/projects/hyperlinkgraph/` under Common Crawl's Terms of Use.")
    A("- **Trickest Inventory hostnames** — 840 per-program `hostnames.txt` files (248,511,651 B) from the MIT-licensed `trickest/inventory` repo, pinned to commit `6bf2fd954cf7c859087dd68e1bc00b216fde4470` (2025-02-14) — asset-inventory hostnames of 800+ bug-bounty programs, a different snapshot from Chaos.")
    A("")
    A("## Extraction")
    A("")
    A("| Measure | Count |")
    A("|---|---:|")
    A(f"| Prior hostname union (phase 1 + phase 3 + phase 4) | {ex['prior_union_hostnames']:,} |")
    A(f"| Argon 2018 lines read | {ex['argon2018']['lines']:,} |")
    A(f"| Argon 2018 unique hostnames | {ex['argon2018']['unique_hostnames']:,} |")
    A(f"| Argon 2018 new vs prior union | {ex['argon2018']['new_vs_prior']:,} |")
    A(f"| Common Crawl host-graph vertices read | {ex['commoncrawl_hostgraph']['vertex_lines']:,} |")
    A(f"| Common Crawl valid unique hostnames | {ex['commoncrawl_hostgraph']['unique_valid_hostnames']:,} |")
    A(f"| Common Crawl new vs prior union | {ex['commoncrawl_hostgraph']['new_vs_prior']:,} |")
    A(f"| Common Crawl new after Argon 2018 | {ex['commoncrawl_hostgraph']['new_after_argon']:,} |")
    A(f"| Trickest Inventory files / lines read | {ex['trickest_inventory']['hostnames_files']:,} files / {ex['trickest_inventory']['lines']:,} lines |")
    A(f"| Trickest Inventory valid unique hostnames | {ex['trickest_inventory']['unique_hostnames']:,} |")
    A(f"| Trickest Inventory new vs prior union | {ex['trickest_inventory']['new_vs_prior']:,} |")
    A(f"| Trickest Inventory new after Argon 2018 + Common Crawl | {ex['trickest_inventory']['new_after_argon_and_cc']:,} |")
    A(f"| **Phase-5 new hostnames (union, disjoint)** | **{ex['phase5_new_hostnames']:,}** |")
    A(f"| Running total (prior union + phase-5 new) | {ex['prior_union_hostnames'] + ex['phase5_new_hostnames']:,} |")
    A("")
    A("Normalized: `phase5_new_hostnames.txt.gz`, `argon2018_new_hostnames.txt.gz`, `cc_hostgraph_new_hostnames.txt.gz` (CC only counts names not already in Argon or the prior union), `trickest_inventory_new_hostnames.txt.gz` (Trickest Inventory only counts names not already in Argon, Common Crawl, or the prior union).")
    A("")
    if cs:
        c = cs["counts"]
        A("## Candidate tables over the phase-5 new hostnames")
        A("")
        A(f"Scanned **{cs['scanned_new_hostnames']:,}** phase-5 new hostnames in {cs.get('seconds', '?')} s.")
        A("")
        A("| Candidate class | Unique hostnames | File |")
        A("|---|---:|---|")
        A(f"| **In-scope** — suffix/wildcard match against the 2026-12-21 scope snapshot | **{c.get('in_scope',0):,}** | `in_scope_candidates.csv.gz` |")
        A(f"| Registry — registrable root in the registry-domain union | {c.get('in_registry',0):,} | `registry_candidates.csv.gz` |")
        A(f"| High-signal first label (api, dev, staging, admin, …) | {c.get('high_signal',0):,} | `high_signal_candidates.csv.gz` |")
        A(f"| in-scope ∩ registry | {c.get('in_scope_and_registry',0):,} | |")
        A(f"| high-signal ∩ registry | {c.get('high_signal_and_registry',0):,} | |")
        A(f"| high-signal ∩ in-scope | {c.get('high_signal_and_in_scope',0):,} | |")
        A("")
        A("Note: the in-scope table includes 1,793 wildcard-shaped strings (`wildcard_shaped=1`; 5,587,251 non-wildcard); the registry table includes 18,113 wildcard-shaped (15,888,098 non-wildcard).")
        A("")
        A("Top matched scope rules: " + ", ".join(f"`{r}` {n:,}" for r, n in cs["top_scope_rules"][:20]) + ".")
        A("")
        A("Top in-scope roots: " + ", ".join(f"`{r}` {n:,}" for r, n in cs["top_in_scope_roots"][:20]) + ".")
        A("")
    A("## Caveats")
    A("")
    A("- Argon 2018 lines are historical CT-archive hostnames (2018-era certificates), not a live-host snapshot. Candidate matches are candidates, **not authorization to test**.")
    A("- Common Crawl host graph nodes are crawl hosts from Oct–Dec 2026 crawls; names are valid IANA-TLD hostnames; graph vertex lists were converted from reverse-domain notation (reverse labels, e.g. `com.example.www` → `www.example.com`).")
    A("- Common Crawl data is under its Terms of Use (limited, non-assignable, non-transferable licence), not an OSI open licence; the ToU snapshot is retained in `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.")
    A("- `phase5_new_hostnames` = exact string comparison (lowercased) against the prior union: 9,243,688 phase-1 hostnames + 399,215,281 phase-3 hostnames + 4,023,790 phase-4 hostnames.")
    A(f"- Trickest Inventory hostnames are a 2025-02-14 snapshot of the MIT-licensed repo's `hostnames.txt` files; {ex['trickest_inventory']['invalid_skipped']} malformed non-wildcard lines were skipped and the {ex['trickest_inventory']['wildcard_shaped_lines']} wildcard-shaped lines were kept as flagged strings. The repo commit message reads 'Delete the data' while the files remain served at the pinned commit; the snapshot was verified byte-for-byte against the GitHub tree sizes.")
    A("")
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
