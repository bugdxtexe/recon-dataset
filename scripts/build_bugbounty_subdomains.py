#!/usr/bin/env python3
"""Consolidate bug-bounty-relevant subdomains from every processed hostname phase.

Tiers produced (normalized/bugbounty/):
  * in-scope candidates   - hostname matches the 2026-12-21 bug-bounty scope snapshot
                            (suffix / wildcard rules, exact string matching)
  * registry candidates   - registrable root is in the bug-bounty programme registry union
  * high-signal shortlists - interesting first labels (admin, api, dev, staging, ...) within each tier

Phases covered: 1 (Chaos + CT snapshot union), 3 (retired CT archive new), 4 (Trickest Cloud SSL new),
5 (deep hostnames new), 6 (Common Crawl 2025 web graph new).  Phase-7 raw downloads are not included.

Stages: --stage build (default) | report | all
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NORM = ROOT / "normalized" / "bugbounty"
WORK = Path("/tmp/bugbounty-work")
REPORT = ROOT / "reports" / "bugbounty-subdomains.md"
SORTTMP = "/tmp/sorttmp"

sys.path.insert(0, str(ROOT / "scripts"))
import collect_deep_hidden as cdh

_GSORT = "/opt/homebrew/opt/coreutils/libexec/gnubin/sort"
SORT_BASE = [_GSORT, "--parallel=4", "-S", "2G"] if os.path.exists(_GSORT) else ["sort", "-S", "2G"]
_ENV_C = dict(os.environ, LC_ALL="C")

INSCOPE_SOURCES = [
    ("3", "normalized/deep-hidden/in_scope_candidates.csv.gz"),
    ("4", "normalized/deep-cloudcerts/trickest_in_scope_candidates.csv.gz"),
    ("5", "normalized/deep-hostnames/in_scope_candidates.csv.gz"),
    ("6", "normalized/deep-webgraph/in_scope_candidates.csv.gz"),
]
REGISTRY_SOURCES = [
    ("3", "normalized/deep-hidden/registry_candidates.csv.gz"),
    ("4", "normalized/deep-cloudcerts/trickest_registry_candidates.csv.gz"),
    ("5", "normalized/deep-hostnames/registry_candidates.csv.gz"),
    ("6", "normalized/deep-webgraph/registry_candidates.csv.gz"),
]
UNIVERSE = ROOT / "normalized/hostname_universe.tsv.gz"

COLS = [
    "hostname", "matched_scope_rule", "root_domain", "first_label", "label_class",
    "wildcard_shaped", "valid_hostname", "in_registry", "is_subdomain", "phase",
    "dns_status", "dns_ips", "cert_ips", "organizations",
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
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def gz_line_count(p: Path) -> int:
    n = 0
    with gzip.open(p, "rb") as f:
        for _ in f:
            n += 1
    return n


def sort_gz(src: Path, dst: Path) -> int:
    """Sort -u a plain line file into a gzip file; returns unique line count."""
    tmp = src.with_suffix(src.suffix + ".sorted")
    with tmp.open("wb") as fo:
        r = subprocess.run([*SORT_BASE, "-u", "-T", SORTTMP, str(src)], stdout=fo, env=_ENV_C)
        if r.returncode != 0:
            raise SystemExit(f"sort failed for {src}")
    n = 0
    with tmp.open("rb") as fi, gzip.open(dst, "wb", compresslevel=6) as fo:
        for ln in fi:
            n += 1
            fo.write(ln)
    tmp.unlink()
    return n


def is_sub(h: str, root: str) -> bool:
    return bool(root) and h != root and h.endswith("." + root)


# --------------------------------------------------------------------------- phase 1 scan
def scan_phase1():
    p_ins = WORK / "p1_inscope.tsv"
    p_reg = WORK / "p1_registry.tsv"
    if p_ins.exists() and p_reg.exists():
        return
    rules, wild, exc, sd, simple, baseidx, wl = cdh.load_scope()
    reg = cdh.load_registry()
    scope_tld2 = {".".join(d.split(".")[-2:]) for d in sd | simple}
    reg_tld2 = {".".join(d.split(".")[-2:]) for d in reg if d.count(".") >= 1}
    t0 = time.time()
    n = 0
    with gzip.open(UNIVERSE, "rt", encoding="utf-8") as f, p_ins.open("w", encoding="utf-8") as fi, p_reg.open("w", encoding="utf-8") as fr:
        f.readline()
        for line in f:
            n += 1
            parts = line.rstrip("\n").split("\t")
            h = parts[0]
            flags = parts[3] if len(parts) > 3 else ""
            i = h.find(".")
            first = h[:i] if i >= 0 else h
            j = h.rfind(".")
            k = h.rfind(".", 0, j) if j > 0 else -1
            tld2 = h[k + 1:] if k >= 0 else h
            wshape = ("*" in h) or h.lower().startswith("%2a.") or ("wildcard" in flags)
            if first in cdh.DEFAULT_LABELS:
                lclass = "default"
            elif first in cdh.INTERESTING_LABELS:
                lclass = "interesting"
            else:
                lclass = "other"
            valid = cdh.valid_hostname(h)
            sr = None
            if tld2 in scope_tld2:
                sr = cdh._suffix_hit(h, sd) or cdh._suffix_hit(h, simple) or cdh._wild_regex_hit(h, baseidx)
            root = None
            reg_src = None
            if tld2 in reg_tld2:
                root = cdh.registrable(h, rules, wild, exc)
                if root and root in reg:
                    reg_src = reg[root]
            if sr is not None:
                root = root or cdh.registrable(h, rules, wild, exc) or h
                fi.write("\t".join([h, sr, root, first, lclass, str(int(wshape)), str(int(bool(reg_src))), str(int(valid))]) + "\n")
            if reg_src is not None:
                fr.write("\t".join([h, root or "", reg_src, first, lclass, str(int(sr is not None)), str(int(wshape)), str(int(valid))]) + "\n")
            if n % 2000000 == 0:
                print(f"  phase-1 scan {n:,} ({time.time()-t0:.0f}s)", flush=True)
    print(f"phase-1 scan done: {n:,} universe rows in {time.time()-t0:.0f}s", flush=True)


# --------------------------------------------------------------------------- DNS lookup
def build_dns_map(p3_hosts: set, p4_hosts: set):
    dns = {}
    with gzip.open(ROOT / "normalized/deep-hidden/dns_live.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            h = row["hostname"]
            if h in p3_hosts:
                dns[h] = [row.get("status", ""), row.get("ips", "")]
    n3 = len(dns)
    with gzip.open(ROOT / "normalized/deep-hidden/dns_recheck_2026-12-21.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            h = row["hostname"]
            if h in p3_hosts:
                st = row.get("recheck_status", "")
                ips = row.get("recheck_ips", "") or row.get("first_ips", "")
                dns[h] = [st, ips]
    n4 = 0
    with gzip.open(ROOT / "normalized/deep-cloudcerts/trickest_dns_all.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            h = row["hostname"]
            if h in p4_hosts:
                dns[h] = [row.get("status", ""), row.get("ips", "")]
                n4 += 1
    print(f"dns map: phase3 {n3:,} + recheck overrides, phase4 {n4:,}", flush=True)
    return dns


# --------------------------------------------------------------------------- build
def stage_build():
    WORK.mkdir(parents=True, exist_ok=True)
    NORM.mkdir(parents=True, exist_ok=True)
    os.makedirs(SORTTMP, exist_ok=True)
    t0 = time.time()
    scan_phase1()

    # sets for DNS join
    p3_hosts = set()
    with gzip.open(ROOT / INSCOPE_SOURCES[0][1], "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            p3_hosts.add(row["hostname"])
    p4_hosts = set()
    with gzip.open(ROOT / INSCOPE_SOURCES[1][1], "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            p4_hosts.add(row["hostname"])
    dns = build_dns_map(p3_hosts, p4_hosts)

    out_csv = NORM / "in_scope_candidates.csv.gz"
    out_hs = NORM / "high_signal_in_scope.csv.gz"
    t_all = (WORK / "all_hosts.txt").open("w", encoding="utf-8")
    t_vnw = (WORK / "valid_nonwildcard.txt").open("w", encoding="utf-8")
    t_sub = (WORK / "subdomains.txt").open("w", encoding="utf-8")
    t_hs = (WORK / "hs_hosts.txt").open("w", encoding="utf-8")

    seen = set()
    by_phase = Counter()
    by_phase_valid = Counter()
    dns_counts = Counter()
    roots = defaultdict(lambda: [0, 0, 0, 0, 0])  # total, valid_nw, subdomains, hs, dns_resolved
    dup = 0

    with gzip.open(out_csv, "wt", encoding="utf-8", newline="") as fc, gzip.open(out_hs, "wt", encoding="utf-8", newline="") as fh:
        wc = csv.writer(fc, lineterminator="\n")
        wh = csv.writer(fh, lineterminator="\n")
        wc.writerow(COLS)
        wh.writerow(COLS)

        def emit(row):
            nonlocal dup
            h, sr, root, first, lclass, wshape, inreg, phase, dstatus, dips, cips, orgs = row
            if h in seen:
                dup += 1
                return
            seen.add(h)
            valid = 1 if cdh.valid_hostname(h) else 0
            wshape = 1 if (wshape or "*" in h or h.lower().startswith("%2a.")) else 0
            sub = 1 if (valid and not wshape and is_sub(h, root)) else 0
            vnw = 1 if (valid and not wshape) else 0
            by_phase[phase] += 1
            if vnw:
                by_phase_valid[phase] += 1
            if dstatus:
                dns_counts[dstatus] += 1
            r = roots[root] if root else None
            if r is not None:
                r[0] += 1
                r[1] += vnw
                r[2] += sub
                if vnw and lclass == "interesting":
                    r[3] += 1
                if dstatus in ("resolved", "cname_only"):
                    r[4] += 1
            outrow = [h, sr, root, first, lclass, wshape, valid, inreg, sub, phase, dstatus, dips, cips, orgs]
            wc.writerow(outrow)
            t_all.write(h + "\n")
            if vnw:
                t_vnw.write(h + "\n")
            if sub:
                t_sub.write(h + "\n")
            if vnw and lclass == "interesting":
                t_hs.write(h + "\n")
                wh.writerow(outrow)

        # phase 1
        with (WORK / "p1_inscope.tsv").open("r", encoding="utf-8") as f:
            for ln in f:
                h, sr, root, first, lclass, wshape, inreg, valid = ln.rstrip("\n").split("\t")
                emit([h, sr, root, first, lclass, int(wshape), int(inreg), "1", "", "", "", ""])

        # phases 3-6
        for phase, rel in INSCOPE_SOURCES:
            path = ROOT / rel
            n = 0
            with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
                r = csv.DictReader(f)
                for row in r:
                    h = row["hostname"]
                    n += 1
                    if phase == "4":
                        wshape = 1 if "*" in h else 0
                        cips = row.get("ips", "")
                        orgs = row.get("organizations", "")
                    else:
                        wshape = int(row.get("wildcard_shaped", "0") or 0)
                        cips = ""
                        orgs = ""
                    dstatus, dips = dns.get(h, ("", ""))
                    emit([h, row["matched_scope_rule"], row["root_domain"], row["first_label"], row["label_class"],
                          wshape, row.get("in_registry", "0"), phase, dstatus, dips, cips, orgs])
            print(f"  phase {phase}: {n:,} in-scope rows read ({time.time()-t0:.0f}s)", flush=True)

    t_all.close(); t_vnw.close(); t_sub.close(); t_hs.close()
    print(f"in-scope rows: {len(seen):,} (dups {dup})", flush=True)

    n_all = sort_gz(WORK / "all_hosts.txt", NORM / "in_scope_hostnames.txt.gz")
    n_vnw = sort_gz(WORK / "valid_nonwildcard.txt", NORM / "in_scope_valid_nonwildcard_hostnames.txt.gz")
    n_sub = sort_gz(WORK / "subdomains.txt", NORM / "in_scope_subdomains_nonwildcard.txt.gz")
    n_hs = sort_gz(WORK / "hs_hosts.txt", NORM / "high_signal_in_scope_hostnames.txt.gz")
    print(f"sorted lists: all {n_all:,}, valid_nonwildcard {n_vnw:,}, subdomains {n_sub:,}, high_signal {n_hs:,}", flush=True)

    # by root
    with gzip.open(NORM / "by_root.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["root_domain", "in_scope_hostnames", "valid_nonwildcard", "subdomains_nonwildcard", "high_signal", "dns_resolved"])
        for root, c in sorted(roots.items(), key=lambda kv: (-kv[1][0], kv[0])):
            w.writerow([root, c[0], c[1], c[2], c[3], c[4]])

    in_scope_summary = {
        "rows_unique": len(seen),
        "duplicates_skipped": dup,
        "all_hostnames_sorted": n_all,
        "valid_nonwildcard_hostnames": n_vnw,
        "subdomains_nonwildcard": n_sub,
        "high_signal_in_scope": n_hs,
        "by_phase_rows": dict(sorted(by_phase.items())),
        "by_phase_valid_nonwildcard": dict(sorted(by_phase_valid.items())),
        "dns_status_counts": dict(dns_counts.most_common()),
        "dns_resolved_or_cname": dns_counts.get("resolved", 0) + dns_counts.get("cname_only", 0),
        "roots_with_hostnames": len(roots),
        "top_roots": [{"root_domain": k, "hostnames": v[0], "valid_nonwildcard": v[1], "subdomains": v[2], "high_signal": v[3], "dns_resolved": v[4]} for k, v in sorted(roots.items(), key=lambda kv: (-kv[1][0], kv[0]))[:60]],
        "in_registry_among_in_scope": None,
    }

    # ---- registry tier
    t_reg = (WORK / "registry_hosts.txt").open("w", encoding="utf-8")
    t_reghs = (WORK / "registry_hs.txt").open("w", encoding="utf-8")
    reg_by_phase = Counter()
    reg_roots = defaultdict(lambda: [0, 0, 0])  # total, valid_nw, hs
    reg_seen_sample = None

    with (WORK / "p1_registry.tsv").open("r", encoding="utf-8") as f:
        for ln in f:
            h, root, srcs, first, lclass, in_scope, wshape, valid = ln.rstrip("\n").split("\t")
            t_reg.write(h + "\n")
            reg_by_phase["1"] += 1
            valid = cdh.valid_hostname(h)
            vnw = valid and not wshape
            rr = reg_roots[root]
            rr[0] += 1
            if vnw:
                rr[1] += 1
                if lclass == "interesting":
                    rr[2] += 1
                    t_reghs.write(h + "\n")

    for phase, rel in REGISTRY_SOURCES:
        path = ROOT / rel
        n = 0
        with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
            r = csv.DictReader(f)
            for row in r:
                h = row["hostname"]
                n += 1
                t_reg.write(h + "\n")
                valid = cdh.valid_hostname(h)
                lclass = row.get("label_class", "")
                if valid and lclass == "interesting":
                    t_reghs.write(h + "\n")
                rr = reg_roots[row["root_domain"]]
                rr[0] += 1
                if valid:
                    rr[1] += 1
                    if lclass == "interesting":
                        rr[2] += 1
        reg_by_phase[phase] = n
        print(f"  registry phase {phase}: {n:,} rows ({time.time()-t0:.0f}s)", flush=True)

    t_reg.close(); t_reghs.close()
    n_reg = sort_gz(WORK / "registry_hosts.txt", NORM / "registry_hostnames.txt.gz")
    n_reghs = sort_gz(WORK / "registry_hs.txt", NORM / "high_signal_registry_hostnames.txt.gz")
    with gzip.open(NORM / "registry_by_root.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["root_domain", "registry_hostnames", "valid_nonwildcard", "high_signal"])
        for root, c in sorted(reg_roots.items(), key=lambda kv: (-kv[1][0], kv[0])):
            w.writerow([root, c[0], c[1], c[2]])
    registry_summary = {
        "rows_total": sum(reg_by_phase.values()),
        "unique_hostnames_sorted": n_reg,
        "valid_nonwildcard": sum(c[1] for c in reg_roots.values()),
        "high_signal_registry": n_reghs,
        "by_phase_rows": dict(sorted(reg_by_phase.items())),
        "roots_with_hostnames": len(reg_roots),
        "top_roots": [{"root_domain": k, "hostnames": v[0], "valid_nonwildcard": v[1], "high_signal": v[2]} for k, v in sorted(reg_roots.items(), key=lambda kv: (-kv[1][0], kv[0]))[:60]],
    }

    summary = {
        "generated_at_utc": utcnow(),
        "lane": "bugbounty",
        "title": "Consolidated bug-bounty subdomains: in-scope candidates, registry candidates and high-signal shortlists from phases 1,3,4,5,6",
        "scope_snapshot": "2026-12-21 bug-bounty scope snapshot (38,175 scope domains + 3,379 simple entries + 157 complex wildcard entries; see scripts/collect_deep_hidden.py load_scope)",
        "in_scope": in_scope_summary,
        "registry": registry_summary,
        "phases_included": ["1", "3", "4", "5", "6"],
        "phase7_note": "Phase-7 raw Common Crawl 2025 releases are not extracted and are not included.",
        "definitions": {
            "in_scope": "hostname string suffix/wildcard match against the 2026-12-21 bug-bounty scope snapshot; exact string matching, lowercase hostnames. Candidates only - not authorization to test.",
            "registry": "registrable root (PSL) is in normalized/deep-web/program_registry_domain_union.csv.gz (bug-bounty programme registry union).",
            "valid_hostname": "passes scripts/collect_deep_hidden.py valid_hostname (lowercase DNS labels, 2+ labels, no wildcard).",
            "subdomains_nonwildcard": "valid, non-wildcard in-scope hostnames strictly below their registrable root_domain (hostname != root_domain).",
            "high_signal": "label_class == interesting (first label in collect_deep_hidden.INTERESTING_LABELS and not a default cpanel/mail label), valid and non-wildcard.",
            "dns_status": "from phase-3 dns_live.csv.gz + dns_recheck_2026-12-21.csv.gz (recheck overrides) and phase-4 trickest_dns_all.csv.gz; blank for phases 1, 5, 6 (not DNS-checked).",
        },
        "seconds": round(time.time() - t0, 1),
    }
    write_json(NORM / "summary.json", summary)
    print(f"bugbounty build done in {time.time()-t0:.0f}s: in-scope {len(seen):,}, registry {n_reg:,}", flush=True)


# --------------------------------------------------------------------------- report
def stage_report():
    ex = json.loads((NORM / "summary.json").read_text())
    files = []
    for p in sorted(NORM.iterdir()):
        if not p.is_file() or p.name in ("manifest.json", "summary.json"):
            continue
        f = {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        if p.name.endswith(".csv.gz"):
            with gzip.open(p, "rt", encoding="utf-8", newline="") as fh:
                f["rows"] = sum(1 for _ in csv.reader(fh)) - 1
        elif p.name.endswith(".txt.gz"):
            f["rows"] = gz_line_count(p)
        files.append(f)
    summary = dict(ex)
    summary["files"] = files
    summary["generated_at_utc"] = utcnow()
    write_json(NORM / "summary.json", summary)
    manifest = {
        "generated_at_utc": utcnow(),
        "lane": "bugbounty",
        "raw_dir": None,
        "normalized_dir": "normalized/bugbounty",
        "normalized_files": files,
        "summary_file": {"path": "normalized/bugbounty/summary.json", "bytes": (NORM / "summary.json").stat().st_size, "sha256": sha256_file(NORM / "summary.json")},
        "report": "reports/bugbounty-subdomains.md",
        "note": "Derived lane: filtered/aggregated from normalized hostname phases 1,3,4,5,6 and the existing scope snapshot/registry union. No new raw downloads.",
    }
    write_json(NORM / "manifest.json", manifest)

    ins = ex["in_scope"]; reg = ex["registry"]
    L = []
    A = L.append
    A("# Bug-bounty subdomains — consolidated in-scope, registry and high-signal tiers")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `bugbounty` · **script:** `scripts/build_bugbounty_subdomains.py`")
    A("")
    A("Derived from every processed hostname phase (1, 3, 4, 5, 6) by matching the full hostname union against the 2026-12-21 bug-bounty scope snapshot and the bug-bounty programme registry union. Phase-7 raw downloads are not extracted and are not included.")
    A("")
    A("## Tier 1 — In-scope bug-bounty hostnames")
    A("")
    A("| Metric | Count |")
    A("|---|---:|")
    A(f"| Unique in-scope hostname strings | **{ins['rows_unique']:,}** |")
    A(f"| Valid, non-wildcard hostnames | **{ins['valid_nonwildcard_hostnames']:,}** |")
    A(f"| Subdomains (valid, non-wildcard, strictly below registrable root) | **{ins['subdomains_nonwildcard']:,}** |")
    A(f"| High-signal in-scope shortlist (interesting first label) | **{ins['high_signal_in_scope']:,}** |")
    A(f"| DNS resolved/cname (where DNS was run) | {ins['dns_resolved_or_cname']:,} |")
    A(f"| Distinct in-scope registrable roots | {ins['roots_with_hostnames']:,} |")
    A("")
    A("By phase: " + ", ".join(f"phase {k} {v:,}" for k, v in ins["by_phase_rows"].items()) + ".")
    A("")
    A("Top in-scope roots:")
    A("")
    A("| Root domain | In-scope hostnames | Valid non-wildcard | Subdomains | High-signal |")
    A("|---|---:|---:|---:|---:|")
    for r in ins["top_roots"][:30]:
        A(f"| `{r['root_domain']}` | {r['hostnames']:,} | {r['valid_nonwildcard']:,} | {r['subdomains']:,} | {r['high_signal']:,} |")
    A("")
    A("DNS status distribution (phase 3 + phase 4 in-scope hosts only): " + ", ".join(f"{k} {v:,}" for k, v in ins["dns_status_counts"].items()) + ".")
    A("")
    A("## Tier 2 — Registry-matched bug-bounty hostnames")
    A("")
    A("Hostnames whose registrable root is in the bug-bounty programme registry union (all programmes known to the registry, not only the current scope snapshot).")
    A("")
    A("| Metric | Count |")
    A("|---|---:|")
    A(f"| Registry rows scanned | {reg['rows_total']:,} |")
    A(f"| Unique registry hostname strings | **{reg['unique_hostnames_sorted']:,}** |")
    A(f"| Valid, non-wildcard | {reg['valid_nonwildcard']:,} |")
    A(f"| High-signal registry shortlist | **{reg['high_signal_registry']:,}** |")
    A(f"| Distinct registry roots | {reg['roots_with_hostnames']:,} |")
    A("")
    A("By phase: " + ", ".join(f"phase {k} {v:,}" for k, v in reg["by_phase_rows"].items()) + ".")
    A("")
    A("Top registry roots:")
    A("")
    A("| Root domain | Registry hostnames | Valid non-wildcard | High-signal |")
    A("|---|---:|---:|---:|")
    for r in reg["top_roots"][:30]:
        A(f"| `{r['root_domain']}` | {r['hostnames']:,} | {r['valid_nonwildcard']:,} | {r['high_signal']:,} |")
    A("")
    A("## Files")
    A("")
    A("| File | Rows | Description |")
    A("|---|---:|---|")
    A("| `in_scope_candidates.csv.gz` | " + f"{ins['rows_unique']:,}" + " | all in-scope hostnames with rule, root, label class, phase, DNS/cert fields |")
    A("| `in_scope_hostnames.txt.gz` | " + f"{ins['all_hostnames_sorted']:,}" + " | sorted unique in-scope hostname strings |")
    A("| `in_scope_valid_nonwildcard_hostnames.txt.gz` | " + f"{ins['valid_nonwildcard_hostnames']:,}" + " | clean list: valid, non-wildcard |")
    A("| `in_scope_subdomains_nonwildcard.txt.gz` | " + f"{ins['subdomains_nonwildcard']:,}" + " | clean subdomain list (strictly below registrable root) |")
    A("| `high_signal_in_scope.csv.gz` | " + f"{ins['high_signal_in_scope']:,}" + " | high-signal shortlist with metadata |")
    A("| `high_signal_in_scope_hostnames.txt.gz` | " + f"{ins['high_signal_in_scope']:,}" + " | high-signal shortlist hostnames |")
    A("| `registry_hostnames.txt.gz` | " + f"{reg['unique_hostnames_sorted']:,}" + " | sorted unique registry-matched hostnames |")
    A("| `high_signal_registry_hostnames.txt.gz` | " + f"{reg['high_signal_registry']:,}" + " | high-signal registry shortlist |")
    A("| `by_root.csv.gz` / `registry_by_root.csv.gz` | " + f"{ins['roots_with_hostnames']:,} / {reg['roots_with_hostnames']:,}" + " | per-root counts |")
    A("")
    A("## Caveats")
    A("")
    A("- In-scope matches are exact string candidates against the 2026-12-21 scope snapshot; they are **not authorization to test** and do not imply a host is live or owned by the programme. Always verify current programme scope before testing.")
    A("- The registry tier is broader than the current scope snapshot (registry union of bug-bounty programme lists); treat it as research candidates.")
    A("- Hostnames from phases 5 and 6 and phase 1 have no DNS/HTTP liveness check in this pack; DNS status is only present for phase-3 and phase-4 hosts that were checked.")
    A("- High-signal = first label in the INTERESTING_LABELS list (admin, api, dev, staging, internal, ...); it is a prioritisation heuristic, not a vulnerability indicator.")
    REPORT.write_text("\n".join(L) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", default="all", choices=["build", "report", "all"])
    a = ap.parse_args()
    if a.stage in ("build", "all"):
        stage_build()
    if a.stage in ("report", "all"):
        stage_report()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
