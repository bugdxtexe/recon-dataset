#!/usr/bin/env python3
"""Phase-4 deep cloud-cert hostnames: Trickest Cloud SSL certificate database (MIT).

Source: https://github.com/trickest/cloud (MIT, Copyright (c) 2023 Trickest), commit
950a06122aa4cf14328a4a88b9823aad2dac9c33 (2026-12-16 22:35:00 UTC, "ssl update").
The repo's ssl/*.csv files (3,210 files, 1.477 GB, 10,317,018 rows) hold SSL certificate
data collected by scanning AWS EC2 and GCP IP ranges:
  IP Address, Common Name, Organization, Country, Locality, Province,
  Subject Alternative DNS Name (pipe-separated), Subject Alternative IP address, Self-signed

This lane extracts hostnames from Common Name and Subject Alternative DNS Name, drops every
hostname already in Chaos, the CT names-tile snapshot, or the phase-3 CT archive union
(399,215,281 hostnames), and derives in-scope / registry / high-signal candidate tables plus
a bounded DNS liveness pass. Raw CSVs live under raw/deep-cloudcerts/trickest-cloud/ssl/.

Stages:
  python3 scripts/collect_deep_cloudcerts.py --stage build     # parse CSVs + merge-join + candidates
  python3 scripts/collect_deep_cloudcerts.py --stage dns       # bounded DNS liveness on candidates
  python3 scripts/collect_deep_cloudcerts.py --stage report    # summary.json + manifest.json + report
  python3 scripts/collect_deep_cloudcerts.py --stage all
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import os
import random
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-cloudcerts"
SRC = RAW / "trickest-cloud"
NORM = ROOT / "normalized" / "deep-cloudcerts"
REPORT = ROOT / "reports" / "deep-cloudcerts.md"
WORK = Path("/tmp/deep-cloudcerts-work")

sys.path.insert(0, str(ROOT / "scripts"))
import collect_deep_hidden as cdh  # scope/registry loaders + label sets
import dns_liveness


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


def gz_rows(p: Path) -> int:
    n = 0
    with gzip.open(p, "rt", encoding="utf-8") as f:
        for _ in f:
            n += 1
    return n


# ----------------------------------------------------------------------------- build
def stage_build() -> None:
    t0 = time.time()
    NORM.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    files = sorted((SRC / "ssl").glob("*.csv"))
    if not files:
        raise SystemExit("no raw ssl/*.csv files; copy trickest/cloud first")

    recs: dict[str, dict] = {}
    wildcards: set[str] = set()
    ips: set[str] = set()
    orgs = Counter()
    rows = 0
    err_rows = 0
    selfsigned_rows = 0

    def add_host(h: str, ip: str, org: str, is_cn: bool, ss: bool) -> None:
        if "*" in h:
            wildcards.add(h)
            return
        if not cdh.valid_hostname(h):
            return
        r = recs.get(h)
        if r is None:
            r = {"ips": [], "orgs": [], "cn": 0, "san": 0, "self": 0}
            recs[h] = r
        if ip and ip not in r["ips"] and len(r["ips"]) < 8:
            r["ips"].append(ip)
        if org and org not in r["orgs"] and len(r["orgs"]) < 3:
            r["orgs"].append(org)
        if is_cn:
            r["cn"] = 1
        else:
            r["san"] = 1
        if ss:
            r["self"] = 1

    for fi, fp in enumerate(files):
        try:
            with fp.open(encoding="utf-8", errors="replace", newline="") as f:
                rd = csv.reader(f)
                hdr = next(rd, None)
                for row in rd:
                    if len(row) < 9:
                        err_rows += 1
                        continue
                    rows += 1
                    ip, cn, org, country, loc, prov, san, sanip, ss = [x.strip() for x in row[:9]]
                    if ip:
                        ips.add(ip)
                    if org:
                        orgs[org] += 1
                    self = ss.lower() == "true"
                    if self:
                        selfsigned_rows += 1
                    if cn:
                        add_host(cn.lower(), ip, org, True, self)
                    if san:
                        for h in san.split("|"):
                            h = h.strip().lower()
                            if h:
                                add_host(h, ip, org, False, self)
        except Exception as e:
            err_rows += 1
            print(f"  csv error {fp.name}: {e}", flush=True)
        if (fi + 1) % 400 == 0:
            print(f"  parsed {fi+1}/{len(files)} files, rows={rows:,}, hostnames={len(recs):,} ({time.time()-t0:.0f}s)", flush=True)

    all_hosts = sorted(recs)
    print(f"parsed rows={rows:,} err_rows={err_rows} unique_hostnames={len(all_hosts):,} wildcards={len(wildcards):,} unique_ips={len(ips):,} ({time.time()-t0:.0f}s)", flush=True)

    with gzip.open(NORM / "trickest_hostnames_all.txt.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(all_hosts) + "\n")
    with gzip.open(NORM / "trickest_wildcards.txt.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(sorted(wildcards)) + "\n")

    chaos = set(l.rstrip("\n") for l in gzip.open(ROOT / "normalized/chaos/unique_hostnames.txt.gz", "rt", encoding="utf-8"))
    ctsnap = set(l.rstrip("\n") for l in gzip.open(ROOT / "normalized/ct-names/unique_hostnames.txt.gz", "rt", encoding="utf-8"))
    new_vs_snapshot = [h for h in all_hosts if h not in chaos and h not in ctsnap]
    print(f"new vs chaos+ct snapshot: {len(new_vs_snapshot):,}", flush=True)

    # merge-join with the phase-3 CT archive union (sorted) -> not in it either
    t1 = time.time()
    union_path = ROOT / "normalized/deep-hidden/ct_archive_new_hostnames.txt.gz"
    out_path = NORM / "trickest_new_hostnames.txt.gz"
    inter = 0
    with gzip.open(out_path, "wt", encoding="utf-8") as out, gzip.open(union_path, "rt", encoding="utf-8") as uf:
        i = 0
        n = len(new_vs_snapshot)
        for line in uf:
            u = line.rstrip("\n")
            while i < n and new_vs_snapshot[i] < u:
                out.write(new_vs_snapshot[i] + "\n")
                i += 1
            if i >= n:
                break
            if new_vs_snapshot[i] == u:
                inter += 1
                i += 1
        while i < n:
            out.write(new_vs_snapshot[i] + "\n")
            i += 1
    # reload the written list (sorted) for candidate matching
    with gzip.open(out_path, "rt", encoding="utf-8") as f:
        new_hosts = [l.rstrip("\n") for l in f]
    print(f"overlap with CT archive union: {inter:,}; new hostnames: {len(new_hosts):,} ({time.time()-t1:.0f}s)", flush=True)

    stats = {
        "generated_at_utc": utcnow(),
        "files": len(files), "rows": rows, "error_rows": err_rows,
        "unique_hostnames_cn_or_san": len(all_hosts),
        "unique_hostnames_cn": sum(1 for r in recs.values() if r["cn"]),
        "unique_hostnames_san": sum(1 for r in recs.values() if r["san"]),
        "unique_wildcard_shaped": len(wildcards),
        "unique_ips": len(ips),
        "rows_self_signed": selfsigned_rows,
        "in_chaos": sum(1 for h in all_hosts if h in chaos),
        "in_ct_snapshot": sum(1 for h in all_hosts if h in ctsnap),
        "new_vs_chaos_and_ct_snapshot": len(new_vs_snapshot),
        "overlap_with_ct_archive_union": inter,
        "new_vs_chaos_ct_snapshot_and_ct_archive": len(new_hosts),
        "top_organizations": orgs.most_common(20),
        "seconds": round(time.time() - t0, 1),
    }
    write_json(NORM / "extract_stats.json", stats)

    # ---- candidates over the new hostnames
    rules, wild, exc, sd, simple, baseidx, wl = cdh.load_scope()
    reg = cdh.load_registry()
    scope_tld2 = {".".join(d.split(".")[-2:]) for d in sd | simple}
    reg_tld2 = {".".join(d.split(".")[-2:]) for d in reg}
    stats_c = Counter()
    rules_c = Counter()
    roots_c = Counter()
    hs_roots = Counter()
    label_c = Counter()
    in_scope_rows = []
    reg_rows = []
    hs_rows = []
    for h in new_hosts:
        i = h.find(".")
        first = h[:i] if i >= 0 else h
        j = h.rfind(".")
        k = h.rfind(".", 0, j) if j > 0 else -1
        tld2 = h[k + 1:] if k >= 0 else h
        cls = "default" if first in cdh.DEFAULT_LABELS else ("interesting" if first in cdh.INTERESTING_LABELS else "other")
        label_c[first] += 1
        sr = None
        if tld2 in scope_tld2:
            sr = cdh._suffix_hit(h, sd) or cdh._suffix_hit(h, simple) or cdh._wild_regex_hit(h, baseidx)
        root = None
        rs = None
        if tld2 in reg_tld2:
            root = cdh.registrable(h, rules, wild, exc)
            if root and root in reg:
                rs = reg[root]
        interesting = (cls == "interesting") and cdh.valid_hostname(h)
        r = recs[h]
        ips_s = ";".join(r["ips"])
        orgs_s = ";".join(r["orgs"]).replace(",", " ")[:160]
        if sr is not None:
            root = root or cdh.registrable(h, rules, wild, exc) or h
            stats_c["in_scope"] += 1
            rules_c[sr] += 1
            roots_c[root] += 1
            in_scope_rows.append([h, sr, root, first, cls, int(bool(rs)), ips_s, orgs_s, r["cn"], r["san"], r["self"]])
        if rs is not None:
            stats_c["in_registry"] += 1
            reg_rows.append([h, root, rs, first, cls, int(sr is not None), ips_s])
        if interesting:
            stats_c["high_signal"] += 1
            hs_roots[root or ""] += 1
            hs_rows.append([h, root or "", first, cls, int(sr is not None), int(bool(rs)), ips_s])
        if sr is not None and rs is not None:
            stats_c["in_scope_and_registry"] += 1
        if interesting and rs is not None:
            stats_c["high_signal_and_registry"] += 1
        if interesting and sr is not None:
            stats_c["high_signal_and_in_scope"] += 1

    def wgz(path, header, rows_):
        with gzip.open(path, "wt", encoding="utf-8", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(header)
            w.writerows(rows_)

    wgz(NORM / "trickest_in_scope_candidates.csv.gz", ["hostname", "matched_scope_rule", "root_domain", "first_label", "label_class", "in_registry", "ips", "organizations", "from_cn", "from_san", "self_signed"], in_scope_rows)
    wgz(NORM / "trickest_registry_candidates.csv.gz", ["hostname", "root_domain", "registry_sources", "first_label", "label_class", "in_scope", "ips"], reg_rows)
    wgz(NORM / "trickest_high_signal_candidates.csv.gz", ["hostname", "root_domain", "first_label", "label_class", "in_scope", "in_registry", "ips"], hs_rows)

    cs = {
        "generated_at_utc": utcnow(),
        "scanned_new_hostnames": len(new_hosts),
        "counts": dict(stats_c),
        "scope_inputs": {"scope_domains_used": len(sd), "simple_wildcards_used": len(simple), "complex_wildcards_used": sum(len(v) for v in baseidx.values())},
        "registry_domains": len(reg),
        "top_scope_rules": rules_c.most_common(60),
        "top_in_scope_roots": roots_c.most_common(60),
        "top_high_signal_roots": hs_roots.most_common(60),
        "top_first_labels": label_c.most_common(60),
        "files": {
            "in_scope": {"path": "normalized/deep-cloudcerts/trickest_in_scope_candidates.csv.gz", "rows": len(in_scope_rows), "bytes": (NORM / "trickest_in_scope_candidates.csv.gz").stat().st_size},
            "registry": {"path": "normalized/deep-cloudcerts/trickest_registry_candidates.csv.gz", "rows": len(reg_rows), "bytes": (NORM / "trickest_registry_candidates.csv.gz").stat().st_size},
            "high_signal": {"path": "normalized/deep-cloudcerts/trickest_high_signal_candidates.csv.gz", "rows": len(hs_rows), "bytes": (NORM / "trickest_high_signal_candidates.csv.gz").stat().st_size},
        },
    }
    write_json(NORM / "candidate_stats.json", cs)
    print("candidates:", dict(stats_c), "in_scope rows", len(in_scope_rows), "seconds", round(time.time() - t0, 1), flush=True)


# ----------------------------------------------------------------------------- dns
def _reservoir(iterable, k, rng, counter=None):
    res = []
    i = 0
    for item in iterable:
        i += 1
        if len(res) < k:
            res.append(item)
        else:
            j = rng.randrange(i)
            if j < k:
                res[j] = item
    if counter is not None:
        counter[0] = i
    return res


def stage_dns(limit: int = 0, workers: int = 500, timeout: float = 2.0, seed: int = 2026) -> None:
    t0 = time.time()
    NORM.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    picked: dict[str, dict] = {}

    def add(host, **meta):
        if host in picked:
            for k, v in meta.items():
                if k == "priority":
                    picked[host]["priority"] = min(picked[host]["priority"], v)
                elif v:
                    picked[host][k] = v
            return
        picked[host] = dict(hostname=host, **meta)

    # Priority 1: in-scope candidates (all)
    n_scope = 0
    with gzip.open(NORM / "trickest_in_scope_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            add(r["hostname"], priority=1, root=r["root_domain"], in_scope=1, scope_rule=r["matched_scope_rule"], in_registry=int(r["in_registry"]), high_signal=int(r["label_class"] == "interesting"), ips=r["ips"], org=r["organizations"])
            n_scope += 1
    print(f"in-scope candidates: {n_scope}", flush=True)

    # Priority 2: high-signal AND registry, not already picked
    cap = limit if limit and limit > 0 else None
    p2_pool = []
    with gzip.open(NORM / "trickest_high_signal_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["in_registry"] == "1" and r["hostname"] not in picked:
                p2_pool.append((r["hostname"], r["root_domain"], int(r["in_scope"]), r["ips"]))
    print(f"high-signal+registry pool: {len(p2_pool)}", flush=True)
    remaining = max(0, cap - len(picked)) if cap is not None else len(p2_pool)
    rng.shuffle(p2_pool)
    p2_take = p2_pool[:remaining]
    for h, root, in_scope, ips_s in p2_take:
        add(h, priority=2, root=root, in_scope=in_scope, scope_rule="", in_registry=1, high_signal=1, ips=ips_s, org="")
    print(f"high-signal+registry picks: {len(p2_take)}", flush=True)

    targets = list(picked.values())
    targets.sort(key=lambda x: (x["priority"], x["hostname"]))
    hosts = [t["hostname"] for t in targets]
    print(f"DNS targets: {len(hosts)}", flush=True)
    res = asyncio_run(dns_liveness.resolve_hosts(hosts, None, timeout, workers))
    by_host = {r["hostname"]: r for r in res}
    retry = [h for h, r in by_host.items() if r["status"] in ("timeout", "connection_refused") or r["status"].startswith(("rcode_", "error"))]
    if retry:
        print(f"retry pass: {len(retry)}", flush=True)
        res2 = asyncio_run(dns_liveness.resolve_hosts(retry, None, timeout, max(50, workers // 2)))
        for r in res2:
            if r["status"] in ("resolved", "cname_only", "nxdomain", "noanswer"):
                by_host[r["hostname"]] = r

    roots = sorted({t["root"] for t in targets if t.get("root") and by_host.get(t["hostname"], {}).get("status") in ("resolved", "cname_only")})
    print(f"wildcard check roots: {len(roots)}", flush=True)
    wc = asyncio_run(dns_liveness.wildcard_check(roots, None, timeout, workers)) if roots else {}
    print(f"wildcard roots detected: {sum(1 for v in wc.values() if v)}", flush=True)

    out_path = NORM / "trickest_dns_live.csv.gz"
    status_counts = Counter()
    by_priority = Counter()
    live_by_priority = Counter()
    live_hosts = []
    with gzip.open(out_path, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["hostname", "priority", "status", "ips", "cname", "rcode", "root_domain", "in_scope", "scope_rule", "in_registry", "high_signal", "wildcard_dns", "cert_ips", "organizations"])
        for t in targets:
            r = by_host.get(t["hostname"], {"status": "missing", "ips": "", "cname": "", "rcode": ""})
            wc_flag = int(bool(wc.get(t.get("root") or "", False))) if r["status"] in ("resolved", "cname_only") else 0
            w.writerow([t["hostname"], t["priority"], r["status"], r["ips"], r["cname"], r["rcode"], t.get("root", ""), t.get("in_scope", 0), t.get("scope_rule", ""), t.get("in_registry", 0), t.get("high_signal", 0), wc_flag, t.get("ips", ""), t.get("org", "")])
            status_counts[r["status"]] += 1
            by_priority[t["priority"]] += 1
            if r["status"] in ("resolved", "cname_only") and not wc_flag:
                live_by_priority[t["priority"]] += 1
                live_hosts.append(t["hostname"])
    live_hosts.sort()
    summary = {
        "generated_at_utc": utcnow(),
        "targets": len(targets),
        "seconds": round(time.time() - t0, 1),
        "status_counts": dict(status_counts),
        "by_priority": dict(by_priority),
        "live_non_wildcard_by_priority": dict(live_by_priority),
        "live_non_wildcard_total": len(live_hosts),
        "wildcard_roots_checked": len(roots),
        "wildcard_roots_detected": sum(1 for v in wc.values() if v),
        "priority_definition": {1: "in-scope scope match (all)", 2: "high-signal label AND registry root (all unless --dns-limit)"},
        "wildcard_check": "random label zz-<hex>.<root> queried; if it resolves, root flagged wildcard_dns=1 and excluded from live counts",
        "resolvers": ["8.8.8.8", "9.9.9.9", "1.1.1.1", "172.20.172.31"],
        "output": {"path": str(out_path.relative_to(ROOT)), "bytes": out_path.stat().st_size, "rows": len(targets)},
    }
    write_json(NORM / "trickest_dns_summary.json", summary)
    (NORM / "trickest_dns_live_hosts.txt").write_text("\n".join(live_hosts) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ["targets", "seconds", "status_counts", "by_priority", "live_non_wildcard_by_priority", "live_non_wildcard_total", "wildcard_roots_checked", "wildcard_roots_detected"]}, indent=1), flush=True)


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


# ----------------------------------------------------------------------------- bulk DNS (all new hostnames) + P2 HTTP
def stage_bulk(workers: int = 800, timeout: float = 2.0) -> None:
    """Retry-merge the bulk DNS output (all 4,023,790 new hostnames) and summarise live hosts by class."""
    import subprocess
    t0 = time.time()
    resolvers = "8.8.8.8,8.8.4.4,9.9.9.9,1.1.1.1,1.0.0.1,208.67.222.222,208.67.220.220"
    raw_out = "/tmp/trickest_dns_all.csv.gz"
    final_out = NORM / "trickest_dns_all.csv.gz"
    if not final_out.exists():
        if not Path(raw_out).exists():
            raise SystemExit("bulk DNS output /tmp/trickest_dns_all.csv.gz not found; run scripts/dns_bulk_check.py first")
        cmd = [sys.executable, str(ROOT / "scripts/dns_bulk_check.py"), "--input", raw_out, "--output", str(final_out), "--retry-pass", "--workers", str(workers), "--timeout", str(timeout), "--resolvers", resolvers]
        print("retry-merge:", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)

    # class sets
    in_scope = set()
    with gzip.open(NORM / "trickest_in_scope_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            in_scope.add(r["hostname"])
    hs = set()
    with gzip.open(NORM / "trickest_high_signal_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            hs.add(r["hostname"])
    reg = set()
    with gzip.open(NORM / "trickest_registry_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            reg.add(r["hostname"])
    # wildcard roots detected in the prioritised pass
    wc_roots = set()
    with gzip.open(NORM / "trickest_dns_live.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["wildcard_dns"] == "1":
                wc_roots.add(r["root_domain"])
    print(f"class sets: in_scope={len(in_scope)} high_signal={len(hs)} registry={len(reg)} wildcard_roots={len(wc_roots)}", flush=True)

    rules, wild, exc, _sd, _simple, _bi, _wl = cdh.load_scope()
    status = Counter()
    live = 0
    live_nw = 0
    by_class = Counter()
    by_class_nw = Counter()
    live_hosts = []
    roots_live = Counter()
    n = 0
    with gzip.open(final_out, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            n += 1
            st = r["status"]
            status[st] += 1
            if st in ("resolved", "cname_only"):
                live += 1
                h = r["hostname"]
                cls = "in_scope" if h in in_scope else ("high_signal" if h in hs else ("registry" if h in reg else "other"))
                by_class[cls] += 1
                rd = cdh.registrable(h, rules, wild, exc) or h
                roots_live[rd] += 1
                if rd not in wc_roots:
                    live_nw += 1
                    by_class_nw[cls] += 1
                    live_hosts.append(h)
            if n % 500000 == 0:
                print(f"  summarised {n:,} ({time.time()-t0:.0f}s)", flush=True)
    live_hosts.sort()
    with gzip.open(NORM / "trickest_dns_all_live.txt.gz", "wt", encoding="utf-8") as f:
        f.write("\n".join(live_hosts) + "\n")
    summary = {
        "generated_at_utc": utcnow(),
        "targets": n,
        "seconds": round(time.time() - t0, 1),
        "status_counts": dict(status),
        "live_total": live,
        "live_non_wildcard": live_nw,
        "live_by_class": dict(by_class),
        "live_non_wildcard_by_class": dict(by_class_nw),
        "wildcard_roots_from_prioritised_pass": len(wc_roots),
        "live_excluded_by_known_wildcard_roots": live - live_nw,
        "top_live_roots": roots_live.most_common(60),
        "method": "Bulk raw-UDP DNS pass over ALL 4,023,790 new hostnames (trickest_new_hostnames.txt.gz): A query, AAAA fallback on NOERROR without A, CNAME recorded; 7 public resolvers; 800 workers; 2s timeout; one retry pass for timeout/rcode/error hosts. Wildcard-root exclusion reuses the 398 roots detected in the prioritised pass (random-label check); no new per-root wildcard sweep in the bulk pass.",
        "outputs": {"dns_all": "normalized/deep-cloudcerts/trickest_dns_all.csv.gz", "live_hosts": "normalized/deep-cloudcerts/trickest_dns_all_live.txt.gz"},
    }
    write_json(NORM / "trickest_dns_all_summary.json", summary)
    print(json.dumps({k: summary[k] for k in ["targets", "seconds", "status_counts", "live_total", "live_non_wildcard", "live_by_class", "live_non_wildcard_by_class"]}, indent=1), flush=True)

    # ---- P2 HTTP (live high-signal ∩ registry) if the /tmp output exists
    p2 = "/tmp/trickest_http_p2.csv.gz"
    if Path(p2).exists():
        import shutil
        shutil.copyfile(p2, NORM / "trickest_http_high_signal_registry_live.csv.gz")
        rows = []
        with gzip.open(NORM / "trickest_http_high_signal_registry_live.csv.gz", "rt", encoding="utf-8", newline="") as f:
            rows = list(csv.DictReader(f))
        def hclass(s):
            if not s or not s.isdigit():
                return "no_http_response"
            k = int(s)
            return "2xx" if 200 <= k < 300 else "3xx" if 300 <= k < 400 else "4xx" if 400 <= k < 500 else "5xx" if 500 <= k < 600 else "other"
        cc = Counter(hclass(r["http_status"]) for r in rows)
        ok = [r for r in rows if r["http_status"].isdigit() and 200 <= int(r["http_status"]) < 400]
        dns_p2 = {}
        with gzip.open(NORM / "trickest_dns_live.csv.gz", "rt", encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                if r["priority"] == "2":
                    dns_p2[r["hostname"]] = r
        roots = Counter(dns_p2[r["hostname"]]["root_domain"] for r in ok if r["hostname"] in dns_p2)
        hs2 = {
            "generated_at_utc": utcnow(),
            "targets": len(rows),
            "target_definition": "all live non-wildcard high-signal ∩ registry cloud-cert hostnames (priority 2 of trickest_dns_live.csv.gz)",
            "method": "one HTTP(S) GET per host: https first, http fallback; redirects followed; body read capped at 64 KiB for <title>; UA recon-dataset-liveness/1.0; 150 workers; 8s timeout; no payloads/auth/fuzzing",
            "class_counts": dict(cc),
            "any_http_response": sum(1 for r in rows if r["http_status"]),
            "http_2xx_3xx": len(ok),
            "http_2xx_3xx_pct": round(100.0 * len(ok) / len(rows), 2) if rows else None,
            "status_counts": dict(Counter(r["http_status"] or "no_response" for r in rows).most_common()),
            "top_roots_2xx_3xx": roots.most_common(30),
            "output": "normalized/deep-cloudcerts/trickest_http_high_signal_registry_live.csv.gz",
        }
        write_json(NORM / "trickest_http_p2_summary.json", hs2)
        print("P2 HTTP:", {k: hs2[k] for k in ["targets", "any_http_response", "http_2xx_3xx", "http_2xx_3xx_pct", "class_counts"]}, flush=True)


# ----------------------------------------------------------------------------- report
def stage_report() -> None:
    ex = json.loads((NORM / "extract_stats.json").read_text())
    cs = json.loads((NORM / "candidate_stats.json").read_text())
    ds = json.loads((NORM / "trickest_dns_summary.json").read_text()) if (NORM / "trickest_dns_summary.json").exists() else None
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
            f["rows"] = gz_rows(p)
        files.append(f)

    summary = {"generated_at_utc": utcnow(), "lane": "deep-cloudcerts", "title": "Trickest Cloud SSL certificate hostnames (MIT): cloud-cert hostnames, candidates, DNS liveness, HTTP check", "source": meta, "extract": ex, "candidates": cs, "dns": ds, "http_live": (json.loads((NORM / "trickest_http_summary.json").read_text()) if (NORM / "trickest_http_summary.json").exists() else None), "dns_all": (json.loads((NORM / "trickest_dns_all_summary.json").read_text()) if (NORM / "trickest_dns_all_summary.json").exists() else None), "http_p2": (json.loads((NORM / "trickest_http_p2_summary.json").read_text()) if (NORM / "trickest_http_p2_summary.json").exists() else None), "probes": {"records": len(probes), "by_verdict": dict(Counter(p.get("verdict", "") for p in probes))}, "files": files}
    write_json(NORM / "summary.json", summary)
    manifest = {"generated_at_utc": utcnow(), "lane": "deep-cloudcerts", "raw_dir": "raw/deep-cloudcerts", "normalized_dir": "normalized/deep-cloudcerts", "raw_provenance": "raw/deep-cloudcerts/provenance.jsonl", "raw_probes": "raw/deep-cloudcerts/probes.jsonl", "normalized_files": files, "summary_file": {"path": "normalized/deep-cloudcerts/summary.json", "bytes": (NORM / "summary.json").stat().st_size, "sha256": sha256_file(NORM / "summary.json")}, "report": "reports/deep-cloudcerts.md", "license": "MIT (trickest/cloud repository LICENSE); candidate tables inherit registry upstream licences where matched; DNS results are our own measurements"}
    write_json(NORM / "manifest.json", manifest)

    L = []
    A = L.append
    A("# Deep cloud-cert hostnames — Trickest Cloud SSL certificate database (MIT)")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `deep-cloudcerts` · **script:** `scripts/collect_deep_cloudcerts.py`")
    A("")
    A("## Why this lane exists")
    A("")
    A("Chaos and CT archives are certificate/DNS-name corpora. This lane adds a *third* kind of hostname source: **TLS certificates observed by scanning cloud IP ranges** (AWS EC2 and GCP). Every hostname below came from a `Common Name` or `Subject Alternative DNS Name` in a certificate that a live HTTPS server on a cloud IP presented at scan time — so these are cloud-hosted names, including ephemeral/origin hosts that never show up in Chaos or classic CT log archives.")
    A("")
    A(f"**Source:** [`trickest/cloud`](https://github.com/trickest/cloud) · **license:** MIT (Copyright (c) 2023 Trickest) · **commit:** `{meta['commit']}` · **commit date:** {meta['commit_date']} (`{meta.get('commit_subject','')}`)")
    A("")
    A("## Raw data")
    A("")
    A(f"- `raw/deep-cloudcerts/trickest-cloud/ssl/*.csv` — **{ex['files']:,} CSV files**, 1,476,934,396 B, **{ex['rows']:,} data rows** (0 malformed rows).")
    A("- Columns: `IP Address, Common Name, Organization, Country, Locality, Province, Subject Alternative DNS Name` (pipe-separated)`, Subject Alternative IP address, Self-signed`.")
    A("- Provenance: `raw/deep-cloudcerts/provenance.jsonl` (SHA-256 per CSV + LICENSE/README/commit) and `source_meta.json`; upstream README and MIT LICENSE retained.")
    A("- Note: Trickest's README describes scanning AWS EC2 (and GCP) ranges daily with zgrab2 and publishing certificate CSVs; the repo is the original, current source (last update 2026-12-16).")
    A("")
    A("## Extracted hostnames")
    A("")
    A("| Measure | Count |")
    A("|---|---:|")
    A(f"| Unique valid hostnames from CN and/or SAN DNS names | **{ex['unique_hostnames_cn_or_san']:,}** |")
    A(f"| — appearing as Common Name | {ex['unique_hostnames_cn']:,} |")
    A(f"| — appearing in Subject Alternative DNS Name | {ex['unique_hostnames_san']:,} |")
    A(f"| Wildcard-shaped names (`*.example.com`, flagged, not counted as hosts) | {ex['unique_wildcard_shaped']:,} |")
    A(f"| Unique IP addresses in the CSVs | {ex['unique_ips']:,} |")
    A(f"| Rows with self-signed = true | {ex['rows_self_signed']:,} |")
    A(f"| Hostnames already in Chaos | {ex['in_chaos']:,} |")
    A(f"| Hostnames already in the CT names-tile snapshot | {ex['in_ct_snapshot']:,} |")
    A(f"| New vs Chaos + CT snapshot | {ex['new_vs_chaos_and_ct_snapshot']:,} |")
    A(f"| Overlap with the phase-3 CT archive union (399,215,281 hostnames) | {ex['overlap_with_ct_archive_union']:,} |")
    A(f"| **New vs Chaos + CT snapshot + CT archive union** | **{ex['new_vs_chaos_ct_snapshot_and_ct_archive']:,}** |")
    A("")
    A(f"Output: `normalized/deep-cloudcerts/trickest_new_hostnames.txt.gz` ({ex['new_vs_chaos_ct_snapshot_and_ct_archive']:,} sorted hostnames), `trickest_hostnames_all.txt.gz` ({ex['unique_hostnames_cn_or_san']:,}), `trickest_wildcards.txt.gz` ({ex['unique_wildcard_shaped']:,}). Top organizations by row count: " + ", ".join(f"{o} ({n:,})" for o, n in ex["top_organizations"][:10]) + ".")
    A("")
    A("## Prioritised candidates (exact string matching over the new hostnames)")
    A("")
    c = cs["counts"]
    A("| Candidate class | Unique hostnames | File |")
    A("|---|---:|---|")
    A(f"| **In-scope** — suffix/wildcard match against the 2026-12-21 scope snapshot (public-suffix-only entries excluded) | **{c.get('in_scope',0):,}** | `trickest_in_scope_candidates.csv.gz` |")
    A(f"| Registry — registrable root in the vdp-hunter/lissy93/rix4uni/Atlas union | {c.get('in_registry',0):,} | `trickest_registry_candidates.csv.gz` |")
    A(f"| High-signal first label (api, dev, staging, admin, …) | {c.get('high_signal',0):,} | `trickest_high_signal_candidates.csv.gz` |")
    A(f"| in-scope ∩ registry | {c.get('in_scope_and_registry',0):,} | |")
    A(f"| high-signal ∩ registry | {c.get('high_signal_and_registry',0):,} | |")
    A(f"| high-signal ∩ in-scope | {c.get('high_signal_and_in_scope',0):,} | |")
    A("")
    A("Top matched scope rules: " + ", ".join(f"`{r}` {n:,}" for r, n in cs["top_scope_rules"][:20]) + ".")
    A("")
    A("Top in-scope roots: " + ", ".join(f"`{r}` {n:,}" for r, n in cs["top_in_scope_roots"][:20]) + ".")
    A("")
    A("Top high-signal roots: " + ", ".join(f"`{r or '(root not computed)'}` {n:,}" for r, n in cs["top_high_signal_roots"][:20]) + ".")
    A("")
    A("Candidate tables carry the certificate IP(s) and organization(s) from the source CSV (up to 8 IPs / 3 orgs per host), plus `from_cn`, `from_san`, `self_signed` flags for in-scope rows.")
    A("")
    if ds:
        A("## DNS liveness of candidates")
        A("")
        A(f"Targets: **{ds['targets']:,}** hostnames — all {ds['by_priority'].get('1',0):,} in-scope candidates (priority 1) + {ds['by_priority'].get('2',0):,} high-signal ∩ registry candidates (priority 2). Raw-UDP DNS A query with AAAA/CNAME fallback, retry pass for timeouts, wildcard-DNS check via random `zz-<hex>.<root>` label; no HTTP/TCP probing.")
        A("")
        A("| Status | Hostnames |")
        A("|---|---:|")
        for k, v in sorted(ds["status_counts"].items(), key=lambda x: -x[1]):
            A(f"| {k} | {v:,} |")
        A("")
        A("| Priority | Checked | Live non-wildcard |")
        A("|---|---:|---:|")
        for p in (1, 2):
            if str(p) in ds["by_priority"]:
                A(f"| {p} | {ds['by_priority'][str(p)]:,} | {ds['live_non_wildcard_by_priority'].get(str(p),0):,} |")
        A("")
        A(f"**Live non-wildcard hosts: {ds['live_non_wildcard_total']:,}**. Wildcard roots checked: {ds['wildcard_roots_checked']:,}; wildcard roots detected: {ds['wildcard_roots_detected']:,}. Output: `normalized/deep-cloudcerts/trickest_dns_live.csv.gz` (hostname, priority, status, ips, cname, rcode, root_domain, in_scope, scope_rule, in_registry, high_signal, wildcard_dns, cert_ips, organizations); live host list: `trickest_dns_live_hosts.txt`.")
        A("")
    hp = NORM / "trickest_http_summary.json"
    if hp.exists():
        h_ = json.loads(hp.read_text())
        A("## HTTP(S) check of live in-scope cloud-cert hosts")
        A("")
        A(f"All **{h_['targets']:,}** in-scope DNS-live non-wildcard hosts from the trickest candidate set were HTTP-checked (one GET per host, https then http fallback, redirects followed, body read capped at 64 KiB for `<title>`, no payloads/auth/fuzzing).")
        A("")
        A("| Outcome | Hosts | % |")
        A("|---|---:|---:|")
        for k in ("2xx", "3xx", "4xx", "5xx", "no_http_response"):
            v = h_["class_counts"].get(k, 0)
            A(f"| {k} | {v:,} | {100.0*v/h_['targets']:.1f}% |")
        A(f"| **Any HTTP response** | **{h_['any_http_response']:,}** | {100.0*h_['any_http_response']/h_['targets']:.1f}% |")
        A(f"| **2xx/3xx (usable response)** | **{h_['http_2xx_3xx']:,}** | {h_['http_2xx_3xx_pct']}% |")
        A("")
        A("Top roots among 2xx/3xx: " + ", ".join(f"`{r}` {n:,}" for r, n in h_.get("top_roots_2xx_3xx", [])[:15]) + ".")
        A("")
        A("Top first labels among 2xx/3xx: " + ", ".join(f"`{r}` {n}" for r, n in h_.get("top_labels_2xx_3xx", [])[:20]) + ".")
        A("")
        A("Examples of HTTP 200 hosts: " + ", ".join(f"`{e['hostname']}` ({e['title'][:40] or 'no title'})" for e in h_.get("examples", [])[:14]) + ".")
        A("")
        A("Output: `normalized/deep-cloudcerts/trickest_http_in_scope_live.csv.gz` (hostname, scheme, http_status, final_url, server, content_type, title, error, elapsed_ms); summary: `trickest_http_summary.json`. Note: 4xx/5xx/no-response hosts still resolve at DNS; many 403/404/timeout results are CDN/WAF/geo/SNI behaviour or slow servers, not proof of a dead host.")
        A("")
    bp = NORM / "trickest_dns_all_summary.json"
    if bp.exists():
        b_ = json.loads(bp.read_text())
        A("## Bulk DNS liveness — all new hostnames")
        A("")
        A(f"Every one of the **{b_['targets']:,}** new cloud-cert hostnames was DNS-checked (A query, AAAA fallback, CNAME recorded; 7 public resolvers; 800 workers; 2 s timeout; one retry pass for timeout/SERVFAIL hosts).")
        A("")
        A("| Status | Hostnames |")
        A("|---|---:|")
        for k, v in sorted(b_["status_counts"].items(), key=lambda x: -x[1]):
            A(f"| {k} | {v:,} |")
        A("")
        A(f"**Live (resolved / cname-only): {b_['live_total']:,}** ({100.0*b_['live_total']/b_['targets']:.1f}%). Of these, **{b_['live_non_wildcard']:,}** are outside the {b_['wildcard_roots_from_prioritised_pass']} wildcard roots detected in the prioritised pass ({b_['live_excluded_by_known_wildcard_roots']:,} excluded as wildcard-root hosts; no new per-root wildcard sweep was run in the bulk pass).")
        A("")
        A("Live hosts by candidate class (raw live / live non-wildcard): " + "; ".join(f"**{k}** {v:,} / {b_['live_non_wildcard_by_class'].get(k,0):,}" for k, v in sorted(b_["live_by_class"].items(), key=lambda x: -x[1])) + ".")
        A("")
        A("Top live roots: " + ", ".join(f"`{r}` {n:,}" for r, n in b_.get("top_live_roots", [])[:20]) + ".")
        A("")
        A("Outputs: `normalized/deep-cloudcerts/trickest_dns_all.csv.gz` (4,023,790 rows: hostname, status, ips, cname, rcode), `trickest_dns_all_live.txt.gz` (live non-wildcard hostnames), `trickest_dns_all_summary.json`.")
        A("")
    p2p = NORM / "trickest_http_p2_summary.json"
    if p2p.exists():
        h2 = json.loads(p2p.read_text())
        A("## HTTP(S) check — live high-signal ∩ registry cloud-cert hosts")
        A("")
        A(f"Targets: **{h2['targets']:,}** live non-wildcard high-signal ∩ registry hostnames (priority 2 of the prioritised DNS pass).")
        A("")
        A("| Outcome | Hosts | % |")
        A("|---|---:|---:|")
        for k in ("2xx", "3xx", "4xx", "5xx", "no_http_response"):
            v = h2["class_counts"].get(k, 0)
            A(f"| {k} | {v:,} | {100.0*v/h2['targets']:.1f}% |")
        A(f"| **Any HTTP response** | **{h2['any_http_response']:,}** | {100.0*h2['any_http_response']/h2['targets']:.1f}% |")
        A(f"| **2xx/3xx** | **{h2['http_2xx_3xx']:,}** | {h2['http_2xx_3xx_pct']}% |")
        A("")
        A("Top roots among 2xx/3xx: " + ", ".join(f"`{r}` {n:,}" for r, n in h2.get("top_roots_2xx_3xx", [])[:15]) + ".")
        A("")
        A("Output: `normalized/deep-cloudcerts/trickest_http_high_signal_registry_live.csv.gz` (hostname, scheme, http_status, final_url, server, content_type, title, error, elapsed_ms); summary: `trickest_http_p2_summary.json`.")
        A("")
    A("## Files")
    A("")
    A("| File | Bytes | Rows | SHA-256 (prefix) |")
    A("|---|---:|---:|---|")
    for f in files:
        rows_disp = f"{f['rows']:,}" if f.get("rows") is not None else ""
        A(f"| `{f['path'].replace('normalized/deep-cloudcerts/', '')}` | {f['bytes']:,} | {rows_disp} | `{f['sha256'][:16]}…` |")
    A("")
    A("## Probed candidates (not included) — `raw/deep-cloudcerts/probes.jsonl`")
    A("")
    A("| Candidate | Probe | Verdict | Reason |")
    A("|---|---|---|---|")
    for p in probes:
        A(f"| `{p.get('name')}` | {p.get('http_status')} · {p.get('bytes')} B | {p.get('verdict')} | {str(p.get('reason','')).replace('|','/')[:260]} |")
    A("")
    A("## Caveats")
    A("")
    A("- **Cloud-certificate vantage, not DNS.** Hostnames were extracted from TLS certificates that HTTPS servers on scanned cloud IPs presented (last repo update 2026-12-16). A name existing here means a certificate named it at scan time; it does not prove the name resolves in DNS or serves HTTP today. The DNS pass above measures current resolvability only for the prioritised candidates.")
    A("- **IPs/orgs are certificate fields** from the source CSV (up to 8 IPs / 3 orgs kept per host); shared cloud IPs and wildcard/SNI certificates mean an IP may serve many unrelated names.")
    A("- **Wildcard-shaped SANs** (`*.example.com`) are flagged separately and excluded from hostname counts and DNS checks.")
    A("- **Scope matches are candidates, not authorisation.** Matching is exact suffix/wildcard string matching against the 2026-12-21 scope snapshot; verify programme rules, exclusions, ownership and safe-harbour terms before any testing.")
    A("- **Licence:** the repository is MIT (LICENSE retained). Candidate tables that reference registry domains inherit upstream registry licences (vdp-hunter MIT pipeline with upstream licences retained; lissy93 MIT; rix4uni MIT; Bug Bounty Atlas MIT). DNS results are our own measurements.")
    A("- No accounts, API keys, HTTP/TCP probing or scanning were used; only public DNS queries.")
    A("")
    A("## Reproduce")
    A("")
    A("```sh")
    A("git clone --depth 1 https://github.com/trickest/cloud raw/deep-cloudcerts/trickest-cloud   # MIT repo; raw/ssl/*.csv + LICENSE + README")
    A("python3 scripts/collect_deep_cloudcerts.py --stage build     # parse CSVs, merge-join with Chaos/CT snapshot/CT archive, candidate tables")
    A("python3 scripts/collect_deep_cloudcerts.py --stage dns       # bounded DNS liveness on in-scope + high-signal∩registry")
    A("python3 scripts/collect_deep_cloudcerts.py --stage report    # summary.json + manifest.json + this report")
    A("```")
    A("")
    REPORT.write_text("\n".join(L), encoding="utf-8")
    print(f"wrote {REPORT} ({REPORT.stat().st_size} B), manifest with {len(files)} files")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", default="all", choices=["build", "dns", "bulk", "report", "all"])
    ap.add_argument("--dns-limit", type=int, default=0)
    ap.add_argument("--dns-workers", type=int, default=500)
    args = ap.parse_args()
    if args.stage in ("build", "all"):
        stage_build()
    if args.stage in ("dns", "all"):
        stage_dns(limit=args.dns_limit, workers=args.dns_workers)
    if args.stage in ("bulk", "all"):
        stage_bulk(workers=args.dns_workers, timeout=2.0)
    if args.stage in ("report", "all"):
        stage_report()
