#!/usr/bin/env python3
"""Bug-bounty liveness probe lane: DNS summary, HTTP target scheduling, result aggregation.

Pipeline (raw probe outputs under normalized/bugbounty-probe/):
  1. scripts/dns_bulk_check.py --input normalized/bugbounty/in_scope_valid_nonwildcard_hostnames.txt.gz \
        --output normalized/bugbounty-probe/dns_all.csv.gz --workers 800 --timeout 2
     (+ --retry-pass merge, then replace dns_all.csv.gz with the merged file)
  2. python3 scripts/build_bugbounty_probe.py --stage dns-summary
     -> dns_stats.json, dns_live_nonwildcard_hosts.txt.gz, http_targets_nonwildcard.tsv.gz,
        http_targets_wildcard_sample.tsv.gz
  3. /tmp/probe-venv/bin/python scripts/probe_http_bulk.py --input ... --output ...
     -> http_high_signal.csv.gz, http_nonwildcard.csv.gz, http_wildcard_sample.csv.gz
  4. python3 scripts/build_bugbounty_probe.py --stage report
     -> http_stats.json, summary.json, manifest.json, reports/bugbounty-probe.md

This script does not send any network traffic itself.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import ipaddress
import json
import os
import random
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NORM = ROOT / "normalized" / "bugbounty-probe"
REPORT = ROOT / "reports" / "bugbounty-probe.md"
SORTTMP = "/tmp/sorttmp"
_GSORT = "/opt/homebrew/opt/coreutils/libexec/gnubin/sort"
SORT_BASE = [_GSORT, "--parallel=4", "-S", "2G"] if os.path.exists(_GSORT) else ["sort", "-S", "2G"]

sys.path.insert(0, str(ROOT / "scripts"))
import collect_deep_hidden as cdh

LIVE_STATUSES = ("resolved", "cname_only")
SAMPLE_PER_WILDCARD_ROOT = 25


def pick_public_ip(ips: str) -> str:
    vals = [x.strip() for x in (ips or "").split(";") if x.strip()]
    for v in [x for x in vals if ":" not in x] + vals:
        try:
            if ipaddress.ip_address(v).is_global:
                return v
        except Exception:
            continue
    return ""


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


def gz_csv_rows(p: Path) -> int:
    with gzip.open(p, "rt", encoding="utf-8", newline="") as f:
        return sum(1 for _ in csv.reader(f)) - 1


def load_wildcard_roots() -> set:
    w = set()
    with gzip.open(NORM / "wildcard_roots.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["status"] in LIVE_STATUSES:
                w.add(r["root_domain"])
    return w


def load_high_signal() -> set:
    hs = set()
    with gzip.open(ROOT / "normalized/bugbounty/high_signal_in_scope_hostnames.txt.gz", "rt", encoding="utf-8") as f:
        for ln in f:
            hs.add(ln.strip())
    return hs


def stage_dns_summary():
    t0 = time.time()
    rules, wild, exc, sd, simple, baseidx, wl = cdh.load_scope()
    wild_roots = load_wildcard_roots()
    hs_set = load_high_signal()
    dns_path = NORM / "dns_all.csv.gz"
    status_counts = Counter()
    status_wild = Counter()
    status_nonwild = Counter()
    live_nonwild = defaultdict(list)  # root -> [(host, ips)]
    wc_reservoir = {}  # root -> [count, sample list]
    wc_total = 0
    wc_live = 0
    wc_live_hs = 0
    nonwild_total = 0
    live_nonpublic = 0
    hs_total = 0
    hs_live = 0
    hs_live_nonwild = 0
    hs_live_wild = 0
    n = 0
    rng = random.Random(20261224)
    with gzip.open(dns_path, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            n += 1
            h = r["hostname"]
            st = r["status"]
            status_counts[st] += 1
            root = cdh.registrable(h, rules, wild, exc) or h
            is_wild = root in wild_roots
            is_live = st in LIVE_STATUSES
            if is_wild:
                wc_total += 1
                status_wild[st] += 1
            else:
                nonwild_total += 1
                status_nonwild[st] += 1
            is_hs = h in hs_set
            if is_hs:
                hs_total += 1
                if is_live:
                    hs_live += 1
                    if is_wild:
                        hs_live_wild += 1
                    else:
                        hs_live_nonwild += 1
            if is_live:
                pub = pick_public_ip(r["ips"])
                if is_wild:
                    wc_live += 1
                    if is_hs:
                        wc_live_hs += 1
                    elif pub:
                        ent = wc_reservoir.get(root)
                        if ent is None:
                            wc_reservoir[root] = [1, [(h, pub)]]
                        else:
                            ent[0] += 1
                            if len(ent[1]) < SAMPLE_PER_WILDCARD_ROOT:
                                ent[1].append((h, pub))
                            else:
                                j = rng.randrange(ent[0])
                                if j < SAMPLE_PER_WILDCARD_ROOT:
                                    ent[1][j] = (h, pub)
                    elif not is_hs:
                        live_nonpublic += 1
                elif pub:
                    live_nonwild[root].append((h, pub))
                else:
                    live_nonpublic += 1
            if n % 1000000 == 0:
                print(f"  dns-summary {n:,} rows ({time.time()-t0:.0f}s)", flush=True)

    # sorted live non-wildcard hostname list
    all_live_hosts = []
    for root, items in live_nonwild.items():
        for h, _ in items:
            all_live_hosts.append(h)
    all_live_hosts.sort()
    with gzip.open(NORM / "dns_live_nonwildcard_hosts.txt.gz", "wt", encoding="utf-8") as f:
        for h in all_live_hosts:
            f.write(h + "\n")
    n_live_nonwild = len(all_live_hosts)

    # round-robin interleaved targets across roots
    roots_sorted = sorted(live_nonwild, key=lambda r: (-len(live_nonwild[r]), r))
    lists = [live_nonwild[r] for r in roots_sorted]
    idx = [0] * len(lists)
    written = 0
    with gzip.open(NORM / "http_targets_nonwildcard.tsv.gz", "wt", encoding="utf-8") as f:
        while True:
            progressed = False
            for i, root in enumerate(roots_sorted):
                j = idx[i]
                if j < len(lists[i]):
                    h, ips = lists[i][j]
                    f.write(f"{h}\t{root}\t{ips}\n")
                    idx[i] = j + 1
                    written += 1
                    progressed = True
            if not progressed:
                break
    assert written == n_live_nonwild

    # wildcard sample targets
    sample_items = []
    for root in sorted(wc_reservoir):
        for h, ips in wc_reservoir[root][1]:
            sample_items.append((h, root, ips))
    # round robin by root
    by_root = defaultdict(list)
    for h, root, ips in sample_items:
        by_root[root].append((h, ips))
    sroots = sorted(by_root, key=lambda r: (-len(by_root[r]), r))
    sidx = [0] * len(sroots)
    swritten = 0
    with gzip.open(NORM / "http_targets_wildcard_sample.tsv.gz", "wt", encoding="utf-8") as f:
        while True:
            progressed = False
            for i, root in enumerate(sroots):
                j = sidx[i]
                if j < len(by_root[root]):
                    h, ips = by_root[root][j]
                    f.write(f"{h}\t{root}\t{ips}\n")
                    sidx[i] = j + 1
                    swritten += 1
                    progressed = True
            if not progressed:
                break

    limits = {r: max(16, min(48, 12 + len(live_nonwild[r]) // 4000)) for r in roots_sorted}
    write_json(NORM / "per_root_limits.json", limits)

    stats = {
        "generated_at_utc": utcnow(),
        "targets_total": n,
        "status_counts": dict(status_counts.most_common()),
        "live_total": status_counts.get("resolved", 0) + status_counts.get("cname_only", 0),
        "wildcard_roots_detected": len(wild_roots),
        "hosts_under_wildcard_roots": wc_total,
        "hosts_under_nonwildcard_roots": nonwild_total,
        "status_under_wildcard_roots": dict(status_wild.most_common()),
        "status_under_nonwildcard_roots": dict(status_nonwild.most_common()),
        "live_under_wildcard_roots": wc_live,
        "live_under_nonwildcard_roots": n_live_nonwild,
        "live_under_nonwildcard_roots_public_ip": n_live_nonwild,
        "live_skipped_non_public_ip": live_nonpublic,
        "live_nonwildcard_high_signal": hs_live_nonwild,
        "live_wildcard_high_signal": hs_live_wild,
        "high_signal_total": hs_total,
        "high_signal_live": hs_live,
        "wildcard_sample_hosts": swritten,
        "wildcard_sample_per_root": SAMPLE_PER_WILDCARD_ROOT,
        "roots_with_live_nonwildcard_hosts": len(roots_sorted),
        "top_live_nonwildcard_roots": [{"root_domain": r, "live_hosts": len(live_nonwild[r])} for r in roots_sorted[:40]],
        "seconds": round(time.time() - t0, 1),
        "notes": {
            "wildcard_roots": "random-label DNS check zz-<12hex>.<root> per in-scope registrable root; roots returning resolved/cname_only flagged wildcard",
            "live": "status resolved or cname_only from raw-UDP bulk DNS",
            "nonwildcard": "root not in wildcard_roots; full HTTP probing applies to these live hosts",
            "wildcard": "hosts under wildcard-DNS roots: DNS liveness is not evidence; high-signal hosts probed in http_high_signal.csv.gz; bounded random sample (<=25/root) probed in http_wildcard_sample.csv.gz",
        },
    }
    write_json(NORM / "dns_stats.json", stats)
    print(f"dns-summary done: targets {n:,}, live total {stats['live_total']:,}, live nonwildcard {n_live_nonwild:,}, wildcard sample {swritten:,}; {time.time()-t0:.0f}s", flush=True)


# --------------------------------------------------------------------------- report
def agg_http(path: Path, label: str):
    n = 0
    resp = 0
    status = Counter()
    err = Counter()
    scheme = Counter()
    servers = Counter()
    tech = Counter()
    tls = Counter()
    titles = Counter()
    title_nonempty = 0
    err_top = Counter()
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            n += 1
            if r["http_status"]:
                resp += 1
                status[r["http_status"]] += 1
                scheme[r["scheme"]] += 1
                servers[(r["server"] or "")[:60]] += 1
                for t in r["tech"].split(";"):
                    if t:
                        tech[t] += 1
                if r["tls_version"]:
                    tls[r["tls_version"]] += 1
                if r["title"]:
                    title_nonempty += 1
                    titles[r["title"][:120]] += 1
            else:
                e = r["error"] or "none"
                err["no_http_response"] += 1
                err_top[e[:80]] += 1
    return {
        "label": label,
        "rows": n,
        "responded": resp,
        "no_http_response": n - resp,
        "responded_pct": round(100.0 * resp / n, 1) if n else 0,
        "status_counts": dict(status.most_common()),
        "scheme_counts": dict(scheme.most_common()),
        "tls_version_counts": dict(tls.most_common()),
        "top_servers": dict(servers.most_common(30)),
        "top_tech": dict(tech.most_common(60)),
        "title_nonempty": title_nonempty,
        "top_titles": dict(titles.most_common(25)),
        "no_response_errors": dict(err_top.most_common(20)),
    }


def stage_report():
    dns = json.loads((NORM / "dns_stats.json").read_text())
    hsp = NORM / "http_high_signal.csv.gz"
    nwp = NORM / "http_nonwildcard_sample.csv.gz"
    wcp = NORM / "http_wildcard_sample.csv.gz"
    stats = {"generated_at_utc": utcnow(), "dns": dns}
    for key, p, label in [("high_signal", hsp, "all high-signal in-scope live hosts with a public IP (non-wildcard + wildcard high-signal)"),
                          ("nonwildcard_sample", nwp, "non-wildcard live-host sample covering all 6,530 live roots: 10,000 round-robin hosts from the first 4.01M DNS slice + 2,671 one-per-root hosts for the remaining roots"),
                          ("wildcard_sample", wcp, "bounded random sample under wildcard-DNS roots (<=25/root, non-high-signal)")]:
        if p.exists():
            try:
                stats[key] = agg_http(p, label)
            except Exception as e:
                stats[key] = {"label": label, "error": repr(e)}
        else:
            stats[key] = {"label": label, "missing": True}
    write_json(NORM / "http_stats.json", stats)

    files = []
    for p in sorted(NORM.iterdir()):
        if not p.is_file() or p.name in ("manifest.json", "summary.json"):
            continue
        f = {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        if p.name.endswith(".csv.gz"):
            f["rows"] = gz_csv_rows(p)
        elif p.name.endswith(".txt.gz") or p.name.endswith(".tsv.gz"):
            f["rows"] = gz_line_count(p)
        files.append(f)
    summary = {
        "generated_at_utc": utcnow(),
        "lane": "bugbounty-probe",
        "title": "Bug-bounty liveness probe: wildcard DNS check, bulk DNS for all in-scope hosts, async HTTP(S) homepage probe (status, title, server, tech, TLS)",
        "dns": dns,
        "http": {k: stats[k] for k in ("high_signal", "nonwildcard_sample", "wildcard_sample")},
        "files": files,
    }
    write_json(NORM / "summary.json", summary)
    manifest = {
        "generated_at_utc": utcnow(),
        "lane": "bugbounty-probe",
        "raw_dir": None,
        "normalized_dir": "normalized/bugbounty-probe",
        "normalized_files": files,
        "summary_file": {"path": "normalized/bugbounty-probe/summary.json", "bytes": (NORM / "summary.json").stat().st_size, "sha256": sha256_file(NORM / "summary.json")},
        "report": "reports/bugbounty-probe.md",
        "note": "Liveness probe outputs derived from normalized/bugbounty in-scope hosts: wildcard-root detection, raw-UDP DNS (dns_bulk_check.py), aiohttp direct-IP homepage GET (probe_http_bulk.py: one GET per host, HTTPS then HTTP fallback, <=5 same-host redirects, 64 KiB body cap, no payloads/auth/fuzzing).",
    }
    write_json(NORM / "manifest.json", manifest)

    L = []
    A = L.append
    A("# Bug-bounty subdomain liveness probe — DNS, HTTP status, title, server and tech fingerprints")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `bugbounty-probe` · **scripts:** `scripts/dns_bulk_check.py`, `scripts/probe_http_bulk.py`, `scripts/build_bugbounty_probe.py`")
    A("")
    A("Targets: the clean in-scope bug-bounty hostname list (`normalized/bugbounty/in_scope_valid_nonwildcard_hostnames.txt.gz`, 10,423,097 valid non-wildcard hostnames; includes 7,696 apex hosts). Method: one wildcard-DNS random-label check per registrable root; raw-UDP bulk DNS A/AAAA for every host; one HTTP(S) GET per live host under non-wildcard roots (HTTPS first, HTTP fallback, same-host redirects followed, body capped at 64 KiB for `<title>` and tech signals; no payloads/auth/fuzzing).")
    A("")
    A("## DNS liveness (all targets)")
    A("")
    A("| Metric | Count |")
    A("|---|---:|")
    A(f"| Targets | {dns['targets_total']:,} |")
    A(f"| Live (resolved + cname_only) | **{dns['live_total']:,}** |")
    for k, v in dns["status_counts"].items():
        A(f"| — {k} | {v:,} |")
    A(f"| Wildcard-DNS roots detected (of in-scope roots) | {dns['wildcard_roots_detected']:,} |")
    A(f"| Hosts under wildcard roots | {dns['hosts_under_wildcard_roots']:,} |")
    A(f"| Hosts under non-wildcard roots | {dns['hosts_under_nonwildcard_roots']:,} |")
    A(f"| Live under non-wildcard roots (public-IP; full HTTP target list) | **{dns['live_under_nonwildcard_roots']:,}** |")
    A(f"| Live under wildcard roots | {dns['live_under_wildcard_roots']:,} |")
    A(f"| High-signal in-scope hosts total / live | {dns['high_signal_total']:,} / {dns['high_signal_live']:,} |")
    A("")
    A("Top live non-wildcard roots: " + ", ".join(f"`{r['root_domain']}` {r['live_hosts']:,}" for r in dns["top_live_nonwildcard_roots"][:20]) + ".")
    A("")
    A(f"**Wildcard-DNS caveat:** {dns['wildcard_roots_detected']:,} in-scope registrable roots return an answer for a random nonexistent label (`zz-<hex>.<root>`); {dns['hosts_under_wildcard_roots']:,} in-scope hostnames sit under those roots. DNS liveness there is not evidence of a real host. They were NOT all HTTP-probed: all high-signal hosts under them were probed, plus a bounded random sample of up to 25 non-high-signal public-IP live hosts per wildcard root (5,490 hosts across 1,229 roots).")
    A("")
    A("**HTTP coverage note:** all high-signal live hosts with a public IP were HTTP-probed (38,311 of 40,696 DNS-live high-signal; the rest have no public IP), and the wildcard roots were sampled (5,490 hosts, 1,229 roots). For live hosts under non-wildcard roots (1,509,415 public-IP hosts across 6,530 roots), the full target list is written to `http_targets_nonwildcard.tsv.gz` (for resumable continuation with `scripts/probe_http_bulk.py`), but only a 12,671-host sample was HTTP-probed in this pass: 10,000 round-robin hosts from the first 4.01M DNS slice (3,859 roots) + 2,671 hosts giving one-per-root coverage for every remaining root. Reason: the sandbox egress VPN accumulates FIN_WAIT_2 sockets after ~10–15k TCP connections, exhausting ephemeral ports and causing false timeouts in long single-process runs. The sample covers all 6,530 live non-wildcard roots; the full per-host HTTP scan remains to be run in batches.")
    A("")
    for key, title in [("high_signal", "High-signal in-scope hosts — HTTP(S) results (all public-IP live hosts)"), ("nonwildcard_sample", "Non-wildcard live hosts — HTTP(S) results for the 12,671-host sample (all 6,530 live roots)"), ("wildcard_sample", "Wildcard-DNS root sample — HTTP(S) results")]:
        s = stats.get(key, {})
        if s.get("missing"):
            A(f"## {title}\n\n_Not yet available._\n")
            continue
        A(f"## {title}")
        A("")
        A("| Metric | Count |")
        A("|---|---:|")
        A(f"| Hosts probed | {s['rows']:,} |")
        A(f"| Any HTTP response | **{s['responded']:,}** ({s['responded_pct']}%) |")
        A(f"| No HTTP response (transport error/timeout) | {s['no_http_response']:,} |")
        A("")
        A("Status distribution: " + ", ".join(f"{k} {v:,}" for k, v in list(s["status_counts"].items())[:25]) + ".")
        A("")
        A("Scheme: " + ", ".join(f"{k} {v:,}" for k, v in s["scheme_counts"].items()) + "; TLS versions: " + ", ".join(f"{k} {v:,}" for k, v in s["tls_version_counts"].items()) + ".")
        A("")
        A("Top servers: " + ", ".join(f"{k or '(blank)'} {v:,}" for k, v in list(s["top_servers"].items())[:12]) + ".")
        A("")
        A("Top tech tags: " + ", ".join(f"{k} {v:,}" for k, v in list(s["top_tech"].items())[:25]) + ".")
        A("")
        A("No-response error types: " + ", ".join(f"{k} {v:,}" for k, v in list(s["no_response_errors"].items())[:10]) + ".")
        A("")
    A("## Files")
    A("")
    for f in files:
        A(f"- `{f['path']}` — {f['bytes']:,} bytes" + (f", {f['rows']:,} rows" if "rows" in f else ""))
    A("")
    A("## Caveats")
    A("")
    A("- One homepage GET per host only; no authentication, payloads, fuzzing or brute force. 4xx/5xx responses count as a response (the server answered) and are not evidence of a vulnerability.")
    A("- Titles/tech are heuristic fingerprints from the first 64 KiB of the homepage and response headers; they can be wrong or generic (e.g., CDN/default pages).")
    A("- Hosts under wildcard-DNS roots were sampled, not fully HTTP-probed (DNS liveness is meaningless there and full probing would be a catch-all flood). All high-signal hosts under wildcard roots were probed.")
    A("- Results are a snapshot at probe time; hosts change. Candidates only — not authorization to test any host.")
    REPORT.write_text("\n".join(L) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=["dns-summary", "report"])
    a = ap.parse_args()
    if a.stage == "dns-summary":
        stage_dns_summary()
    else:
        stage_report()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
