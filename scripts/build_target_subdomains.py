#!/usr/bin/env python3
"""Focused target extracts: PayPal and Epic Games subdomains with DNS + HTTP metadata.

Reads normalized/bugbounty in-scope candidates, the bugbounty-probe DNS table, the
target-specific HTTP probe results and the registry-only paypalinc.com hostnames, and
writes ready-to-use per-target lists + metadata CSVs under normalized/targets/paypal-epicgames/.

Usage: python3 scripts/build_target_subdomains.py
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "normalized" / "targets" / "paypal-epicgames"
REPORT = ROOT / "reports" / "targets-paypal-epicgames.md"

GROUPS = {
    "paypal": ["paypal.com", "paypalcorp.com", "paypalobjects.com", "paypal.me"],
    "epicgames": ["epicgames.com", "epicgames.dev", "epicgames.net"],
}
ROOT2GROUP = {r: g for g, rs in GROUPS.items() for r in rs}

COLS = ["hostname", "root_domain", "matched_scope_rule", "first_label", "label_class", "high_signal",
        "wildcard_shaped", "valid_hostname", "is_subdomain", "phase", "dns_status", "dns_ips",
        "http_scheme", "http_status", "final_url", "redirect_count", "server", "content_type", "title",
        "tech", "error", "elapsed_ms", "tls_version", "tls_cipher", "remote_ip", "body_bytes"]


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


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    # 1. in-scope rows for target roots
    rows = {}
    with gzip.open(ROOT / "normalized/bugbounty/in_scope_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["root_domain"] in ROOT2GROUP:
                rows[r["hostname"]] = r
    # 2. DNS join
    dns = {}
    with gzip.open(ROOT / "normalized/bugbounty-probe/dns_all.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["hostname"] in rows:
                dns[r["hostname"]] = r
    # 3. HTTP join
    http = {}
    for g in ("paypal", "epicgames"):
        with gzip.open(OUT / f"http_{g}.csv.gz", "rt", encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                http[r["hostname"]] = r
    # 4. paypalinc registry-only hostnames
    paypalinc = []
    with gzip.open(ROOT / "normalized/bugbounty/registry_hostnames.txt.gz", "rt", encoding="utf-8") as f:
        for ln in f:
            h = ln.strip()
            if h == "paypalinc.com" or h.endswith(".paypalinc.com"):
                paypalinc.append(h)
    paypalinc = sorted(set(paypalinc))

    summary = {"generated_at_utc": utcnow(), "lane": "targets/paypal-epicgames", "groups": {}}
    files = []
    for g in ("paypal", "epicgames"):
        grows = [r for r in rows.values() if ROOT2GROUP[r["root_domain"]] == g]
        grows.sort(key=lambda r: (r["root_domain"], r["hostname"]))
        # valid non-wildcard subdomains (strictly below root) and all valid non-wildcard
        sub = sorted(r["hostname"] for r in grows if r["valid_hostname"] == "1" and r["wildcard_shaped"] == "0" and r["is_subdomain"] == "1")
        vnw = sorted(r["hostname"] for r in grows if r["valid_hostname"] == "1" and r["wildcard_shaped"] == "0")
        hs = sorted(r["hostname"] for r in grows if r["valid_hostname"] == "1" and r["wildcard_shaped"] == "0" and r["label_class"] == "interesting")
        with gzip.open(OUT / f"{g}_subdomains.txt.gz", "wt", encoding="utf-8") as f:
            for h in sub:
                f.write(h + "\n")
        with gzip.open(OUT / f"{g}_valid_nonwildcard_hostnames.txt.gz", "wt", encoding="utf-8") as f:
            for h in vnw:
                f.write(h + "\n")
        with gzip.open(OUT / f"{g}_high_signal_subdomains.txt.gz", "wt", encoding="utf-8") as f:
            for h in hs:
                f.write(h + "\n")
        # candidates CSV with DNS + HTTP
        with gzip.open(OUT / f"{g}_candidates.csv.gz", "wt", encoding="utf-8", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(COLS)
            for r in grows:
                h = r["hostname"]
                d = dns.get(h, {})
                x = http.get(h, {})
                w.writerow([h, r["root_domain"], r["matched_scope_rule"], r["first_label"], r["label_class"],
                            1 if (r["label_class"] == "interesting" and r["valid_hostname"] == "1" and r["wildcard_shaped"] == "0") else 0,
                            r["wildcard_shaped"], r["valid_hostname"], r["is_subdomain"], r["phase"],
                            d.get("status", ""), d.get("ips", ""),
                            x.get("scheme", ""), x.get("http_status", ""), x.get("final_url", ""), x.get("redirect_count", ""),
                            x.get("server", ""), x.get("content_type", ""), x.get("title", ""), x.get("tech", ""), x.get("error", ""),
                            x.get("elapsed_ms", ""), x.get("tls_version", ""), x.get("tls_cipher", ""), x.get("remote_ip", ""), x.get("body_bytes", "")])
        # stats
        live = [h for h in rows if rows[h]["root_domain"] in GROUPS[g] and dns.get(h, {}).get("status") in ("resolved", "cname_only")]
        dstat = Counter(dns.get(h, {}).get("status", "nodns") for h in rows if rows[h]["root_domain"] in GROUPS[g])
        hrows = [x for h, x in http.items() if h in rows and rows[h]["root_domain"] in GROUPS[g]]
        resp = [x for x in hrows if x["http_status"]]
        hstat = Counter(x["http_status"] for x in resp)
        err = Counter(x["error"] for x in hrows if x["error"])
        tech = Counter()
        servers = Counter()
        tls = Counter()
        for x in resp:
            for t in x["tech"].split(";"):
                if t:
                    tech[t] += 1
            if x["server"]:
                servers[x["server"]] += 1
            if x["tls_version"]:
                tls[x["tls_version"]] += 1
        ok200 = [x for x in resp if x["http_status"] == "200"]
        interesting = []
        for x in sorted(ok200, key=lambda z: z["hostname"]):
            if x["title"] or x["tech"]:
                interesting.append({"hostname": x["hostname"], "http_status": x["http_status"], "final_url": x["final_url"], "server": x["server"], "title": x["title"], "tech": x["tech"]})
        summary["groups"][g] = {
            "roots": GROUPS[g],
            "in_scope_rows": len(grows),
            "valid_nonwildcard": len(vnw),
            "subdomains_nonwildcard": len(sub),
            "high_signal_subdomains": len(hs),
            "dns_status_counts": dict(dstat.most_common()),
            "dns_live": len(live),
            "dns_live_public_ip_probed": len(hrows),
            "http_answered": len(resp),
            "http_answered_pct": round(100.0 * len(resp) / len(hrows), 1) if hrows else 0,
            "http_status_counts": dict(hstat.most_common()),
            "http_no_response": len(hrows) - len(resp),
            "http_errors": dict(err.most_common(10)),
            "top_tech": dict(tech.most_common(25)),
            "top_servers": dict(servers.most_common(15)),
            "tls_versions": dict(tls.most_common()),
            "http_200_examples": interesting[:60],
            "top_roots": dict(Counter(rows[h]["root_domain"] for h in rows if rows[h]["root_domain"] in GROUPS[g]).most_common()),
        }
    # paypalinc registry-only
    with gzip.open(OUT / "paypalinc_registry_only.txt.gz", "wt", encoding="utf-8") as f:
        for h in paypalinc:
            f.write(h + "\n")
    sys.path.insert(0, str(ROOT / "scripts"))
    import collect_deep_hidden as cdh
    pin_valid = [h for h in paypalinc if cdh.valid_hostname(h)]
    summary["paypalinc_registry_only"] = {
        "note": "paypalinc.com hostnames present in the bug-bounty programme registry union (registry tier), NOT in the 2026-12-21 in-scope snapshot; not DNS/HTTP-probed in this extract.",
        "hostnames": len(paypalinc),
        "valid_nonwildcard": len(pin_valid),
        "wildcard_shaped": sum(1 for h in paypalinc if "*" in h),
    }

    # manifest of produced files
    for p in sorted(OUT.iterdir()):
        if not p.is_file() or p.name in ("manifest.json", "summary.json"):
            continue
        f = {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        if p.name.endswith(".csv.gz"):
            f["rows"] = gz_csv_rows(p)
        elif p.name.endswith(".txt.gz"):
            f["rows"] = gz_line_count(p)
        files.append(f)
    summary["files"] = files
    write_json(OUT / "summary.json", summary)
    manifest = {
        "generated_at_utc": utcnow(),
        "lane": "targets/paypal-epicgames",
        "normalized_dir": "normalized/targets/paypal-epicgames",
        "normalized_files": files,
        "summary_file": {"path": "normalized/targets/paypal-epicgames/summary.json", "bytes": (OUT / "summary.json").stat().st_size, "sha256": sha256_file(OUT / "summary.json")},
        "report": "reports/targets-paypal-epicgames.md",
        "note": "Focused extracts from normalized/bugbounty (in-scope 2026-12-21 snapshot), normalized/bugbounty-probe DNS, target HTTP probe outputs and the registry-only paypalinc.com hostnames.",
    }
    write_json(OUT / "manifest.json", manifest)

    # report
    L = []
    A = L.append
    A("# Target subdomains — PayPal and Epic Games (in-scope bug-bounty snapshot 2026-12-21)")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `targets/paypal-epicgames` · **script:** `scripts/build_target_subdomains.py`")
    A("")
    A("Extracted from the consolidated in-scope bug-bounty candidates and joined with fresh bulk DNS (`normalized/bugbounty-probe/dns_all.csv.gz`) and target-specific HTTP(S) homepage probes (status, title, server, tech, TLS). PayPal group = paypal.com, paypalcorp.com, paypalobjects.com, paypal.me. Epic Games group = epicgames.com, epicgames.dev, epicgames.net. `paypalinc.com` is included separately as registry-only (not in the 2026-12-21 in-scope snapshot).")
    A("")
    for g, title in (("paypal", "PayPal"), ("epicgames", "Epic Games")):
        s = summary["groups"][g]
        A(f"## {title}")
        A("")
        A("| Metric | Count |")
        A("|---|---:|")
        A(f"| In-scope hostname rows | {s['in_scope_rows']:,} |")
        A(f"| Valid non-wildcard hostnames | {s['valid_nonwildcard']:,} |")
        A(f"| **Subdomains (valid, non-wildcard, below root)** | **{s['subdomains_nonwildcard']:,}** |")
        A(f"| High-signal subdomains | {s['high_signal_subdomains']:,} |")
        A(f"| DNS live (resolved + cname_only) | {s['dns_live']:,} |")
        A(f"| Live public-IP hosts HTTP-probed | {s['dns_live_public_ip_probed']:,} |")
        A(f"| **HTTP answered** | **{s['http_answered']:,} ({s['http_answered_pct']}%)** |")
        A("")
        A("DNS status: " + ", ".join(f"{k} {v:,}" for k, v in s["dns_status_counts"].items()) + ".")
        A("")
        A("HTTP status: " + ", ".join(f"{k} {v:,}" for k, v in s["http_status_counts"].items()) + ".")
        A("")
        A("Top tech: " + ", ".join(f"{k} {v:,}" for k, v in s["top_tech"].items()) + ".")
        A("")
        A("Top servers: " + ", ".join(f"{k} {v:,}" for k, v in s["top_servers"].items()) + ".")
        A("")
        A("Root breakdown: " + ", ".join(f"`{k}` {v:,}" for k, v in s["top_roots"].items()) + ".")
        A("")
        A("HTTP 200 examples (hostname — title — server/tech):")
        A("")
        for e in s["http_200_examples"][:25]:
            A(f"- `{e['hostname']}` — {e['title'][:80] or '(no title)'} — {e['server'] or '-'} / {e['tech'][:80] or '-'}")
        A("")
    p = summary["paypalinc_registry_only"]
    A("## paypalinc.com — registry-only (not in current in-scope snapshot)")
    A("")
    A(f"- Hostnames: **{p['hostnames']:,}** (valid non-wildcard {p['valid_nonwildcard']:,}; wildcard-shaped {p['wildcard_shaped']:,}). Included in `paypalinc_registry_only.txt.gz`; not DNS/HTTP-probed here.")
    A("")
    A("## Files")
    A("")
    for f in files:
        A(f"- `{f['path']}` — {f['bytes']:,} bytes" + (f", {f['rows']:,} rows" if "rows" in f else ""))
    A("")
    A("## Caveats")
    A("")
    A("- In-scope matches are exact string candidates against the 2026-12-21 scope snapshot — **not authorization to test**; always verify current programme scope/exclusions. Registry-only paypalinc.com is broader than the current snapshot.")
    A("- DNS live = A/AAAA answer (resolved or cname_only); no wildcard-root exclusion was applied to this target extract. Some hosts resolve to non-public IPs and were skipped for HTTP (PayPal 12, Epic Games 382).")
    A("- HTTP = one homepage GET per live public-IP host (HTTPS first, HTTP fallback, same-host redirects, 64 KiB body cap); 4xx/5xx count as answered; titles/tech are heuristics; point-in-time snapshot.")
    REPORT.write_text("\n".join(L) + "\n", encoding="utf-8")
    print("target extracts written:", json.dumps({g: {k: summary["groups"][g][k] for k in ("in_scope_rows", "subdomains_nonwildcard", "dns_live", "dns_live_public_ip_probed", "http_answered", "http_answered_pct")} for g in GROUPS}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
