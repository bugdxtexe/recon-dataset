#!/usr/bin/env python3
"""Build the hidden-gems shortlist from deep-source (phase 3-6) high-signal live hosts.

A "hidden gem" here is a high-signal in-scope hostname that:
  * is NOT in the phase-1 easy sources (Chaos + CT snapshot) - phases 3/4/5/6 were new
    strings absent from that union (retired CT archives, Trickest Cloud SSL scan certs,
    Argon 2018 / Common Crawl 2026 / Trickest Inventory hostnames, Common Crawl 2025 graph);
  * is DNS-live with a public IP and answered an HTTP(S) homepage GET;
  * is not under a wildcard-DNS root and is not a generic error/forbidden/default page;
  * scores highly on admin/login/dashboard/API-docs/CI-CD/observability/auth signals.

Usage: python3 scripts/build_hidden_gems.py
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "normalized" / "hidden-gems"
REPORT = ROOT / "reports" / "hidden-gems.md"
MIN_SCORE = 8

PHASE_SOURCE = {
    "3": "retired-CT-archives (nyuuzyou CC0 2017-2022)",
    "4": "Trickest-Cloud-SSL (TLS certs on AWS/GCP IPs)",
    "5": "Argon-2018 + CommonCrawl-2026-webgraph + Trickest-Inventory",
    "6": "CommonCrawl-2025-webgraph (cc-main-2025-jun-jul-aug)",
}

BAD_TITLE = re.compile(
    r"^(404\b|not found|403 forbidden|forbidden|access denied|301 moved permanently|302 found|error:|origin dns error|fastly error|"
    r"just a moment|attention required|site not found|nosuchbucket|the request could not be satisfied|service unavailable|bad gateway|"
    r"gateway time-?out|welcome to nginx|it works!|apache2? .* default|iis windows server|index of /|coming soon|domain for sale|"
    r"parked|account suspended|400 bad request|bad request|request blocked|web server's default page|default web site page|"
    r"this domain is for sale|buy this domain|under construction|no such app|deployment not found|invalid url|unknown domain|"
    r"dns resolution error|dns points to prohibited ip|vpn required|acesso bloqueado|access blocked|^error$|^error \||error 409)", re.I)

# keyword -> points applied to title (lowercase)
TITLE_KW = [
    ("admin", 5), ("login", 4), ("log in", 4), ("sign in", 4), ("dashboard", 5), ("portal", 4), ("console", 4),
    ("management", 4), ("control", 3), ("registration", 3), ("swagger", 5), ("api docs", 5), ("graphql", 4),
    ("jenkins", 6), ("grafana", 6), ("kibana", 6), ("gitlab", 6), ("jira", 5), ("confluence", 5), ("phpmyadmin", 5),
    ("cpanel", 5), ("plesk", 5), ("vpn", 5), ("citrix", 5), ("netscaler", 5), ("remote", 3), ("webmail", 4),
    ("outlook", 4), ("exchange", 4), ("sso", 4), ("internal", 3), ("intranet", 4), ("staging", 2), ("preprod", 2),
    ("dev", 2), ("test", 2), ("sandbox", 2), ("uat", 2), ("directory", 3), ("index of", 3), ("api", 2), ("docs", 2),
    ("developer", 3), ("partner", 2), ("vendor", 2), ("supplier", 2), ("billing", 3), ("invoice", 3), ("payment", 2),
    ("hr", 2), ("career", 1), ("jobs", 1), ("crm", 2), ("erp", 2), ("sap", 2), ("oracle", 2), ("workday", 2),
    ("servicenow", 2), ("salesforce", 2), ("sharepoint", 2), ("moodle", 2), ("lms", 2), ("training", 1), ("support", 1),
    ("help", 1), ("status", 1), ("monitor", 2), ("metrics", 2), ("logs", 2), ("sentry", 2), ("datadog", 2),
    ("prometheus", 3), ("zabbix", 3), ("nagios", 3), ("k8s", 2), ("kubernetes", 2), ("rancher", 2), ("argocd", 3),
    ("vault", 3), ("consul", 2), ("nexus", 2), ("artifactory", 2), ("harbor", 2), ("registry", 2), ("backup", 2),
    ("storage", 1), ("kibana", 6), ("minio", 2), ("storage", 1), ("harbor", 2), ("keycloak", 4), ("okta", 4),
    ("auth0", 4), ("ldap", 3), ("adfs", 4), ("single sign", 4), ("identity", 3), ("iam", 2), ("pam", 2),
]
TECH_KW = [
    ("jenkins", 6), ("grafana", 6), ("kibana", 6), ("gitlab", 6), ("swagger", 5), ("graphql", 4), ("cpanel", 5),
    ("plesk", 5), ("directory-index", 4), ("dashboard", 4), ("login-page", 2), ("wordpress", 1), ("nextjs", 1),
    ("spring", 2), ("tomcat", 2), ("jira", 5), ("confluence", 5), ("sentry", 3), ("openstack", 4), ("kubernetes", 3),
    ("keycloak", 4), ("argocd", 4), ("rancher", 3), ("vault", 3), ("harbor", 3), ("nexus", 3), ("artifactory", 3),
]
LABEL_KW = [
    ("admin", 4), ("api", 2), ("dev", 2), ("staging", 2), ("stage", 2), ("test", 2), ("uat", 2), ("preprod", 2),
    ("qa", 2), ("vpn", 4), ("jenkins", 4), ("grafana", 4), ("gitlab", 4), ("kibana", 4), ("internal", 3),
    ("intranet", 3), ("portal", 2), ("sso", 3), ("auth", 2), ("login", 2), ("dashboard", 3), ("console", 3),
    ("manage", 3), ("management", 3), ("backend", 2), ("gateway", 2), ("gw", 1), ("swagger", 3), ("graphql", 3),
    ("docs", 1), ("developer", 2), ("partners", 2), ("partner", 2), ("b2b", 2), ("vendor", 2), ("supplier", 2),
    ("sandbox", 1), ("demo", 1), ("old", 1), ("legacy", 1), ("new", 1), ("beta", 1), ("alpha", 1), ("prod", 1),
    ("production", 1), ("corp", 2), ("intra", 2), ("jira", 4), ("confluence", 4), ("sentry", 3), ("prometheus", 3),
    ("zabbix", 3), ("nagios", 3), ("argocd", 4), ("vault", 3), ("consul", 2), ("rancher", 3), ("k8s", 2),
    ("kubernetes", 2), ("harbor", 3), ("nexus", 3), ("artifactory", 3), ("okta", 3), ("adfs", 3), ("ldap", 2),
]

CAT_TITLE = {
    "admin_panel": re.compile(r"admin|dashboard|console|portal|management|control|registration|backoffice|back office|cms|content management|panel|painel|controlo", re.I),
    "login_portal": re.compile(r"login|log in|sign in|sign-in|authenticat|sso|single sign|account", re.I),
    "api_docs": re.compile(r"swagger|api docs|graphql|openapi|developer portal|api management|api gateway|api reference|api marketplace|api & developer|developer console|developers", re.I),
    "cicd_observability": re.compile(r"gitlab|github|jenkins|grafana|kibana|jira|confluence|sentry|prometheus|zabbix|nagios|argocd|rancher|kubernetes|vault|consul|nexus|artifactory|harbor|datadog|pagerduty|openstack|horizon|cloudstack|proxmox|vcenter|vmware|backup|minio|elastic", re.I),
}
TECH_CATS = {
    "cicd_observability": {"gitlab", "jenkins", "grafana", "kibana", "jira", "confluence", "sentry", "prometheus", "zabbix", "argocd", "rancher", "kubernetes", "vault", "harbor", "nexus", "artifactory"},
    "api_docs": {"swagger", "graphql"},
    "admin_panel": {"cpanel", "plesk", "dashboard", "openstack"},
}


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


def classify(r, h, generic: bool, wildcard_root: int) -> tuple[int, list[str]]:
    title = h["title"] or ""
    tl = title.lower()
    tech = set((h["tech"] or "").split(";")) - {""}
    st = h["http_status"]
    score = 0
    if st == "200":
        score += 3
    elif st == "401":
        score += 4
    elif st == "403":
        score += 2
    elif st in ("301", "302", "303", "307", "308"):
        score += 1
    elif st == "404":
        score -= 4
    elif st.startswith("5"):
        score -= 2
    if generic:
        score -= 8
    if wildcard_root:
        score -= 10
    for k, w in TITLE_KW:
        if k in tl:
            score += w
    for t, w in TECH_KW:
        if t in tech:
            score += w
    fl = r["first_label"]
    for k, w in LABEL_KW:
        if fl == k:
            score += w
    cats = []
    for cname, rx in CAT_TITLE.items():
        if rx.search(title):
            cats.append(cname)
    for cname, tset in TECH_CATS.items():
        if tech & tset and cname not in cats:
            cats.append(cname)
    if "directory-index" in tech or tl.startswith("index of /"):
        cats.append("directory_listing")
    if st == "401" or (st == "403" and not generic):
        cats.append("auth_required")
    return score, cats


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    wild = set()
    with gzip.open(ROOT / "normalized/bugbounty-probe/wildcard_roots.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["status"] in ("resolved", "cname_only"):
                wild.add(r["root_domain"])
    http = {}
    with gzip.open(ROOT / "normalized/bugbounty-probe/http_high_signal.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            http[r["hostname"]] = r

    cols = ["hostname", "root_domain", "phase", "deep_source", "first_label", "matched_scope_rule", "in_registry",
            "wildcard_root", "http_scheme", "http_status", "final_url", "server", "content_type", "title", "tech",
            "error", "elapsed_ms", "tls_version", "tls_cipher", "remote_ip", "dns_ips", "gem_score", "categories", "generic_title"]
    all_rows = []
    with gzip.open(ROOT / "normalized/bugbounty/in_scope_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["label_class"] != "interesting" or r["valid_hostname"] != "1" or r["wildcard_shaped"] != "0" or r["phase"] == "1" or r["is_subdomain"] != "1":
                continue
            h = http.get(r["hostname"])
            if h is None:
                continue
            wroot = 1 if r["root_domain"] in wild else 0
            generic = 1 if (not h["http_status"]) or bool(BAD_TITLE.search((h["title"] or "").strip())) else 0
            score, cats = classify(r, h, bool(generic), bool(wroot))
            all_rows.append({
                "hostname": r["hostname"], "root_domain": r["root_domain"], "phase": r["phase"], "deep_source": PHASE_SOURCE[r["phase"]],
                "first_label": r["first_label"], "matched_scope_rule": r["matched_scope_rule"], "in_registry": r["in_registry"],
                "wildcard_root": wroot, "http_scheme": h["scheme"], "http_status": h["http_status"], "final_url": h["final_url"],
                "server": h["server"], "content_type": h["content_type"], "title": h["title"], "tech": h["tech"], "error": h["error"],
                "elapsed_ms": h["elapsed_ms"], "tls_version": h["tls_version"], "tls_cipher": h["tls_cipher"], "remote_ip": h["remote_ip"],
                "dns_ips": r.get("dns_ips", ""), "gem_score": score, "categories": ";".join(cats), "generic_title": generic,
            })
    all_rows.sort(key=lambda x: (-x["gem_score"], x["hostname"]))
    with gzip.open(OUT / "deep_high_signal_http.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(all_rows)

    ranked = [x for x in all_rows if x["http_status"] and not x["wildcard_root"] and not x["generic_title"] and x["gem_score"] >= MIN_SCORE]
    for i, x in enumerate(ranked, 1):
        x["rank"] = i
    ranked_cols = ["rank"] + cols
    with gzip.open(OUT / "hidden_gems_ranked.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=ranked_cols, lineterminator="\n", extrasaction="ignore")
        w.writeheader()
        w.writerows(ranked)
    with gzip.open(OUT / "hidden_gems_ranked_hostnames.txt.gz", "wt", encoding="utf-8") as f:
        for x in ranked:
            f.write(x["hostname"] + "\n")

    # category lists (ranked)
    cats_out = {}
    for f_old in ("gems_directory_listing.csv.gz", "gems_directory_listing.txt.gz"):
        try:
            (OUT / f_old).unlink()
        except FileNotFoundError:
            pass
    for cname in ("admin_panel", "login_portal", "api_docs", "cicd_observability", "auth_required"):
        items = [x for x in ranked if cname in (x["categories"].split(";") if x["categories"] else [])]
        with gzip.open(OUT / f"gems_{cname}.csv.gz", "wt", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=ranked_cols, lineterminator="\n", extrasaction="ignore")
            w.writeheader()
            w.writerows(items)
        with gzip.open(OUT / f"gems_{cname}.txt.gz", "wt", encoding="utf-8") as f:
            for x in items:
                f.write(x["hostname"] + "\n")
        cats_out[cname] = len(items)
    top = [x for x in ranked if x["gem_score"] >= 15]
    with gzip.open(OUT / "top_hidden_gems.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=ranked_cols, lineterminator="\n", extrasaction="ignore")
        w.writeheader()
        w.writerows(top)
    with gzip.open(OUT / "top_hidden_gems.txt.gz", "wt", encoding="utf-8") as f:
        for x in top:
            f.write(x["hostname"] + "\n")

    # stats
    summary = {
        "generated_at_utc": utcnow(),
        "lane": "hidden-gems",
        "title": "Hidden gems — deep-source-only high-signal live bug-bounty hosts with admin/login/dashboard/API/CI-CD/auth signals",
        "method": {
            "easy_sources_excluded": "phase 1 (Chaos 9,146,991 + CT snapshot 96,731 union) — every phase 3/4/5/6 hostname was a new string absent from that union by construction",
            "deep_sources": PHASE_SOURCE,
            "probe": "DNS-live public-IP high-signal hosts probed with one HTTP(S) homepage GET (HTTPS first, HTTP fallback, same-host redirects, 64 KiB body cap); title/tech heuristics from headers + body",
            "ranking": "gem_score >= %d, HTTP answered, non-wildcard root, non-generic title; score rewards 200/401/403, admin/login/dashboard/portal/console/API-docs/CI-CD/observability/auth keywords in title/tech/first label; penalises generic error pages and wildcard roots" % MIN_SCORE,
        },
        "counts": {
            "deep_high_signal_http_rows": len(all_rows),
            "deep_answered": sum(1 for x in all_rows if x["http_status"]),
            "deep_wildcard_root_rows": sum(1 for x in all_rows if x["wildcard_root"]),
            "ranked_gems": len(ranked),
            "top_gems_score_ge_15": len(top),
            "by_phase_ranked": dict(Counter(x["phase"] for x in ranked).most_common()),
            "by_status_ranked": dict(Counter(x["http_status"] for x in ranked).most_common()),
            "by_category": cats_out,
        },
        "top_roots_ranked": dict(Counter(x["root_domain"] for x in ranked).most_common(40)),
        "top_first_labels_ranked": dict(Counter(x["first_label"] for x in ranked).most_common(40)),
        "examples_top_100": [{"rank": x["rank"], "hostname": x["hostname"], "phase": x["phase"], "http_status": x["http_status"], "title": x["title"], "server": x["server"], "tech": x["tech"], "categories": x["categories"], "score": x["gem_score"]} for x in ranked[:100]],
    }
    files = []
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
        "lane": "hidden-gems",
        "normalized_dir": "normalized/hidden-gems",
        "normalized_files": files,
        "summary_file": {"path": "normalized/hidden-gems/summary.json", "bytes": (OUT / "summary.json").stat().st_size, "sha256": sha256_file(OUT / "summary.json")},
        "report": "reports/hidden-gems.md",
        "note": "Derived from normalized/bugbounty in-scope candidates (phases 3-6 only), normalized/bugbounty-probe/http_high_signal.csv.gz and wildcard_roots.csv.gz. No new network traffic.",
    }
    write_json(OUT / "manifest.json", manifest)

    # report
    L = []
    A = L.append
    A("# Hidden gems — deep-source-only high-signal live bug-bounty hosts")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `hidden-gems` · **script:** `scripts/build_hidden_gems.py`")
    A("")
    A("These are high-signal in-scope bug-bounty hostnames that are **absent from the phase-1 easy sources** (Chaos 9,146,991 + CT snapshot 96,731 union), came from our deep phases (retired CT archives, Trickest Cloud SSL certificate scan, Argon 2018 / Common Crawl 2026 web graph / Trickest Inventory, Common Crawl 2025 web graph), are DNS-live with a public IP, answered an HTTP(S) homepage GET, and score highly for admin/login/dashboard/API-docs/CI-CD/observability/auth surfaces. Most hunters relying only on Chaos / current CT / common free subdomain tools will not have these strings.")
    A("")
    A("## Counts")
    A("")
    A("| Metric | Count |")
    A("|---|---:|")
    A(f"| Deep (phase 3–6) high-signal HTTP-probed rows | {len(all_rows):,} |")
    A(f"| Deep rows with any HTTP response | {sum(1 for x in all_rows if x['http_status']):,} |")
    A(f"| Deep rows under wildcard-DNS roots | {sum(1 for x in all_rows if x['wildcard_root']):,} |")
    A(f"| **Ranked hidden gems (score ≥ {MIN_SCORE}, answered, non-wildcard, non-generic)** | **{len(ranked):,}** |")
    A(f"| Top gems (score ≥ 15) | {len(top):,} |")
    A("")
    A("By phase (ranked): " + ", ".join(f"phase {k} {v:,}" for k, v in summary["counts"]["by_phase_ranked"].items()) + ".")
    A("")
    A("By status (ranked): " + ", ".join(f"{k} {v:,}" for k, v in summary["counts"]["by_status_ranked"].items()) + ".")
    A("")
    A("By category: " + ", ".join(f"{k} {v:,}" for k, v in cats_out.items()) + ".")
    A("")
    A("Top roots: " + ", ".join(f"`{k}` {v:,}" for k, v in summary["top_roots_ranked"].items()) + ".")
    A("")
    A("## Top 100 hidden gems")
    A("")
    A("| # | Score | Hostname | Phase | HTTP | Title | Server / tech | Categories |")
    A("|---:|---:|---|---:|---:|---|---|---|")
    for e in summary["examples_top_100"]:
        title = (e["title"] or "").replace("|", "/")[:70]
        tech = ((e["server"] or "-") + " / " + (e["tech"] or "-")).replace("|", "/")[:70]
        A(f"| {e['rank']} | {e['score']} | `{e['hostname']}` | {e['phase']} | {e['http_status']} | {title} | {tech} | {e['categories']} |")
    A("")
    A("## Files")
    A("")
    for f in files:
        A(f"- `{f['path']}` — {f['bytes']:,} bytes" + (f", {f['rows']:,} rows" if "rows" in f else ""))
    A("")
    A("## How to use / caveats")
    A("")
    A("- Every host is a candidate from the 2026-12-21 scope snapshot — **not authorization to test**. Re-check current programme scope, exclusions and rules before any interaction.")
    A("- Scores are a prioritisation heuristic, not a vulnerability finding. A login page, admin panel, API docs page or Grafana dashboard is not a bug; test only within scope and follow programme rules.")
    A("- Titles/tech are heuristics from the first 64 KiB of the homepage and response headers. 401/403 responses are included as auth-required surfaces; generic cloud/CDN error pages are excluded.")
    A("- Hosts under wildcard-DNS roots were excluded from the ranked list (their DNS liveness is not evidence), though they remain in the full deep CSV flagged with `wildcard_root=1`.")
    A("- Hidden = absent from the phase-1 Chaos + CT snapshot union by construction (phases 3–6 were deduplicated against it); it does not mean the host is unknown to every other public source.")
    REPORT.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(json.dumps({"deep_rows": len(all_rows), "ranked": len(ranked), "top15": len(top), "by_phase": summary["counts"]["by_phase_ranked"], "by_status": summary["counts"]["by_status_ranked"], "cats": cats_out}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
