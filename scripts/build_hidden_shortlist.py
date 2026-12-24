#!/usr/bin/env python3
"""Build the full in-scope HTTP table, a ranked TLS-enriched shortlist, and summaries.

Inputs (normalized/deep-hidden/):
  dns_live.csv.gz
  http_live_high_signal_in_scope.csv.gz      (first HTTP pass: 4,304 high-signal in-scope hosts)
  http_live_in_scope_rest.csv.gz             (second HTTP pass: remaining 40,758 in-scope hosts)
  tls_shortlist.csv.gz                       (output of scripts/tls_check.py on the shortlist hosts)

Outputs (normalized/deep-hidden/):
  http_live_in_scope_all.csv.gz              (all 45,062 in-scope live hosts + HTTP outcome)
  shortlist_ranked.csv.gz                    (in-scope, 2xx/3xx, non-default label, non-shared root, + TLS)
  http_in_scope_summary.json
  shortlist_summary.json
"""

from __future__ import annotations

import csv
import gzip
import json
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NORM = ROOT / "normalized" / "deep-hidden"

DEFAULT_LABELS = {
    "www", "www2", "www3", "ww1", "ww2", "mail", "mail1", "mail2", "webmail", "email", "smtp", "smtp2",
    "pop", "pop3", "imap", "imap4", "mx", "mx1", "mx2", "ns", "ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2",
    "cpanel", "webdisk", "cpcalendars", "cpcontacts", "whm", "autodiscover", "autoconfig", "ftp", "ftp2", "sftp",
    "m", "mobile", "wap", "localhost", "localhost4", "localhost6", "ipv4", "ipv6", "vpn", "remote",
}

# Well-known shared / PaaS / wildcard-DNS roots: a match here is not a bespoke asset.
SHARED_ROOTS = {
    "nip.io", "amazon.dev", "amazonaws.com", "vmwarevmc.com", "openshiftapps.com", "circuloapps.com",
    "aws.dev", "a2z.com", "yell.ru", "builder.ai", "remotexs.co", "orderonline.id", "bitdroplet.com",
}

JUICY_WORDS = ("dev", "staging", "stage", "uat", "test", "admin", "internal", "api", "sso", "auth", "vpn",
               "portal", "jenkins", "gitlab", "grafana", "kibana", "backup", "db", "beta", "demo", "preprod",
               "sandbox", "staging", "qa", "intranet", "corp", "dashboard", "login")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_gz(path: Path):
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def write_gz(path: Path, cols, rows) -> None:
    with gzip.open(path, "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def http_class(status: str) -> str:
    if not status or not status.isdigit():
        return "no_http_response"
    n = int(status)
    if 200 <= n < 300:
        return "2xx"
    if 300 <= n < 400:
        return "3xx"
    if 400 <= n < 500:
        return "4xx"
    if 500 <= n < 600:
        return "5xx"
    return "other"


def main() -> int:
    t0 = time.time()
    dns = {r["hostname"]: r for r in read_gz(NORM / "dns_live.csv.gz")}
    http = {}
    for name in ("http_live_high_signal_in_scope.csv.gz", "http_live_in_scope_rest.csv.gz"):
        p = NORM / name
        if p.exists():
            for r in read_gz(p):
                http[r["hostname"]] = r
            print(f"loaded {name}: {p.stat().st_size} B", flush=True)
    p1_live = [r for r in dns.values() if r["status"] in ("resolved", "cname_only") and r["wildcard_dns"] == "0" and r["priority"] == "1"]
    p1_live.sort(key=lambda r: r["hostname"])
    print(f"in-scope live hosts: {len(p1_live)}; HTTP results available: {len(http)}", flush=True)

    all_rows = []
    for d in p1_live:
        h = d["hostname"]
        first = h.split(".")[0]
        label_class = "default" if first in DEFAULT_LABELS else ("interesting" if d["high_signal"] == "1" else "other")
        x = http.get(h, {})
        all_rows.append({
            "hostname": h, "root_domain": d["root_domain"], "scope_rule": d["scope_rule"], "in_registry": d["in_registry"],
            "high_signal": d["high_signal"], "label_class": label_class, "dns_status": d["status"], "ips": d["ips"], "cname": d["cname"],
            "http_scheme": x.get("scheme", ""), "http_status": x.get("http_status", ""), "http_class": http_class(x.get("http_status", "")),
            "final_url": x.get("final_url", ""), "server": x.get("server", ""), "content_type": x.get("content_type", ""),
            "title": x.get("title", ""), "error": x.get("error", ""), "elapsed_ms": x.get("elapsed_ms", ""),
        })
    cols = ["hostname", "root_domain", "scope_rule", "in_registry", "high_signal", "label_class", "dns_status", "ips", "cname",
            "http_scheme", "http_status", "http_class", "final_url", "server", "content_type", "title", "error", "elapsed_ms"]
    write_gz(NORM / "http_live_in_scope_all.csv.gz", cols, all_rows)
    print("wrote http_live_in_scope_all.csv.gz", flush=True)

    cls = Counter(r["http_class"] for r in all_rows)
    by_class_hs = Counter((r["http_class"], r["high_signal"]) for r in all_rows)
    status_counts = Counter(r["http_status"] or "no_response" for r in all_rows)
    ok = [r for r in all_rows if r["http_class"] in ("2xx", "3xx")]
    http_summary = {
        "generated_at_utc": utcnow(),
        "targets": len(all_rows),
        "target_definition": "all in-scope (priority 1) DNS-live non-wildcard hosts from dns_live.csv.gz (45,062); HTTP results merged from two passes (4,304 high-signal + 40,758 rest)",
        "method": "one HTTP(S) GET per host: https first, http fallback; redirects followed; body read capped at 64 KiB for <title>; UA recon-dataset-liveness/1.0; no payloads/auth/fuzzing",
        "class_counts": dict(cls),
        "class_counts_by_high_signal": {f"{k[0]}|high_signal={k[1]}": v for k, v in sorted(by_class_hs.items())},
        "status_counts": dict(status_counts.most_common()),
        "http_2xx_3xx": len(ok),
        "http_2xx_3xx_pct": round(100.0 * len(ok) / len(all_rows), 2),
        "any_http_response": sum(1 for r in all_rows if r["http_status"]),
        "top_roots_2xx_3xx": Counter(r["root_domain"] for r in ok).most_common(30),
        "top_roots_all": Counter(r["root_domain"] for r in all_rows).most_common(30),
        "top_200_titles_roots": Counter(r["root_domain"] for r in all_rows if r["http_status"] == "200").most_common(20),
        "output": "normalized/deep-hidden/http_live_in_scope_all.csv.gz",
    }
    (NORM / "http_in_scope_summary.json").write_text(json.dumps(http_summary, indent=2) + "\n")
    print("http class counts:", dict(cls), "2xx/3xx:", len(ok), flush=True)

    # ---- shortlist: 2xx/3xx, non-default label, non-shared root
    short = [r for r in ok if r["label_class"] != "default" and r["root_domain"] not in SHARED_ROOTS]
    excluded_shared = [r for r in ok if r["root_domain"] in SHARED_ROOTS]
    excluded_default = [r for r in ok if r["label_class"] == "default"]
    short.sort(key=lambda r: (0 if r["high_signal"] == "1" else 1, 0 if r["http_status"].startswith("2") else 1, r["root_domain"], r["hostname"]))
    print(f"shortlist: {len(short)} (excluded shared-root {len(excluded_shared)}, default-label {len(excluded_default)})", flush=True)

    tls = {}
    tls_path = NORM / "tls_shortlist.csv.gz"
    if tls_path.exists():
        for r in read_gz(tls_path):
            tls[r["hostname"]] = r
        print(f"loaded tls_shortlist: {len(tls)}", flush=True)

    def score(r: dict) -> int:
        s = 0
        if r["high_signal"] == "1":
            s += 10
        t = (r.get("title", "") + " " + r.get("final_url", "")).lower()
        if any(w in t for w in JUICY_WORDS):
            s += 3
        if r["http_status"].startswith("2"):
            s += 2
        if r["root_domain"] in ("unibas.ch", "vodafone.com", "abb.com", "hpe.com", "t-mobile.com", "dhl.com", "nestle.com", "mufg.jp"):
            s += 1
        return s

    ranked = []
    for i, r in enumerate(short, 1):
        t = tls.get(r["hostname"], {})
        ranked.append({
            "rank": i, "hostname": r["hostname"], "root_domain": r["root_domain"], "scope_rule": r["scope_rule"],
            "first_label": r["hostname"].split(".")[0], "label_class": r["label_class"], "in_registry": r["in_registry"], "high_signal": r["high_signal"],
            "http_status": r["http_status"], "final_url": r["final_url"], "server": r["server"], "content_type": r["content_type"], "title": r["title"],
            "tls_ok": t.get("tls_ok", ""), "tls_version": t.get("tls_version", ""), "tls_issuer": t.get("issuer", ""), "tls_subject": t.get("subject", ""),
            "cert_age_days": t.get("age_days", ""), "cert_days_to_expiry": t.get("days_to_expiry", ""), "san_count": t.get("san_count", ""), "san_sample": t.get("san_sample", ""),
            "cname": r["cname"], "ips": r["ips"], "score": score(r),
        })
    ranked.sort(key=lambda r: (-r["score"], r["rank"]))
    for i, r in enumerate(ranked, 1):
        r["rank"] = i
    rcols = ["rank", "score", "hostname", "root_domain", "scope_rule", "first_label", "label_class", "in_registry", "high_signal",
             "http_status", "final_url", "server", "content_type", "title", "tls_ok", "tls_version", "tls_issuer", "tls_subject",
             "cert_age_days", "cert_days_to_expiry", "san_count", "san_sample", "cname", "ips"]
    write_gz(NORM / "shortlist_ranked.csv.gz", rcols, ranked)

    def cert_age_bucket(r):
        a = r.get("cert_age_days")
        if a in ("", None):
            return "unknown"
        a = int(a)
        if a < 30:
            return "fresh_<30d"
        if a < 180:
            return "recent_30-180d"
        if a < 365:
            return "older_180-365d"
        return "old_>=365d"

    ss = {
        "generated_at_utc": utcnow(),
        "shortlist_definition": "in-scope (priority 1) + DNS-live non-wildcard + HTTP 2xx/3xx + first label not a default cPanel/mail label + registrable root not in SHARED_ROOTS (nip.io, amazon.dev, amazonaws.com, vmwarevmc.com, openshiftapps.com, circuloapps.com, aws.dev, a2z.com, yell.ru, builder.ai, remotexs.co, orderonline.id, bitdroplet.com)",
        "count": len(ranked),
        "high_signal": sum(1 for r in ranked if r["high_signal"] == "1"),
        "by_root_top": Counter(r["root_domain"] for r in ranked).most_common(30),
        "by_first_label_top": Counter(r["first_label"] for r in ranked).most_common(40),
        "by_http_status": dict(Counter(r["http_status"] for r in ranked)),
        "by_cert_age": dict(Counter(cert_age_bucket(r) for r in ranked)),
        "tls_ok": sum(1 for r in ranked if r["tls_ok"] == "1"),
        "tls_errors": sum(1 for r in ranked if r["tls_ok"] not in ("1", "")),
        "excluded_shared_root_2xx_3xx": len(excluded_shared),
        "excluded_default_label_2xx_3xx": len(excluded_default),
        "top_scored": [{"rank": r["rank"], "hostname": r["hostname"], "http_status": r["http_status"], "title": r["title"][:80], "root": r["root_domain"]} for r in ranked[:60]],
        "output": "normalized/deep-hidden/shortlist_ranked.csv.gz",
    }
    (NORM / "shortlist_summary.json").write_text(json.dumps(ss, indent=2) + "\n")
    print(json.dumps({k: ss[k] for k in ["count", "high_signal", "tls_ok", "by_cert_age", "by_root_top"]}, indent=1)[:2000], flush=True)
    print(f"done in {time.time()-t0:.1f}s", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
