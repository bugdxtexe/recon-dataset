#!/usr/bin/env python3
"""Chaos-style per-program bug-bounty subdomain database.

Groups the 10,446,603 in-scope bug-bounty hostnames by every programme whose
2026-12-21 scope targets match the hostname (domain suffix targets and wildcard
patterns from normalized/bounty-targets/programs.jsonl), joins DNS liveness and
HTTP probe results, and writes one Chaos-like zip per programme:

    normalized/chaos-like/programs/<slug>.zip
        subdomains.txt            sorted valid non-wildcard in-scope hostnames
        subdomains_live.txt       DNS-live subset (resolved / cname_only)
        subdomains_high_signal.txt  interesting-first-label subset
        domains.txt               programme in-scope domain targets
        wildcards.txt             programme in-scope wildcard patterns
        http_probed.csv           HTTP(S) probe rows for programme hosts

Top-level: index.json (Chaos-style index of all 910 programmes), program_summary.csv.gz,
program_wildcards.csv.gz, program_domains.csv.gz, summary.json, manifest.json.

Usage: python3 scripts/build_chaos_like.py
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import re
import time
import zipfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "normalized" / "chaos-like"
REPORT = ROOT / "reports" / "chaos-like-programs.md"
HTTP_COLS = ["hostname", "scheme", "http_status", "final_url", "redirect_count", "server", "content_type", "title", "tech", "error", "elapsed_ms", "tls_version", "tls_cipher", "remote_ip", "body_bytes"]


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


def slugify(s: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")
    return s or "program"


def main() -> int:
    t0 = time.time()
    OUT.mkdir(parents=True, exist_ok=True)
    zdir = OUT / "programs"
    zdir.mkdir(parents=True, exist_ok=True)
    with (ROOT / "normalized/bounty-targets/programs.jsonl").open("r", encoding="utf-8") as fh:
        progs = [json.loads(l) for l in fh if l.strip()]
    nprog = len(progs)

    # unique slugs
    used = {}
    slugs = []
    for i, p in enumerate(progs):
        base = slugify(p.get("name") or p.get("program_id") or f"program-{i}")
        slug = base
        if slug in used:
            slug = f"{base}-{p.get('platform','x')}"
            k = 2
            while slug in used:
                slug = f"{base}-{p.get('platform','x')}-{k}"
                k += 1
        used[slug] = i
        slugs.append(slug)

    # scope matchers
    suffix = defaultdict(set)
    complex_by_base = defaultdict(list)
    prog_dom = defaultdict(set)
    prog_wild = defaultdict(set)
    prog_wild_rows = []
    prog_dom_rows = []
    for idx, p in enumerate(progs):
        for x in p.get("in_scope", []):
            h = x.get("host")
            k = x.get("host_kind")
            if not h:
                continue
            h = h.strip().lower().rstrip(".")
            if not h:
                continue
            if k == "domain":
                suffix[h].add(idx)
                prog_dom[idx].add(h)
                prog_dom_rows.append((p["platform"], p["program_id"], p.get("name", ""), slugs[idx], h, x.get("type", ""), x.get("eligible_for_bounty"), x.get("eligible_for_submission")))
            elif k == "wildcard":
                prog_wild[idx].add(h)
                prog_wild_rows.append((p["platform"], p["program_id"], p.get("name", ""), slugs[idx], h, x.get("type", ""), x.get("eligible_for_bounty"), x.get("eligible_for_submission")))
                if h.startswith("*.") and "*" not in h[2:]:
                    base = h[2:].rstrip(".")
                    if base:
                        suffix[base].add(idx)
                elif h != "*.":
                    base = h.split("*")[-1].lstrip(".").rstrip(".")
                    if base:
                        pat = "^" + re.escape(h).replace(r"\*", ".*") + "$"
                        complex_by_base[base].append((re.compile(pat), idx))
    print(f"scope: suffix keys {len(suffix):,}, complex bases {len(complex_by_base)}, programs with domain targets {len(prog_dom)}, wildcard targets {len(prog_wild)}; {time.time()-t0:.0f}s", flush=True)

    # DNS live set
    live_set = set()
    with gzip.open(ROOT / "normalized/bugbounty-probe/dns_all.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["status"] in ("resolved", "cname_only"):
                live_set.add(r["hostname"])
    print(f"dns live set {len(live_set):,}; {time.time()-t0:.0f}s", flush=True)

    # HTTP rows
    http = {}
    for rel in ("normalized/bugbounty-probe/http_high_signal.csv.gz", "normalized/bugbounty-probe/http_nonwildcard_sample.csv.gz", "normalized/bugbounty-probe/http_wildcard_sample.csv.gz"):
        with gzip.open(ROOT / rel, "rt", encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                http[r["hostname"]] = r
    print(f"http rows {len(http):,}; {time.time()-t0:.0f}s", flush=True)

    prog_subs = defaultdict(list)  # idx -> hostname strings (valid nonwildcard)
    prog_hs = defaultdict(list)    # idx -> high-signal hostname strings
    prog_http = defaultdict(list)  # idx -> hostnames with HTTP rows
    cnt_total = Counter()          # idx -> all in-scope rows
    cnt_valid = Counter()
    cnt_sub = Counter()
    cnt_hs = Counter()
    cnt_live = Counter()
    cnt_http_probed = Counter()
    cnt_http_answered = Counter()
    nomatch = Counter()
    memberships = 0
    multi = 0
    rows_n = 0
    with gzip.open(ROOT / "normalized/bugbounty/in_scope_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            rows_n += 1
            h = r["hostname"]
            parts = h.split(".")
            found = set()
            for i in range(len(parts)):
                c = ".".join(parts[i:])
                s = suffix.get(c)
                if s:
                    found.update(s)
                for rx, idx in complex_by_base.get(c, ()):
                    if rx.match(h):
                        found.add(idx)
            if not found:
                nomatch[r["matched_scope_rule"]] += 1
                continue
            if len(found) > 1:
                multi += 1
            memberships += len(found)
            valid = r["valid_hostname"] == "1" and r["wildcard_shaped"] == "0"
            is_sub = valid and r["is_subdomain"] == "1"
            hs = valid and r["label_class"] == "interesting"
            is_live = h in live_set
            hrow = http.get(h)
            for idx in found:
                cnt_total[idx] += 1
                if valid:
                    cnt_valid[idx] += 1
                    prog_subs[idx].append(h)
                if is_sub:
                    cnt_sub[idx] += 1
                if hs:
                    cnt_hs[idx] += 1
                    prog_hs[idx].append(h)
                if valid and is_live:
                    cnt_live[idx] += 1
                if hrow is not None:
                    cnt_http_probed[idx] += 1
                    prog_http[idx].append(h)
                    if hrow["http_status"]:
                        cnt_http_answered[idx] += 1
            if rows_n % 1000000 == 0:
                print(f"  mapped {rows_n:,} rows, memberships {memberships:,} ({time.time()-t0:.0f}s)", flush=True)
    print(f"mapping done: rows {rows_n:,}, memberships {memberships:,}, multi {multi:,}, programs with subs {len(prog_subs)}, nomatch rows {sum(nomatch.values())}; {time.time()-t0:.0f}s", flush=True)

    # write zips
    index = []
    zip_files = []
    for idx, p in enumerate(progs):
        slug = slugs[idx]
        subs = sorted(set(prog_subs.get(idx, [])))
        live = [h for h in subs if h in live_set]
        hs_list = sorted(set(prog_hs.get(idx, [])))
        hhosts = sorted(set(prog_http.get(idx, [])))
        zpath = zdir / f"{slug}.zip"
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            z.writestr("subdomains.txt", "\n".join(subs) + ("\n" if subs else ""))
            z.writestr("subdomains_live.txt", "\n".join(live) + ("\n" if live else ""))
            z.writestr("subdomains_high_signal.txt", "\n".join(hs_list) + ("\n" if hs_list else ""))
            z.writestr("domains.txt", "\n".join(sorted(prog_dom.get(idx, []))) + ("\n" if prog_dom.get(idx) else ""))
            z.writestr("wildcards.txt", "\n".join(sorted(prog_wild.get(idx, []))) + ("\n" if prog_wild.get(idx) else ""))
            # http csv
            import io
            buf = io.StringIO()
            w = csv.writer(buf, lineterminator="\n")
            w.writerow(HTTP_COLS)
            for h in hhosts:
                x = http[h]
                w.writerow([x.get(c, "") for c in HTTP_COLS])
            z.writestr("http_probed.csv", buf.getvalue())
        zip_files.append(zpath)
        index.append({
            "name": p.get("name", ""), "slug": slug, "platform": p.get("platform", ""), "program_id": p.get("program_id", ""),
            "url": p.get("url", ""), "state": p.get("state", ""), "bounty": p.get("bounty", {}),
            "in_scope_targets": p.get("counts", {}).get("in_scope", 0), "out_of_scope_targets": p.get("counts", {}).get("out_of_scope", 0),
            "scope_domains": len(prog_dom.get(idx, ())), "scope_wildcards": len(prog_wild.get(idx, ())),
            "subdomains": len(subs), "subdomains_live": len(live), "subdomains_high_signal": len(hs_list),
            "http_probed": cnt_http_probed.get(idx, 0), "http_answered": cnt_http_answered.get(idx, 0),
            "zip_path": f"programs/{slug}.zip", "zip_bytes": zpath.stat().st_size,
        })
    print(f"zips written {len(zip_files)}; {time.time()-t0:.0f}s", flush=True)
    index.sort(key=lambda x: (-x["subdomains"], x["name"]))
    write_json(OUT / "index.json", {"generated_at_utc": utcnow(), "programs_total": nprog, "programs_with_subdomains": sum(1 for x in index if x["subdomains"] > 0), "total_subdomain_memberships": sum(x["subdomains"] for x in index), "total_live_memberships": sum(x["subdomains_live"] for x in index), "programs": index})
    with gzip.open(OUT / "program_summary.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["platform", "program_id", "name", "slug", "url", "state", "offers_bounties", "offers_swag", "in_scope_targets", "out_of_scope_targets", "scope_domains", "scope_wildcards", "subdomains", "subdomains_live", "subdomains_high_signal", "http_probed", "http_answered", "zip_path"])
        for x in index:
            w.writerow([x["platform"], x["program_id"], x["name"], x["slug"], x["url"], x["state"], x["bounty"].get("offers_bounties"), x["bounty"].get("offers_swag"), x["in_scope_targets"], x["out_of_scope_targets"], x["scope_domains"], x["scope_wildcards"], x["subdomains"], x["subdomains_live"], x["subdomains_high_signal"], x["http_probed"], x["http_answered"], x["zip_path"]])
    with gzip.open(OUT / "program_wildcards.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["platform", "program_id", "name", "slug", "wildcard", "type", "eligible_for_bounty", "eligible_for_submission"])
        for row in sorted(set(prog_wild_rows), key=lambda r: tuple("" if v is None else str(v) for v in r)):
            w.writerow(row)
    with gzip.open(OUT / "program_domains.csv.gz", "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["platform", "program_id", "name", "slug", "domain", "type", "eligible_for_bounty", "eligible_for_submission"])
        for row in sorted(set(prog_dom_rows), key=lambda r: tuple("" if v is None else str(v) for v in r)):
            w.writerow(row)

    summary = {
        "generated_at_utc": utcnow(),
        "lane": "chaos-like",
        "title": "Chaos-style per-programme bug-bounty subdomain database (910 programmes, 10,446,603 in-scope hostnames grouped by matching programme scope)",
        "programs_total": nprog,
        "programs_with_subdomains": sum(1 for x in index if x["subdomains"] > 0),
        "total_in_scope_rows": rows_n,
        "total_subdomain_memberships": sum(x["subdomains"] for x in index),
        "total_live_memberships": sum(x["subdomains_live"] for x in index),
        "total_high_signal_memberships": sum(x["subdomains_high_signal"] for x in index),
        "total_http_probed_memberships": sum(x["http_probed"] for x in index),
        "total_http_answered_memberships": sum(x["http_answered"] for x in index),
        "multi_program_hostnames": multi,
        "no_match_rows": sum(nomatch.values()),
        "top_no_match_rules": nomatch.most_common(20),
        "top_programs_by_subdomains": [{"name": x["name"], "platform": x["platform"], "slug": x["slug"], "subdomains": x["subdomains"], "live": x["subdomains_live"], "high_signal": x["subdomains_high_signal"]} for x in index[:40]],
        "by_platform": {plat: {"programs": sum(1 for x in index if x["platform"] == plat), "programs_with_subdomains": sum(1 for x in index if x["platform"] == plat and x["subdomains"] > 0), "subdomains": sum(x["subdomains"] for x in index if x["platform"] == plat)} for plat in sorted({x["platform"] for x in index})},
        "method": {
            "scope_snapshot": "normalized/bounty-targets/programs.jsonl (arkadiyt/bounty-targets-data, refreshed 2026-12-21); host_kind domain targets matched by suffix, host_kind wildcard targets by simple suffix or complex regex; IP/CIDR/mobile/app/other targets do not produce subdomain matches",
            "subdomains": "valid non-wildcard in-scope hostnames (phases 1,3,4,5,6; all absent from easy sources only in deep phases 3-6); hostname can appear in multiple programmes if scopes overlap",
            "live": "DNS status resolved or cname_only from normalized/bugbounty-probe/dns_all.csv.gz",
            "high_signal": "label_class interesting (admin, api, dev, staging, vpn, jenkins, ...) valid non-wildcard",
            "http": "HTTP(S) homepage probe rows available in normalized/bugbounty-probe/http_high_signal.csv.gz + nonwildcard_sample + wildcard_sample; not every programme host was HTTP-probed",
        },
    }
    files = []
    for p in sorted(OUT.iterdir()):
        if p.is_file() and p.name not in ("manifest.json", "summary.json"):
            f = {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
            if p.name.endswith(".csv.gz"):
                f["rows"] = gz_csv_rows(p)
            files.append(f)
    # zip files hashed into manifest as a separate list? 910 zips would make manifest big but okay; store count+total bytes+hash of index of hashes? Include zip count and total bytes.
    zip_total_bytes = sum(p.stat().st_size for p in zip_files)
    summary["zip_files"] = len(zip_files)
    summary["zip_total_bytes"] = zip_total_bytes
    summary["files"] = files
    write_json(OUT / "summary.json", summary)
    manifest = {
        "generated_at_utc": utcnow(),
        "lane": "chaos-like",
        "normalized_dir": "normalized/chaos-like",
        "top_level_files": files,
        "program_zip_files": len(zip_files),
        "program_zip_total_bytes": zip_total_bytes,
        "summary_file": {"path": "normalized/chaos-like/summary.json", "bytes": (OUT / "summary.json").stat().st_size, "sha256": sha256_file(OUT / "summary.json")},
        "report": "reports/chaos-like-programs.md",
        "note": "Per-programme zip files are listed in index.json and covered by root SHA256SUMS; each zip contains subdomains.txt, subdomains_live.txt, subdomains_high_signal.txt, domains.txt, wildcards.txt, http_probed.csv.",
    }
    write_json(OUT / "manifest.json", manifest)

    # report
    L = []
    A = L.append
    A("# Chaos-style per-programme bug-bounty subdomain database")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `chaos-like` · **script:** `scripts/build_chaos_like.py`")
    A("")
    A(f"All **{rows_n:,} in-scope bug-bounty hostnames** grouped by the **{nprog} programmes** in the 2026-12-21 bounty-targets snapshot. Each programme has a Chaos-like zip under `programs/<slug>.zip` with `subdomains.txt`, `subdomains_live.txt`, `subdomains_high_signal.txt`, `domains.txt`, `wildcards.txt` and `http_probed.csv`; `index.json` is the Chaos-style programme index.")
    A("")
    A("## Totals")
    A("")
    A("| Metric | Count |")
    A("|---|---:|")
    A(f"| Programmes | {nprog} |")
    A(f"| Programmes with ≥1 subdomain | {summary['programs_with_subdomains']} |")
    A(f"| In-scope hostname rows mapped | {rows_n:,} |")
    A(f"| **Subdomain memberships (valid non-wildcard host × programme)** | **{summary['total_subdomain_memberships']:,}** |")
    A(f"| Live memberships (DNS resolved/cname_only) | {summary['total_live_memberships']:,} |")
    A(f"| High-signal memberships | {summary['total_high_signal_memberships']:,} |")
    A(f"| HTTP-probed memberships / answered | {summary['total_http_probed_memberships']:,} / {summary['total_http_answered_memberships']:,} |")
    A(f"| Hostnames matching >1 programme | {multi:,} |")
    A(f"| Unmatched rows | {sum(nomatch.values()):,} |")
    A(f"| Programme zips | {len(zip_files):,} ({zip_total_bytes/1e6:.1f} MB) |")
    A("")
    A("By platform: " + "; ".join(f"{k}: {v['programs']} programmes, {v['programs_with_subdomains']} with subdomains, {v['subdomains']:,} memberships" for k, v in summary["by_platform"].items()) + ".")
    A("")
    A("## Top programmes by subdomain count")
    A("")
    A("| # | Programme | Platform | Subdomains | Live | High-signal | Zip |")
    A("|---:|---|---|---:|---:|---:|---|")
    for i, x in enumerate(index[:60], 1):
        A(f"| {i} | {x['name']} | {x['platform']} | {x['subdomains']:,} | {x['subdomains_live']:,} | {x['subdomains_high_signal']:,} | `programs/{x['slug']}.zip` |")
    A("")
    A("## Files")
    A("")
    A("- `index.json` — Chaos-style index of all 910 programmes (name, slug, platform, program_id, url, state, bounty flags, scope domain/wildcard counts, subdomain/live/high-signal/http counts, zip_path, zip_bytes)")
    A("- `programs/<slug>.zip` — one zip per programme (910 zips): `subdomains.txt`, `subdomains_live.txt`, `subdomains_high_signal.txt`, `domains.txt`, `wildcards.txt`, `http_probed.csv`")
    A("- `program_summary.csv.gz` — flat table of all programmes with counts")
    A("- `program_wildcards.csv.gz` — every programme's in-scope wildcard targets (platform, program_id, name, slug, wildcard, type, eligible flags)")
    A("- `program_domains.csv.gz` — every programme's in-scope domain targets")
    A("- `summary.json`, `manifest.json`")
    A("")
    A("## Method and caveats")
    A("")
    A("- Scope matching uses `normalized/bounty-targets/programs.jsonl` (arkadiyt/bounty-targets-data, refreshed 2026-12-21). `host_kind=domain` targets match by suffix; `host_kind=wildcard` targets match by suffix (simple `*.domain`) or regex (complex patterns such as `*-api-*.acronis.com`). IP/CIDR/mobile-app/other targets do not produce subdomain matches.")
    A("- A hostname can belong to several programmes when scopes overlap (e.g., shared hosting roots or nested scopes); it is written to each matching programme zip. The 98 unmatched rows come from 10 flat scope rules whose programme-level target entries could not be matched back to a programme (listed in `summary.json`).")
    A("- `subdomains.txt` = valid non-wildcard in-scope hostnames (includes apexes where the apex itself matched; use `subdomains_high_signal.txt` / `subdomains_live.txt` to prioritise). The full in-scope set is phases 1,3,4,5,6; only phases 3–6 are absent from Chaos + CT snapshot (see hidden-gems lane).")
    A("- `subdomains_live.txt` = DNS resolved or cname_only from the bulk DNS pass (all 10.42M targets). Wildcard-DNS roots were not excluded from programme lists (they are in-scope strings); check `normalized/bugbounty-probe/wildcard_roots.csv.gz` before treating liveness as real.")
    A("- `http_probed.csv` only contains hosts that were actually HTTP-probed (high-signal public-IP live hosts + non-wildcard sample + wildcard sample); most programme hosts have no HTTP row. 4xx/5xx count as answered; titles/tech are heuristics.")
    A("- Programmes are candidates from the 2026-12-21 snapshot — **not authorization to test**; re-check current programme scope, exclusions and rules on the platform before any interaction.")
    REPORT.write_text("\n".join(L) + "\n", encoding="utf-8")
    print(json.dumps({"programs_total": nprog, "programs_with_subdomains": summary["programs_with_subdomains"], "memberships": summary["total_subdomain_memberships"], "live_memberships": summary["total_live_memberships"], "hs_memberships": summary["total_high_signal_memberships"], "http_probed": summary["total_http_probed_memberships"], "http_answered": summary["total_http_answered_memberships"], "multi": multi, "nomatch": sum(nomatch.values()), "zip_bytes": zip_total_bytes, "seconds": round(time.time()-t0, 1)}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
