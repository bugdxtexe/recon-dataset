#!/usr/bin/env python3
"""Build deep-trickest-dns lane: Trickest Inventory per-program DNS and server reports."""
from __future__ import annotations
import argparse, csv, gzip, hashlib, ipaddress, json, re, sys, urllib.parse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RAW = ROOT / "raw" / "deep-trickest-dns"
DEFAULT_OUT = ROOT / "normalized" / "deep-trickest-dns"
CASEFIX = ROOT / "raw" / "deep-trickest-dns-casefix"
COMMIT = "6bf2fd954cf7c859087dd68e1bc00b216fde4470"
RAW_BASE = f"https://raw.githubusercontent.com/trickest/inventory/{COMMIT}/"
HOST_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)+$")
IP_SPLIT = re.compile(r"[,;\s]+")
TARGET_SPLIT = re.compile(r"[,;\s]+")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(p: Path, obj) -> None:
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def norm_header(h: str) -> str:
    h = (h or "").strip().lstrip("\ufeff")
    h = h.replace("-", "_")
    if h.endswith("_"):
        h = h.rstrip("_")
    return h


def norm_host(s: str) -> str:
    s = (s or "").strip().lower().rstrip(".")
    return s


def is_concrete_host(s: str) -> bool:
    return bool(s) and "*" not in s and bool(HOST_RE.match(s))


def split_ips(value: str):
    out = []
    bad = 0
    for tok in IP_SPLIT.split(value or ""):
        tok = tok.strip().strip("[]")
        if not tok:
            continue
        try:
            ip = ipaddress.ip_address(tok)
            out.append((str(ip), "ipv6" if ip.version == 6 else "ipv4"))
        except ValueError:
            bad += 1
    return out, bad


def split_targets(value: str):
    out = set()
    for tok in TARGET_SPLIT.split(value or ""):
        t = norm_host(tok)
        if t and "*" not in t and "." in t and HOST_RE.match(t):
            out.add(t)
    return out


def top(counter: Counter, n: int = 15):
    return [[k, v] for k, v in counter.most_common(n)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", type=Path, default=DEFAULT_RAW)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--casefix", type=Path, default=CASEFIX)
    args = ap.parse_args()
    RAW = args.raw
    OUT = args.out
    OUT.mkdir(parents=True, exist_ok=True)
    csv.field_size_limit(100_000_000)

    prog_dirs = sorted([p for p in RAW.iterdir() if p.is_dir()]) if RAW.exists() else []
    casefix_map = args.casefix / "mapping.json"
    casefix_entries = json.loads(casefix_map.read_text()) if casefix_map.exists() else []
    variant_hashes = args.casefix / "variant_hashes.json"
    variant_by_hash = defaultdict(list)
    if variant_hashes.exists():
        for v in json.loads(variant_hashes.read_text()):
            variant_by_hash[(v["report"], v["sha256"])].append(v)
    collision_dirs = {"FetLife", "Intigriti", "SideFX"}
    def main_variant(p, fn):
        if p.parent.name in collision_dirs:
            vs = variant_by_hash.get((fn, sha256_file(p)), [])
            if len(vs) == 1:
                return vs[0]["program"], vs[0]["original_path"]
        return p.parent.name, f"{p.parent.name}/{fn}"
    dns_jobs = [(p / "dns-report.csv", *main_variant(p / "dns-report.csv", "dns-report.csv")) for p in prog_dirs if (p / "dns-report.csv").is_file()]
    srv_jobs = [(p / "server-report.csv", *main_variant(p / "server-report.csv", "server-report.csv")) for p in prog_dirs if (p / "server-report.csv").is_file()]
    casefix_files = 0
    if casefix_entries:
        for m in casefix_entries:
            p = ROOT / m["local_path"] if not Path(m["local_path"]).is_absolute() else Path(m["local_path"])
            if not p.exists():
                continue
            casefix_files += 1
            if m["report"] == "dns-report.csv":
                dns_jobs.append((p, m["program"], m["original_path"]))
            else:
                srv_jobs.append((p, m["program"], m["original_path"]))
    dns_jobs.sort(key=lambda x: x[2])
    srv_jobs.sort(key=lambda x: x[2])
    dns_files = [j[0] for j in dns_jobs]
    srv_files = [j[0] for j in srv_jobs]
    all_programs = {j[1] for j in dns_jobs} | {j[1] for j in srv_jobs}
    print(f"programs {len(all_programs)}; dns files {len(dns_jobs)}; server files {len(srv_jobs)}; casefix files {casefix_files}", flush=True)

    # First pass: collect headers
    dns_headers = []
    srv_headers = []
    def collect_headers(files, dest):
        seen = set()
        for p in files:
            try:
                with p.open("r", encoding="utf-8", errors="replace", newline="") as f:
                    row = next(csv.reader(f), None)
            except Exception:
                continue
            if not row:
                continue
            for h in row:
                nh = norm_header(h)
                if nh and nh not in seen:
                    seen.add(nh)
                    dest.append(nh)
    collect_headers(dns_files, dns_headers)
    collect_headers(srv_files, srv_headers)
    dns_fields = ["program"] + dns_headers
    srv_fields = ["program"] + srv_headers
    print(f"dns columns {len(dns_headers)}; server columns {len(srv_headers)}", flush=True)

    dns_fh = gzip.open(OUT / "trickest_dns_records.csv.gz", "wt", encoding="utf-8", newline="")
    dns_w = csv.DictWriter(dns_fh, fieldnames=dns_fields, lineterminator="\n", extrasaction="ignore")
    dns_w.writeheader()
    hip_fh = gzip.open(OUT / "trickest_dns_host_ips.csv.gz", "wt", encoding="utf-8", newline="")
    hip_fields = ["host", "ip", "family", "source", "program", "cdn"]
    hip_w = csv.DictWriter(hip_fh, fieldnames=hip_fields, lineterminator="\n")
    hip_w.writeheader()
    srv_fh = gzip.open(OUT / "trickest_server_records.csv.gz", "wt", encoding="utf-8", newline="")
    srv_w = csv.DictWriter(srv_fh, fieldnames=srv_fields, lineterminator="\n", extrasaction="ignore")
    srv_w.writeheader()
    ship_fh = gzip.open(OUT / "trickest_server_host_ips.csv.gz", "wt", encoding="utf-8", newline="")
    ship_fields = ["host", "ip", "family", "source", "program", "status_code", "port", "scheme"]
    ship_w = csv.DictWriter(ship_fh, fieldnames=ship_fields, lineterminator="\n")
    ship_w.writeheader()

    dns_stats = {
        "files": 0, "rows": 0, "rows_with_host": 0, "parse_errors": 0, "raw_bytes": 0,
        "wildcard_rows": 0, "invalid_hosts": 0, "rows_without_host": 0,
        "status_counts": Counter(), "nonempty": Counter(), "cdn_names": Counter(),
        "cdn_true": 0, "has_internal_ips_true": 0, "unique_a_ips": set(), "unique_aaaa_ips": set(),
        "unique_ipv4": set(), "unique_ipv6": set(), "host_ip_pairs": set(),
        "cname_targets": set(), "ns_targets": set(), "invalid_ip_tokens": 0,
        "wildcard_ip_rows_skipped": 0, "program_rows": Counter(),
    }
    dns_hosts = set()
    for p, program, original_rel in dns_jobs:
        dns_stats["files"] += 1
        dns_stats["raw_bytes"] += p.stat().st_size
        try:
            f = p.open("r", encoding="utf-8", errors="replace", newline="")
        except Exception:
            dns_stats["parse_errors"] += 1
            continue
        with f:
            rd = csv.DictReader(f)
            # map raw header names to normalized names
            fmap = {raw: norm_header(raw) for raw in (rd.fieldnames or [])}
            try:
                for row in rd:
                    dns_stats["rows"] += 1
                    dns_stats["program_rows"][program] += 1
                    norm = {fmap.get(k, norm_header(k)): (v if v is not None else "") for k, v in row.items() if k is not None}
                    host = norm_host(norm.get("host", ""))
                    if not host:
                        dns_stats["rows_without_host"] += 1
                    else:
                        dns_stats["rows_with_host"] += 1
                        if host.startswith("*.") or "*" in host:
                            dns_stats["wildcard_rows"] += 1
                        elif is_concrete_host(host):
                            dns_hosts.add(host)
                        else:
                            dns_stats["invalid_hosts"] += 1
                    sc = (norm.get("status_code", "") or "").strip()
                    if sc:
                        dns_stats["status_counts"][sc] += 1
                    for k in ("a", "aaaa", "cname", "ns", "mx", "txt", "caa", "soa", "ptr", "ttl", "cdn", "cdn_name", "internal_ips"):
                        if (norm.get(k, "") or "").strip():
                            dns_stats["nonempty"][k] += 1
                    if (norm.get("cdn", "") or "").strip().lower() in ("true", "1", "yes"):
                        dns_stats["cdn_true"] += 1
                    if (norm.get("has_internal_ips", "") or "").strip().lower() in ("true", "1", "yes"):
                        dns_stats["has_internal_ips_true"] += 1
                    cdn_name = (norm.get("cdn_name", "") or "").strip()
                    if cdn_name:
                        dns_stats["cdn_names"][cdn_name] += 1
                    dns_stats["cname_targets"].update(split_targets(norm.get("cname", "")))
                    dns_stats["ns_targets"].update(split_targets(norm.get("ns", "")))
                    # write DNS row
                    outrow = {k: (norm.get(k, "") or "") for k in dns_fields}
                    outrow["program"] = program
                    outrow["host"] = host
                    dns_w.writerow(outrow)
                    # IP extraction
                    for field, source in (("a", "a"), ("aaaa", "aaaa"), ("internal_ips", "internal_ips")):
                        ips, bad = split_ips(norm.get(field, ""))
                        dns_stats["invalid_ip_tokens"] += bad
                        for ip, fam in ips:
                            (dns_stats["unique_a_ips"] if source == "a" else dns_stats["unique_aaaa_ips"] if source == "aaaa" else dns_stats["unique_ipv4"]).add(ip)
                            (dns_stats["unique_ipv4"] if fam == "ipv4" else dns_stats["unique_ipv6"]).add(ip)
                            if host and not host.startswith("*.") and "*" not in host and is_concrete_host(host):
                                key = host + "\t" + ip
                                if key not in dns_stats["host_ip_pairs"]:
                                    dns_stats["host_ip_pairs"].add(key)
                                    hip_w.writerow({"host": host, "ip": ip, "family": fam, "source": source, "program": program, "cdn": cdn_name})
                            elif host:
                                dns_stats["wildcard_ip_rows_skipped"] += 1
            except csv.Error:
                dns_stats["parse_errors"] += 1
    dns_fh.close(); hip_fh.close()

    srv_stats = {
        "files": 0, "rows": 0, "parse_errors": 0, "raw_bytes": 0,
        "unique_inputs": set(), "wildcard_rows": 0, "invalid_hosts": 0, "rows_without_input": 0,
        "status_counts": Counter(), "webserver": Counter(), "tech": Counter(),
        "tls_versions": Counter(), "tls_issuers": Counter(), "cdn_names": Counter(),
        "schemes": Counter(), "unique_tls_fingerprints": set(), "unique_ipv4": set(), "unique_ipv6": set(),
        "host_ip_pairs": set(), "invalid_ip_tokens": 0, "program_rows": Counter(),
    }
    server_hosts = set()
    for p, program, original_rel in srv_jobs:
        srv_stats["files"] += 1
        srv_stats["raw_bytes"] += p.stat().st_size
        try:
            f = p.open("r", encoding="utf-8", errors="replace", newline="")
        except Exception:
            srv_stats["parse_errors"] += 1
            continue
        with f:
            rd = csv.DictReader(f)
            fmap = {raw: norm_header(raw) for raw in (rd.fieldnames or [])}
            try:
                for row in rd:
                    srv_stats["rows"] += 1
                    srv_stats["program_rows"][program] += 1
                    norm = {fmap.get(k, norm_header(k)): (v if v is not None else "") for k, v in row.items() if k is not None}
                    inp = norm_host(norm.get("input", ""))
                    if not inp:
                        srv_stats["rows_without_input"] += 1
                    else:
                        srv_stats["unique_inputs"].add(inp)
                        if "*" in inp:
                            srv_stats["wildcard_rows"] += 1
                        elif is_concrete_host(inp):
                            server_hosts.add(inp)
                        else:
                            srv_stats["invalid_hosts"] += 1
                    sc = (norm.get("status_code", "") or "").strip()
                    if sc:
                        srv_stats["status_counts"][sc] += 1
                    for field, counter in (("webserver", "webserver"), ("tech", "tech"), ("tls_tls_version", "tls_versions"), ("tls_issuer_cn", "tls_issuers"), ("cdn_name", "cdn_names"), ("scheme", "schemes")):
                        v = (norm.get(field, "") or "").strip()
                        if v:
                            srv_stats[counter][v] += 1
                    fp = (norm.get("tls_fingerprint_hash_sha", "") or "").strip().lower()
                    if fp:
                        srv_stats["unique_tls_fingerprints"].add(fp)
                    # write server row
                    outrow = {k: (norm.get(k, "") or "") for k in srv_fields}
                    outrow["program"] = program
                    srv_w.writerow(outrow)
                    # host-IP mapping from tls_host/input and host/a
                    tls_host = norm_host(norm.get("tls_host", ""))
                    map_host = tls_host if is_concrete_host(tls_host) else (inp if is_concrete_host(inp) else "")
                    for field, source in (("host", "host"), ("a", "a")):
                        ips, bad = split_ips(norm.get(field, ""))
                        srv_stats["invalid_ip_tokens"] += bad
                        for ip, fam in ips:
                            (srv_stats["unique_ipv4"] if fam == "ipv4" else srv_stats["unique_ipv6"]).add(ip)
                            if map_host:
                                key = map_host + "\t" + ip
                                if key not in srv_stats["host_ip_pairs"]:
                                    srv_stats["host_ip_pairs"].add(key)
                                    ship_w.writerow({"host": map_host, "ip": ip, "family": fam, "source": source, "program": program, "status_code": sc, "port": norm.get("port", ""), "scheme": norm.get("scheme", "")})
            except csv.Error:
                srv_stats["parse_errors"] += 1
    srv_fh.close(); ship_fh.close()

    # host lists
    def write_hosts(path: Path, hosts):
        with gzip.open(path, "wt", encoding="utf-8", newline="") as f:
            for h in sorted(hosts):
                f.write(h + "\n")
    write_hosts(OUT / "trickest_dns_hosts.txt.gz", dns_hosts)
    write_hosts(OUT / "trickest_server_hosts.txt.gz", server_hosts)
    union_hosts = dns_hosts | server_hosts
    write_hosts(OUT / "trickest_hosts_union.txt.gz", union_hosts)

    old_hosts = set()
    old_dir = ROOT / "raw" / "deep-hostnames" / "trickest-inventory" / "hostnames"
    old_files = sorted(old_dir.glob("*.txt")) if old_dir.exists() else []
    for p in old_files:
        try:
            for line in p.read_text(errors="ignore").splitlines():
                h = norm_host(line)
                if h:
                    old_hosts.add(h)
        except Exception:
            pass
    new_hosts = union_hosts - old_hosts if old_hosts else set()
    if old_hosts:
        write_hosts(OUT / "trickest_new_hosts_vs_hostnames_snapshot.txt.gz", new_hosts)

    # raw provenance
    raw_prov = []
    write_raw_meta = RAW.resolve() == (ROOT / "raw" / "deep-trickest-dns").resolve()
    if write_raw_meta:
        for p, program, original_rel in dns_jobs + srv_jobs:
            rel = p.relative_to(ROOT).as_posix()
            raw_prov.append({"path": rel, "original_path": original_rel, "source_url": RAW_BASE + urllib.parse.quote(original_rel), "bytes": p.stat().st_size, "sha256": sha256_file(p), "program": program, "report": p.name})
        with (RAW / "provenance.jsonl").open("w", encoding="utf-8") as f:
            for r in raw_prov:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        write_json(RAW / "source_meta.json", {"generated_at_utc": utcnow(), "lane": "deep-trickest-dns", "repo": "https://github.com/trickest/inventory", "commit": COMMIT, "license": "MIT", "raw_files": len(raw_prov), "raw_bytes": sum(r["bytes"] for r in raw_prov), "dns_files": len(dns_jobs), "server_files": len(srv_jobs), "casefix_files": casefix_files, "casefix_mapping": "raw/deep-trickest-dns-casefix/mapping.json"})

    files = []
    for p in sorted(OUT.glob("*")):
        if p.name in ("manifest.json", "summary.json"):
            continue
        files.append({"path": str(p.relative_to(ROOT)) if str(p).startswith(str(ROOT)) else p.name, "bytes": p.stat().st_size, "sha256": sha256_file(p)})

    dns_summary = {
        "files": dns_stats["files"], "rows": dns_stats["rows"], "rows_with_host": dns_stats["rows_with_host"], "rows_without_host": dns_stats["rows_without_host"],
        "parse_errors": dns_stats["parse_errors"], "raw_bytes": dns_stats["raw_bytes"], "wildcard_rows": dns_stats["wildcard_rows"], "invalid_hosts": dns_stats["invalid_hosts"],
        "unique_hosts_all": len({h for h in dns_hosts}),
        "concrete_hosts": len(dns_hosts),
        "status_counts": dict(dns_stats["status_counts"]),
        "nonempty_counts": dict(dns_stats["nonempty"]),
        "cdn_true_rows": dns_stats["cdn_true"], "has_internal_ips_true_rows": dns_stats["has_internal_ips_true"],
        "unique_a_ips": len(dns_stats["unique_a_ips"]), "unique_aaaa_ips": len(dns_stats["unique_aaaa_ips"]),
        "unique_ipv4": len(dns_stats["unique_ipv4"]), "unique_ipv6": len(dns_stats["unique_ipv6"]),
        "unique_host_ip_pairs": len(dns_stats["host_ip_pairs"]), "invalid_ip_tokens": dns_stats["invalid_ip_tokens"],
        "wildcard_ip_rows_skipped": dns_stats["wildcard_ip_rows_skipped"],
        "unique_cname_targets": len(dns_stats["cname_targets"]), "unique_ns_targets": len(dns_stats["ns_targets"]),
        "top_cdn_names": top(dns_stats["cdn_names"], 20),
        "top_programs": top(dns_stats["program_rows"], 20),
    }
    srv_summary = {
        "files": srv_stats["files"], "rows": srv_stats["rows"], "parse_errors": srv_stats["parse_errors"], "raw_bytes": srv_stats["raw_bytes"],
        "unique_inputs": len(srv_stats["unique_inputs"]), "concrete_hosts": len(server_hosts), "wildcard_rows": srv_stats["wildcard_rows"], "invalid_hosts": srv_stats["invalid_hosts"],
        "rows_without_input": srv_stats["rows_without_input"], "status_counts": dict(srv_stats["status_counts"]),
        "unique_host_ip_pairs": len(srv_stats["host_ip_pairs"]), "unique_ipv4": len(srv_stats["unique_ipv4"]), "unique_ipv6": len(srv_stats["unique_ipv6"]),
        "invalid_ip_tokens": srv_stats["invalid_ip_tokens"], "unique_tls_fingerprints": len(srv_stats["unique_tls_fingerprints"]),
        "top_webserver": top(srv_stats["webserver"], 20), "top_tech": top(srv_stats["tech"], 20),
        "tls_versions": dict(srv_stats["tls_versions"]), "top_tls_issuers": top(srv_stats["tls_issuers"], 15),
        "top_cdn_names": top(srv_stats["cdn_names"], 20), "schemes": dict(srv_stats["schemes"]),
        "top_programs": top(srv_stats["program_rows"], 20),
    }
    summary = {
        "generated_at_utc": utcnow(), "lane": "deep-trickest-dns",
        "title": "Trickest Inventory per-program DNS and server reports (DNS records, host-IP mappings, TLS/HTTP metadata)",
        "source": {"repo": "https://github.com/trickest/inventory", "commit": COMMIT, "commit_date": "2025-02-14T20:23:52Z", "license": "MIT", "raw_base": RAW_BASE},
        "raw": {"programs": len(all_programs), "dns_files": len(dns_jobs), "server_files": len(srv_jobs), "casefix_files": casefix_files, "raw_bytes": dns_stats["raw_bytes"] + srv_stats["raw_bytes"], "provenance_written": write_raw_meta},
        "dns": dns_summary, "server": srv_summary,
        "union": {"unique_hosts": len(union_hosts), "dns_hosts": len(dns_hosts), "server_hosts": len(server_hosts), "old_hostnames_snapshot_files": len(old_files), "old_hostnames_snapshot_hosts": len(old_hosts), "new_vs_hostnames_snapshot": len(new_hosts)},
        "files": files,
    }
    write_json(OUT / "summary.json", summary)
    write_json(OUT / "manifest.json", {"generated_at_utc": utcnow(), "lane": "deep-trickest-dns", "raw_dir": "raw/deep-trickest-dns", "normalized_dir": "normalized/deep-trickest-dns", "raw_provenance": "raw/deep-trickest-dns/provenance.jsonl", "normalized_files": files})
    print(f"DONE dns rows={dns_stats['rows']} hosts={len(dns_hosts)} host_ip={len(dns_stats['host_ip_pairs'])}; server rows={srv_stats['rows']} hosts={len(server_hosts)} host_ip={len(srv_stats['host_ip_pairs'])}; union={len(union_hosts)} new_vs_snapshot={len(new_hosts)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
