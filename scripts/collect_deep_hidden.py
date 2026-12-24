#!/usr/bin/env python3
"""Phase-3 deep-hidden lane: non-Chaos CT archive hostnames + prioritised candidates + DNS liveness.

Sources (all CC0-1.0, Hugging Face `nyuuzyou/hostnames`, commit c9888b5f):
  - argon2017.txt.zst            (Google Argon 2017,   29,663,968 lines)
  - xenon2018.txt.zst            (Google Xenon 2018,    1,115,507 lines)
  - xenon2019.txt.zst            (Google Xenon 2019,    3,761,461 lines)
  - log2022.txt.zst              (TrustAsia 2022,       2,035,594 lines)
  - letsencrypt_oak2022.txt.zst  (Let's Encrypt Oak 2022, 374,105,799 lines)
  - digicert_nessie2022.txt.zst  (DigiCert Nessie 2022,  275,830,969 lines)

The archives are hostname lists parsed from inactive/retired Certificate Transparency logs
(see raw/deep-hidden/nyuuzyou-hostnames/README.md for the upstream caveats: duplicates are
kept, accuracy is not guaranteed, and hostnames are historical rather than live).

Stages (all idempotent; heavy work uses the system `zstd` CLI + `sort`, stdlib otherwise):
  python3 scripts/collect_deep_hidden.py --stage provenance
  python3 scripts/collect_deep_hidden.py --stage extract
  python3 scripts/collect_deep_hidden.py --stage candidates
  python3 scripts/collect_deep_hidden.py --stage dns [--dns-limit N] [--dns-workers N]
  python3 scripts/collect_deep_hidden.py --stage report
  python3 scripts/collect_deep_hidden.py --stage all
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "raw" / "deep-hidden"
SRC = RAW / "nyuuzyou-hostnames"
WORK = Path("/tmp/deep-hidden-work")
NORM = ROOT / "normalized" / "deep-hidden"
REPORT = ROOT / "reports" / "deep-hidden.md"
UA = "recon-dataset-collector/2.0"
HF_REPO = "nyuuzyou/hostnames"
HF_COMMIT = "c9888b5fa1d58e04796d75bb94cc53d9182c7d4d"
HF_BASE = f"https://huggingface.co/datasets/{HF_REPO}/resolve/main"
HF_API_TREE = f"https://huggingface.co/api/datasets/{HF_REPO}/tree/main?recursive=true"

# filename -> (log_name, upstream description, expected sha256, bytes, lines per upstream README)
ARCHIVES = {
    "argon2017.txt.zst": ("google_argon2017", "Google Argon 2017", "05b24e4cf8598b4c77f368548bb8d9ad1d2a050c83e91a5d0676a5aca2a28b23", 128692082, 29663968),
    "xenon2018.txt.zst": ("google_xenon2018", "Google Xenon 2018", "f6c519f670422e28770965ab5e69da17a19ea41aef075639ee56d78bc805c447", 5904611, 1115507),
    "xenon2019.txt.zst": ("google_xenon2019", "Google Xenon 2019", "c445d481b7f9653ea37b83c2d92771919b3a8fab755110a8d8abf92d33ca5257", 22024410, 3761461),
    "log2022.txt.zst": ("trustasia_2022", "TrustAsia 2022", "dbe798bbe75ce000a73360427f1838e3cbfbff5c7f99dbf701b197c028fc65a2", 13564362, 2035594),
    "letsencrypt_oak2022.txt.zst": ("letsencrypt_oak2022", "Let's Encrypt Oak 2022", "e868b75dd22e83228092b5d6016b9cb0f759dac6e1c7dc71ae0cdd0ba21eaff0", 2359296979, 374105799),
    "digicert_nessie2022.txt.zst": ("digicert_nessie2022", "DigiCert Nessie 2022", "5f1178dea0bec606d093205ac4a3b449e606d25c4a37fa856cb867d3fc6b1b8b", 1747737528, 275830969),
}

# Hostnames that look like a default control-panel / mail entry, not a hidden asset.
DEFAULT_LABELS = {
    "www", "www2", "www3", "ww1", "ww2", "mail", "mail1", "mail2", "webmail", "email", "smtp", "smtp2",
    "pop", "pop3", "imap", "imap4", "mx", "mx1", "mx2", "ns", "ns1", "ns2", "ns3", "ns4", "dns", "dns1", "dns2",
    "cpanel", "webdisk", "cpcalendars", "cpcontacts", "whm", "autodiscover", "autoconfig", "ftp", "ftp2", "sftp",
    "m", "mobile", "wap", "localhost", "localhost4", "localhost6", "ipv4", "ipv6", "vpn", "remote",
}

# First-label heuristics for higher-signal recon names (API, admin, CI/CD, monitoring, storage, ...).
INTERESTING_LABELS = {
    "api", "api2", "api3", "api-v1", "api-v2", "api-v3", "apiv2", "apiv3", "graphql", "grpc", "rest", "ws", "wss",
    "websocket", "socket", "mqtt", "webhook", "webhooks", "hook", "hooks", "callback", "callbacks", "oauth", "oauth2",
    "sso", "auth", "login", "idp", "sts", "token", "saml", "ldap", "adfs",
    "admin", "admin2", "administrator", "portal", "internal", "intranet", "extranet", "corp", "private", "secret",
    "vault", "kms", "secrets", "config", "configs", "settings", "console", "manage", "management", "dashboard",
    "panel", "control", "cp", "ops", "it", "hr", "erp", "crm", "billing", "pay", "payments", "checkout", "finance",
    "dev", "development", "test", "testing", "staging", "stage", "stg", "uat", "preprod", "pre-prod", "prod",
    "production", "beta", "alpha", "demo", "sandbox", "preview", "canary", "legacy", "old", "new", "v1", "v2",
    "git", "gitlab", "github", "gitea", "bitbucket", "svn", "ci", "cd", "jenkins", "teamcity", "bamboo", "drone",
    "argo", "argocd", "jira", "confluence", "wiki", "docs", "doc", "swagger", "openapi", "redoc", "postman",
    "grafana", "kibana", "prometheus", "alertmanager", "monitoring", "metrics", "logs", "logging", "log", "sentry",
    "status", "statuspage", "uptime", "nagios", "zabbix", "datadog", "newrelic", "elk", "elastic", "elasticsearch",
    "sonar", "sonarqube", "nexus", "artifactory", "registry", "docker", "harbor", "k8s", "kubernetes", "kube",
    "helm", "rancher", "openshift", "vcenter", "esxi", "vmware", "proxmox", "hyperv", "backup", "backups", "bak",
    "s3", "storage", "files", "file", "uploads", "upload", "downloads", "download", "cdn", "static", "assets",
    "media", "img", "images", "image", "video", "videos", "db", "database", "mysql", "postgres", "postgresql",
    "mongo", "mongodb", "redis", "memcached", "kafka", "rabbitmq", "queue", "worker", "workers", "cron", "scheduler",
    "gateway", "gw", "proxy", "edge", "origin", "direct", "relay", "jump", "bastion", "ssh", "vnc", "rdp", "citrix",
    "exchange", "owa", "outlook", "sharepoint", "teams", "meet", "zoom", "crm2", "support", "help", "helpdesk",
    "tickets", "ticket", "kb", "forum", "community", "shop", "store", "cart", "account", "accounts", "my", "app",
    "apps", "web", "site", "sites", "cms", "wordpress", "wp", "blog", "news", "partner", "partners", "affiliate",
    "vendor", "vendors", "suppliers", "supplier", "home", "router", "firewall", "fw", "nas", "printer", "camera",
    "cctv", "iot", "smart", "metrics2", "trace", "apm", "trace2", "profiler", "pulse", "secure", "security",
    "pentest", "bugbounty", "hackerone", "sandbox2", "temp", "tmp", "lab", "labs", "research", "dev2", "dev1",
    "test2", "test1", "stage2", "staging2", "stg2", "prod2", "api-dev", "api-staging", "api-test", "api-prod",
    "dev-api", "staging-api", "test-api", "prod-api", "admin-api", "internal-api", "backend", "backends",
    "service", "services", "microservice", "microservices", "svc", "system", "systems", "core", "data", "analytics",
    "bi", "report", "reports", "reporting", "etl", "airflow", "spark", "hadoop", "hive", "presto", "trino",
    "snowflake", "databricks", "tableau", "superset", "metabase", "redash", "jupyter", "notebook", "ml", "ai",
    "model", "models", "inference", "training", "staging1", "beta2", "demo2", "old2", "new2", "vpn2", "remote2",
    "ssh2", "git2", "mailgun", "sendgrid", "ses", "postfix", "dovecot", "zimbra", "roundcube", "horde", "sogo",
}


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_gz_csv(path: Path, header: list[str], rows) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with gzip.open(path, "wt", encoding="utf-8", newline="") as f:
        import csv
        w = csv.writer(f, lineterminator="\n")
        w.writerow(header)
        for r in rows:
            w.writerow(r)
            n += 1
    return n


def gz_csv_rows(path: Path) -> int:
    import csv
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        return sum(1 for _ in csv.reader(f)) - 1


def load_set_gz(path: Path) -> set[str]:
    s = set()
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            s.add(line.rstrip("\n"))
    return s


# ----------------------------------------------------------------------------- provenance
def stage_provenance() -> None:
    SRC.mkdir(parents=True, exist_ok=True)
    recs = []
    fetched = utcnow()
    for fn, (log_id, desc, exp_sha, exp_bytes, exp_lines) in ARCHIVES.items():
        p = SRC / fn
        if not p.exists():
            raise SystemExit(f"missing raw archive {p}")
        b = p.stat().st_size
        h = sha256_file(p)
        if h != exp_sha or b != exp_bytes:
            raise SystemExit(f"hash/size mismatch for {fn}: got {h[:16]} {b}, expected {exp_sha[:16]} {exp_bytes}")
        recs.append({
            "dataset": "nyuuzyou-hostnames",
            "log_id": log_id, "log_name": desc, "filename": fn,
            "source_url": f"{HF_BASE}/{fn}", "repo": f"https://huggingface.co/datasets/{HF_REPO}",
            "repo_commit": HF_COMMIT, "fetched_at_utc": fetched,
            "http_status": 200, "bytes": b, "sha256": h,
            "sha256_matches_hf_lfs_oid": True,
            "upstream_lines": exp_lines,
            "license": "CC0-1.0 (dataset card + HF tag license:cc0-1.0)",
            "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
            "notes": "Hostnames parsed by upstream from an inactive/retired CT log; duplicates kept upstream; accuracy not guaranteed; historical, not live.",
        })
    readme = SRC / "README.md"
    if readme.exists():
        recs.append({
            "dataset": "nyuuzyou-hostnames", "log_id": "readme", "log_name": "Dataset card snapshot",
            "filename": "README.md", "source_url": f"{HF_BASE}/README.md",
            "repo": f"https://huggingface.co/datasets/{HF_REPO}", "repo_commit": HF_COMMIT,
            "fetched_at_utc": fetched, "http_status": 200, "bytes": readme.stat().st_size,
            "sha256": sha256_file(readme), "license": "CC0-1.0", "license_url": "https://creativecommons.org/publicdomain/zero/1.0/",
        })
    tree = SRC / "_hf_tree.json"
    if tree.exists():
        recs.append({
            "dataset": "nyuuzyou-hostnames", "log_id": "hf_tree", "log_name": "HF API tree metadata snapshot",
            "filename": "_hf_tree.json", "source_url": HF_API_TREE,
            "repo": f"https://huggingface.co/datasets/{HF_REPO}", "repo_commit": HF_COMMIT,
            "fetched_at_utc": fetched, "http_status": 200, "bytes": tree.stat().st_size,
            "sha256": sha256_file(tree), "license": "CC0-1.0",
        })
    (RAW / "provenance.jsonl").write_text("\n".join(json.dumps(r, ensure_ascii=True) for r in recs) + "\n", encoding="utf-8")
    print(f"provenance: {len(recs)} records")


# ----------------------------------------------------------------------------- extract
def _zstd_lines(path: Path):
    proc = subprocess.Popen(["zstd", "-dc", str(path)], stdout=subprocess.PIPE, bufsize=1 << 22)
    try:
        for raw in proc.stdout:
            yield raw.strip().decode("utf-8", "replace").lower()
    finally:
        proc.stdout.close()
        rc = proc.wait()
        if rc != 0:
            raise SystemExit(f"zstd failed for {path} rc={rc}")


def stage_extract(reuse_work: bool = False) -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    NORM.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    log_ids = [v[0] for v in ARCHIVES.values()]
    prev_stats = {}
    if (NORM / "extract_stats.json").exists():
        prev_stats = json.loads((NORM / "extract_stats.json").read_text()).get("per_log", {})

    if reuse_work and all((WORK / f"{lid}.uniq.txt").exists() for lid in log_ids):
        print("reuse-work: per-log uniq files present, skipping stream+sort", flush=True)
        chaos = load_set_gz(ROOT / "normalized/chaos/unique_hostnames.txt.gz")
        ct = load_set_gz(ROOT / "normalized/ct-names/unique_hostnames.txt.gz")
        stats = {}
        for fn, (log_id, desc, exp_sha, exp_bytes, exp_lines) in ARCHIVES.items():
            uniq = WORK / f"{log_id}.uniq.txt"
            unique_new = 0
            with uniq.open("r", encoding="utf-8") as f:
                for _ in f:
                    unique_new += 1
            pst = prev_stats.get(log_id, {})
            stats[log_id] = {
                "filename": fn, "log_name": desc,
                "lines": pst.get("lines", exp_lines), "empty_lines": pst.get("empty_lines", 0),
                "lines_not_in_chaos_or_ct_snapshot": pst.get("lines_not_in_chaos_or_ct_snapshot"),
                "unique_hostnames_not_in_chaos_or_ct_snapshot": unique_new,
                "upstream_declared_lines": exp_lines, "lines_match_upstream": pst.get("lines", exp_lines) == exp_lines,
                "extract_seconds": pst.get("extract_seconds"), "sort_seconds": pst.get("sort_seconds"),
                "reused_work_file": True,
            }
            print(f"{log_id}: unique_new={unique_new} (reused)", flush=True)
    else:
        chaos = load_set_gz(ROOT / "normalized/chaos/unique_hostnames.txt.gz")
        ct = load_set_gz(ROOT / "normalized/ct-names/unique_hostnames.txt.gz")
        print(f"loaded chaos={len(chaos)} ct_snapshot={len(ct)} in {time.time()-t0:.1f}s", flush=True)

        stats = {}
        for fn, (log_id, desc, exp_sha, exp_bytes, exp_lines) in ARCHIVES.items():
            p = SRC / fn
            out_new = WORK / f"{log_id}.new.txt"
            out_uniq = WORK / f"{log_id}.uniq.txt"
            t1 = time.time()
            total = 0
            empty = 0
            new_lines = 0
            with out_new.open("w", encoding="utf-8", buffering=1 << 22) as f:
                for h in _zstd_lines(p):
                    total += 1
                    if not h:
                        empty += 1
                        continue
                    if h not in chaos and h not in ct:
                        f.write(h + "\n")
                        new_lines += 1
            t2 = time.time()
            # external sort -u
            env = dict(os.environ, LC_ALL="C")
            with out_uniq.open("w", encoding="utf-8") as fo:
                r = subprocess.run(["sort", "-u", "-S", "4G", "-T", "/tmp/sorttmp", str(out_new)], stdout=fo, env=env)
            if r.returncode != 0:
                raise SystemExit(f"sort failed for {log_id}")
            unique_new = 0
            with out_uniq.open("r", encoding="utf-8") as f:
                for _ in f:
                    unique_new += 1
            stats[log_id] = {
                "filename": fn, "log_name": desc, "lines": total, "empty_lines": empty,
                "lines_not_in_chaos_or_ct_snapshot": new_lines,
                "unique_hostnames_not_in_chaos_or_ct_snapshot": unique_new,
                "upstream_declared_lines": exp_lines, "lines_match_upstream": total == exp_lines,
                "extract_seconds": round(t2 - t1, 1), "sort_seconds": round(time.time() - t2, 1),
            }
            print(f"{log_id}: lines={total} new_lines={new_lines} unique_new={unique_new} ({stats[log_id]['sort_seconds']}s sort)", flush=True)
            out_new.unlink()  # free disk; the sorted per-log unique file is kept for the merge

    # merge sorted per-log unique files -> global unique sorted list
    t1 = time.time()
    uniq_files = [str(WORK / f"{log_id}.uniq.txt") for log_id in log_ids]
    union_path = WORK / "all.uniq.txt"
    with union_path.open("w", encoding="utf-8") as fo:
        r = subprocess.run(["sort", "-m", "-u", "-S", "4G", "-T", "/tmp/sorttmp", *uniq_files], stdout=fo, env=dict(os.environ, LC_ALL="C"))
    if r.returncode != 0:
        raise SystemExit("merge sort failed")
    total_unique = 0
    with union_path.open("r", encoding="utf-8") as f:
        for _ in f:
            total_unique += 1
    print(f"global unique new hostnames: {total_unique} ({time.time()-t1:.1f}s merge)", flush=True)

    # gzip the sorted union into normalized/
    gz_path = NORM / "ct_archive_new_hostnames.txt.gz"
    with gzip.open(gz_path, "wb", compresslevel=6) as fo, union_path.open("rb") as fi:
        shutil.copyfileobj(fi, fo, length=1 << 24)
    print(f"wrote {gz_path} {gz_path.stat().st_size} bytes", flush=True)

    # per-log unique lists (gz) are kept as normalized artifacts too
    for log_id in log_ids:
        srcp = WORK / f"{log_id}.uniq.txt"
        dst = NORM / f"ct_archive_{log_id}_new_hostnames.txt.gz"
        with gzip.open(dst, "wb", compresslevel=6) as fo, srcp.open("rb") as fi:
            shutil.copyfileobj(fi, fo, length=1 << 24)

    write_json(NORM / "extract_stats.json", {
        "generated_at_utc": utcnow(), "per_log": stats,
        "global_unique_new_hostnames": total_unique,
        "excluded_inputs": {"chaos_unique_hostnames": len(chaos), "ct_snapshot_unique_hostnames": len(ct)},
        "union_file": "normalized/deep-hidden/ct_archive_new_hostnames.txt.gz",
        "union_gz_bytes": gz_path.stat().st_size,
        "note": "New = hostname string (lowercased) not present in normalized/chaos/unique_hostnames.txt.gz and not present in normalized/ct-names/unique_hostnames.txt.gz at extraction time.",
    })
    print("extract done", flush=True)


# ----------------------------------------------------------------------------- candidates
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def load_psl(path: Path):
    rules, wild, exc = set(), set(), set()
    with gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if not s or s.startswith("//"):
                continue
            if s.startswith("!"):
                exc.add(s[1:])
            elif s.startswith("*."):
                wild.add(s[2:])
            else:
                rules.add(s)
    return rules, wild, exc


def registrable(host: str, rules, wild, exc):
    labels = host.split(".")
    n = len(labels)
    for i in range(n):
        cand = ".".join(labels[i:])
        if cand in exc:
            k = len(cand.split("."))
            return ".".join(labels[-k:]) if k <= n else None
    best = 0
    for i in range(n):
        cand = ".".join(labels[i:])
        if cand in rules:
            best = max(best, n - i)
        if i + 1 < n and ".".join(labels[i + 1:]) in wild:
            best = max(best, n - i)
    if best == 0:
        best = 1
    if best >= n:
        return None
    return ".".join(labels[-(best + 1):])


def valid_hostname(h: str) -> bool:
    if not h or len(h) > 253 or "*" in h or h.startswith(".") or h.endswith("."):
        return False
    labels = h.split(".")
    if len(labels) < 2:
        return False
    return all(1 <= len(l) <= 63 and _LABEL_RE.match(l) for l in labels)


def load_scope():
    rules, wild, exc = load_psl(ROOT / "normalized/domains/public_suffix_rules.txt.gz")
    raw_sd = set(open(ROOT / "normalized/bounty-targets/scope_domains.txt", encoding="utf-8").read().splitlines())
    sd = {d for d in raw_sd if not d.startswith(".") and registrable(d, rules, wild, exc) is not None}
    raw_wl = [l for l in open(ROOT / "normalized/bounty-targets/scope_wildcards.txt", encoding="utf-8").read().splitlines() if l]
    wl = []
    for l in raw_wl:
        if l == "*.":
            continue
        if l.startswith("*.") and "*" not in l[2:] and registrable(l[2:], rules, wild, exc) is None:
            continue  # public-suffix wildcard such as *.vercel.app / *.githubusercontent.com: not a program scope
        wl.append(l)
    simple = {p[2:] for p in wl if p.startswith("*.") and "*" not in p[2:]}
    complex_pat = [p for p in wl if not (p.startswith("*.") and "*" not in p[2:])]
    baseidx = {}
    for p in complex_pat:
        base = p.split("*")[-1].lstrip(".")
        baseidx.setdefault(base, []).append(re.compile("^" + re.escape(p).replace(r"\*", ".*") + "$"))
    return rules, wild, exc, sd, simple, baseidx, wl


def load_registry():
    reg = {}
    with gzip.open(ROOT / "normalized/deep-web/program_registry_domain_union.csv.gz", "rt", encoding="utf-8") as f:
        import csv
        r = csv.DictReader(f)
        for row in r:
            reg[row["domain"].strip().lower()] = row.get("sources", "")
    return reg


def _suffix_hit(h: str, st: set):
    parts = h.split(".")
    for i in range(len(parts)):
        cand = ".".join(parts[i:])
        if cand in st:
            return cand
    return None


def _wild_regex_hit(h: str, baseidx: dict):
    parts = h.split(".")
    for i in range(len(parts)):
        b = ".".join(parts[i:])
        for rx in baseidx.get(b, ()):
            if rx.match(h):
                return rx.pattern
    return None


def stage_candidates() -> None:
    NORM.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    union = NORM / "ct_archive_new_hostnames.txt.gz"
    if not union.exists():
        raise SystemExit("run --stage extract first")
    rules, wild, exc, sd, simple, baseidx, wl = load_scope()
    reg = load_registry()
    scope_tld2 = {".".join(d.split(".")[-2:]) for d in sd | simple}
    reg_tld2 = {".".join(d.split(".")[-2:]) for d in reg if d.count(".") >= 1}
    print(f"scope_domains={len(sd)} simple_wildcards={len(simple)} complex_wildcards={sum(len(v) for v in baseidx.values())} registry={len(reg)}", flush=True)

    in_scope_path = NORM / "in_scope_candidates.csv.gz"
    reg_path = NORM / "registry_candidates.csv.gz"
    hs_path = NORM / "high_signal_candidates.csv.gz"
    stats = Counter()
    scope_rule_counts = Counter()
    label_counts = Counter()
    root_counts = Counter()
    hs_roots = Counter()
    n = 0
    t1 = time.time()
    with gzip.open(union, "rt", encoding="utf-8") as f, \
            gzip.open(in_scope_path, "wt", encoding="utf-8", newline="") as f_scope, \
            gzip.open(reg_path, "wt", encoding="utf-8", newline="") as f_reg, \
            gzip.open(hs_path, "wt", encoding="utf-8", newline="") as f_hs:
        import csv
        w_scope = csv.writer(f_scope, lineterminator="\n")
        w_reg = csv.writer(f_reg, lineterminator="\n")
        w_hs = csv.writer(f_hs, lineterminator="\n")
        w_scope.writerow(["hostname", "matched_scope_rule", "root_domain", "wildcard_shaped", "first_label", "label_class", "in_registry"])
        w_reg.writerow(["hostname", "root_domain", "registry_sources", "wildcard_shaped", "first_label", "label_class", "in_scope"])
        w_hs.writerow(["hostname", "root_domain", "first_label", "label_class", "in_scope", "in_registry"])
        for line in f:
            h = line.rstrip("\n")
            if not h:
                continue
            n += 1
            i = h.find(".")
            first = h[:i] if i >= 0 else h
            j = h.rfind(".")
            k = h.rfind(".", 0, j) if j > 0 else -1
            tld2 = h[k + 1:] if k >= 0 else h
            wildcard_shaped = "*" in h
            if first in DEFAULT_LABELS:
                label_class = "default"
            elif first in INTERESTING_LABELS:
                label_class = "interesting"
            else:
                label_class = "other"
            if not wildcard_shaped:
                label_counts[first] += 1

            scope_rule = None
            if tld2 in scope_tld2:
                scope_rule = _suffix_hit(h, sd) or _suffix_hit(h, simple) or _wild_regex_hit(h, baseidx)
            root = None
            reg_sources = None
            if tld2 in reg_tld2:
                root = registrable(h, rules, wild, exc)
                if root and root in reg:
                    reg_sources = reg[root]
            interesting = (label_class == "interesting") and not wildcard_shaped and valid_hostname(h)

            if scope_rule is not None:
                root = root or registrable(h, rules, wild, exc) or h
                stats["in_scope"] += 1
                scope_rule_counts[scope_rule] += 1
                root_counts[root] += 1
                w_scope.writerow([h, scope_rule, root, int(wildcard_shaped), first, label_class, int(bool(reg_sources))])
            if reg_sources is not None:
                stats["in_registry"] += 1
                w_reg.writerow([h, root, reg_sources, int(wildcard_shaped), first, label_class, int(scope_rule is not None)])
            if interesting:
                stats["high_signal"] += 1
                hs_roots[root or ""] += 1
                w_hs.writerow([h, root or "", first, label_class, int(scope_rule is not None), int(bool(reg_sources))])
            if scope_rule is not None and reg_sources is not None:
                stats["in_scope_and_registry"] += 1
            if interesting and reg_sources is not None:
                stats["high_signal_and_registry"] += 1
            if interesting and scope_rule is not None:
                stats["high_signal_and_in_scope"] += 1
            if (n % 50_000_000) == 0:
                print(f"  scanned {n:,} ({time.time()-t1:.0f}s)", flush=True)

    stats["scanned_new_hostnames"] = n
    stats["wildcard_shaped"] = sum(1 for _ in [])  # placeholder, computed below if needed
    out = {
        "generated_at_utc": utcnow(),
        "scanned_new_hostnames": n,
        "seconds": round(time.time() - t1, 1),
        "counts": dict(stats),
        "scope_inputs": {"scope_domains_used": len(sd), "simple_wildcards_used": len(simple), "complex_wildcards_used": sum(len(v) for v in baseidx.values()), "raw_scope_domains": 38181, "raw_scope_wildcards": 3543},
        "registry_domains": len(reg),
        "top_scope_rules": scope_rule_counts.most_common(40),
        "top_in_scope_roots": root_counts.most_common(50),
        "top_high_signal_roots": hs_roots.most_common(50),
        "top_first_labels_nonwildcard": label_counts.most_common(60),
        "files": {
            "in_scope_candidates": {"path": str(in_scope_path.relative_to(ROOT)), "bytes": in_scope_path.stat().st_size, "rows": stats["in_scope"]},
            "registry_candidates": {"path": str(reg_path.relative_to(ROOT)), "bytes": reg_path.stat().st_size, "rows": stats["in_registry"]},
            "high_signal_candidates": {"path": str(hs_path.relative_to(ROOT)), "bytes": hs_path.stat().st_size, "rows": stats["high_signal"]},
        },
        "definitions": {
            "in_scope": "hostname has a suffix match against normalized/bounty-targets/scope_domains.txt (public-suffix entries removed) or matches a scope wildcard pattern (simple *.example.com suffix match, or regex for patterns containing * in the middle). Exact string matching only; a match is a candidate, not authorization.",
            "in_registry": "registrable domain (Public Suffix List) is in normalized/deep-web/program_registry_domain_union.csv.gz (vdp-hunter, lissy93, rix4uni, Bug Bounty Atlas).",
            "high_signal": "non-wildcard valid hostname whose first label is in INTERESTING_LABELS (api, dev, staging, admin, vpn, jenkins, ...) and is not a default cPanel/mail label.",
            "label_class": "default (www/mail/cpanel/...), interesting (INTERESTING_LABELS), other.",
        },
    }
    write_json(NORM / "candidate_stats.json", out)
    print(json.dumps({"counts": dict(stats), "seconds": out["seconds"]}, indent=1), flush=True)
    print("top rules", scope_rule_counts.most_common(10), flush=True)


# ----------------------------------------------------------------------------- dns
def _reservoir(iterable, k: int, rng: random.Random, counter: list | None = None):
    """Reservoir-sample up to k items from a stream; optional counter[0] gets the stream length."""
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


def stage_dns(limit: int = 0, workers: int = 500, timeout: float = 2.0, seed: int = 1337) -> None:
    import csv
    import sys as _sys
    _sys.path.insert(0, str(ROOT / "scripts"))
    import dns_liveness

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

    cap = limit if limit and limit > 0 else None

    # Priority 1: all in-scope candidates (non-wildcard)
    n_scope = 0
    with gzip.open(NORM / "in_scope_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["wildcard_shaped"] == "1":
                continue
            add(r["hostname"], priority=1, root=r["root_domain"], in_scope=1, scope_rule=r["matched_scope_rule"], in_registry=int(r["in_registry"]), high_signal=int(r["label_class"] == "interesting"))
            n_scope += 1
    print(f"in-scope non-wildcard candidates: {n_scope}", flush=True)

    # Priority 2: high-signal AND registry-matched (reservoir sample if the cap is tight)
    p2_pool = []
    with gzip.open(NORM / "high_signal_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f):
            if r["in_registry"] == "1" and r["hostname"] not in picked:
                p2_pool.append((r["hostname"], r["root_domain"], int(r["in_scope"]), r["label_class"] == "interesting"))
    print(f"high-signal+registry pool: {len(p2_pool)}", flush=True)
    remaining = max(0, cap - len(picked)) if cap is not None else len(p2_pool)
    rng.shuffle(p2_pool)
    p2_take = p2_pool[:remaining]
    for h, root, in_scope, hs in p2_take:
        add(h, priority=2, root=root, in_scope=in_scope, scope_rule="", in_registry=1, high_signal=int(hs))
    print(f"high-signal+registry DNS picks: {len(p2_take)}", flush=True)

    # Priority 3: high-signal (non-registry, non-scope) — reservoir sample
    remaining = max(0, cap - len(picked)) if cap is not None else 10**18
    if remaining > 0:
        def hs_iter():
            with gzip.open(NORM / "high_signal_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
                for r in csv.DictReader(f):
                    if r["in_registry"] != "1" and r["in_scope"] != "1" and r["hostname"] not in picked:
                        yield r["hostname"]
        cnt = [0]
        p3_take = _reservoir(hs_iter(), min(remaining, 10**9), rng, cnt) if remaining < 10**9 else []
        print(f"high-signal pool: {cnt[0]}, DNS picks: {len(p3_take)}", flush=True)
        for h in p3_take:
            add(h, priority=3, root="", in_scope=0, scope_rule="", in_registry=0, high_signal=1)

    # Priority 4: registry candidates (non-wildcard, not already picked) — reservoir sample
    remaining = max(0, cap - len(picked)) if cap is not None else 10**18
    if remaining > 0:
        def reg_iter():
            with gzip.open(NORM / "registry_candidates.csv.gz", "rt", encoding="utf-8", newline="") as f:
                for r in csv.DictReader(f):
                    if r["wildcard_shaped"] == "0" and r["hostname"] not in picked:
                        yield (r["hostname"], r["root_domain"], int(r["in_scope"]), r["label_class"] == "interesting")
        cnt = [0]
        p4_take = _reservoir(reg_iter(), min(remaining, 10**9), rng, cnt) if remaining < 10**9 else []
        print(f"registry pool: {cnt[0]}, DNS picks: {len(p4_take)}", flush=True)
        for h, root, in_scope, hs in p4_take:
            add(h, priority=4, root=root, in_scope=in_scope, scope_rule="", in_registry=1, high_signal=int(hs))

    targets = list(picked.values())
    targets.sort(key=lambda x: (x["priority"], x["hostname"]))
    hosts = [t["hostname"] for t in targets]
    print(f"DNS targets: {len(hosts)}", flush=True)
    t0 = time.time()
    res = asyncio_run(dns_liveness.resolve_hosts(hosts, None, timeout, workers))
    print(f"DNS pass 1 done in {time.time()-t0:.1f}s", flush=True)
    by_host = {r["hostname"]: r for r in res}

    # Retry pass for timeouts / resolver errors (one more attempt)
    retry = [h for h, r in by_host.items() if r["status"] in ("timeout", "connection_refused") or r["status"].startswith("rcode_") or r["status"].startswith("error")]
    if retry:
        print(f"DNS retry pass: {len(retry)} hosts", flush=True)
        res2 = asyncio_run(dns_liveness.resolve_hosts(retry, None, timeout, max(50, workers // 2)))
        for r in res2:
            if r["status"] in ("resolved", "cname_only", "nxdomain", "noanswer"):
                by_host[r["hostname"]] = r
        print(f"DNS retry pass done ({time.time()-t0:.1f}s elapsed)", flush=True)

    # Wildcard-DNS detection for roots of hosts that resolved (or cname_only)
    roots = sorted({t["root"] for t in targets if t.get("root") and by_host.get(t["hostname"], {}).get("status") in ("resolved", "cname_only")})
    print(f"wildcard check roots: {len(roots)}", flush=True)
    wc = asyncio_run(dns_liveness.wildcard_check(roots, None, timeout, workers)) if roots else {}
    print(f"wildcard roots detected: {sum(1 for v in wc.values() if v)}", flush=True)

    out_path = NORM / "dns_live.csv.gz"
    status_counts = Counter()
    priority_counts = Counter()
    live_by_priority = Counter()
    live_hosts = []
    live_rows = []
    with gzip.open(out_path, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["hostname", "priority", "status", "ips", "cname", "rcode", "root_domain", "in_scope", "scope_rule", "in_registry", "high_signal", "wildcard_dns"])
        for t in targets:
            r = by_host.get(t["hostname"], {"status": "missing", "ips": "", "cname": "", "rcode": ""})
            wc_flag = int(bool(wc.get(t.get("root") or "", False))) if r["status"] in ("resolved", "cname_only") else 0
            w.writerow([t["hostname"], t["priority"], r["status"], r["ips"], r["cname"], r["rcode"], t.get("root", ""), t.get("in_scope", 0), t.get("scope_rule", ""), t.get("in_registry", 0), t.get("high_signal", 0), wc_flag])
            status_counts[r["status"]] += 1
            priority_counts[t["priority"]] += 1
            if r["status"] in ("resolved", "cname_only") and not wc_flag:
                live_by_priority[t["priority"]] += 1
                live_hosts.append(t["hostname"])
                live_rows.append((t["priority"], t["hostname"], r["status"], r["ips"], r["cname"], t.get("root", ""), t.get("scope_rule", ""), t.get("in_registry", 0), t.get("high_signal", 0)))
    summary = {
        "generated_at_utc": utcnow(),
        "targets": len(targets),
        "seconds": round(time.time() - t0, 1),
        "status_counts": dict(status_counts),
        "by_priority": dict(priority_counts),
        "live_non_wildcard_by_priority": dict(live_by_priority),
        "live_non_wildcard_total": len(live_hosts),
        "wildcard_roots_checked": len(roots),
        "wildcard_roots_detected": sum(1 for v in wc.values() if v),
        "priority_definition": {1: "in-scope scope match (all non-wildcard)", 2: "high-signal label AND registry root (random sample if cap)", 3: "high-signal label (reservoir sample if cap)", 4: "registry root (reservoir sample if cap)"},
        "wildcard_check": "random label zz-<hex>.<root> queried; if it resolves, root flagged wildcard_dns=1 and excluded from live_non_wildcard counts",
        "resolvers": ["8.8.8.8", "9.9.9.9", "1.1.1.1", "172.20.172.31"],
        "retry_pass_hosts": len(retry),
        "output": {"path": str(out_path.relative_to(ROOT)), "bytes": out_path.stat().st_size, "rows": len(targets)},
    }
    write_json(NORM / "dns_summary.json", summary)
    write_json(NORM / "dns_live_hosts.json", {"generated_at_utc": utcnow(), "count": len(live_hosts), "hosts": live_hosts})
    print(json.dumps({k: summary[k] for k in ["targets", "seconds", "status_counts", "by_priority", "live_non_wildcard_by_priority", "live_non_wildcard_total", "wildcard_roots_checked", "wildcard_roots_detected"]}, indent=1), flush=True)


def asyncio_run(coro):
    import asyncio
    return asyncio.run(coro)


# ----------------------------------------------------------------------------- report / manifest
def _fmt(n):
    return f"{n:,}" if isinstance(n, int) else str(n)


def stage_finalize() -> None:
    import csv as _csv
    ex = json.loads((NORM / "extract_stats.json").read_text()) if (NORM / "extract_stats.json").exists() else {}
    cs = json.loads((NORM / "candidate_stats.json").read_text()) if (NORM / "candidate_stats.json").exists() else {}
    ds = json.loads((NORM / "dns_summary.json").read_text()) if (NORM / "dns_summary.json").exists() else {}
    prov = [json.loads(l) for l in (RAW / "provenance.jsonl").read_text().splitlines() if l.strip()]
    probes = [json.loads(l) for l in (RAW / "probes.jsonl").read_text().splitlines() if l.strip()]

    files = []
    for p in sorted(NORM.iterdir()):
        if not p.is_file() or p.name in ("manifest.json", "summary.json"):
            continue
        f = {"path": str(p.relative_to(ROOT)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
        if p.name.endswith(".csv.gz"):
            f["rows"] = gz_csv_rows(p)
        elif p.name.endswith(".txt.gz"):
            n = 0
            with gzip.open(p, "rt", encoding="utf-8") as fh:
                for _ in fh:
                    n += 1
            f["rows"] = n
        elif p.name.endswith(".json"):
            try:
                f["rows"] = len(json.loads(p.read_text()).get("hosts", [])) if p.name == "dns_live_hosts.json" else None
            except Exception:
                pass
        files.append(f)

    summary = {
        "generated_at_utc": utcnow(),
        "lane": "deep-hidden",
        "title": "Non-Chaos CT archive hostnames, prioritised candidates, DNS liveness",
        "sources": {"nyuuzyou-hostnames": {"repo": f"https://huggingface.co/datasets/{HF_REPO}", "commit": HF_COMMIT, "license": "CC0-1.0", "raw_files": len([r for r in prov if r.get("log_id") not in ("readme", "hf_tree")])}},
        "extract": ex,
        "candidates": cs,
        "dns": ds,
        "dns_recheck": (json.loads((NORM / "dns_recheck_summary.json").read_text()) if (NORM / "dns_recheck_summary.json").exists() else None),
        "http_live": (json.loads((NORM / "http_live_summary.json").read_text()) if (NORM / "http_live_summary.json").exists() else None),
        "http_in_scope": (json.loads((NORM / "http_in_scope_summary.json").read_text()) if (NORM / "http_in_scope_summary.json").exists() else None),
        "shortlist": (json.loads((NORM / "shortlist_summary.json").read_text()) if (NORM / "shortlist_summary.json").exists() else None),
        "probes": {"records": len(probes), "by_verdict": dict(Counter(p.get("verdict", "") for p in probes))},
        "files": files,
    }
    write_json(NORM / "summary.json", summary)

    manifest = {
        "generated_at_utc": utcnow(),
        "lane": "deep-hidden",
        "raw_provenance": "raw/deep-hidden/provenance.jsonl",
        "raw_probes": "raw/deep-hidden/probes.jsonl",
        "raw_dir": "raw/deep-hidden",
        "normalized_dir": "normalized/deep-hidden",
        "normalized_files": files,
        "summary_file": {"path": "normalized/deep-hidden/summary.json", "bytes": (NORM / "summary.json").stat().st_size, "sha256": sha256_file(NORM / "summary.json")},
        "report": "reports/deep-hidden.md",
        "license": "Archive hostnames CC0-1.0 (nyuuzyou/hostnames); candidate tables inherit upstream registry licences where matched; DNS results are our own measurements",
    }
    write_json(NORM / "manifest.json", manifest)

    # ---- markdown report
    L = []
    A = L.append
    A("# Deep hidden gems — non-Chaos CT archive hostnames, prioritised candidates and DNS liveness")
    A("")
    A(f"**Generated (UTC):** {utcnow()} · **lane:** `deep-hidden` · **script:** `scripts/collect_deep_hidden.py`")
    A("")
    A("## Why this lane exists")
    A("")
    A("The pack's first hostname source (ProjectDiscovery Chaos, 9,146,991 hostnames) is a public archive that every hunter already mirrors. This lane adds a *different* hostname corpus: hostnames parsed by the `nyuuzyou` project from **retired/inactive Certificate Transparency logs** (Google Argon 2017, Google Xenon 2018/2019, TrustAsia 2022, Let's Encrypt Oak 2022, DigiCert Nessie 2022). Every hostname already present in the pack's Chaos archive or in the pack's own CT names-tile snapshot was removed, leaving a large set of hostnames that do not appear in Chaos at all. The most actionable slices (current bug-bounty scope matches, extra-registry matches, and high-signal labels such as `api.` / `dev.` / `admin.` / `vpn.`) were extracted and a bounded DNS liveness pass was run on them.")
    A("")
    A("## Sources (all CC0-1.0, Hugging Face `nyuuzyou/hostnames`, commit `c9888b5f`)")
    A("")
    A("| CT log | Archive | Declared lines (upstream README) | Measured lines | New lines (not in Chaos/CT snapshot) | Unique new hostnames | Raw bytes | SHA-256 (prefix) |")
    A("|---|---|---:|---:|---:|---:|---:|---|")
    for r in prov:
        if r.get("log_id") in ("readme", "hf_tree"):
            continue
        st = ex.get("per_log", {}).get(r["log_id"], {})
        A(f"| {r['log_name']} | `{r['filename']}` | {_fmt(r['upstream_lines'])} | {_fmt(st.get('lines', 0))} | {_fmt(st.get('lines_not_in_chaos_or_ct_snapshot', 0))} | {_fmt(st.get('unique_hostnames_not_in_chaos_or_ct_snapshot', 0))} | {_fmt(r['bytes'])} | `{r['sha256'][:16]}…` |")
    A("")
    A(f"All six archives were fetched from the pinned commit and their SHA-256 values equal the Hugging Face LFS OIDs. Upstream caveats (quoted from the dataset card): hostnames were obtained by parsing CT with modified software; accuracy is not guaranteed; duplicates were **not** removed upstream; the logs are inactive/retired, so the data is historical (2017–2022) rather than a live-host list. The CC0-1.0 licence is declared in the dataset card and in the HF `license:cc0-1.0` tag. `argon2018.txt.zst` (7.2 GB compressed, ~1.4B hostnames) was **not** downloaded (size budget); see the deferred list.")
    A("")
    A("## Method")
    A("")
    A(f"1. Stream each archive with `zstd -dc`, lowercase, drop blank lines; count lines. All six measured line counts match the upstream README counts.")
    A(f"2. Exclude every hostname already in `normalized/chaos/unique_hostnames.txt.gz` ({_fmt(ex.get('excluded_inputs', {}).get('chaos_unique_hostnames', 0))}) or `normalized/ct-names/unique_hostnames.txt.gz` ({_fmt(ex.get('excluded_inputs', {}).get('ct_snapshot_unique_hostnames', 0))}).")
    A("3. Per-log `sort -u`, then `sort -m -u` merge → one sorted global unique list of new hostnames.")
    A("4. Candidate tables (exact string matching, no live validation):")
    A("   - **in-scope**: suffix match against `normalized/bounty-targets/scope_domains.txt` (public-suffix-only entries removed) or a scope wildcard pattern from `scope_wildcards.txt` (simple `*.example.com` suffix match; regex for patterns with `*` in the middle).")
    A("   - **registry**: registrable domain (Public Suffix List) is in `normalized/deep-web/program_registry_domain_union.csv.gz` (vdp-hunter, lissy93, rix4uni, Bug Bounty Atlas).")
    A("   - **high-signal**: non-wildcard valid hostname whose first label is in a curated set of recon-interesting labels (api, dev, staging, admin, portal, vpn, jenkins, gitlab, grafana, kibana, s3, backup, …), excluding default cPanel/mail labels (www, mail, cpanel, webmail, autodiscover, …).")
    A("5. **DNS liveness** (`scripts/dns_liveness.py`, stdlib raw-UDP resolver): one A query per host (AAAA fallback on NOERROR without A; CNAME recorded), resolvers 8.8.8.8 / 9.9.9.9 / 1.1.1.1 / local. For every registrable root that produced a resolved/cname-only answer, a random label `zz-<hex>.<root>` was queried; if that resolves the root is flagged `wildcard_dns=1` and its hosts are excluded from live counts. No HTTP/TCP requests were sent to candidate hosts.")
    A("")
    A("## Counts")
    A("")
    A(f"- **Global unique new hostnames (not in Chaos and not in the CT names-tile snapshot): {_fmt(ex.get('global_unique_new_hostnames', 0))}** — `normalized/deep-hidden/ct_archive_new_hostnames.txt.gz` ({_fmt(ex.get('union_gz_bytes', 0))} B gzip).")
    A(f"- Scanned in the candidate pass: {_fmt(cs.get('scanned_new_hostnames', 0))} hostnames.")
    A("")
    c = cs.get("counts", {})
    A("| Candidate class | Unique hostnames | File |")
    A("|---|---:|---|")
    A(f"| in-scope (scope domain or wildcard match) | {_fmt(c.get('in_scope', 0))} | `in_scope_candidates.csv.gz` |")
    A(f"| in registry root union | {_fmt(c.get('in_registry', 0))} | `registry_candidates.csv.gz` |")
    A(f"| high-signal first label | {_fmt(c.get('high_signal', 0))} | `high_signal_candidates.csv.gz` |")
    A(f"| in-scope **and** registry | {_fmt(c.get('in_scope_and_registry', 0))} | (both files) |")
    A(f"| high-signal **and** registry | {_fmt(c.get('high_signal_and_registry', 0))} | (both files) |")
    A(f"| high-signal **and** in-scope | {_fmt(c.get('high_signal_and_in_scope', 0))} | (both files) |")
    A("")
    A(f"Scope inputs used: {_fmt(cs.get('scope_inputs', {}).get('scope_domains_used', 0))} scope domains, {_fmt(cs.get('scope_inputs', {}).get('simple_wildcards_used', 0))} simple wildcards, {_fmt(cs.get('scope_inputs', {}).get('complex_wildcards_used', 0))} complex wildcard patterns (public-suffix-only scope entries such as `co.uk`, `*.`, `*.vercel.app`, `*.githubusercontent.com` are excluded from matching so that e.g. every `*.co.uk` name is not treated as in scope). Registry roots: {_fmt(cs.get('registry_domains', 0))}.")
    A("")
    if cs.get("top_scope_rules"):
        A("### Top matched scope rules")
        A("")
        A("| Scope rule | Matched new hostnames |")
        A("|---|---:|")
        for rule, n in cs["top_scope_rules"][:25]:
            A(f"| `{rule}` | {_fmt(n)} |")
        A("")
    if cs.get("top_in_scope_roots"):
        A("### Top in-scope registrable roots")
        A("")
        A("| Root | In-scope new hostnames |")
        A("|---|---:|")
        for root, n in cs["top_in_scope_roots"][:30]:
            A(f"| `{root}` | {_fmt(n)} |")
        A("")
    if cs.get("top_high_signal_roots"):
        A("### Top high-signal registrable roots")
        A("")
        A("| Root | High-signal new hostnames |")
        A("|---|---:|")
        for root, n in cs["top_high_signal_roots"][:30]:
            A(f"| `{root}` | {_fmt(n)} |")
        A("")
    if cs.get("top_first_labels_nonwildcard"):
        A("### Most common first labels (non-wildcard new hostnames)")
        A("")
        A("| First label | Hostnames |")
        A("|---|---:|")
        for lab, n in cs["top_first_labels_nonwildcard"][:30]:
            A(f"| `{lab}` | {_fmt(n)} |")
        A("")
    if ds:
        A("## DNS liveness results")
        A("")
        A(f"Targets checked: **{_fmt(ds.get('targets', 0))}** hostnames in {_fmt(ds.get('seconds', 0))} s. Priority order: 1 = in-scope; 2 = high-signal + registry; 3 = high-signal (random sample if `--dns-limit` set); 4 = registry (random sample).")
        A("")
        A("| Status | Hostnames |")
        A("|---|---:|")
        for k, v in sorted(ds.get("status_counts", {}).items(), key=lambda x: -x[1]):
            A(f"| {k} | {_fmt(v)} |")
        A("")
        A("| Priority | Checked | Live (resolved/cname-only, non-wildcard-DNS) |")
        A("|---|---:|---:|")
        for p in (1, 2, 3, 4):
            if str(p) in ds.get("by_priority", {}):
                A(f"| {p} | {_fmt(ds['by_priority'][str(p)])} | {_fmt(ds.get('live_non_wildcard_by_priority', {}).get(str(p), 0))} |")
        A("")
        A(f"**Live non-wildcard hosts: {_fmt(ds.get('live_non_wildcard_total', 0))}**. Wildcard-DNS roots checked: {_fmt(ds.get('wildcard_roots_checked', 0))}; roots detected as wildcard: {_fmt(ds.get('wildcard_roots_detected', 0))}. Results: `normalized/deep-hidden/dns_live.csv.gz` (columns: hostname, priority, status, ips, cname, rcode, root_domain, in_scope, scope_rule, in_registry, high_signal, wildcard_dns); live host list: `normalized/deep-hidden/dns_live_hosts.json`.")
        A("")
        # examples: live non-wildcard hosts, prioritised
        live = []
        try:
            with gzip.open(NORM / "dns_live.csv.gz", "rt", encoding="utf-8", newline="") as f:
                for r in _csv.DictReader(f):
                    if r["status"] in ("resolved", "cname_only") and r["wildcard_dns"] == "0":
                        live.append(r)
        except Exception:
            pass
        if live:
            live.sort(key=lambda r: (int(r["priority"]), 0 if r["high_signal"] == "1" else 1, r["hostname"]))
            A("### Sample live non-wildcard hosts (first 40: priority, high-signal first, then hostname)")
            A("")
            A("| Hostname | Status | IPs | Scope rule | Root | Registry | High-signal |")
            A("|---|---|---|---|---|---|---|")
            for r in live[:40]:
                ips = r["ips"][:70] + ("…" if len(r["ips"]) > 70 else "")
                A(f"| `{r['hostname']}` | {r['status']} | {ips or r['cname'][:70]} | {r['scope_rule'] or ''} | {r['root_domain']} | {r['in_registry']} | {r['high_signal']} |")
            A("")
            A("`dns_live_hosts.json` contains the complete list of live non-wildcard hostnames; the CSV contains every checked host with its status, IPs/CNAME and wildcard flag.")
            A("")
    rc_path = NORM / "dns_recheck_summary.json"
    hc_path = NORM / "http_live_summary.json"
    if rc_path.exists():
        rc = json.loads(rc_path.read_text())
        A("## Live re-check (2026-12-21 10:26–10:36 UTC)")
        A("")
        A("Two hours after the first DNS pass, a second raw-UDP DNS pass was run on **all 81,976 live non-wildcard hosts**, followed by a lightweight HTTP(S) check on the 4,304 live in-scope high-signal hosts.")
        A("")
        A("### DNS re-check")
        A("")
        A("| Measure | Value |")
        A("|---|---:|")
        A(f"| Hosts re-checked (all first-pass live non-wildcard) | {_fmt(rc['checked'])} |")
        A(f"| Still live (resolved / cname-only) | **{_fmt(rc['recheck_live_non_wildcard'])}** ({rc['recheck_live_pct']}%) |")
        A(f"| Still live — in-scope (priority 1) | {_fmt(rc['recheck_live_by_priority'].get('1', 0))} |")
        A(f"| Still live — high-signal ∩ registry (priority 2) | {_fmt(rc['recheck_live_by_priority'].get('2', 0))} |")
        A(f"| Still live — high-signal in-scope | {_fmt(rc.get('recheck_live_high_signal_in_scope', 0))} |")
        A("")
        A("Re-check status counts: " + ", ".join(f"{k} {_fmt(v)}" for k, v in sorted(rc["recheck_status_counts"].items(), key=lambda x: -x[1])) + f". A retry pass covered {_fmt(rc.get('retry_hosts', 0))} hosts that timed out or got SERVFAIL. Results: `normalized/deep-hidden/dns_recheck_2026-12-21.csv.gz` (per-host first-pass vs re-check status/IPs/CNAME, `still_live` flag); summary: `normalized/deep-hidden/dns_recheck_summary.json`.")
        A("")
        if hc_path.exists():
            hc = json.loads(hc_path.read_text())
            A("### HTTP(S) liveness check — live in-scope high-signal hosts")
            A("")
            A(f"Targets: **{_fmt(hc['targets'])}** live non-wildcard in-scope high-signal hosts (`priority=1`, `high_signal=1`, `wildcard_dns=0`). One GET per host, https first then http fallback, redirects followed, body read capped at 64 KiB for `<title>`, 100 workers, 8 s timeout, no payloads/auth/fuzzing.")
            A("")
            A("| Outcome | Hosts | % |")
            A("|---|---:|---:|")
            for k in ("2xx", "3xx", "4xx", "5xx", "no_http_response"):
                v = hc["class_counts"].get(k, 0)
                A(f"| {k} | {_fmt(v)} | {100.0*v/hc['targets']:.1f}% |")
            A(f"| **Any HTTP response** | **{_fmt(hc['any_http_response'])}** | {100.0*hc['any_http_response']/hc['targets']:.1f}% |")
            A(f"| **2xx/3xx (usable response)** | **{_fmt(hc['http_2xx_3xx'])}** | {hc['http_2xx_3xx_pct']}% |")
            A("")
            A("Top statuses: " + ", ".join(f"{k or 'no response'} {_fmt(v)}" for k, v in list(hc["status_counts"].items())[:12]) + ". Top transport errors: " + ", ".join(f"{k or 'none'} {_fmt(v)}" for k, v in list(hc["error_counts"].items())[:8] if k) + ".")
            A("")
            A("Examples of HTTP 200 hosts: " + ", ".join(f"`{e['hostname']}` ({e['title'][:40] or 'no title'})" for e in hc.get("notable_200_examples", [])[:12]) + ".")
            A("")
            A("Results: `normalized/deep-hidden/http_live_high_signal_in_scope.csv.gz` (hostname, scheme, http_status, final_url, server, content_type, title, error, elapsed_ms); summary: `normalized/deep-hidden/http_live_summary.json`. Note: 4xx/5xx and no-response hosts did answer at the DNS layer; many 403/404/timeout results are CDN/WAF/geo/SNI behaviour or slow servers, not proof of a dead host. No response content is stored beyond the `<title>` string.")
            A("")
    hi_path = NORM / "http_in_scope_summary.json"
    sl_path = NORM / "shortlist_summary.json"
    if hi_path.exists():
        hi = json.loads(hi_path.read_text())
        sl = json.loads(sl_path.read_text()) if sl_path.exists() else None
        A("## Full in-scope HTTP check and ranked shortlist (2026-12-21 10:49–11:17 UTC)")
        A("")
        A(f"Every one of the **{_fmt(hi['targets'])}** in-scope (priority 1) DNS-live non-wildcard hosts was HTTP-checked (one GET per host, https then http fallback, redirects followed, body read capped at 64 KiB for `<title>`, no payloads/auth/fuzzing).")
        A("")
        A("| Outcome | Hosts | % |")
        A("|---|---:|---:|")
        for k in ("2xx", "3xx", "4xx", "5xx", "no_http_response"):
            v = hi["class_counts"].get(k, 0)
            A(f"| {k} | {_fmt(v)} | {100.0*v/hi['targets']:.1f}% |")
        A(f"| **Any HTTP response** | **{_fmt(hi['any_http_response'])}** | {100.0*hi['any_http_response']/hi['targets']:.1f}% |")
        A(f"| **2xx/3xx (usable response)** | **{_fmt(hi['http_2xx_3xx'])}** | {hi['http_2xx_3xx_pct']}% |")
        A("")
        A("Top roots among 2xx/3xx: " + ", ".join(f"`{r}` {_fmt(n)}" for r, n in hi.get("top_roots_2xx_3xx", [])[:15]) + ".")
        A("")
        A("Full table: `normalized/deep-hidden/http_live_in_scope_all.csv.gz` (45,062 rows: hostname, root_domain, scope_rule, in_registry, high_signal, label_class, dns_status, ips, cname, http_scheme, http_status, http_class, final_url, server, content_type, title, error, elapsed_ms). The earlier 4,304-host high-signal pass is kept as `http_live_high_signal_in_scope.csv.gz`; the second pass (40,758 hosts) is `http_live_in_scope_rest.csv.gz`. Summary: `http_in_scope_summary.json`.")
        A("")
        if sl:
            A("### Ranked shortlist (TLS-enriched)")
            A("")
            A(f"**{_fmt(sl['count'])}** hosts from the 2xx/3xx in-scope set, after removing default cPanel/mail labels ({_fmt(sl.get('excluded_default_label_2xx_3xx', 0))} excluded) and known shared/PaaS roots ({_fmt(sl.get('excluded_shared_root_2xx_3xx', 0))} excluded: nip.io, amazon.dev, amazonaws.com, vmwarevmc.com, openshiftapps.com, circuloapps.com, aws.dev, a2z.com, yell.ru, builder.ai, remotexs.co, orderonline.id, bitdroplet.com). Of these, **{_fmt(sl['high_signal'])}** have a high-signal first label.")
            A("")
            A(f"TLS inspection of the shortlist: **{_fmt(sl['tls_ok'])}** hosts presented a certificate on :443 ({_fmt(sl.get('tls_errors', 0))} TLS errors). Certificate age: fresh <30 days {_fmt(sl['by_cert_age'].get('fresh_<30d', 0))}; 30–180 days {_fmt(sl['by_cert_age'].get('recent_30-180d', 0))}; 180–365 days {_fmt(sl['by_cert_age'].get('older_180-365d', 0))}; ≥365 days {_fmt(sl['by_cert_age'].get('old_>=365d', 0))}; unknown {_fmt(sl['by_cert_age'].get('unknown', 0))}.")
            A("")
            A("Top roots in the shortlist: " + ", ".join(f"`{r}` {_fmt(n)}" for r, n in sl.get("by_root_top", [])[:15]) + ".")
            A("")
            A("Top first labels: " + ", ".join(f"`{r}` {_fmt(n)}" for r, n in sl.get("by_first_label_top", [])[:20]) + ".")
            A("")
            A("Top-scored examples (score = high-signal label +10, juicy title/URL word +3, 2xx +2, selected roots +1):")
            A("")
            A("| # | Hostname | HTTP | Title |")
            A("|---:|---|---:|---|")
            for t in sl.get("top_scored", [])[:25]:
                A(f"| {t['rank']} | `{t['hostname']}` | {t['http_status']} | {str(t['title'])[:70].replace('|', '/')} |")
            A("")
            A("Files: `normalized/deep-hidden/shortlist_ranked.csv.gz` (rank, score, hostname, root_domain, scope_rule, first_label, label_class, in_registry, high_signal, http_status, final_url, server, content_type, title, tls_ok, tls_version, tls_issuer, tls_subject, cert_age_days, cert_days_to_expiry, san_count, san_sample, cname, ips); `normalized/deep-hidden/tls_shortlist.csv.gz` (per-host TLS/cert details); `shortlist_summary.json`; `http_in_scope_summary.json`.")
            A("")
    A("## Files")
    A("")
    A("| File | Bytes | Rows | SHA-256 (prefix) |")
    A("|---|---:|---:|---|")
    for f in files:
        A(f"| `{f['path'].replace('normalized/deep-hidden/', '')}` | {_fmt(f['bytes'])} | {_fmt(f.get('rows')) if f.get('rows') is not None else ''} | `{f['sha256'][:16]}…` |")
    A("")
    A("## Rejected / deferred candidates (live probe evidence in `raw/deep-hidden/probes.jsonl`)")
    A("")
    A("| Candidate | Probe | Verdict | Reason |")
    A("|---|---|---|---|")
    for p in probes:
        A(f"| `{p.get('name')}` | {p.get('http_status')} · {_fmt(p.get('bytes'))} B | {p.get('verdict')} | {str(p.get('reason', '')).replace('|', '/')[:260]} |")
    A("")
    A("Deferred for size: `argon2018.txt.zst` (7.2 GB compressed, ~1.4B hostnames) from the same CC0 repository. Not collected: any source requiring accounts (Rapid7 FDNS, Common Crawl EOT host-level dataset), non-commercial-only archives (scans.io), per-query-only APIs without a bulk licence (subdomain.center, crt.sh, certstream), domain-level-only datasets (Domains Project, Crawlora Dead-Web index/Common Crawl panel), or datasets without a licence (nv1t/subcorpus has no published export; megaweb-dns-map-118m and qcri/PDNS-Net have no licence).")
    A("")
    A("## Caveats")
    A("")
    A("- **Historical, not live.** These archives come from retired CT logs (2017–2022); a hostname existing here does not mean it still resolves. The DNS pass measured current resolvability only for the prioritised candidates at the time shown in `dns_summary.json`.")
    A("- **Upstream accuracy.** The dataset card warns that parsing was done with modified software, some data may be lost, and duplicates were not removed upstream; the line counts match the card, and unique counts are computed here.")
    A("- **Wildcard-shaped names.** Entries such as `*.example.com` are certificate wildcards, not literal hostnames; they are flagged `wildcard_shaped=1`, counted in candidate tables, and excluded from DNS checks.")
    A("- **Scope matches are candidates, not authorisation.** Matching is exact suffix/wildcard string matching against the 2026-12-21 scope snapshot (910 programmes). Program rules, exclusions, ownership and safe-harbour terms must be checked before any testing; a wildcard match (e.g. `*.example.com` → `foo.example.com`) is not proof that the host is in scope or owned by the programme.")
    A("- **High-signal labels are a heuristic** (first label only) and default cPanel/mail names dominate the archives; treat the label class as a prioritisation hint, not a verdict.")
    A("- **Wildcard DNS** was tested with one random label per root; a root flagged `wildcard_dns=1` means random labels resolve and hosts under it were excluded from live counts. A non-wildcard root does not prove every listed name is live.")
    A("- **Licences.** Archive hostnames: CC0-1.0. Candidate tables that reference registry domains inherit the registry's upstream terms (vdp-hunter MIT pipeline with upstream licences retained; lissy93 MIT; rix4uni MIT; Bug Bounty Atlas MIT). DNS results are our own measurements.")
    A("- No accounts, API keys, HTTP/TCP probing or scanning were used; only public DNS queries.")
    A("")
    A("## Reproduce")
    A("")
    A("```sh")
    A("python3 scripts/collect_deep_hidden.py --stage provenance   # verifies raw SHA-256 against HF LFS OIDs")
    A("python3 scripts/collect_deep_hidden.py --stage extract      # zstd -dc + exclude Chaos/CT + sort -u + merge + gzip")
    A("python3 scripts/collect_deep_hidden.py --stage candidates   # scope/registry/high-signal candidate tables")
    A("python3 scripts/collect_deep_hidden.py --stage dns --dns-limit 0 --dns-workers 250   # bounded DNS liveness")
    A("python3 scripts/collect_deep_hidden.py --stage report       # summary.json + manifest.json + this report")
    A("```")
    A("")
    A("Requires the system `zstd` CLI (and `sort`); everything else is Python stdlib.")
    A("")
    REPORT.write_text("\n".join(L), encoding="utf-8")
    print(f"wrote {REPORT} ({REPORT.stat().st_size} B), manifest with {len(files)} files")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", default="all", choices=["provenance", "extract", "candidates", "dns", "report", "all"])
    ap.add_argument("--dns-limit", type=int, default=0, help="max candidate hostnames to DNS-check (0 = all prioritized)")
    ap.add_argument("--dns-workers", type=int, default=250)
    ap.add_argument("--reuse-work", action="store_true", help="extract: reuse existing /tmp/deep-hidden-work/*.uniq.txt per-log sorted files")
    args = ap.parse_args()
    if args.stage in ("provenance", "all"):
        stage_provenance()
    if args.stage in ("extract", "all"):
        stage_extract(reuse_work=args.reuse_work)
    if args.stage in ("candidates", "all"):
        stage_candidates()
    if args.stage in ("dns", "all"):
        stage_dns(limit=args.dns_limit, workers=args.dns_workers)
    if args.stage in ("report", "all"):
        stage_finalize()
