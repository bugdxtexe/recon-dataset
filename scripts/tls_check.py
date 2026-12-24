#!/usr/bin/env python3
"""TLS certificate inspection for a bounded hostname list (stdlib + openssl CLI).

For each host: TCP connect :443, TLS handshake (verification disabled so that the
certificate is captured even when it does not match), record TLS version/cipher and
parse the leaf certificate with `openssl x509` (subject, issuer, validity, SAN count).

Usage:
  python3 scripts/tls_check.py --input hosts.txt --output out.csv.gz --workers 60
"""

from __future__ import annotations

import argparse
import csv
import gzip
import json
import socket
import ssl
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

_OPENSSL = "/usr/bin/openssl"


def _parse_cert(der: bytes) -> dict:
    # LibreSSL-style `openssl x509` (no -ext option): use -subject/-issuer/-dates and -text for SAN.
    p = subprocess.run([_OPENSSL, "x509", "-inform", "DER", "-noout", "-subject", "-issuer", "-startdate", "-enddate"],
                       input=der, capture_output=True)
    out = p.stdout.decode("utf-8", "replace")
    res = {"subject": "", "issuer": "", "not_before": "", "not_after": "", "san_count": 0, "san_sample": ""}
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("subject="):
            res["subject"] = s[len("subject="):].strip()[:200]
        elif s.startswith("issuer="):
            res["issuer"] = s[len("issuer="):].strip()[:200]
        elif s.startswith("notBefore="):
            res["not_before"] = s[len("notBefore="):].strip()
        elif s.startswith("notAfter="):
            res["not_after"] = s[len("notAfter="):].strip()
    pt = subprocess.run([_OPENSSL, "x509", "-inform", "DER", "-noout", "-text"], input=der, capture_output=True)
    txt = pt.stdout.decode("utf-8", "replace")
    names = []
    for line in txt.splitlines():
        if "DNS:" in line or "IP Address:" in line or "email:" in line:
            for part in line.split(","):
                part = part.strip()
                if part.startswith(("DNS:", "IP Address:", "email:")):
                    names.append(part)
    if names:
        res["san_count"] = len(names)
        res["san_sample"] = ";".join(names[:4])[:200]
    for k in ("not_before", "not_after"):
        if res[k]:
            try:
                dt = datetime.strptime(res[k], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                res[k + "_iso"] = dt.isoformat()
                if k == "not_after":
                    res["days_to_expiry"] = int((dt - datetime.now(timezone.utc)).total_seconds() // 86400)
                else:
                    res["age_days"] = int((datetime.now(timezone.utc) - dt).total_seconds() // 86400)
            except Exception:
                pass
    return res


def check(host: str, timeout: float = 6.0) -> dict:
    out = {"hostname": host, "tls_ok": 0, "tls_version": "", "cipher": "", "subject": "", "issuer": "", "not_before": "", "not_before_iso": "", "not_after": "", "not_after_iso": "", "age_days": "", "days_to_expiry": "", "san_count": "", "san_sample": "", "error": ""}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=timeout) as s:
            s.settimeout(timeout)
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
                out["tls_version"] = ss.version() or ""
                c = ss.cipher()
                out["cipher"] = c[0] if c else ""
        if der:
            out.update(_parse_cert(der))
            out["tls_ok"] = 1
    except Exception as e:
        out["error"] = type(e).__name__ + (":" + str(e)[:80] if str(e) else "")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--workers", type=int, default=60)
    ap.add_argument("--timeout", type=float, default=6.0)
    args = ap.parse_args()
    hosts = [l.strip() for l in open(args.input, encoding="utf-8") if l.strip()]
    rows = []
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(check, h, args.timeout): h for h in hosts}
        for f in as_completed(futs):
            rows.append(f.result())
    rows.sort(key=lambda r: r["hostname"])
    cols = ["hostname", "tls_ok", "tls_version", "cipher", "subject", "issuer", "not_before", "not_before_iso", "not_after", "not_after_iso", "age_days", "days_to_expiry", "san_count", "san_sample", "error"]
    with gzip.open(args.output, "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    ok = sum(1 for r in rows if r["tls_ok"])
    print(json.dumps({"hosts": len(hosts), "seconds": round(time.time() - t0, 1), "tls_ok": ok}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
