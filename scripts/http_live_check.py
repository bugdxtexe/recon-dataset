#!/usr/bin/env python3
"""Lightweight HTTP(S) liveness check for a bounded hostname list (stdlib only).

One GET per host (https first, http fallback on TLS/connection failure), redirects
followed up to 5 hops, response body read up to 64 KiB only to extract <title>.
No payloads, no auth, no fuzzing — this is a single homepage request per host.

Usage:
  python3 scripts/http_live_check.py --input hosts.txt --output out.csv.gz --workers 100
"""

from __future__ import annotations

import argparse
import csv
import gzip
import html
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

UA = "Mozilla/5.0 (compatible; recon-dataset-liveness/1.0; +dataset pack homepage check)"
_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)


def _title(body: bytes) -> str:
    m = _TITLE_RE.search(body or b"")
    if not m:
        return ""
    t = m.group(1).decode("utf-8", "replace")
    t = re.sub(r"\s+", " ", html.unescape(t)).strip()
    return t[:160]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check(host: str, timeout: float = 8.0) -> dict:
    out = {"hostname": host, "scheme": "", "http_status": "", "final_url": "", "server": "", "content_type": "", "title": "", "error": "", "elapsed_ms": ""}
    t0 = time.time()
    last_err = ""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        ctx = ssl.create_default_context() if scheme == "https" else None
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*;q=0.8"})
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                body = r.read(65536)
                out.update(scheme=scheme, http_status=r.status, final_url=r.geturl(), server=r.headers.get("server", ""),
                           content_type=r.headers.get("content-type", ""), title=_title(body))
                out["elapsed_ms"] = int((time.time() - t0) * 1000)
                return out
        except urllib.error.HTTPError as e:
            body = b""
            try:
                body = e.read(65536)
            except Exception:
                pass
            out.update(scheme=scheme, http_status=e.code, final_url=e.geturl() or url,
                       server=(e.headers.get("server", "") if e.headers else ""),
                       content_type=(e.headers.get("content-type", "") if e.headers else ""), title=_title(body),
                       error=f"HTTP {e.code}")
            out["elapsed_ms"] = int((time.time() - t0) * 1000)
            return out
        except ssl.SSLError as e:
            last_err = f"ssl:{type(e).__name__}"
        except socket.timeout:
            last_err = "timeout"
        except urllib.error.URLError as e:
            last_err = f"urlerror:{type(e.reason).__name__ if hasattr(e, 'reason') else e}"
        except Exception as e:
            last_err = f"{type(e).__name__}"
    out["error"] = last_err
    out["elapsed_ms"] = int((time.time() - t0) * 1000)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--workers", type=int, default=100)
    ap.add_argument("--timeout", type=float, default=8.0)
    args = ap.parse_args()
    hosts = [l.strip() for l in open(args.input, encoding="utf-8") if l.strip()]
    rows = []
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(check, h, args.timeout): h for h in hosts}
        done = 0
        for f in as_completed(futs):
            rows.append(f.result())
            done += 1
            if done % 500 == 0:
                print(f"  {done}/{len(hosts)} ({time.time()-t0:.0f}s)", flush=True)
    rows.sort(key=lambda r: r["hostname"])
    cols = ["hostname", "scheme", "http_status", "final_url", "server", "content_type", "title", "error", "elapsed_ms"]
    with gzip.open(args.output, "wt", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    ok = sum(1 for r in rows if isinstance(r["http_status"], int) and 200 <= r["http_status"] < 400)
    print(json.dumps({"hosts": len(hosts), "seconds": round(time.time() - t0, 1), "http_2xx_3xx": ok}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
