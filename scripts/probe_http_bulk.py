#!/usr/bin/env python3
"""High-throughput async HTTP(S) homepage prober (aiohttp) using pre-resolved IPs.

Connects directly to the DNS-resolved IP (from dns_bulk_check output) with the original
hostname in the Host header and TLS SNI (server_hostname), so no per-host DNS lookups
are needed. One GET per host: HTTPS first, HTTP fallback on transport error, same-host
redirects followed up to 5 hops, body read capped at 64 KiB for <title> and tech signals.
No payloads, auth, fuzzing or brute force.

Input: TSV (optionally .gz) lines: hostname<TAB>root_domain<TAB>ips  (ips = ';' separated,
IPv4 preferred; IPv6 allowed).  Output: gzip CSV, resumable (existing hostnames skipped).

Requires aiohttp (ephemeral venv, e.g. /tmp/probe-venv).

Usage:
  /tmp/probe-venv/bin/python scripts/probe_http_bulk.py --input targets.tsv.gz --output out.csv.gz \
      --workers 800 --timeout 4 --connect-timeout 2.5 --per-root-limit 16
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import gzip
import html
import json
import re
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import aiohttp

UA = "Mozilla/5.0 (compatible; recon-dataset-liveness/2.0; +dataset pack homepage check)"
COLS = ["hostname", "scheme", "http_status", "final_url", "redirect_count", "server", "content_type",
        "title", "tech", "error", "elapsed_ms", "tls_version", "tls_cipher", "remote_ip", "body_bytes"]
_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
_GEN_RE = re.compile(rb'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', re.I)
REDIRECT_STATUS = {301, 302, 303, 307, 308}


def _linger_socket_factory(addr_info):
    """Create a socket with SO_LINGER(1,0) from birth so any close (including failed
    TLS handshakes/timeouts) sends RST and does not leave FIN_WAIT_2 sockets."""
    import socket as _socket, struct as _struct
    family, type_, proto = addr_info[0], addr_info[1], addr_info[2]
    sock = _socket.socket(family=family, type=type_, proto=proto)
    try:
        sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_LINGER, _struct.pack("ii", 1, 0))
        sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_NODELAY, 1)
    except Exception:
        pass
    return sock


class LingerConnector(aiohttp.TCPConnector):
    """TCPConnector that sets SO_LINGER(1,0) on every created transport socket.

    This makes close send RST instead of leaving thousands of FIN_WAIT_2/TIME_WAIT
    sockets, which otherwise exhaust the macOS ephemeral port range after ~10k probes.
    """

    async def _wrap_create_connection(self, *args, **kwargs):
        transp, proto = await super()._wrap_create_connection(*args, **kwargs)
        try:
            import socket as _socket, struct as _struct
            sock = transp.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_LINGER, _struct.pack("ii", 1, 0))
        except Exception:
            pass
        return transp, proto


def _title(body: bytes) -> str:
    m = _TITLE_RE.search(body or b"")
    if not m:
        return ""
    t = m.group(1).decode("utf-8", "replace")
    t = re.sub(r"\s+", " ", html.unescape(t)).strip()
    return t[:160]


def detect_tech(headers, body: bytes, title: str) -> str:
    tags = []
    def add(x):
        if x not in tags:
            tags.append(x)
    h = {k.lower(): (v or "") for k, v in headers.items()}
    server = h.get("server", "").lower()
    powered = h.get("x-powered-by", "").lower()
    low = (body or b"").lower()
    tl = (title or "").lower()
    allh = " ".join(f"{k}:{v}" for k, v in h.items()).lower()
    if "cloudflare" in server or "cf-ray" in h or "cf-cache-status" in h:
        add("cloudflare")
    if "cloudfront" in server or "x-amz-cf-id" in h or "x-amz-cf-pop" in h:
        add("cloudfront")
    if "akamai" in server or "akamaighost" in server or "x-akamai" in allh:
        add("akamai")
    if "fastly" in server or "x-fastly" in allh or "x-served-by" in h:
        add("fastly")
    if "vercel" in server or "x-vercel-id" in h or "x-vercel-cache" in h:
        add("vercel")
    if "netlify" in server or "x-nf-request-id" in h:
        add("netlify")
    if "github" in server or "x-github-request-id" in h:
        add("github-pages")
    if "sucuri" in server or "x-sucuri-id" in h:
        add("sucuri")
    if "imperva" in server or "incap_ses" in allh or "x-iinfo" in h:
        add("imperva")
    if "azure" in server or "x-azure" in allh or "x-msedge" in allh:
        add("azure")
    if "envoy" in server or "x-envoy" in allh:
        add("envoy")
    if "nginx" in server:
        add("nginx")
    if "apache" in server:
        add("apache")
    if "iis" in server or "microsoft-iis" in server:
        add("iis")
    if "litespeed" in server:
        add("litespeed")
    if "caddy" in server:
        add("caddy")
    if "openresty" in server:
        add("openresty")
    if "gunicorn" in server:
        add("gunicorn")
    if "tomcat" in server or "coyote" in server:
        add("tomcat")
    if "jetty" in server:
        add("jetty")
    if "werkzeug" in server or "python" in server:
        add("python")
    if "express" in powered:
        add("express")
    if "php" in powered:
        add("php")
    if "asp.net" in powered:
        add("aspnet")
    if "next.js" in powered:
        add("nextjs")
    if "nuxt" in powered:
        add("nuxt")
    if "x-nextjs-cache" in h or "x-nextjs-prerender" in h or "x-nextjs-matched-path" in h:
        add("nextjs")
    if powered:
        add("powered-by:" + powered[:40])
    if "x-drupal-cache" in h or "x-drupal-dynamic-cache" in h or ("x-generator" in h and "drupal" in h.get("x-generator", "").lower()):
        add("drupal")
    if "x-shopify-stage" in h or "x-shopid" in h or "shopify" in server:
        add("shopify")
    if "x-wp-cf-super-cache" in h or ("x-cache-key" in h and "wp" in h.get("x-cache-key", "").lower()):
        add("wordpress")
    if "x-litespeed-cache" in h:
        add("litespeed")
    if "x-turbo-charged-by" in h:
        add("turbo")
    if "x-hubspot" in allh or "hubspot" in server:
        add("hubspot")
    if "x-zendesk" in allh or "zendesk" in server:
        add("zendesk")
    if "x-wix" in allh or "wix" in server:
        add("wix")
    if "x-squarespace" in allh or "squarespace" in server:
        add("squarespace")
    if "x-webflow" in allh:
        add("webflow")
    if "x-kinsta" in allh or "kinsta" in server:
        add("kinsta")
    if "x-hostinger" in allh:
        add("hostinger")
    if "x-gitlab" in allh:
        add("gitlab")
    if "x-jenkins" in h or "jenkins" in tl:
        add("jenkins")
    if "x-grafana" in allh or "grafana" in tl:
        add("grafana")
    if "x-kibana" in allh:
        add("kibana")
    if "x-elastic" in allh:
        add("elastic")
    if "x-amz" in allh or "x-aws" in allh:
        add("aws")
    if "x-google" in allh or server == "gfe":
        add("google")
    cookies = (h.get("set-cookie", "") or "").lower()
    if "phpsessid" in cookies:
        add("php")
    if "jsessionid" in cookies:
        add("java")
    if "asp.net_sessionid" in cookies or "aspsessionid" in cookies:
        add("aspnet")
    if "csrftoken" in cookies:
        add("django")
    if "laravel_session" in cookies or "xsrf-token" in cookies:
        add("laravel")
    if "wordpress_" in cookies or "wp-settings" in cookies or "wp_woocommerce" in cookies:
        add("wordpress")
    if "_rails" in cookies or "rack.session" in cookies:
        add("rails")
    if "connect.sid" in cookies:
        add("express")
    if "drupal" in cookies:
        add("drupal")
    if "joomla" in cookies:
        add("joomla")
    if "awsalb" in cookies or "awsalbcors" in cookies:
        add("aws-alb")
    if "cf_clearance" in cookies or "__cfduid" in cookies or "__cf_bm" in cookies:
        add("cloudflare")
    if b"wp-content" in low or b"wp-includes" in low or b"wp-json" in low:
        add("wordpress")
    if b"woocommerce" in low:
        add("woocommerce")
    if b"__next_data__" in low or b"/_next/static/" in low:
        add("nextjs")
    if b"/_nuxt/" in low or b"__nuxt__" in low:
        add("nuxt")
    if b"ng-version" in low or b"ng-app" in low:
        add("angular")
    if b"data-reactroot" in low or b"__react" in low or b"react.production" in low or b"react-dom" in low:
        add("react")
    if b"vue.js" in low or b"__vue__" in low or b"vue.min.js" in low or b"vue.runtime" in low:
        add("vue")
    if b"jquery" in low:
        add("jquery")
    if b"bootstrap" in low:
        add("bootstrap")
    if b"drupal" in low:
        add("drupal")
    if b"joomla" in low:
        add("joomla")
    if b"magento" in low or b"mage.cookies" in low:
        add("magento")
    if b"cdn.shopify.com" in low:
        add("shopify")
    if b"static.parastorage.com" in low or b"wix.com" in low:
        add("wix")
    if b"squarespace" in low:
        add("squarespace")
    if b"webflow" in low:
        add("webflow")
    if b"ghost-url" in low or b'content="ghost' in low:
        add("ghost")
    if b"hubspot" in low:
        add("hubspot")
    if b"zendesk" in low:
        add("zendesk")
    if b"swagger-ui" in low or b"swagger ui" in low:
        add("swagger")
    if b"graphql" in low:
        add("graphql")
    if b"google-analytics" in low or b"googletagmanager" in low or b"gtag(" in low:
        add("google-analytics")
    if b"recaptcha" in low:
        add("recaptcha")
    if b"cloudflare" in low and "cloudflare" not in tags:
        add("cloudflare")
    if b"cpanel" in low or "cpanel" in tl:
        add("cpanel")
    if b"plesk" in low or "plesk" in tl:
        add("plesk")
    if "index of /" in tl:
        add("directory-index")
    if "welcome to nginx" in tl:
        add("nginx")
    if "apache2 ubuntu" in tl or "apache2 debian" in tl:
        add("apache")
    if "iis windows server" in tl:
        add("iis")
    if "sign in" in tl or "login" in tl or "log in" in tl:
        add("login-page")
    if "dashboard" in tl:
        add("dashboard")
    if "404" in tl or "not found" in tl:
        add("not-found-page")
    if "403" in tl or "forbidden" in tl:
        add("forbidden-page")
    if "account suspended" in tl or "suspended" in tl:
        add("suspended")
    if "parked" in tl or "domain for sale" in tl:
        add("parked")
    gen = _GEN_RE.search(body or b"")
    if gen:
        g = gen.group(1).decode("utf-8", "replace").strip().lower()
        if g:
            add("generator:" + g[:40])
    return ";".join(tags)


def _errname(e: Exception) -> str:
    if isinstance(e, asyncio.TimeoutError):
        return "timeout"
    if isinstance(e, aiohttp.ServerTimeoutError):
        return "timeout"
    if isinstance(e, aiohttp.ClientConnectorSSLError):
        return "ssl_connect"
    if isinstance(e, aiohttp.ClientSSLError):
        return "ssl_error"
    if isinstance(e, aiohttp.ClientConnectorCertificateError):
        return "ssl_cert"
    if isinstance(e, aiohttp.ClientConnectorError):
        os_err = getattr(getattr(e, "os_error", None), "errno", None)
        if os_err == 111:
            return "conn_refused"
        if os_err == 101:
            return "net_unreachable"
        if os_err == 60:
            return "connect_timeout"
        return f"connect_errno_{os_err}"
    if isinstance(e, aiohttp.TooManyRedirects):
        return "too_many_redirects"
    if isinstance(e, aiohttp.ServerDisconnectedError):
        return "server_disconnected"
    if isinstance(e, aiohttp.ClientPayloadError):
        return "payload_error"
    if isinstance(e, aiohttp.InvalidURL):
        return "invalid_url"
    if isinstance(e, RuntimeError):
        return "runtime:" + str(e)[:60].replace("\n", " ")
    return "error:" + type(e).__name__


def _pick_ip(ips: str) -> str:
    import ipaddress
    vals = [x.strip() for x in (ips or "").split(";") if x.strip()]
    v4 = [v for v in vals if ":" not in v]
    for v in v4 + vals:
        try:
            if ipaddress.ip_address(v).is_global:
                return v
        except Exception:
            continue
    return ""


async def probe_one(session: aiohttp.ClientSession, host: str, ips: str, timeout: float, max_redirects: int = 4) -> dict:
    out = {c: "" for c in COLS}
    out["hostname"] = host
    t0 = time.time()
    ip = _pick_ip(ips)
    if not ip:
        out["error"] = "no_public_ip"
        return out
    hostpart = f"[{ip}]" if ":" in ip else ip
    last_err = ""
    for first_scheme in ("https", "http"):
        scheme = first_scheme
        path = "/"
        redirects = 0
        failed = False
        while True:
            url = f"{scheme}://{hostpart}{path}"
            hdrs = {"Host": host, "User-Agent": UA,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.5"}
            try:
                kw = {"allow_redirects": False, "headers": hdrs}
                if scheme == "https":
                    kw["server_hostname"] = host
                async with session.get(url, **kw) as resp:
                    tls_version = tls_cipher = remote_ip = ""
                    try:
                        conn = resp.connection
                        tr = getattr(conn, "transport", None) if conn is not None else None
                        if tr is not None:
                            peer = tr.get_extra_info("peername")
                            if peer:
                                remote_ip = str(peer[0])
                            try:
                                import socket as _socket, struct as _struct
                                _sock = tr.get_extra_info("socket")
                                if _sock is not None:
                                    _sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_LINGER, _struct.pack("ii", 1, 0))
                            except Exception:
                                pass
                            so = tr.get_extra_info("ssl_object")
                            if so is not None:
                                tls_version = so.version() or ""
                                try:
                                    ci = so.cipher()
                                    tls_cipher = ci[0] if ci else ""
                                except Exception:
                                    pass
                    except Exception:
                        pass
                    body = b""
                    try:
                        body = await resp.content.read(65536)
                    except Exception:
                        pass
                    status = resp.status
                    headers = dict(resp.headers)
                    loc = headers.get("Location", "")
                    base = f"{scheme}://{host}{path}"
                    final_url = base
                    if status in REDIRECT_STATUS and loc and redirects < max_redirects:
                        full = urljoin(base, loc)
                        try:
                            ps = urlsplit(full)
                            target_host = (ps.hostname or "").lower()
                            target_port = ps.port
                        except Exception:
                            target_host, target_port = "", None
                        if target_host == host and target_port in (None, 80, 443) and ps.scheme in ("http", "https"):
                            scheme = ps.scheme
                            path = (ps.path or "/") + (("?" + ps.query) if ps.query else "")
                            redirects += 1
                            continue
                        final_url = full
                    title = _title(body)
                    tech = detect_tech(headers, body, title)
                    out.update({
                        "scheme": first_scheme, "http_status": str(status), "final_url": final_url,
                        "redirect_count": str(redirects), "server": headers.get("Server", ""),
                        "content_type": headers.get("Content-Type", ""), "title": title, "tech": tech,
                        "error": "", "elapsed_ms": str(int((time.time() - t0) * 1000)),
                        "tls_version": tls_version, "tls_cipher": tls_cipher, "remote_ip": remote_ip,
                        "body_bytes": str(len(body)),
                    })
                    return out
            except Exception as e:
                en = _errname(e)
                last_err = f"{first_scheme}:{en}" if not last_err else last_err + f";{first_scheme}:{en}"
                failed = True
                break
    out["error"] = last_err[:120]
    out["elapsed_ms"] = str(int((time.time() - t0) * 1000))
    return out


async def run(input_path: str, output_path: str, workers: int, timeout: float, connect_timeout: float, limit: int = 0,
              progress_every: int = 2000, per_root_limit: int = 16, max_redirects: int = 4, per_root_limits_file: str = ""):
    t0 = time.time()
    op = Path(output_path)
    done_hosts = set()
    exists = op.exists() and op.stat().st_size > 0
    if exists:
        try:
            with gzip.open(op, "rt", encoding="utf-8", newline="") as f:
                for row in csv.DictReader(f):
                    done_hosts.add(row["hostname"])
            print(f"resume: {len(done_hosts):,} hosts already done", flush=True)
        except Exception as e:
            print(f"resume read failed ({e}); starting fresh", flush=True)
            done_hosts = set()
            exists = False

    def lines():
        op_in = gzip.open(input_path, "rt", encoding="utf-8") if input_path.endswith(".gz") else open(input_path, "rt", encoding="utf-8")
        with op_in as f:
            for ln in f:
                ln = ln.rstrip("\n")
                if not ln:
                    continue
                parts = ln.split("\t")
                h = parts[0].strip().lower()
                root = parts[1].strip().lower() if len(parts) > 1 else h
                ips = parts[2] if len(parts) > 2 else ""
                if h and h not in done_hosts:
                    yield (h, root or h, ips)

    gen = lines()
    q: asyncio.Queue = asyncio.Queue(maxsize=workers * 8)
    counts = Counter()
    errcounts = Counter()
    done = 0

    async def producer():
        n = 0
        for item in gen:
            if limit and n >= limit:
                break
            await q.put(item)
            n += 1
        for _ in range(workers):
            await q.put(None)

    conn = LingerConnector(limit=workers, limit_per_host=8, ttl_dns_cache=600, ssl=False, enable_cleanup_closed=True, socket_factory=_linger_socket_factory)
    to = aiohttp.ClientTimeout(total=timeout, connect=connect_timeout, sock_connect=connect_timeout, sock_read=timeout)
    mode = "at" if exists else "wt"
    out_f = gzip.open(output_path, mode, encoding="utf-8", newline="")
    w = csv.writer(out_f, lineterminator="\n")
    if not exists:
        w.writerow(COLS)
        out_f.flush()
    root_sems: dict[str, asyncio.Semaphore] = {}
    root_limits = {}
    if per_root_limits_file:
        try:
            root_limits = json.loads(Path(per_root_limits_file).read_text())
        except Exception as e:
            print(f"per-root limits file read failed: {e}", flush=True)

    def root_sem(root: str) -> asyncio.Semaphore:
        s = root_sems.get(root)
        if s is None:
            lim = int(root_limits.get(root, per_root_limit))
            s = asyncio.Semaphore(max(1, lim))
            root_sems[root] = s
        return s

    async def worker(session: aiohttp.ClientSession):
        nonlocal done
        while True:
            item = await q.get()
            if item is None:
                return
            h, root, ips = item
            try:
                async with root_sem(root):
                    r = await probe_one(session, h, ips, timeout, max_redirects)
            except Exception as e:
                r = {c: "" for c in COLS}
                r["hostname"] = h
                r["error"] = "worker:" + type(e).__name__
            w.writerow([r[c] for c in COLS])
            done += 1
            if r["error"]:
                key = r["error"].split(":")[0] if ":" in r["error"] else r["error"]
                errcounts[key] += 1
                counts["no_http_response"] += 1
            else:
                counts[r["http_status"]] += 1
            if done % progress_every == 0:
                out_f.flush()
                el = time.time() - t0
                print(f"  {len(done_hosts)+done:,} done (+{done:,} this run, {done/el:.1f}/s, {el:.0f}s) status {dict(counts.most_common(8))} err {dict(errcounts.most_common(5))}", flush=True)

    async with aiohttp.ClientSession(connector=conn, timeout=to) as session:
        prod = asyncio.create_task(producer())
        tasks = [asyncio.create_task(worker(session)) for _ in range(workers)]
        try:
            await asyncio.gather(*tasks)
        finally:
            prod.cancel()
            out_f.close()
    el = time.time() - t0
    print(json.dumps({"new_done": done, "seconds": round(el, 1), "rate_per_s": round(done / el, 1) if el else None, "counts": dict(counts), "errors": dict(errcounts)}), flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--workers", type=int, default=800)
    ap.add_argument("--timeout", type=float, default=4.0)
    ap.add_argument("--connect-timeout", type=float, default=2.5)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--progress-every", type=int, default=2000)
    ap.add_argument("--per-root-limit", type=int, default=16)
    ap.add_argument("--max-redirects", type=int, default=4)
    ap.add_argument("--per-root-limits", default="")
    a = ap.parse_args()
    asyncio.run(run(a.input, a.output, a.workers, a.timeout, a.connect_timeout, a.limit, a.progress_every, a.per_root_limit, a.max_redirects, a.per_root_limits))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
