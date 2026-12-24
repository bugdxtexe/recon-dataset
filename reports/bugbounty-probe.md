# Bug-bounty subdomain liveness probe — DNS, HTTP status, title, server and tech fingerprints

**Generated (UTC):** 2026-12-24T14:17:14+00:00 · **lane:** `bugbounty-probe` · **scripts:** `scripts/dns_bulk_check.py`, `scripts/probe_http_bulk.py`, `scripts/build_bugbounty_probe.py`

Targets: the clean in-scope bug-bounty hostname list (`normalized/bugbounty/in_scope_valid_nonwildcard_hostnames.txt.gz`, 10,423,097 valid non-wildcard hostnames; includes 7,696 apex hosts). Method: one wildcard-DNS random-label check per registrable root; raw-UDP bulk DNS A/AAAA for every host; one HTTP(S) GET per live host under non-wildcard roots (HTTPS first, HTTP fallback, same-host redirects followed, body capped at 64 KiB for `<title>` and tech signals; no payloads/auth/fuzzing).

## DNS liveness (all targets)

| Metric | Count |
|---|---:|
| Targets | 10,423,097 |
| Live (resolved + cname_only) | **7,850,986** |
| — resolved | 7,682,243 |
| — nxdomain | 1,753,419 |
| — noanswer | 529,902 |
| — cname_only | 168,743 |
| — rcode_2 | 145,270 |
| — timeout | 131,920 |
| — rcode_5 | 11,325 |
| — error:OSError | 275 |
| Wildcard-DNS roots detected (of in-scope roots) | 1,263 |
| Hosts under wildcard roots | 6,137,163 |
| Hosts under non-wildcard roots | 4,285,934 |
| Live under non-wildcard roots (public-IP; full HTTP target list) | **1,509,415** |
| Live under wildcard roots | 5,957,935 |
| High-signal in-scope hosts total / live | 87,828 / 40,696 |

Top live non-wildcard roots: `alibaba.com` 387,654, `speakap.io` 169,595, `hubspot.net` 89,951, `dpgmedia.be` 47,439, `aliyun.com` 43,338, `vtm.be` 41,648, `amazon.com` 35,645, `nutanix.com` 34,624, `transferwise.com` 32,556, `viator.com` 29,167, `wealthsimple.com` 27,764, `tomorrowland.com` 26,099, `bitdefender.net` 25,148, `opsgenie.com` 25,003, `flexport.com` 22,872, `grab.com` 20,860, `amazon.in` 19,974, `mtn.com` 17,646, `sqills.com` 15,492, `nestle.com` 14,115.

**Wildcard-DNS caveat:** 1,263 in-scope registrable roots return an answer for a random nonexistent label (`zz-<hex>.<root>`); 6,137,163 in-scope hostnames sit under those roots. DNS liveness there is not evidence of a real host. They were NOT all HTTP-probed: all high-signal hosts under them were probed, plus a bounded random sample of up to 25 non-high-signal public-IP live hosts per wildcard root (5,490 hosts across 1,229 roots).

**HTTP coverage note:** all high-signal live hosts with a public IP were HTTP-probed (38,311 of 40,696 DNS-live high-signal; the rest have no public IP), and the wildcard roots were sampled (5,490 hosts, 1,229 roots). For live hosts under non-wildcard roots (1,509,415 public-IP hosts across 6,530 roots), the full target list is written to `http_targets_nonwildcard.tsv.gz` (for resumable continuation with `scripts/probe_http_bulk.py`), but only a 12,671-host sample was HTTP-probed in this pass: 10,000 round-robin hosts from the first 4.01M DNS slice (3,859 roots) + 2,671 hosts giving one-per-root coverage for every remaining root. Reason: the sandbox egress VPN accumulates FIN_WAIT_2 sockets after ~10–15k TCP connections, exhausting ephemeral ports and causing false timeouts in long single-process runs. The sample covers all 6,530 live non-wildcard roots; the full per-host HTTP scan remains to be run in batches.

## High-signal in-scope hosts — HTTP(S) results (all public-IP live hosts)

| Metric | Count |
|---|---:|
| Hosts probed | 38,311 |
| Any HTTP response | **28,579** (74.6%) |
| No HTTP response (transport error/timeout) | 9,732 |

Status distribution: 403 9,188, 200 5,603, 404 5,334, 302 3,165, 301 2,505, 401 602, 400 493, 503 405, 429 256, 409 188, 307 136, 502 132, 500 116, 526 65, 530 55, 303 47, 308 35, 421 35, 406 34, 418 31, 405 28, 410 22, 204 16, 202 15, 522 13.

Scheme: https 26,691, http 1,888; TLS versions: TLSv1.3 6,979, TLSv1.2 149.

Top servers: (blank) 6,329, cloudflare 5,837, nginx 2,114, CloudFront 1,674, Apache 1,674, awselb/2.0 1,423, AkamaiGHost 1,305, AmazonS3 1,059, AtlassianEdge 851, envoy 685, Cloudinary 575, UploadServer 426.

Top tech tags: aws 7,296, cloudfront 6,481, cloudflare 6,322, envoy 2,646, nginx 2,488, apache 1,771, akamai 1,706, forbidden-page 1,681, google-analytics 1,592, not-found-page 1,087, jquery 947, fastly 918, recaptcha 595, login-page 469, bootstrap 437, nextjs 337, azure 329, imperva 321, shopify 239, aspnet 232, powered-by:asp.net 219, aws-alb 205, iis 199, express 181, powered-by:express 169.

No-response error types: https:timeout;http:timeout 8,975, https:ssl_connect;http:ssl_connect 208, https:connect_error;http:server_disconnected 197, https:error:ClientResponseError;http:error:ClientResponseError 81, https:timeout;http:server_disconnected 54, https:connect_error;http:timeout 50, https:connect_error;http:connect_error 49, https:server_disconnected;http:server_disconnected 41, https:server_disconnected;http:timeout 24, https:ssl_connect;http:timeout 16.

## Non-wildcard live hosts — HTTP(S) results for the 12,671-host sample (all 6,530 live roots)

| Metric | Count |
|---|---:|
| Hosts probed | 12,671 |
| Any HTTP response | **10,394** (82.0%) |
| No HTTP response (transport error/timeout) | 2,277 |

Status distribution: 200 3,200, 403 2,171, 301 1,976, 404 1,311, 302 885, 503 175, 400 172, 401 124, 409 56, 502 44, 307 36, 530 28, 303 25, 308 25, 500 22, 407 17, 405 17, 418 17, 202 14, 429 10, 406 9, 204 8, 421 7, 410 7, 525 5.

Scheme: https 9,458, http 936; TLS versions: TLSv1.3 2,324, TLSv1.2 177.

Top servers: (blank) 3,191, cloudflare 2,347, nginx 613, awselb/2.0 498, CloudFront 467, Apache 386, AkamaiGHost 319, AmazonS3 293, volt-adc 262, Server 131, Microsoft-IIS/10.0 114, rdwr 106.

Top tech tags: cloudflare 2,441, aws 1,503, cloudfront 1,337, nginx 778, envoy 597, apache 516, jquery 494, forbidden-page 492, akamai 458, google-analytics 448, fastly 429, bootstrap 410, not-found-page 400, aspnet 200, imperva 193, powered-by:asp.net 180, nextjs 179, azure 178, login-page 159, aws-alb 131, iis 120, wordpress 102, recaptcha 100, vercel 83, php 82.

No-response error types: https:timeout;http:timeout 1,798, https:connect_errno_None;http:connect_errno_None 148, https:connect_errno_None;http:server_disconnected 117, https:ssl_connect;http:ssl_connect 46, https:connect_errno_None;http:timeout 31, https:server_disconnected;http:timeout 28, https:server_disconnected;http:server_disconnected 23, https:timeout;http:server_disconnected 22, https:error:ClientResponseError;http:error:ClientResponseError 17, https:error:ClientOSError;http:timeout 14.

## Wildcard-DNS root sample — HTTP(S) results

| Metric | Count |
|---|---:|
| Hosts probed | 5,490 |
| Any HTTP response | **4,574** (83.3%) |
| No HTTP response (transport error/timeout) | 916 |

Status distribution: 200 1,299, 301 1,199, 403 731, 302 537, 404 522, 503 59, 502 42, 409 34, 307 33, 202 24, 410 21, 400 20, 401 12, 500 10, 429 9, 308 6, 530 4, 421 2, 405 2, 418 2, 526 2, 521 1, 525 1, 303 1, 523 1.

Scheme: https 3,814, http 760; TLS versions: TLSv1.3 1,081, TLSv1.2 108.

Top servers: (blank) 1,216, cloudflare 1,038, nginx 589, CloudFront 318, AmazonS3 177, awselb/2.0 164, Apache 139, Tengine/Aserver 89, envoy 53, Vercel 44, AtlassianEdge 40, volt-adc 34.

Top tech tags: cloudflare 1,070, aws 803, cloudfront 741, nginx 700, not-found-page 293, apache 225, google-analytics 221, envoy 211, bootstrap 203, jquery 190, fastly 137, recaptcha 102, aws-alb 100, imperva 94, forbidden-page 78, akamai 77, php 77, wordpress 49, login-page 49, vercel 48, aspnet 48, powered-by:asp.net 45, nextjs 41, openresty 39, laravel 31.

No-response error types: https:timeout;http:timeout 695, https:ssl_connect;http:ssl_connect 112, https:connect_errno_None;http:server_disconnected 27, https:timeout;http:server_disconnected 24, https:error:ClientResponseError;http:error:ClientResponseError 23, https:connect_errno_None;http:timeout 13, https:connect_errno_None;http:connect_errno_None 10, https:server_disconnected;http:server_disconnected 7, https:ssl_connect;http:timeout 2, https:timeout;http:error:ClientResponseError 2.

## Files

- `normalized/bugbounty-probe/dns_all.csv.gz` — 104,759,596 bytes, 10,423,097 rows
- `normalized/bugbounty-probe/dns_live_nonwildcard_hosts.txt.gz` — 7,799,319 bytes, 1,509,415 rows
- `normalized/bugbounty-probe/dns_stats.json` — 4,916 bytes
- `normalized/bugbounty-probe/http_high_signal.csv.gz` — 1,258,451 bytes, 38,311 rows
- `normalized/bugbounty-probe/http_nonwildcard_sample.csv.gz` — 580,113 bytes, 12,671 rows
- `normalized/bugbounty-probe/http_stats.json` — 20,581 bytes
- `normalized/bugbounty-probe/http_targets_nonwildcard.tsv.gz` — 13,029,002 bytes, 1,509,415 rows
- `normalized/bugbounty-probe/http_targets_wildcard_sample.tsv.gz` — 70,302 bytes, 5,490 rows
- `normalized/bugbounty-probe/http_wildcard_sample.csv.gz` — 195,207 bytes, 5,490 rows
- `normalized/bugbounty-probe/per_root_limits.json` — 158,926 bytes
- `normalized/bugbounty-probe/wildcard_roots.csv.gz` — 185,528 bytes, 9,714 rows

## Caveats

- One homepage GET per host only; no authentication, payloads, fuzzing or brute force. 4xx/5xx responses count as a response (the server answered) and are not evidence of a vulnerability.
- Titles/tech are heuristic fingerprints from the first 64 KiB of the homepage and response headers; they can be wrong or generic (e.g., CDN/default pages).
- Hosts under wildcard-DNS roots were sampled, not fully HTTP-probed (DNS liveness is meaningless there and full probing would be a catch-all flood). All high-signal hosts under wildcard roots were probed.
- Results are a snapshot at probe time; hosts change. Candidates only — not authorization to test any host.
