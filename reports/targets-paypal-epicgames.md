# Target subdomains — PayPal and Epic Games (in-scope bug-bounty snapshot 2026-12-21)

**Generated (UTC):** 2026-12-24T16:17:14+00:00 · **lane:** `targets/paypal-epicgames` · **script:** `scripts/build_target_subdomains.py`

Extracted from the consolidated in-scope bug-bounty candidates and joined with fresh bulk DNS (`normalized/bugbounty-probe/dns_all.csv.gz`) and target-specific HTTP(S) homepage probes (status, title, server, tech, TLS). PayPal group = paypal.com, paypalcorp.com, paypalobjects.com, paypal.me. Epic Games group = epicgames.com, epicgames.dev, epicgames.net. `paypalinc.com` is included separately as registry-only (not in the 2026-12-21 in-scope snapshot).

## PayPal

| Metric | Count |
|---|---:|
| In-scope hostname rows | 9,379 |
| Valid non-wildcard hostnames | 9,364 |
| **Subdomains (valid, non-wildcard, below root)** | **9,360** |
| High-signal subdomains | 1,137 |
| DNS live (resolved + cname_only) | 1,801 |
| Live public-IP hosts HTTP-probed | 1,789 |
| **HTTP answered** | **962 (53.8%)** |

DNS status: nxdomain 6,993, resolved 1,798, noanswer 365, timeout 203, nodns 15, cname_only 3, rcode_5 1, rcode_2 1.

HTTP status: 403 686, 200 113, 404 52, 421 33, 400 22, 503 20, 301 18, 302 13, 406 2, 502 2, 500 1.

Top tech: fastly 734, forbidden-page 649, nginx 56, cloudflare 51, google-analytics 39, not-found-page 26, apache 21, aws 16, jquery 16, cloudfront 13, akamai 6, nextjs 4, recaptcha 4, aws-alb 3, express 2, envoy 2, azure 1.

Top servers: nginx 56, cloudflare 51, Varnish 32, Apache 21, AmazonS3 9, jag 7, PayPal-B.Stats/1.0 6, CloudFront 4, AkamaiGHost 4, Splunkd 3, volt-adc 3, DataDome 1, awselb/2.0 1.

Root breakdown: `paypal.com` 8,359, `paypalcorp.com` 975, `paypalobjects.com` 29, `paypal.me` 16.

HTTP 200 examples (hostname — title — server/tech):

- `api-3t.sandbox.glb.paypal.com` — Send Money, Pay Online or Set Up a Merchant Account - PayPal — - / google-analytics
- `api-aa-3t.sandbox.glb.paypal.com` — Send Money, Pay Online or Set Up a Merchant Account - PayPal — - / google-analytics
- `api-c.paypal.com` — PayPal Open | PayPal SG — cloudflare / cloudflare
- `api-c.sandbox.paypal.com` — PayPal Open | PayPal SG — - / fastly
- `api-s.sandbox.paypal.com` — Send Money, Pay Online or Set Up a Merchant Account - PayPal — - / fastly;google-analytics
- `api.sandbox.glb.paypal.com` — Send Money, Pay Online or Set Up a Merchant Account - PayPal — - / google-analytics
- `azc-hdx.paypalcorp.com` — NetScaler AAA — Apache / apache;jquery
- `azc-ogr.paypalcorp.com` — Citrix Gateway — Apache / apache;jquery
- `azneu-ogr.paypalcorp.com` — Citrix Gateway — Apache / apache;jquery
- `azure-eu-hdx.paypalcorp.com` — NetScaler AAA — Apache / apache;jquery
- `azure-eu-ogr.paypalcorp.com` — Citrix Gateway — Apache / apache;jquery
- `azure-hdx.paypalcorp.com` — NetScaler AAA — Apache / apache;jquery
- `azure-ogr.paypalcorp.com` — Citrix Gateway — Apache / apache;jquery
- `azw-hdx.paypalcorp.com` — NetScaler AAA — Apache / apache;jquery
- `azw-ogr.paypalcorp.com` — Citrix Gateway — Apache / apache;jquery
- `azwcg-ogr.paypalcorp.com` — Citrix Gateway — Apache / apache;jquery
- `balancepayout.paypal.com` — (no title) — - / fastly;aws-alb
- `bom.paypalcorp.com` — Support Portal — - / jquery
- `braintreeppp.paypal.com` — Shopify App — Installation — - / fastly
- `bridgemailer.paypalcorp.com` — Your Azure Function App is up and running. — - / -
- `c-v2.sandbox.paypal.com` — Send Money, Pay Online or Set Up a Merchant Account - PayPal — - / fastly;google-analytics
- `ccg01-origin-api-ebay.paypal.com` — PayPal Open | PayPal SG — nginx / nginx;google-analytics
- `ccg01-origin-payflowlink.paypal.com` — Payflow Link — Apache / apache
- `ccg01-origin-pns.paypal.com` — PayPal Open | PayPal SG — nginx / nginx;google-analytics
- `ccg13-origin-pns.paypal.com` — PayPal Open | PayPal SG — nginx / nginx;google-analytics

## Epic Games

| Metric | Count |
|---|---:|
| In-scope hostname rows | 5,776 |
| Valid non-wildcard hostnames | 5,648 |
| **Subdomains (valid, non-wildcard, below root)** | **5,646** |
| High-signal subdomains | 241 |
| DNS live (resolved + cname_only) | 1,525 |
| Live public-IP hosts HTTP-probed | 1,143 |
| **HTTP answered** | **801 (70.1%)** |

DNS status: nxdomain 3,907, resolved 1,513, noanswer 191, nodns 128, timeout 22, cname_only 12, rcode_5 3.

HTTP status: 404 405, 403 155, 200 85, 302 43, 301 31, 400 22, 503 18, 401 15, 530 13, 464 6, 407 4, 405 2, 502 1, 522 1.

Top tech: aws 128, cloudflare 123, cloudfront 93, forbidden-page 28, aws-alb 14, not-found-page 13, nginx 9, nextjs 7, fastly 6, apache 6, jquery 5, bootstrap 4, react 4, recaptcha 2, powered-by:next.js 1, akamai 1, caddy 1, gunicorn 1, python 1.

Top servers: fn-gateway 186, awselb/2.0 176, cloudflare 120, AmazonS3 58, CloudFront 33, Apache 6, nginx 6, Varnish 5, sfdcedge 5, uvicorn 4, ghs 3, nginx/1.30.7 3, waitress 2, ESF 2, Kestrel 1.

Root breakdown: `epicgames.com` 5,766, `epicgames.dev` 8, `epicgames.net` 2.

HTTP 200 examples (hostname — title — server/tech):

- `bpt-rc.dev.epicgames.com` — Build Patch Tool — AmazonS3 / cloudfront;aws
- `bpt.dev.epicgames.com` — Build Patch Tool — AmazonS3 / cloudfront;aws
- `caldera-service-prod.ecosec.on.epicgames.com` — (no title) — cloudflare / cloudflare
- `compass-service-prod.ecosec.on.epicgames.com` — (no title) — cloudflare / cloudflare
- `content-service-live-testing.bfda.live.use1a.on.epicgames.com` — UEFN - Content Service — - / cloudfront;aws;jquery;bootstrap
- `content-service.bfda.live.use1a.on.epicgames.com` — UEFN - Content Service — - / cloudfront;aws;jquery;bootstrap
- `dcv.megastation-dev.it.epicgames.com` — Amazon DCV — AmazonS3 / cloudfront;aws
- `dcv.megastation.it.epicgames.com` — Amazon DCV — AmazonS3 / cloudfront;aws
- `dev.epicgames.com` — Built by developers to help all developers succeed. - Epic Games Developers — cloudflare / cloudflare;nextjs;powered-by:next.js
- `developerissuereporting.epicgames.com` — (no title) — cloudflare / cloudflare
- `e.acct.epicgames.com` — (no title) — Apache / apache
- `e.developers.epicgames.com` — (no title) — Apache / apache
- `e.email.epicgames.com` — (no title) — Apache / apache
- `emerald-service-live.ecosec.on.epicgames.com` — (no title) — cloudflare / cloudflare
- `eoshelp.epicgames.com` — Epic Online Services (EOS) Developer Support — sfdcedge / jquery;recaptcha;cloudflare
- `epicprosupport.epicgames.com` — (no title) — cloudflare / cloudflare
- `fn-hotconfigs.ogs.live.on.epicgames.com` — (no title) — AmazonS3 / cloudfront;aws
- `fortnitecontent-website-prod.ak.epicgames.com` — (no title) — - / bootstrap
- `fortnitecontent-website-prod07.ol.epicgames.com` — (no title) — - / cloudfront;aws;jquery;bootstrap;cloudflare
- `geofeed.coreinfra.it.epicgames.com` — (no title) — AmazonS3 / cloudfront;aws
- `geofeed.it.epicgames.com` — (no title) — AmazonS3 / cloudfront;aws
- `hcaptcha-api.ecosec.on.epicgames.com` — hCaptcha: Real-Time Bot Detection & Fraud Prevention — cloudflare / cloudflare
- `hcaptcha-assets.ecosec.on.epicgames.com` — (no title) — cloudflare / cloudflare;aws
- `hcaptcha-endpoint.ecosec.on.epicgames.com` — hCaptcha: Real-Time Bot Detection & Fraud Prevention — cloudflare / cloudflare
- `hcaptcha-js.ecosec.on.epicgames.com` — (no title) — cloudflare / cloudflare;aws

## paypalinc.com — registry-only (not in current in-scope snapshot)

- Hostnames: **2,528** (valid non-wildcard 2,525; wildcard-shaped 3). Included in `paypalinc_registry_only.txt.gz`; not DNS/HTTP-probed here.

## Files

- `normalized/targets/paypal-epicgames/epicgames_candidates.csv.gz` — 145,847 bytes, 5,776 rows
- `normalized/targets/paypal-epicgames/epicgames_high_signal_subdomains.txt.gz` — 1,505 bytes, 241 rows
- `normalized/targets/paypal-epicgames/epicgames_subdomains.txt.gz` — 62,835 bytes, 5,646 rows
- `normalized/targets/paypal-epicgames/epicgames_valid_nonwildcard_hostnames.txt.gz` — 62,857 bytes, 5,648 rows
- `normalized/targets/paypal-epicgames/http_epicgames.csv.gz` — 36,334 bytes, 1,143 rows
- `normalized/targets/paypal-epicgames/http_paypal.csv.gz` — 24,037 bytes, 1,789 rows
- `normalized/targets/paypal-epicgames/paypal_candidates.csv.gz` — 90,462 bytes, 9,379 rows
- `normalized/targets/paypal-epicgames/paypal_high_signal_subdomains.txt.gz` — 4,405 bytes, 1,137 rows
- `normalized/targets/paypal-epicgames/paypal_subdomains.txt.gz` — 40,893 bytes, 9,360 rows
- `normalized/targets/paypal-epicgames/paypal_valid_nonwildcard_hostnames.txt.gz` — 40,921 bytes, 9,364 rows
- `normalized/targets/paypal-epicgames/paypalinc_registry_only.txt.gz` — 13,724 bytes, 2,528 rows

## Caveats

- In-scope matches are exact string candidates against the 2026-12-21 scope snapshot — **not authorization to test**; always verify current programme scope/exclusions. Registry-only paypalinc.com is broader than the current snapshot.
- DNS live = A/AAAA answer (resolved or cname_only); no wildcard-root exclusion was applied to this target extract. Some hosts resolve to non-public IPs and were skipped for HTTP (PayPal 12, Epic Games 382).
- HTTP = one homepage GET per live public-IP host (HTTPS first, HTTP fallback, same-host redirects, 64 KiB body cap); 4xx/5xx count as answered; titles/tech are heuristics; point-in-time snapshot.
