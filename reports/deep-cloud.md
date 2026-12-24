# Deep cloud / crawler / geo / ASN range datasets — 2026-12-21 UTC

Phase-2 additions collected/extended at **2026-12-21 05:57–06:32 UTC** (raw `fetched_at_utc`). All raw files are under `raw/deep-cloud/` with SHA-256 provenance; normalized outputs are under `normalized/deep-cloud/`. No accounts, API keys, or target scanning were used; candidate probes were single GET requests.

## Downloaded feeds (15 sources)

| Feed | Source URL | Raw bytes | Last-Modified (UTC) | License / caveat |
|---|---|---:|---|---|
| Oracle Cloud public IP ranges | `https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json` | 237,283 | 2026-11-27 02:34:02 | Public operational range file; no explicit open-data license found; Oracle terms apply |
| Fastly public IP list (CDN) | `https://api.fastly.com/public-ip-list` | 451 | not returned | Public operational list; no explicit open-data license found; Fastly terms apply |
| **Fastly agent-relay geofeed** | `https://ip-geolocation.fastly.com/agent-relay` | 218,493 | 2026-12-15 02:18:09 | Operational geofeed, **not part of the CDN list**; documented at [Fastly IP ranges](https://www.fastly.com/documentation/guides/getting-started/concepts/fastly-ip-address-ranges/) as the dedicated agent-relay prefixes (ASN 394192); no explicit open-data license found — Fastly terms apply |
| Linode geofeed | `https://geoip.linode.com/` | 193,018 | 2026-12-20 10:00:05 | Self-published RFC 8805 geofeed; no explicit license in file; Linode/Akamai terms apply |
| DigitalOcean geofeed | `https://www.digitalocean.com/geo/google.csv` | 53,563 | not returned | Self-published geofeed; no explicit license found; DigitalOcean terms apply |
| GitHub meta IP ranges | `https://api.github.com/meta` | 181,699 | not returned | Public meta API; GitHub terms apply; no explicit open-data license found |
| Googlebot ranges | `https://developers.google.com/static/search/apis/ipranges/googlebot.json` | 21,768 | 2026-12-18 15:56:11 | Public Search crawler range JSON; Google terms apply |
| Google special crawlers | `https://developers.google.com/static/search/apis/ipranges/special-crawlers.json` | 19,109 | 2026-12-18 15:56:11 | Public Search crawler range JSON; Google terms apply |
| Bingbot ranges | `https://www.bing.com/toolbox/bingbot.json` | 1,636 | 2026-12-04 07:43:42 | Public crawler range JSON; Microsoft terms apply |
| OpenAI GPTBot | `https://openai.com/gptbot.json` | 977 | 2026-11-25 00:45:37 | Public crawler range JSON; OpenAI terms apply |
| OpenAI SearchBot | `https://openai.com/searchbot.json` | 2,080 | 2026-09-10 19:29:58 | Public crawler range JSON; OpenAI terms apply |
| OpenAI ChatGPT-User | `https://openai.com/chatgpt-user.json` | 13,119 | 2026-12-11 00:04:35 | Public crawler range JSON; OpenAI terms apply |
| DuckDuckBot ranges | `https://duckduckgo.com/duckduckbot.json` | 32,101 | 2026-09-01 15:17:59 | Public crawler range JSON; DuckDuckGo terms apply |
| **DB-IP Country Lite** | `https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz` | 4,507,360 | 2026-12-01 06:48:03 | **CC BY 4.0**; attribution to DB-IP.com required; link back in web applications per [DB-IP country lite](https://db-ip.com/db/download/ip-to-country-lite) |
| **DB-IP ASN Lite** | `https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz` | 7,207,610 | 2026-12-01 06:48:06 | **CC BY 4.0**; attribution to DB-IP.com required; link back in web applications per [DB-IP ASN lite](https://db-ip.com/db/download/ip-to-asn-lite) (terms page HTTP 200, 22,288 B) |

All 15 source GETs returned HTTP 200. Full provenance (final URL, `fetched_at_utc`, bytes, SHA-256, headers, license fields) is in `raw/deep-cloud/provenance.jsonl`; `normalized/deep-cloud/summary.json` repeats source metadata plus counts. Raw payload total is **12,690,267 B** (~12.1 MiB); raw tree (with provenance/probes) is 12,707,054 B.

## Normalized outputs and counts

### `normalized/deep-cloud/provider_ranges.csv.gz`

Header: `provider, source_group, cidr, ip_version, region, country, city, postal_code, tags`. **15,172 data rows** (11,286 IPv4 / 3,886 IPv6), all CIDRs validated, **0 invalid**.

| Provider | Rows | Details |
|---|---:|---|
| Oracle | 1,121 | 57 regions; `last_updated_timestamp` 2026-11-26T11:11:43.865595; tags retained (OCI/OSN/etc.) |
| Fastly (CDN list) | 24 | 21 IPv4 + 3 IPv6 from `addresses` / `ipv6_addresses` |
| Fastly agent relay | 7,268 | 3,634 IPv4 + 3,634 IPv6; 7,268 unique prefixes; `ip_prefix,country,region,city,postal` geofeed (186 country codes; US 2,778 / CA 638; region populated on 3,340 rows; no postal values) |
| Linode | 5,513 | self-published geofeed rows with country/region/city/postal (5,413 IPv4 / 100 IPv6) |
| DigitalOcean | 1,246 | geofeed rows (1,097 IPv4 / 149 IPv6); 3 rows carry `None` geo fields upstream and are retained with blank geography rather than dropped |
| **Total** | **15,172** | 11,286 IPv4 / 3,886 IPv6 |

Fastly agent-relay rows use `provider=fastly, source_group=agent-relay`; the CDN rows use `source_group=public-ip-list`. Per Fastly documentation these relay prefixes are dedicated and are not part of the CDN public IP list. Geofeed city/postal fields may be blank; geolocation is self-reported and approximate. This file complements, and does not replace, the phase-1 AWS/GCP/Cloudflare/Azure ranges in `normalized/ipasn/`.

### `normalized/deep-cloud/bot_ranges.csv.gz`

Header: `provider, crawler, source_group, cidr, ip_version`. **9,774 data rows**; all CIDRs validated (0 invalid):

| Provider | Rows | Notes |
|---|---:|---|
| GitHub (`api.github.com/meta`) | 8,249 | 13 list keys: hooks, web, shared_ingress, api, git, github_enterprise_importer, packages, pages, importer, actions, actions_macos, codespaces, copilot. SSH fingerprints/keys/domains in the JSON are not range rows. |
| Googlebot | 317 | `creationTime` 2026-12-18T15:55:35Z |
| Google special crawlers | 272 | same creationTime |
| Bingbot | 29 | `creationTime` 2024-01-03T10:00:00Z |
| OpenAI GPTBot | 18 | `creationTime` 2026-09-22T02:00:07Z |
| OpenAI SearchBot | 39 | `creationTime` 2026-01-02T11:00:00Z |
| OpenAI ChatGPT-User | 364 | `creationTime` 2026-12-11T00:04:35Z |
| DuckDuckBot | 486 | `creationTime` 2026-09-01T12:44:58Z |
| **Total** | **9,774** | 8,249 GitHub / 589 Google / 29 Bing / 421 OpenAI / 486 DuckDuckGo |

Crawler ranges are operator-declared and can change; verify before using them for allow/deny decisions. GitHub `meta` also exposes domains and SSH keys, which are intentionally not normalized here.

### `normalized/deep-cloud/dbip_country_lite.csv.gz`

Header: `start_ip, end_ip, country, ip_version`. **711,243 rows**:

- IPv4: 366,769 ranges; IPv6: 344,474 ranges; **0 invalid rows**; **251 unique country codes**.
- The IPv4 ranges sum to 4,294,967,296 addresses (all 2^32) and IPv6 ranges sum to 2^128 addresses, because DB-IP Country Lite includes `ZZ`/unknown coverage ranges; country-level accuracy is reduced vs. paid DB-IP editions.
- Top country codes by number of ranges: US 99,185; AU 63,739; BE 47,259; NL 43,943; GB 34,767; DE 32,849; CA 30,871; JP 21,565; CH 20,635; FR 19,622.

Attribution requirement: credit DB-IP.com (CC BY 4.0); include a link to DB-IP.com on pages that display/use results. Raw gzip is 4.3 MiB; normalized gzip is ~4.4 MiB.

### `normalized/deep-cloud/dbip_asn_lite.csv.gz`

Header: `start_ip, end_ip, asn, organization, ip_version`. **489,858 rows**, all ranges validated, **0 invalid**:

- IPv4: 413,112 ranges; IPv6: 76,746 ranges.
- **83,557 unique ASNs**, **74,556 unique organization strings**.
- Top ASNs by number of announced ranges: AS16509 (4,719), AS174 (4,680), AS20940 (3,683), AS4134 (3,574), AS212238 (2,775), AS3257 (2,627), AS9009 (2,474), AS721 (2,255), AS7018 (2,119), AS3356 (2,050). Counts are DB-IP aggregation ranges, not BGP prefix counts.
- Complements the phase-1 iptoasn tables (`normalized/ipasn/`): DB-IP adds ASN organisation name per range, but uses its own aggregation and should not be treated as RIR-authoritative. Attribution to DB-IP.com required (CC BY 4.0).

## Live-probed candidates / not downloaded

Evidence in `raw/deep-cloud/probes.jsonl` (21 single-GET probes). `http_status: null` means connection/DNS failure; no retry or bypass was attempted.

| Candidate | Probe result | Verdict |
|---|---|---|
| Fly.io `https://debug.fly.io/ips-v4` and `/ips-v6` | DNS resolution failed (`gaierror` / no such host) | unavailable; not downloaded |
| Fly.io `https://api.fly.io/ips` | HTTP 404 | unavailable |
| Akamai origin IP ACL docs URL | HTTP 404 at probe time | no machine-readable range URL found; not downloaded |
| CAIDA AS organizations directory | HTTP 200 (20,120 B index) | candidate only: no explicit license in directory; contains many historical large files; license/size not settled |
| PeeringDB `net` API sample | HTTP 200 (319 B sample) | candidate only: data is under PeeringDB's AUP; not downloaded |
| PeeringDB legal page | HTTP 404 | replaced by the AUP evidence below |
| **PeeringDB AUP** `https://www.peeringdb.com/aup` | HTTP 200, 15,122 B | **REJECT for redistribution**: AUP states "Except for Internet operational purposes approved by PeeringDB, no part of the PeeringDB data may be reproduced, stored in a retrieval system, or transmitted ... without prior permission of PeeringDB" and "The PeeringDB data may not be passed on in bulk to any other person or organization unless approved by PeeringDB." Daily snapshot mirror `https://public.peeringdb.com/` (HTTP 200, 2,197 B) says use is subject to that AUP. |
| BGP.tools HTML (`https://bgp.tools/`) | HTTP 200, 13,822 B with collector UA | candidate only; no bulk snapshot retained; terms/license not verified; do not bypass anti-bot |
| BGP.tools `table.csv` / `asns.csv` / `kb/api` | `table.csv` HTTP 404 (2,966 B HTML); `asns.csv` HTTP 200 (5,631,826 B text/plain); `kb/api` HTTP 200 (10,039 B) | inconsistent gating/status; `asns.csv` was read by the probe but **not retained**; licence not established, KB says preferred descriptive UA and bans HTML scraping — excluded rather than relying on a UA-specific response |
| Google `common-crawlers.json` / `user-triggered-crawlers.json` | HTTP 404 | not available at these paths |
| Google overall ranges `https://www.gstatic.com/ipranges/goog.json` | HTTP 200, 6,315 B, 148 prefixes (creation 2026-12-20T18:05:25Z) | candidate only: largely overlaps GCP `cloud.json` already in `raw/ipasn/`; not separately retained |
| AppleBot JSON `https://www.apple.com/applebot.json` | HTTP 404 | not available at this path |
| Anthropic `https://www.anthropic.com/claude-crawler.json` | HTTP 404 | not available at this path |
| Microsoft 365 worldwide endpoints `https://endpoints.office.com/endpoints/worldwide?clientrequestid=<guid>` | HTTP 200, 27,197 B JSON; docs page HTTP 200, 88,602 B | candidate only: public endpoint web service (62 endpoint objects / 127 IP strings reported in exploratory probe); **not retained** because no explicit open-data license was found and Microsoft terms apply |
| Tor exit data | collected by the intel lane in `raw/deep-intel/` (`tor_exit_ips.csv.gz`, `tor_exit_nodes.csv.gz`) | not duplicated here |

No explicit open-data license was found for the operational provider/crawler files; they are included with attribution caveats. DB-IP Country Lite and DB-IP ASN Lite are the only feeds here with a clear CC BY 4.0 declaration. DB-IP ASN Lite's terms were verified and the feed was added in the second pass; it adds ASN organisation attribution that phase-1 iptoasn lacks.

## Files and verification

- Raw: 15 downloaded artifacts + `raw/deep-cloud/provenance.jsonl` + `raw/deep-cloud/probes.jsonl`; raw payload total **12,690,267 B** (~12.1 MiB), raw tree **12,707,054 B**.
- Normalized: `provider_ranges.csv.gz` (15,172 rows), `bot_ranges.csv.gz` (9,774 rows), `dbip_country_lite.csv.gz` (711,243 rows), `dbip_asn_lite.csv.gz` (489,858 rows), `summary.json`, `manifest.json`.
- Script: `python3 scripts/collect_deep_cloud.py` (stdlib only; reuses local raw unless changed; re-probes candidates each run).
- Verification performed: all source GETs HTTP 200; SHA-256 matches raw; all normalized CIDRs validated with `ipaddress.ip_network` (0 invalid); CSV row counts after headers: 15,172 / 9,774 / 711,243 / 489,858. Root verifier assertions are in `scripts/verify_pack.py`.

### Caveats

- Provider geofeeds and crawler ranges are self-published operational data, not comprehensive internet inventories; absence from a feed is not proof an IP is not owned/used.
- Fastly agent-relay prefixes are dedicated relay ranges (ASN 394192) and are separate from the Fastly CDN public IP list; do not assume they proxy customer traffic.
- DB-IP attribution is required by CC BY 4.0; the license text/attribution should travel with the raw or normalized DB-IP data.
- BGP.tools `asns.csv` returned 200 to the collector UA but is not retained; no gated/anti-bot route was pursued.
- No live target testing, DNS probing of any scope, or scanning was performed for this lane.
