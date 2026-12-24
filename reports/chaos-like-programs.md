# Chaos-style per-programme bug-bounty subdomain database

**Generated (UTC):** 2026-12-24T16:59:09+00:00 · **lane:** `chaos-like` · **script:** `scripts/build_chaos_like.py`

All **10,446,603 in-scope bug-bounty hostnames** grouped by the **910 programmes** in the 2026-12-21 bounty-targets snapshot. Each programme has a Chaos-like zip under `programs/<slug>.zip` with `subdomains.txt`, `subdomains_live.txt`, `subdomains_high_signal.txt`, `domains.txt`, `wildcards.txt` and `http_probed.csv`; `index.json` is the Chaos-style programme index.

## Totals

| Metric | Count |
|---|---:|
| Programmes | 910 |
| Programmes with ≥1 subdomain | 796 |
| In-scope hostname rows mapped | 10,446,603 |
| **Subdomain memberships (valid non-wildcard host × programme)** | **14,872,503** |
| Live memberships (DNS resolved/cname_only) | 7,931,949 |
| High-signal memberships | 163,765 |
| HTTP-probed memberships / answered | 59,137 / 46,211 |
| Hostnames matching >1 programme | 340,024 |
| Unmatched rows | 98 |
| Programme zips | 910 (130.2 MB) |

By platform: bugcrowd: 296 programmes, 256 with subdomains, 2,326,522 memberships; hackerone: 435 programmes, 388 with subdomains, 11,095,883 memberships; intigriti: 130 programmes, 108 with subdomains, 1,321,874 memberships; yeswehack: 49 programmes, 44 with subdomains, 128,224 memberships.

## Top programmes by subdomain count

| # | Programme | Platform | Subdomains | Live | High-signal | Zip |
|---:|---|---|---:|---:|---:|---|
| 1 | Automattic | hackerone | 3,784,333 | 3,739,787 | 270 | `programs/automattic.zip` |
| 2 | Alibaba VDP | hackerone | 1,418,202 | 1,354,982 | 2,822 | `programs/alibaba-vdp.zip` |
| 3 | Slack | hackerone | 292,586 | 233,136 | 3,048 | `programs/slack.zip` |
| 4 | Netflix | hackerone | 277,588 | 22,413 | 527 | `programs/netflix.zip` |
| 5 | Speakap Responsible Disclosure | intigriti | 261,628 | 169,724 | 541 | `programs/speakap-responsible-disclosure.zip` |
| 6 | OpenAI | bugcrowd | 233,501 | 3,540 | 432 | `programs/openai.zip` |
| 7 | MTN Group | hackerone | 232,192 | 20,004 | 429 | `programs/mtn-group.zip` |
| 8 | Safety Bug Bounty | bugcrowd | 230,680 | 1,437 | 321 | `programs/safety-bug-bounty.zip` |
| 9 | Etsy | bugcrowd | 228,288 | 225,701 | 148 | `programs/etsy.zip` |
| 10 | Sqills | intigriti | 199,907 | 15,520 | 719 | `programs/sqills.zip` |
| 11 | SEEK  | bugcrowd | 190,608 | 951 | 847 | `programs/seek.zip` |
| 12 | pixiv | hackerone | 188,876 | 186,786 | 103 | `programs/pixiv.zip` |
| 13 | Deribit | hackerone | 161,848 | 138,919 | 217 | `programs/deribit.zip` |
| 14 | WP Engine VDP | intigriti | 148,002 | 144,826 | 722 | `programs/wp-engine-vdp.zip` |
| 15 | Flexport VDP | hackerone | 126,494 | 45,419 | 354 | `programs/flexport-vdp.zip` |
| 16 | HubSpot | hackerone | 104,828 | 100,095 | 785 | `programs/hubspot.zip` |
| 17 | Intuit | hackerone | 104,303 | 12,571 | 4,040 | `programs/intuit.zip` |
| 18 | Statuspage | bugcrowd | 103,525 | 102,596 | 487 | `programs/statuspage.zip` |
| 19 | Cloudinary | bugcrowd | 101,982 | 100,959 | 1,052 | `programs/cloudinary.zip` |
| 20 | SBB - Swiss Federal Railways | intigriti | 100,977 | 96,589 | 391 | `programs/sbb-swiss-federal-railways.zip` |
| 21 | TomTom | hackerone | 100,295 | 13,659 | 4,546 | `programs/tomtom.zip` |
| 22 | Amazon Vulnerability Research Program | hackerone | 96,415 | 59,610 | 2,164 | `programs/amazon-vulnerability-research-program.zip` |
| 23 | Instacart | hackerone | 95,604 | 94,124 | 253 | `programs/instacart.zip` |
| 24 | Wise (ex-TransferWise) | bugcrowd | 90,117 | 33,125 | 1,108 | `programs/wise-ex-transferwise.zip` |
| 25 | Shopify | hackerone | 88,269 | 26,910 | 1,719 | `programs/shopify.zip` |
| 26 | Spotify | hackerone | 80,963 | 1,054 | 1,177 | `programs/spotify.zip` |
| 27 | Cloudflare Public Bug Bounty | hackerone | 77,931 | 3,074 | 1,283 | `programs/cloudflare-public-bug-bounty.zip` |
| 28 | Nutanix | hackerone | 77,674 | 34,688 | 454 | `programs/nutanix.zip` |
| 29 | Flutter UK&I | hackerone | 75,930 | 1,865 | 877 | `programs/flutter-uk-i.zip` |
| 30 | Ford | hackerone | 72,611 | 9,017 | 4,537 | `programs/ford.zip` |
| 31 | Quora | hackerone | 72,313 | 71,582 | 116 | `programs/quora.zip` |
| 32 | Just Eat Takeaway.com | bugcrowd | 65,590 | 8,375 | 1,448 | `programs/just-eat-takeaway-com.zip` |
| 33 | 8x8 | hackerone | 65,162 | 3,620 | 1,446 | `programs/8x8.zip` |
| 34 | AWS VDP | hackerone | 60,298 | 3,014 | 1,200 | `programs/aws-vdp.zip` |
| 35 | ExpressVPN - Bug Bounty Program | yeswehack | 60,061 | 743 | 1,137 | `programs/expressvpn-bug-bounty-program.zip` |
| 36 | PagerDuty | hackerone | 59,301 | 2,375 | 1,068 | `programs/pagerduty.zip` |
| 37 | CM.com | intigriti | 59,248 | 894 | 1,135 | `programs/cm-com.zip` |
| 38 | Nextcloud | hackerone | 59,156 | 2,553 | 1,065 | `programs/nextcloud.zip` |
| 39 | U.S. Department of State | hackerone | 59,151 | 1,207 | 1,117 | `programs/u-s-department-of-state.zip` |
| 40 | Mattermost Public Bug Bounty Engagement  | bugcrowd | 59,060 | 1,565 | 1,134 | `programs/mattermost-public-bug-bounty-engagement.zip` |
| 41 | Databricks | hackerone | 58,669 | 1,630 | 1,239 | `programs/databricks.zip` |
| 42 | Equifax-vdp | hackerone | 58,504 | 1,675 | 1,076 | `programs/equifax-vdp.zip` |
| 43 | RIPE NCC | intigriti | 58,482 | 1,286 | 1,071 | `programs/ripe-ncc.zip` |
| 44 | Coinbase | hackerone | 58,174 | 790 | 1,134 | `programs/coinbase.zip` |
| 45 | DuckDuckGo | hackerone | 57,840 | 728 | 1,055 | `programs/duckduckgo.zip` |
| 46 | GitHub | hackerone | 57,823 | 780 | 1,153 | `programs/github.zip` |
| 47 | Kubernetes | hackerone | 57,604 | 781 | 1,096 | `programs/kubernetes.zip` |
| 48 | Chainlink | hackerone | 57,482 | 729 | 1,087 | `programs/chainlink.zip` |
| 49 | MoonPay  | hackerone | 57,369 | 709 | 1,069 | `programs/moonpay.zip` |
| 50 | Plaid | hackerone | 57,360 | 604 | 1,065 | `programs/plaid.zip` |
| 51 | Exodus | hackerone | 57,344 | 674 | 1,047 | `programs/exodus.zip` |
| 52 | Posten Bring Responsible Disclosure | intigriti | 57,313 | 638 | 1,070 | `programs/posten-bring-responsible-disclosure.zip` |
| 53 | OKG | hackerone | 57,312 | 553 | 1,031 | `programs/okg.zip` |
| 54 | Octopus | bugcrowd | 57,301 | 669 | 1,068 | `programs/octopus.zip` |
| 55 | Basecamp | hackerone | 57,286 | 585 | 1,024 | `programs/basecamp.zip` |
| 56 | HackerOne | hackerone | 57,249 | 706 | 1,039 | `programs/hackerone.zip` |
| 57 | Tools for Humanity | hackerone | 57,225 | 621 | 1,056 | `programs/tools-for-humanity.zip` |
| 58 | OpenSea Managed Bug Bounty Program | bugcrowd | 57,206 | 603 | 1,040 | `programs/opensea-managed-bug-bounty-program.zip` |
| 59 | Auth0 by Okta | bugcrowd | 57,178 | 588 | 1,033 | `programs/auth0-by-okta.zip` |
| 60 | Infomaniak Bug Bounty program | yeswehack | 57,148 | 615 | 1,030 | `programs/infomaniak-bug-bounty-program.zip` |

## Files

- `index.json` — Chaos-style index of all 910 programmes (name, slug, platform, program_id, url, state, bounty flags, scope domain/wildcard counts, subdomain/live/high-signal/http counts, zip_path, zip_bytes)
- `programs/<slug>.zip` — one zip per programme (910 zips): `subdomains.txt`, `subdomains_live.txt`, `subdomains_high_signal.txt`, `domains.txt`, `wildcards.txt`, `http_probed.csv`
- `program_summary.csv.gz` — flat table of all programmes with counts
- `program_wildcards.csv.gz` — every programme's in-scope wildcard targets (platform, program_id, name, slug, wildcard, type, eligible flags)
- `program_domains.csv.gz` — every programme's in-scope domain targets
- `summary.json`, `manifest.json`

## Method and caveats

- Scope matching uses `normalized/bounty-targets/programs.jsonl` (arkadiyt/bounty-targets-data, refreshed 2026-12-21). `host_kind=domain` targets match by suffix; `host_kind=wildcard` targets match by suffix (simple `*.domain`) or regex (complex patterns such as `*-api-*.acronis.com`). IP/CIDR/mobile-app/other targets do not produce subdomain matches.
- A hostname can belong to several programmes when scopes overlap (e.g., shared hosting roots or nested scopes); it is written to each matching programme zip. The 98 unmatched rows come from 10 flat scope rules whose programme-level target entries could not be matched back to a programme (listed in `summary.json`).
- `subdomains.txt` = valid non-wildcard in-scope hostnames (includes apexes where the apex itself matched; use `subdomains_high_signal.txt` / `subdomains_live.txt` to prioritise). The full in-scope set is phases 1,3,4,5,6; only phases 3–6 are absent from Chaos + CT snapshot (see hidden-gems lane).
- `subdomains_live.txt` = DNS resolved or cname_only from the bulk DNS pass (all 10.42M targets). Wildcard-DNS roots were not excluded from programme lists (they are in-scope strings); check `normalized/bugbounty-probe/wildcard_roots.csv.gz` before treating liveness as real.
- `http_probed.csv` only contains hosts that were actually HTTP-probed (high-signal public-IP live hosts + non-wildcard sample + wildcard sample); most programme hosts have no HTTP row. 4xx/5xx count as answered; titles/tech are heuristics.
- Programmes are candidates from the 2026-12-21 snapshot — **not authorization to test**; re-check current programme scope, exclusions and rules on the platform before any interaction.
