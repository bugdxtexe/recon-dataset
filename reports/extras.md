# Extras — additional open reconnaissance datasets (task-5)

**Scout:** `scout` · **Status:** complete · **Verification window:** 2026-12-20 21:01–21:10 UTC (2026-12-21 03:31–03:40 Asia/Rangoon)
**Write scope used:** `raw/extras/`, `normalized/extras/`, `scripts/collect_extras.py`, `reports/extras.md`, `manifests/scout-probes.jsonl` (no root README/CATALOG/manifest or other teammates' directories touched).

> **Lead addendum (2026-12-20, after scout completion):** the Azure Service Tags candidate flagged below was accepted and normalized separately under `raw/ipasn/azure_service_tags.json` / `normalized/ipasn/azure_ranges.csv.gz` (see `reports/ipasn.md`). The original scout note that it was left undownloaded describes the scout stage only.

## 1. Result at a glance

- **33 raw files / 9 dataset families downloaded**, byte-identical to upstream, **92,728,742 B (92.73 MB)** in total — under the ~100 MB raw-download target.
- **19 normalized output files** plus `normalized/extras/manifest.json`; normalized tree totals **38.49 MB (38,492,004 B)**. Raw files are 92,728,742 B; adding provenance sidecars (92,796,155 B raw tree) + normalized tree = **131,288,159 B (~131.29 MB)**. The raw-download budget is met; normalized files are derived and regenerable from raw with the script.
- **Downloaded (high-signal):**
  - `projectdiscovery/public-bugbounty-programs` scope registry (MIT): 805 programs / 4,113 root domains (`dist/data.json` + YAML source).
  - `disclose.io` **diodb** (CC0): 2,433 VDP/bug-bounty programs with policy URL, safe-harbor status, security.txt, contact fields.
  - **SecLists DNS** wordlists (MIT): 110,000 + 5,000 labels.
  - **Assetnote** HTTP-Archive-derived subdomain labels, 2026-02-27 (Apache-2.0): 3,244,386 labels / 48.35 MB — a fresh crawl-derived wordlist that fills the HTTP Archive use case without a BigQuery account.
  - **RIR delegated/extended stats** from all five RIRs: 685,942 allocation/assignment records (272,387 IPv4; 303,829 IPv6; 109,726 ASN blocks).
  - **CI-verified public DNS resolvers** (AGPL-3.0): 4,608 unique IPv4 resolvers.
  - **CISA KEV** (CC0): 1,861 known-exploited CVEs, catalog 2026.12.18.
  - **FIRST EPSS** daily scores: 431,160 CVEs, score_date 2026-12-20T12:00:21Z, model v2026.06.15.
  - **IANA root-zone TLD list**: 1,435 TLDs (151 punycode IDN TLDs).
- **18 candidates probed live but NOT downloaded** (rejected/alternative/candidate-only), with evidence recorded in `manifests/scout-probes.jsonl` (51 records = 33 download records + 18 candidate probes, of which 4 carry licence-page probes). Rejections cover ToS/NC/commercial/account barriers, size, overlap, or unclear licence: urlscan.io, HTTP Archive bulk, CrUX, Rapid7 Sonar, OpenINTEL, Cloudflare Radar, URLhaus, OpenPhish, public-dns.info direct, DNSCrypt list, DB-IP, PeeringDB, MaxMind GeoLite2, Azure Service Tags, and three oversized/older/overlapping wordlists.
- **No accounts, logins, paywalls, or aggressive scraping were used.** Candidate checks were a single HEAD/GET per candidate (plus one licence-page GET where useful).

**Tooling issues (documented, worked around):** `web_search` failed on every call with HTTP 402 *"Insufficient Balance"* (`api.deepseek.com/v1/tools/search`), and the unauthenticated GitHub REST API returned HTTP 403 (`x-ratelimit-remaining: 0`, shared IP). Discovery/licence checks therefore used direct `curl`/Python-urllib requests, DuckDuckGo HTML result pages, and GitHub HTML/raw pages. All facts below are from live probes or the downloaded files; nothing was taken from the failed search tool.

## 2. Downloaded raw artifacts (verified live)

All URIs in this section returned **HTTP 200** with the bytes shown. Full per-file URL, `fetched_at`, `Last-Modified`, `ETag`, `content-type`, byte count and SHA-256 are in `raw/extras/provenance.jsonl` and `raw/extras/<dataset>/PROVENANCE.json`.

| Dataset (raw dir) | Primary artifact | Raw bytes (dataset total) | Last-Modified (UTC) | Licence | Verdict |
|---|---|---:|---|---|---|
| ProjectDiscovery scope registry (`projectdiscovery-public-bugbounty-programs/`) | `dist/data.json` (150,225 B) from `https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/dist/data.json` | 332,664 (4 files) | none from raw GitHub (ETag recorded) | **MIT** (`LICENSE.md`) | downloaded |
| disclose.io diodb (`disclose-diodb/`) | `program-list.json` (1,183,787 B) from `https://raw.githubusercontent.com/disclose/diodb/master/program-list.json` | 1,197,325 (4 files) | none from raw GitHub (ETag recorded) | **CC0 1.0** (`LICENSE`) | downloaded |
| SecLists DNS labels (`seclists-dns/`) | `Discovery/DNS/subdomains-top1million-110000.txt` (1,311,067 B) from `https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-110000.txt` | 1,342,214 (3 files) | none from raw GitHub (ETag recorded) | **MIT** (`LICENSE`) | downloaded |
| Assetnote HTTP Archive subdomains (`assetnote-wordlists/`) | `data/automated/httparchive_subdomains_2026_02_27.txt` (48,351,834 B) from `https://wordlists-cdn.assetnote.io/data/automated/httparchive_subdomains_2026_02_27.txt` | 48,370,193 (4 files) | 2026-02-27T13:36:27Z | **Apache-2.0** (`LICENSE`; derived from HTTP Archive) | downloaded |
| RIR delegated/extended stats (`rir-delegated/`) | `delegated-ripencc-latest` (8,339,801 B) + four extended RIR files (see §3.4) | 36,348,357 (5 stats + 5 README docs) | 2026-12-19T23:12:42Z … 2026-12-20T15:15:02Z | public RIR registry data (README terms; no SPDX) | downloaded |
| CI-verified public DNS resolvers (`public-dns-servers/`) | `nameservers.txt` (62,114 B) from `https://raw.githubusercontent.com/blacklanternsecurity/public-dns-servers/master/nameservers.txt` | 97,484 (3 files) | none from raw GitHub (ETag recorded) | **AGPL-3.0** (`LICENSE`) | downloaded |
| CISA KEV (`cisa-kev/`) | `known_exploited_vulnerabilities.json` (2,001,245 B) from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | 2,012,460 (3 files: JSON, schema JSON, CC0 `license.txt`) | 2026-12-18T19:46:52Z | **CC0 1.0** (`license.txt`) | downloaded |
| FIRST EPSS (`epss/`) | `epss_scores-current.csv.gz` (3,018,533 B; cache-friendly URL) | 3,018,533 (1 file) | 2026-12-20T13:30:36Z | **Free to use; attribution requested** (no formal SPDX licence) | downloaded |
| IANA root-zone TLD list (`iana-tld/`) | `tlds-alpha-by-domain.txt` (9,512 B) from `https://data.iana.org/TLD/tlds-alpha-by-domain.txt` | 9,512 (1 file) | 2026-12-20T07:07:02Z | IANA public registry file; **no explicit licence file** | downloaded |
| **Total** | 33 raw files | **92,728,742 B (92.73 MB)** | | | |

Full SHA-256 values for the primary files (all are independently re-checked by the script):

| Primary artifact | SHA-256 |
|---|---|
| PD `dist/data.json` | `8ebfb156bc97b397def7381167ec36de48fdbe035d8c11b1cf8adab3c9169db6` |
| diodb `program-list.json` | `6021b8bacbabea51f99f2cea995f6fb6887d5414d43a047ccb398d2a30366cf1` |
| SecLists 110k list | `7b8359732bdee838ecdb9ef2cd3bb9a792347dab0457fd9b33a9b152d8dc238d` |
| Assetnote 2026 subdomains | `485c1bb7281c43ce31ac67fa0031d564a87da6267540795fe842f67e4f9b5058` |
| RIPE delegated stats | `d58c2283246a2430ace40f4e2a72688a16af54e6a030d6b6f8de645b1173db8c` |
| APNIC extended stats | `375d095b63aa2e3b0e817fb71b3b622591ba321377420e40e57f4008d5e6c7bf` |
| AFRINIC extended stats | `e00b01a0c3d19461780bc0ff98dac701f3d82c735b15a611eec16384838d42e9` |
| LACNIC extended stats | `53c4c69a104b7e3c84dee8282776be3d7aebd3d80dbed761e46a9c0c0df86e95` |
| ARIN extended stats | `ae6a711b4ab5182ca984ca0c9d56c417a88b1df79776578572da8c384baa5846` |
| DNS resolvers `nameservers.txt` | `8c3163f9545765181b1c61460c7009a3b2d5ce0f673ee125a5976d9e5e4c4235` |
| CISA KEV JSON | `995789d1d2691cf7b98643f2a1bf927ad3aeb4bc507d8ffbdd6b7907c1268bd1` |
| EPSS snapshot gz | `5c39b45ab7297224da824746b923154ad782541f2ba4316daaf6e8e9c9034e97` |
| IANA TLD list | `f5a131665fb30219189a6c7c0b84b6e673abed858dc723a5f03980cea091f79a` |

## 3. What was downloaded, normalized and how to use it

### 3.1 ProjectDiscovery `public-bugbounty-programs` — alternative scope registry (MIT)

- Files: `dist/data.json` (150,225 B), `src/data.yaml` (178,485 B, upstream source), `LICENSE.md`, `README.md` (total 332,664 B).
- Schema: `{"programs": [{name, url, bounty, domains[, swag]}]}` — 805 records; field set `bounty, domains, name, swag, url`.
- Counts: **805 programs**; 773 with domains, 32 without; **4,113 domain strings**, all unique after lowercasing (0 duplicates / 0 case changes); `bounty` true 530 / false 275; `swag` true 28 / false 73 / absent 704.
- Normalized: `normalized/extras/projectdiscovery_programs.jsonl` (805 lines, raw objects verbatim); `projectdiscovery_scope_domains.txt` (4,113 sorted unique lowercase domains); `projectdiscovery_stats.json`.
- Sample: `{"name": "1inch", "url": "https://hackenproof.com/1inch/1inch-smart-contract", "bounty": true, "domains": []}`; `{"name": "84codes", "url": "https://www.84codes.com/security", "bounty": false, "domains": ["cloudamqp.com", "cloudkarafka.com", "elephantsql.com", "cloudmqtt.com"]}`.
- **Chaos caveat:** this is the program-scope registry that *feeds* Chaos — it contains **no Chaos subdomain records** and we did not touch the lead's `raw/chaos` or `chaos-data.projectdiscovery.io`. Measured against the lead's Chaos outputs present at run time: all 736 Chaos index programs are in this 805-program registry (736/736 name + URL matches); PD adds 69 programs and 4,113 program→root-domain mappings. 2,160/4,113 PD domains appear as a 2–4 label suffix of a Chaos hostname; 1,953 do not (Chaos lists mostly subdomains, so apexes rarely match exactly). If the lead considers the program registry Chaos-adjacent enough to drop, it is only 0.33 MB raw — say so and it can be removed without touching anything else.
- Overlap with task-1 `bounty-targets` (recomputed 2026-12-21 07:33 UTC against the refreshed scope snapshot): 226/4,113 PD domains (5.49%) are also in `normalized/bounty-targets/scope_domains.txt`; **3,887 domains are new**; exact program-name overlap 205/805 vs 910 bounty-targets programs. (Exact string match after lowercase/strip; approximate.)

### 3.2 disclose.io diodb — 2,433 VDP / bug-bounty programs (CC0)

- Files: `program-list.json` (1,183,787 B), `program-list-schema.json`, `LICENSE` (CC0 1.0), `README.md`.
- 2,433 records, 16 fields: `program_name, policy_url, launch_date, offers_bounty, offers_swag, hall_of_fame, safe_harbor, public_disclosure, pgp_key, hiring, securitytxt_url, preferred_languages, policy_url_status, contact_email, contact_url, disclosure_timeline_days`.
- Counts: `policy_url_status` alive 2,411 / dead 21 / blank 1; `offers_bounty` yes 437 / no 978 / blank 1,017 / partial 1; `safe_harbor` (lowercased) partial 591 / blank 752 / full 589 / none 492 / missing 2 / yes 7; `securitytxt_url` non-empty 67; `contact_email` 1,289; `contact_url` 1,159; `pgp_key` 37; duplicate program names 0.
- Normalized: `normalized/extras/diodb_programs.csv.gz` (2,433 data rows + header, 55,855 B); `diodb_stats.json`.
- Sample record: `.nz Registry` → policy `https://registry.internetnz.nz/about/vulnerability-disclosure-policy/`, `safe_harbor=partial`, `offers_bounty=no`, `policy_url_status=alive`, `contact_email=security@internetnz.net.nz`.
- Caveats: upstream has mixed types (`offers_swag` boolean|string|null; `safe_harbor` case variants; blank/null fields). Raw JSON is kept verbatim; CSV stringifies booleans (`true`/`false`), null→empty, lists→JSON; no semantic coercion. This dataset has **program policy/contact metadata, not domain scopes**. Name overlap with bounty-targets programs: 128/2,433; with Chaos index: 219.

### 3.3 DNS / subdomain wordlists — SecLists (MIT) + Assetnote (Apache-2.0)

- **SecLists**: `subdomains-top1million-110000.txt` (1,311,067 B) = 110,000 labels, 110,000 unique; `subdomains-top1million-5000.txt` (30,075 B) = 5,000 labels, 5,000 unique, fully contained in the 110k list; `LICENSE` MIT.
- **Assetnote**: `httparchive_subdomains_2026_02_27.txt` (48,351,834 B; Last-Modified 2026-02-27T13:36:27Z) = 3,244,387 lines; **1 trailing blank line → 3,244,386 non-empty labels; 3,244,386 unique** (Assetnote metadata says Line Count 3,244,387 — off by one vs non-empty lines). `data/automated.json`, `LICENSE` (Apache-2.0), `README.md` also stored.
- **Normalized union**: `normalized/extras/subdomain_labels_union.txt.gz` — sorted, lowercased, deduplicated union of all three lists = **3,322,017 unique labels**. Overlaps: SecLists 5k ⊂ 110k; Assetnote ∩ (SecLists 110k∪5k) = 32,369; Assetnote-only 3,212,017; SecLists-only 77,631. Stats: `normalized/extras/subdomain_wordlists_stats.json`.
- Samples: SecLists starts `www, mail, ns2, ns1, ftp, smtp, webmail, autodiscover, pop, localhost, ns3, imap`; Assetnote starts `www, static, fonts, cdn, sync, pagead2, cs, maps, googleads.g, panorama, assets, frog, mc, s, connect, analytics, pixel, api, match, images, use, cdnjs, i, fundingchoicesmessages`.
- Caveats: these are **labels**, not validated FQDNs — Assetnote includes odd strings (`-`, `---ajax`, `-cdn`, `-dd96dbdd`, `googleads.g`, dotted labels) and SecLists includes tokens like `0`, `0.ntp`, `0.time`. Filter/validate before brute force. Assetnote's Apache-2.0 repo licence applies to the wordlist; it is derived from HTTP Archive crawl data and HTTP Archive's own dataset licence was not separately verified. The 2026 list is fresher than the 2023 alternatives. All raw lists untouched.

### 3.4 RIR delegated/extended statistics — all five RIRs

- Raw (36,348,357 B including README docs): `delegated-ripencc-latest` (8,339,801 B, non-extended), `delegated-apnic-extended-latest` (9,344,611 B), `delegated-afrinic-extended-latest` (1,014,875 B), `delegated-lacnic-extended-latest` (4,621,199 B), `delegated-arin-extended-latest` (13,004,345 B); plus README/licence evidence in `raw/extras/rir-delegated/docs/`.
- Last-Modified: RIPE 2026-12-19T23:12:42Z; APNIC 2026-12-20T15:15:02Z; AFRINIC 2026-12-20T00:07:05Z; LACNIC 2026-12-20T03:02:35Z; ARIN 2026-12-20T14:00:27Z.
- **Row reconciliation (exact):** header `records` equals parsed allocation rows for every RIR:

  | RIR | Format | Allocation rows | Header records | Last-Modified UTC |
  |---|---|---:|---:|---|
  | RIPE NCC | non-extended (7 fields; no opaque id) | 168,511 | 168,511 | 2026-12-19T23:12:42Z |
  | APNIC | extended (8+ fields) | 192,200 | 192,200 | 2026-12-20T15:15:02Z |
  | AFRINIC | extended | 20,103 | 20,103 | 2026-12-20T00:07:05Z |
  | LACNIC | extended | 98,440 | 98,440 | 2026-12-20T03:02:35Z |
  | ARIN | extended | 206,688 | 206,688 | 2026-12-20T14:00:27Z |
  | **Total** | | **685,942** | **685,942** | |

  By type: **ipv4 272,387; ipv6 303,829; asn 109,726**; 15 summary rows captured in `rir_stats.json`; 0 malformed lines.
- Normalized `normalized/extras/rir_delegated_combined.csv.gz` (685,942 data rows + header; 16,279,888 B): columns `rir,cc,type,start,value,date,status,opaque_id,extensions,start_int,end_int,prefixlen,source_file`. `start_int`/`end_int` are computed (IPv4: `start..start+value-1`; ASN: same; IPv6: prefix range from prefix length); `opaque_id`/`extensions` are blank for RIPE (non-extended). Stats with headers, summary rows, field-count distributions and malformed lists: `rir_stats.json`.
- Sample row: `ripencc|PS|ipv4|1.178.112.0|4096|20071126|allocated|6a8b52d0-...` → normalized `ripencc,PS,ipv4,1.178.112.0,4096,20071126,allocated,,,28471296,28475391,,delegated-ripencc-latest`.
- **RIR/fetch caveats:** RIPE extended is 18,169,436 B vs 8,339,801 B non-extended; RIPE non-extended was chosen to stay under the raw budget (opaque id is the only lost field). ARIN publishes only extended-form data (`delegated-arin-latest` → 404). `ftp.afrinic.net` was intermittently flaky (RemoteDisconnected / very slow); the identical-size/same-Last-Modified file was fetched from the RIPE mirror `https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest` (1,014,875 B; sha256 `e00b01a0…`), with the mirror recorded in provenance. Delegated stats describe **where resources were first allocated/assigned**, not current geolocation or current routing; country codes are not authoritative for live IP location (RIPE README + APNIC README both warn). Opaque IDs group blocks within an allocation but are not organisation names. Attribution to the RIRs; re-check each RIR's terms for commercial redistribution.
- Terms evidence: APNIC `README.TXT` §2 "Conditions of use" — "The files are freely available for download and use on the condition that APNIC will not be held responsible for any loss or damage arising from the use of the information contained in these reports." RIPE's `_README` and `_README-ripe-stats.txt`, LACNIC README and ARIN README are stored under `raw/extras/rir-delegated/docs/`. AFRINIC README was not reachable during the probe window (origin flaky); no separate AFRINIC terms text was captured. No single SPDX licence is asserted for RIR data.

### 3.5 CI-verified public DNS resolvers — blacklanternsecurity/public-dns-servers (AGPL-3.0)

- `nameservers.txt` (62,114 B) = **4,608 lines → 4,608 valid, unique IPv4 addresses; 0 IPv6; 0 invalid; 0 duplicates**. README: weekly CI job pulls public-dns.info, requires <1 s response for A+AAAA and NXDOMAIN handling. Normalized: `normalized/extras/dns_resolvers.csv.gz` (4,608 rows, 19,989 B; columns `ip,family`), `dns_resolvers_stats.json`.
- Sample: `1.0.0.2, 1.0.0.3, 1.0.0.19, 1.0.160.92, 1.0.175.163, …`.
- Licence: repo `LICENSE` is **AGPL-3.0**; README notes the list is derived from public-dns.info. Include the licence/source with redistributed copies; the normalized derivative is likewise AGPL-3.0. `nameservers_by_asn.json` exists in the repo but is **0 bytes** (empty) — not downloaded; no ASN breakdown in this snapshot.
- Caveats: CI reachability was verified upstream at its own cadence, not re-tested by us; no IPv6 resolvers; a resolver's presence is not an endorsement of its logging/privacy behaviour.

### 3.6 Vulnerability enrichment — CISA KEV (CC0) + FIRST EPSS (free use, attribution requested)

- **CISA KEV**: `known_exploited_vulnerabilities.json` (2,001,245 B; Last-Modified 2026-12-18T19:46:52Z); `catalogVersion 2026.12.18`, `dateReleased 2026-12-18T19:46:51Z`, declared count = rows = **1,861**; `dateAdded` range 2021-11-03 → 2026-12-18; `knownRansomwareCampaignUse` Known 366 / Unknown 1,495; new `forensicTriage` Yes 157 / No 1,704; 1,686 CVEs carry CWEs. Normalized: `normalized/extras/cisa_kev.csv.gz` (1,861 data rows; columns `cve_id,vendor_project,product,vulnerability_name,date_added,due_date,known_ransomware_campaign_use,forensic_triage,required_action,short_description,notes,cwes`). Licence: `license.txt` — first line: *"The KEV database is distributed under the Creative Commons 0 1.0 License."* (full CC0 text included).
- **EPSS**: `epss_scores-current.csv.gz` (3,018,533 B; stable URL → 302 → `https://epss.empiricalsecurity.com/epss_scores-2026-12-20.csv.gz`; Last-Modified 2026-12-20T13:30:36Z). Raw header comment: `#model_version:v2026.06.15,score_date:2026-12-20T12:00:21Z`; CSV header `cve,epss,percentile`; **431,160 rows, 431,160 unique CVEs**; min 0.00046, max 0.99999, mean 0.02518. Top five: CVE-2012-1823, CVE-2014-0160, CVE-2014-3566, CVE-2014-6271, CVE-2015-1635 (all 0.99999). Normalized: `normalized/extras/epss_scores.csv.gz` (431,160 rows; adds `score_date` and `model_version` columns), `epss_stats.json`.
- EPSS licence caveat: FIRST EPSS FAQ says *"Is EPSS free to use? Yes. EPSS scores are published freely via CSV download and API with no registration required. Attribution is requested when EPSS data is used in publications or products."* No formal CC/SPDX licence was found on the data page — free to use, attribution requested; cite FIRST EPSS if redistributed.
- These are **recon enrichment** (CVE → known-exploited / exploit-likelihood), not discovery seeds; join to tech/CVE findings as needed. KEV includes third-party links bound by their own policies (CISA licence text warns of this).

### 3.7 IANA root-zone TLD list

- `tlds-alpha-by-domain.txt` (9,512 B; Last-Modified 2026-12-20T07:07:02Z); header `# Version 2026121901, Last Updated Sun Dec 20 07:07:02 2026 UTC`; 1,436 lines → **1,435 TLDs**; **151 punycode (`xn--`) TLDs, all 151 decoded to Unicode** via Python's `idna` codec in the normalized file. Normalized: `normalized/extras/iana_tlds.csv.gz` (columns `tld,is_idn,unicode`), `iana_tlds_stats.json`. Sample: `aaa, aarp, abb, abbott, abbvie, abc, …`.
- Licence caveat: no explicit licence file accompanies the list; IANA's licensing-terms page says Protocol Registries may be freely used for any purpose, but that statement is scoped to protocol registries — this root-zone TLD list is a public IANA/ICANN registry file treated as public factual data. If strict licence clarity is required, it is a 9.5 KB file and easy to drop. It complements task-2's Public Suffix List (PSL includes suffixes/private domains; this is the root-zone TLD universe).

## 4. Rejected / not-downloaded candidates — live probe evidence

Every row was probed live on 2026-12-20 (UTC); full request/response metadata (`http_status`, `final_url`, content type, ETag, observed bytes, sample excerpt) is in `manifests/scout-probes.jsonl` (`event_type: candidate_probe`). `GET` sizes marked "CL" are `Content-Length`; when a page is large the probe read at most 65,536 B.

| Candidate | Probe URL | HTTP | Measured size / Last-Modified (UTC) | Licence / evidence | Verdict & why |
|---|---|---|---|---|---|
| Assetnote `2m-subdomains.txt` | https://wordlists-cdn.assetnote.io/data/manual/2m-subdomains.txt | HEAD 200 | 29,395,757 B; 2023-04-28T13:14:12Z | Apache-2.0 (repo) | **not downloaded (alternative)** — 2023 snapshot, superseded by fresher 2026 HTTP Archive-derived list under budget |
| Assetnote `best-dns-wordlist.txt` | https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt | HEAD 200 | 140,842,282 B; 2023-04-28T13:14:21Z | Apache-2.0 | **rejected (size)** — 139 MB > ~100 MB raw budget |
| SecLists `dns-Jhaddix.txt` | https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/dns-Jhaddix.txt | HEAD 200 | 26,502,200 B; no LM | MIT | **not downloaded (budget / overlap)** — already have SecLists 110k/5k + Assetnote 2026 list |
| HTTP Archive — bulk crawl data | https://httparchive.org/ | GET 200 | 17,754 B; LM 2026-12-18T13:34:42Z | no explicit data licence; bulk via BigQuery/offline | **rejected** — home points to offline download/BigQuery, no lightweight keyless bulk file; `/downloads` 404 |
| HTTP Archive — `/downloads` | https://httparchive.org/downloads | GET **404** | 10,420 B; LM 2026-12-18T13:34:42Z | n/a | **rejected** — 404 at probe time |
| urlscan.io public search API | https://urlscan.io/api/v1/search/?q=domain%3Aexample.com&size=1 | GET 200 | 1,920 B read (JSON results present) | urlscan.io ToS: personal, non-commercial; systematic retrieval/compiling DB prohibited without written permission; third-party data rights; terms page 200 | **rejected (ToS)** — not bulk-redistributable |
| Chrome UX Report (CrUX) API | https://developer.chrome.com/docs/crux/api/ | GET 200 | 170,159 B CL (read cap 65,536); LM 2026-11-11T08:00:00Z | Google API docs; bulk via BigQuery | **rejected** — API key required, bulk data is BigQuery-only; no bulk redistributable download |
| Rapid7 Sonar Data (ex Open Data) | https://opendata.rapid7.com/ → https://sonardata.rapid7.com/ | GET 200 (redirect) | 21,345 B; no LM | Rapid7 commercial Sonar Data licence; sign-in / request access | **rejected (commercial / sign-in)** |
| OpenINTEL active DNS data | https://openintel.nl/data/ | GET 200 | 6,858 B; no LM | **CC BY-NC-SA 4.0** — download terms page 200 confirms | **rejected (non-commercial)** — excluded from pack |
| Cloudflare Radar ranking API | https://api.cloudflare.com/client/v4/radar/ranking/top?limit=1 | GET **400** | 141 B (error code 9106: missing X-Auth-Key) | free account API token required; prior research notes licence CC BY-NC 4.0 (not re-verified) | **rejected (token required / NC)** |
| URLhaus CSV export / API | https://urlhaus.abuse.ch/downloads/csv_online/ | GET **410** | 283 B; LM 2026-12-09T16:29:55Z | abuse.ch Auth-Key required; legacy export retired | **rejected (auth-key / account)** |
| OpenPhish phishing feed | https://openphish.com/feed.txt | GET 200 after 302 → raw.githubusercontent.com/openphish/public_feed | 13,179 B; no LM | OpenPhish ToS: personal/academic/independent research only; no commercial use; no redistribution to third parties without written permission (terms page 200) | **rejected (personal/academic only)** |
| public-dns.info direct lists | https://public-dns.info/nameservers-all.txt | HEAD 200 | 125,531 B; LM 2026-12-20T18:10:44Z | **no explicit licence/ToS found** on the site in probes | **not downloaded directly** — used AGPL-3.0 CI-verified derivative instead |
| DNSCrypt `public-resolvers.md` | https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md | HEAD 200 | 307,783 B; no LM | repo has no LICENSE file (raw `LICENSE` → **404**); README describes lists only | **rejected** — no explicit licence; DoH/DoT/DNSCrypt metadata, not classic DNS list selected |
| DB-IP ASN Lite (free) | https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz | HEAD 200 | 7,207,610 B; LM 2026-12-01T06:48:06Z | DB-IP free-database terms not separately verified; guessed `/license` path 404 | **not downloaded** — overlaps task-3 ip2asn/ASN coverage |
| PeeringDB `net` API | https://www.peeringdb.com/api/net?fields=asn,name,org_id&limit=1 | GET 200 | 169 B JSON | no explicit open data licence established from probes (JS-rendered legal page) | **not downloaded** — ASN name/org enrichment overlaps task-3; licence unclear |
| Azure IP Ranges & Service Tags (public cloud, 2026-12-14) | https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261214.json | HEAD 200 | 4,511,266 B; LM 2026-12-16T12:24:11Z | Microsoft Download Center page: no explicit open-data licence found (generic Terms of Use) | **candidate only — not downloaded** — would fill Azure cloud ranges not in task-3; licence unclear; lead may accept under Microsoft terms |
| MaxMind GeoLite2 EULA | https://www.maxmind.com/en/geolite2/eula | GET 200 (redirect → `/en/geolite/eula`) | 54,264 B | MaxMind GeoLite2 EULA; account required | **rejected** — account + EULA/attribution/share-alike; not keyless |

Additional notes:
- **HTTP Archive** is not a direct file at all in 2026: the website offers offline downloads or a BigQuery public dataset; `/downloads` is 404. The usable lightweight substitute is Assetnote's HTTP-Archive-derived 2026 subdomain-label wordlist (downloaded; §3.3).
- **Cloudflare Radar, OpenINTEL, urlscan, Chrome UX, Rapid7** are live services/datasets but gated by auth, NC licences, commercial terms, or BigQuery. No login/account/price was attempted.
- **Azure Service Tags** is the one high-signal candidate left on the table only because no explicit redistribution licence was found on the Microsoft Download Center page. It is 4.51 MB, dated 2026-12-14, Last-Modified 2026-12-16T12:24:11Z. Recommend the lead decide whether Microsoft Download Center Terms of Use are acceptable; otherwise leave it out.

## 5. Overlap / duplication checks (measured, not assumed)

All comparisons were run against teammate outputs present at task time (2026-12-20 ~21:09–21:55 UTC) and **re-run 2026-12-21 07:33 UTC** after the scope snapshot refresh; overlap counts were unchanged, only the comparator totals moved to 910 programs / 38,181 domains. Results are written to `normalized/extras/overlap_with_bounty_targets.json` and `normalized/extras/overlap_with_chaos.json`.

| Comparison | Result |
|---|---|
| PD domains vs `normalized/bounty-targets/scope_domains.txt` | 226 / 4,113 PD domains also present (5.49%); **3,887 PD domains not present**; bounty-targets has 38,181 scope domains / 910 programs |
| PD program names vs bounty-targets program names (exact, lowercase+strip) | 205 / 805 PD names match |
| diodb program names vs bounty-targets program names | 128 / 2,433 |
| PD programs vs lead's Chaos index (736) | 736 / 736 Chaos programs are in PD; PD adds 69 programs; 736/736 URL matches |
| diodb program names vs Chaos index | 219 / 2,433 |
| PD domains vs Chaos `unique_hostnames.txt.gz` (9,146,991 hosts) | 0 exact host matches; **2,160 / 4,113** appear as a 2–4 label suffix of a Chaos hostname; 1,953 do not |

Interpretation: PD is a **superset scope registry** for Chaos (`dist/data.json` includes all 736 Chaos programs + 69 more, plus 4,113 per-program root domains). It is not a copy of raw/chaos's 9.15 M subdomain hostnames: only 2,160 domains appear in Chaos host suffixes and 1,953 do not (exact hostname matches are zero because Chaos hostnames are mostly subdomains). If the lead wants strict no-Chaos-overlap, drop `raw/extras/projectdiscovery-public-bugbounty-programs/` (0.33 MB) and the PD normalized files; the rest of extras is unaffected. diodb is mostly disjoint at program-name level (128 overlap with bounty-targets; 219 with Chaos).

## 6. Licence summary and redistribution notes

| Dataset | Licence / permission | What must travel with redistributed copies |
|---|---|---|
| PD `public-bugbounty-programs` | **MIT** | `LICENSE.md` + copyright notice |
| diodb | **CC0 1.0** | no condition (CC0 text included for clarity) |
| SecLists DNS | **MIT** | `LICENSE` + copyright |
| Assetnote wordlists | **Apache-2.0** (repo licence; wordlist derived from HTTP Archive) | `LICENSE`, NOTICE if any, attribution; HTTP Archive dataset licence caveat |
| RIR stats | Public RIR statistics; no single SPDX (APNIC README explicit "freely available for download and use" with disclaimer; RIPE/LACNIC/ARIN READMEs; AFRINIC README not captured) | Keep README/attribution; re-check each RIR's terms before commercial redistribution |
| Public DNS resolvers (blacklantern) | **AGPL-3.0** | full `LICENSE`, source/notice; copyleft applies to derivative normalized file too |
| CISA KEV | **CC0 1.0** | none (retain CC0; third-party links carry their own terms) |
| FIRST EPSS | Free to use; **attribution requested** (no formal SPDX licence) | cite FIRST EPSS + model version/score date; attribution requested in publications/products |
| IANA TLD list | IANA public registry file; **no explicit licence file** (IANA licensing page covers Protocol Registries) | attribute IANA; verify if strict licence clarity needed |
| Rejected NC candidates (OpenINTEL, OpenPhish, urlscan, Cloudflare Radar) | **not downloaded** | n/a |

No NC/no-redistribution data was downloaded into the pack. No account-gated, paywalled, or login-only source was accessed.

## 7. Verification & reproducibility

### 7.1 Script and rerun

```sh
cd /Users/bugdotexe/Desktop/recon-dataset
python3 scripts/collect_extras.py              # reuse verified raw files, rebuild normalized + live probes
python3 scripts/collect_extras.py --refresh    # re-download all raw artifacts (updates provenance/fetched_at)
python3 scripts/collect_extras.py --skip-probes  # reuse raw + normalized, keep prior candidate-probe records
```

`scripts/collect_extras.py` is **stdlib-only** (`urllib.request`, `gzip`, `csv`, `json`, `hashlib`, `ipaddress`, …). Raw downloads use `Accept-Encoding: identity` and are streamed to a temp file then renamed. `--refresh` re-downloads; otherwise raw files are checked against the provenance SHA-256 before reuse. `raw/extras/provenance.jsonl`, `raw/extras/<dataset>/PROVENANCE.json`, `normalized/extras/manifest.json` and `manifests/scout-probes.jsonl` are rewritten on each run. `--skip-probes` preserves candidate probes from the existing manifest.

Script runs during this task: full run (downloads 92.7 MB, normalization, 18 candidate probes); second run after fixing EPSS CSV parsing and diodb-name-lowercasing (raw reused); `--skip-probes` run after adding the Chaos-overlap file (manifest preserved at 51 records). All exited 0. A failed early run (Assetnote CDN URL and flaky AFRINIC origin) was fixed; see caveats below.

### 7.2 Checks performed (all passed)

- **Raw integrity:** for all **33** provenance records, the file exists, byte length == provenance `bytes`, and SHA-256 == provenance `sha256`; no `Content-Length` mismatches (header vs measured bytes) on any downloaded file.
- **Raw count:** 33 non-provenance raw files on disk == 33 provenance records. Raw total = **92,728,742 B**.
- **JSON parses/counts:** PD `data.json` → 805 programs; diodb `program-list.json` → 2,433; CISA KEV JSON → 1,861 (`count` == 1,861). `program-list-schema.json` and KEV schema are valid JSON. `src/data.yaml` is retained as upstream source only (YAML not parsed by the stdlib script).
- **Normalized reconciliation:**
  - `projectdiscovery_programs.jsonl` = **805** lines; `projectdiscovery_scope_domains.txt` = **4,113** lines; raw domains = 4,113; duplicate/case-change count = 0.
  - `diodb_programs.csv.gz` = **2,433** data rows (16 columns); 0 duplicate program names.
  - `rir_delegated_combined.csv.gz` = **685,942** data rows; matches sum of the five header `records` (168,511 + 192,200 + 20,103 + 98,440 + 206,688); 15 summary lines; 0 malformed. Type totals 272,387 IPv4 / 303,829 IPv6 / 109,726 ASN. Field-count distribution recorded in `rir_stats.json`.
  - `cisa_kev.csv.gz` = **1,861** data rows; declared count matches; catalog 2026.12.18.
  - `epss_scores.csv.gz` = **431,160** data rows; 431,160 unique CVEs; raw header comment parsed (`model_version v2026.06.15`, `score_date 2026-12-20T12:00:21Z`).
  - `iana_tlds.csv.gz` = **1,435** data rows; 151 punycode, 151 decoded; 0 invalid.
  - `dns_resolvers.csv.gz` = **4,608** data rows; 4,608 valid unique IPv4; 0 invalid/duplicate.
  - `subdomain_labels_union.txt.gz` = **3,322,017** lines, all unique; component counts 110,000 + 5,000 + 3,244,386; overlap statistics recorded.
- **Normalized manifest:** `normalized/extras/manifest.json` lists 19 normalized files; each listed byte count and SHA-256 re-verified against disk. (It excludes itself; it includes `overlap_with_bounty_targets.json` + `overlap_with_chaos.json`.)
- **Probe manifest:** `manifests/scout-probes.jsonl` has **51 valid JSON lines** = 33 `download` records (bytes sum 92,728,742) + 18 `candidate_probe` records; HTTP statuses among candidates: 200×15, 404×1, 400×1, 410×1; 4 candidate records embed a `license_probe` result (urlscan terms 200; OpenINTEL terms 200; OpenPhish terms 200; DNSCrypt LICENSE 404).
- **Deliverable scope:** only `raw/extras/`, `normalized/extras/`, `scripts/collect_extras.py`, `reports/extras.md`, `manifests/scout-probes.jsonl` were written by this task.

Quick independent re-check command:

```sh
python3 - <<'PY'
import json, hashlib
from pathlib import Path
R=Path('raw/extras'); prov=[json.loads(l) for l in open(R/'provenance.jsonl')]
assert all(hashlib.sha256((R/p['path']).read_bytes()).hexdigest()==p['sha256'] for p in prov)
print(len(prov), sum(p['bytes'] for p in prov))
M=[json.loads(l) for l in open('manifests/scout-probes.jsonl')]
print(len(M), sum(1 for m in M if m['event_type']=='download'))
PY
```

## 8. Caveats and open issues

1. **`web_search` unavailable (HTTP 402 Insufficient Balance)** and **GitHub REST API rate-limited (403)** on this host. Discovery/licence verification relied on direct probes + DuckDuckGo HTML + GitHub HTML/raw. No facts depend on the failed search tool.
2. **Raw GitHub endpoints have no `Last-Modified`** for PD, diodb, SecLists, Assetnote metadata/docs, blacklantern — provenance records `last_modified: null`, ETag, `fetched_at_utc` (2026-12-20T21:01:05–21:02:05Z), and SHA-256 instead. Their repository content freshness cannot be proven from the raw endpoint (commit timestamps not retrieved because of GitHub API 403). For PD/diodb/SecLists/blacklantern the ETag is a content hash; fetched snapshot is what is verified.
3. **RIR coverage is mixed-format by design:** RIPE non-extended (no `opaque_id`), APNIC/AFRINIC/LACNIC/ARIN extended. All five header-record counts reconcile exactly. RIPE extended would add 9.83 MB and push raw downloads above the ~100 MB target (46.15 MB for five extended vs 36.35 MB now). AFRINIC bytes came from RIPE's mirror after the origin flaked; size/LM/sha recorded. Delegated country = first allocation region, not current geolocation; opaque IDs are not org names.
4. **Raw budget interpretation:** raw downloads = **92.73 MB (<~100 MB)**. Adding derived normalized outputs brings `raw/extras` (92,796,155 B incl. provenance sidecars) + `normalized/extras` (38,492,004 B) to **131,288,159 B (~131.29 MB)**. If the cap was intended for total disk, the easy trims are: omit `normalized/extras/subdomain_labels_union.txt.gz` (18.34 MB), and/or swap the Assetnote 48.35 MB 2026 list for the 29.40 MB `2m-subdomains.txt` alternative (same Apache-2.0; 2023). The raw files are already in place; no external re-download is needed to prune normalized outputs.
5. **Chaos adjacency:** PD `public-bugbounty-programs` is the source registry behind Chaos; all 736 Chaos programs are covered, plus 69 more; 4,113 root domains. It is scope metadata only (no subdomain data); lead's raw/chaos was neither copied nor written by our script. Drop PD (0.33 MB raw + 0.22 MB normalized) if that conceptual overlap is unwanted.
6. **Assetnote wordlist:** 3,244,387 metadata lines vs 3,244,386 non-empty labels (1 trailing blank line; 0 duplicates). It is a label list derived from HTTP Archive crawl data; HTTP Archive's own dataset licence was not separately verified; repo-level Apache-2.0 licence and README licence block are stored. Labels are not validated hostnames (some odd tokens/dots); sanitize before use.
7. **SecLists/Assetnote overlap/counts:** SecLists 5k ⊂ 110k; Assetnote∩SecLists = 32,369; union 3,322,017 unique. Raw lists remain untouched; normalized union lowercases/strips/dedupes and skips blank/# lines. For DNS brute force, dedupe/validate labels in your tool.
8. **Diodb** has mixed upstream types and blank fields (offers_swag bool|string|null; safe_harbor case variants); CSV values are stringified, raw JSON preserved. It has no domain scopes (policy/contact metadata only). 1,017 programs have blank `offers_bounty`.
9. **EPSS** has no formal SPDX licence (free to use, attribution requested); if a formal licence is mandatory, drop `raw/extras/epss/` (3.0 MB) and normalized EPSS.
10. **IANA TLD list** has no explicit licence file; IANA's licensing page scope is Protocol Registries. Treat as public factual registry data; drop the 9.5 KB file if strict licence clarity is required. The root-zone list complements, but does not replace, PSL (task-2).
11. **Public DNS resolver list** is AGPL-3.0 (copyleft) and has only IPv4 (4,608); upstream CI verified reachability, not us. `nameservers_by_asn.json` in the upstream repo is an empty 0-byte file and was not kept.
12. **Azure Service Tags** (4.51 MB, 2026-12-14, Last-Modified 2026-12-16T12:24:11Z) is a strong candidate for Azure cloud ranges not covered by task-3, but no explicit redistribution licence was found on the Microsoft Download Center page; left undownloaded for the lead to decide.
13. **Provenance `fetched_at`** reflects the download completion time (2026-12-20 21:01–21:02 UTC); candidate probes ran 21:09:07–21:09:27 UTC and were re-run during the 21:09 UTC normalization pass. The `overlap_with_chaos.json` snapshot timestamp is 21:55 UTC (generated after the main run) and was included in the final normalized manifest by the `--skip-probes` run.
14. **HTTP Archive** could not be downloaded as a bulk dataset (home points at BigQuery/offline; `/downloads` 404); Chrome UX Report and Cloudflare Radar are API/BigQuery/account-gated; Rapid7 is commercial; OpenINTEL/OpenPhish/urlscan are NC or personal-use only. All recorded as rejected with live evidence.

## 9. Files delivered (all within task-5 write scope)

```
raw/extras/provenance.jsonl                         # 33 raw-file provenance records (URL, final_url, fetched_at_utc, status, last_modified, bytes, sha256, licence)
raw/extras/<dataset>/PROVENANCE.json                # per-dataset provenance sidecar + licence evidence
raw/extras/<dataset>/...                            # 33 byte-identical raw files
normalized/extras/manifest.json                     # normalized manifest + dataset licences + counts
normalized/extras/{projectdiscovery_programs.jsonl, projectdiscovery_scope_domains.txt, projectdiscovery_stats.json}
normalized/extras/{diodb_programs.csv.gz, diodb_stats.json}
normalized/extras/{rir_delegated_combined.csv.gz, rir_stats.json}
normalized/extras/{cisa_kev.csv.gz, cisa_kev_stats.json}
normalized/extras/{epss_scores.csv.gz, epss_stats.json}
normalized/extras/{iana_tlds.csv.gz, iana_tlds_stats.json}
normalized/extras/{dns_resolvers.csv.gz, dns_resolvers_stats.json}
normalized/extras/{subdomain_labels_union.txt.gz, subdomain_wordlists_stats.json}
normalized/extras/{overlap_with_bounty_targets.json, overlap_with_chaos.json}
manifests/scout-probes.jsonl                        # 51 records: 33 downloads + 18 candidate probes
scripts/collect_extras.py                           # stdlib, rerunnable
reports/extras.md                                   # this report
```
