# Deep web — disclosed-report corpora, extra programme registries, security.txt metadata and crawl layout (task-9)

**Teammate:** `web2deep` · **Status:** complete · **Live-verification window:** 2026-12-21 05:10–05:37 UTC (11:10–11:37 Asia/Rangoon)
**Write scope used:** `raw/deep-web/`, `normalized/deep-web/`, `scripts/collect_deep_web.py`, `reports/deep-web.md` only. No root README/CATALOG/manifest/SHA256SUMS or other dataset directories were modified.

> **Access note / tooling:** `web_search` was unavailable (HTTP 402, "Insufficient Balance" from the search endpoint). Discovery therefore used the Hugging Face datasets API, GitHub repository-search HTML, shallow Git clones for inspection, and direct HTTP probes. The rerunnable collector is stdlib Python; no accounts, cookies or API keys were used.

## 1. Result at a glance

| Measure | Value |
|---|---:|
| Raw payload files retained | **71** files across **16** datasets |
| Raw payload bytes | **66,210,919 B (66.21 MB)** — under the 200 MB budget |
| Raw tree bytes incl. provenance + probes sidecars | 66,330,622 B (73 files) |
| Normalized CSV.gz outputs | **24 files, 5,852,851 B** |
| Summary / manifest | `normalized/deep-web/summary.json` (40,676 B); `normalized/deep-web/manifest.json` (58,819 B) |
| Normalized artifacts listed in manifest | **25** (24 CSV.gz + summary.json), 5,893,527 B |
| Sum of normalized CSV data rows (files overlap; not a unique count) | 371,679 |
| Live probes recorded | **70** — HTTP 200 ×34, 404 ×30, 401 ×4, 400 ×1, 504 ×1 at final snapshot |
| Raw files verified | 71/71 HTTP 200, bytes + SHA-256 match provenance; all content-length headers matched where present |

**Headline additions**

- **Two licensed disclosed-HackerOne-report metadata corpora**: Kaggle **`esatak/hackerone-hacktivity-2013-2026`** (MIT declared; 12,339 reports, metadata-only snapshot from the 26 MB CSV) and **`Security-Talent/bugskill-ai`** (MIT; 9,950 Hacktivity report metadata items). Union: **12,385 unique reports** (9,904 in both; Kaggle-only 2,435; bugskill-only 46). Adding the 10,000-ID 2024 index (`shreyaschavhan`) gives **13,957 unique report IDs**.
- **Additional programme/VDP registries**: `RuneStone0/vdp-hunter` (30,213 merged programme rows + 5,191 RFC 9116 security.txt hit rows + 121 Intigriti rows), `lissy93/bug-bounties` (3,210 programmes), `rix4uni/BugBountyData` index (103,910 programme-domain entries covering 60,224,417 unfiltered subdomain lines), plus the `Bugcrowd VRT` taxonomy (437 leaf nodes) and the `lesis-lat` rewards dataset (808 programmes).
- **Security.txt scan corpora**: OCODATA Nov-2026 top-10k index (`has_file` 1,297, `valid` 943 = 9.43%, 108 expired valid), OCODATA robots.txt (10,000) and plain-fetch/anti-bot (10,000) indexes (all CC-BY-4.0), Trickest Safe Harbour 2023 collection (4,901 + 1,704 host rows), and vdp-hunter's 2026-11-21 hits. Cross-source host union: **9,661 unique hosts**.
- **Crawl layout**: Common Crawl CC-MAIN-2026-51 index shard list (302 CDX shard paths, 900 Parquet part paths; without downloading the crawl). CDX API queries were flaky (504/503/200); each CDX shard is ~892 MB, so no crawl URL bodies/slices were retained.
- **Candidates correctly kept out of the pack:** the official **Hacker0x01 HackerOne Disclosed Reports** HF dataset (explicitly under HackerOne's Terms of Service, no open licence), `Vasu911/h1-disclosed-kg` (licence `other`), `reddelexc/hackerone-reports` and six other GitHub lists with **no LICENSE file**, a Kaggle Hacktivity dataset with licence `Unknown`, HF gated datasets, and platform endpoints without an open redistribution licence (HackerOne, Bugcrowd, YesWeHack, Intigriti, URLScan, Wayback).

## 2. Downloaded datasets (all live-fetched, pinned)

GitHub raw URLs are pinned to commit SHAs and Hugging Face files to revision SHAs; see `raw/deep-web/provenance.jsonl` for every URL, final URL, HTTP status, timestamp, byte count, SHA-256, content type, ETag / Last-Modified.

| Raw dataset directory | Primary artifact (version) | Raw bytes (dataset, incl. licence/README) | Licence | Normalized rows / notes |
|---|---|---:|---|---|
| `hackerone-kaggle-hacktivity/` | Kaggle `esatak/hackerone-hacktivity-2013-2026`; privacy-minimised `hacktivity_metadata.csv` (12,339 × 22 cols) | 3,980,137 | **MIT** (Kaggle `licenseName`; uploader EsatAk) | 12,339 reports; upstream zip 8,231,808 B not retained |
| `hackerone-bugskill-ai/` | `hackerone_public_reports.json` (9,950 Hacktivity items) @ `237bafb…` | 13,762,025 | **MIT** | 9,950 reports |
| `hackerone-top-index/` | `10000-h1reports.txt` (10,005 lines / 10,000 unique IDs) @ `15ac097…` | 378,059 | **MIT** | 10,000 report IDs |
| `bug-bounty-atlas/` | `data/entries.json` + CSV/programs/stats @ `5e57422…` | 943,349 | **MIT** (compilation; upstream derivation caveat) | 1,302 entries: 787 writeup, 468 program, 22 platform, 20 author, 5 learn |
| `malikhettige-reports/` | 17 markdown writeup analyses under `disclosed-report-analysis/` @ `d5e9f49…` | 126,129 | **MIT** | 17 files (16 with report ID + 1 research note) |
| `vdp-hunter/` | `data/programs.jsonl` (30,213) + `hits.jsonl` (5,191) + `intigriti_api.json` (121) @ `d85912f…` | 22,625,688 | **MIT** pipeline/repo; README: upstream data keeps upstream licences | 30,213 programmes / 5,191 hits / 121 Intigriti |
| `rix4uni-bugbountydata/` | `index.json` (103,910 programme-domain entries) @ `d1beea6…` | 20,787,690 | **MIT** | 103,910 index rows; `data/` tree (2.6 GB) not downloaded |
| `trickest-safe-harbour/` | `all.csv` (4,901) + `top.csv` (1,704) @ `3314133…` | 1,133,033 | **MIT** | 6,605 normalized rows = 6,003 unique hosts; snapshot commit 2023-09-25 |
| `ocodata-security-txt/` | `security-txt-index-2026-11.csv` (10,000) @ HF rev `0360c6f…` | 349,926 | **CC-BY-4.0** (OCODATA) | 10,000 |
| `ocodata-robots-txt/` | `robots-txt-index-2026-11.csv` (10,000) | 442,150 | **CC-BY-4.0** | 10,000 |
| `ocodata-plain-fetch/` | `plain-fetch-index-2026-11.csv` (10,000) | 465,644 | **CC-BY-4.0** | 10,000 |
| `attackscout-website-security-index/` | `data/history.csv` + `data/latest.json` @ `dbec622…` | 5,940 | **CC-BY-4.0** data (`LICENSE-DATA`), MIT code | 11 aggregate daily rows (2026-12-09…2026-12-20; no 12-15 row) |
| `lesis-bug-bounty-programs-rewards/` | `programs-data.csv` (808 programmes) @ HF rev `2c40169…` | 67,926 | **MIT** (HF card; no separate LICENSE file) | 808 rows |
| `bugcrowd-vrt/` | `vulnerability-rating-taxonomy.json` @ `75f888a…` (release 2026-07-08) | 141,345 | **Apache-2.0** | 437 leaf rows (37 categories) |
| `lissy93-bug-bounties/` | `platform-programs.yml` (2,964) + `independent-programs.yml` (246) @ `b02c9e8…` | 951,213 | **MIT** | 3,210 programmes |
| `commoncrawl-index-layout/` | `cc-index.paths.gz` (302) + `cc-index-table.paths.gz` (900) + ToU snapshot | 50,665 | Common Crawl Terms of Use (no SPDX) | 302 + 900 path rows |

All 71 raw files returned **HTTP 200**; upstream hashes are recorded per file. The raw payload total is 66,210,919 B; adding `provenance.jsonl` (70,268 B) and `probes.jsonl` (49,435 B) gives a 66,330,622 B raw tree.

### 2.1 Disclosed-report corpora — detail and overlap

| Corpus | Rows | Date range | Distinct programmes | Bounty | Severity notes |
|---|---:|---|---:|---|---|
| Kaggle Hacktivity (metadata snapshot) | 12,339 unique IDs | disclosed 2013-11-07 … 2026-07-03 | — | 2,296 rows non-empty; sum **$3,827,305** USD | Medium 3,491; Low 2,237; High 1,925; Critical 990; None 538; blank 3,158 |
| `bugskill-ai` Hacktivity snapshot | 9,950 | disclosed 2017-03-06 … 2026-08-08 | 299 handles | 1,832 rows; sum **$3,264,576**; max $50,000; mean $1,781.97 | Medium 3,425; Low 2,129; High 1,859; Critical 968; None 485; blank 1,084 |
| 2024 H1 report-ID index | 10,000 unique IDs / 10,005 lines | collected Mar 2024 (report ages not stated in list) | — | — | 5 duplicate lines removed in normalization |

- **Overlap:** Kaggle ∩ bugskill = **9,904**; Kaggle-only 2,435; bugskill-only 46; union **12,385**. The union `hackerone_reports_union.csv.gz` prefers Kaggle metadata when both exist (it has weakness/CWE/industry/bounty fields), fills 46 reports from bugskill only, and records `sources`.
- **2024 index overlap:** 8,153 IDs in bugskill, 8,428 in Kaggle; all three sources cover **13,957** unique report IDs.
- **Kaggle privacy minimisation (intentional deviation from byte-identical raw):** upstream archive `archive.zip` (8,231,808 B, SHA-256 `d9265a72…`) contains `hacktivity.csv` (26,008,524 B, SHA-256 `bea47356…`) with **report bodies** (`vulnerability_information` non-empty in 9,665 rows; 1,697 contain `@`) and reporter handles. I verified the archive hashes, then retained only a **22-column metadata snapshot** (`hacktivity_metadata.csv`, 3,976,605 B) and dropped `reporter`, `vulnerability_information`, `scope_asset`, `scope_asset_type`. The archive itself is **not** retained. This is recorded in provenance under `transformation` / `upstream_archive_*`.
- **bugskill raw vs normalized PII:** the raw JSON is byte-identical upstream and carries public HackerOne `relationships.reporter` display names/usernames (9,949 rows); **all normalized report outputs omit reporter fields**. `vulnerability_information` is `null` for all 9,950 rows; 3,290 rows have generated Hacktivity summaries (1,083,542 chars) in raw, of which normalized keeps only a presence flag + length. No emails/credentials/report bodies are present in the normalized HackerOne tables.
- **Write-ups:** `MalikHettige/Bug-bounty-reports` contributes 17 MIT-licensed markdown files (16 analyses with HackerOne IDs + one pre-report research note; 18,271 words; 125,052 B). A quick secret-pattern scan found no API keys/passwords/private keys; only placeholder emails (`victim@target.com` style) and public report-technique prose. The repo README was not retained because it contains the author's personal contact details. `Bug-Bounty-Atlas` contributes 787 write-up metadata rows (links/titles/category/host/year; 7 non-null bounty values; no author bylines in normalized output).
- **Atlas upstream count mismatch:** README/`stats.json` claim **792 writeups**; `entries.json` `kind=writeup` is **787**, plus 5 `kind=learn` rows = 792. The normalized `atlas_writeups.csv.gz` therefore has 787 rows; `atlas_entries.csv.gz` keeps all 1,302 rows.
- **Atlas derivation caveat:** its README lists `devanshbatham/Awesome-Bugbounty-Writeups` and `ngalongc/bug-bounty-reference` as upstream sources (both no explicit LICENSE) and `djadmin/awesome-bug-bounty` (CC0). The Atlas repository itself declares MIT; use the compilation under MIT with that caveat.

### 2.2 Additional programme / VDP / rewards / taxonomy registries

| Source | Records | Key facts |
|---|---:|---|
| `vdp-hunter` programmes | 30,213 | 30,160 valid domains; 53 malformed/pathological domain labels (regex-like TLD alternatives, stray HTML entities, prose; examples in §6) kept with `valid_domain=0`. Sources: `disclose-directory` 24,131; `securitytxt` 2,558; `disclose-directory+securitytxt` 1,555; `diodb` 855; `hackerone` 246; … Platforms: HackerOne 434, Bugcrowd 142, Intigriti 114, YesWeHack 44. Safe harbour: full 788, partial 1,585, none 400, yes 6. Bounty: yes 444, no 851, partial 1. Scope targets: 17,050 in / 4,480 out. 3,673 rows carry contact URLs; 26,395 carry public emails (counts only in normalized). |
| `vdp-hunter` Intigriti snapshot | 121 | 118 Public; bounty true 50; safe harbour true 112; 1,879 in-scope targets / 64 out-of-scope. |
| `lissy93/bug-bounties` | 3,210 | 2,964 platform-managed + 246 independent; 3,191 rows with public contact; 2,010 with rewards; 864 with domain lists (6,902 domain entries); safe harbour full 571 / partial 366; 8,473 hostnames extracted heuristically from URLs/domains. |
| `rix4uni/BugBountyData` index | 103,910 | 103,894 valid domain names (16 non-domains like `abb`, `comsg`); sum `count` = **60,224,417**, sum `new` = **1,292,555**; upstream stats `last_updated` 2025-06-23; top counts `telenet.be` 2,265,749, `cisco.com` 1,936,950. README: subdomain lists are **unfiltered**; counts are not unique-host counts. |
| `Bugcrowd VRT` | 437 leaves | Release 2026-07-08; 37 categories; leaf types: variant 315, subcategory 121, category 1; priority blank 86 / 1:31 / 2:31 / 3:46 / 4:78 / 5:165. Normalized `bugcrowd_vrt_variants.csv.gz`. |
| `lesis-lat` rewards | 808 | Platforms HackerOne 426, Bugcrowd 197, Intigriti 74, YesWeHack 73, BugHunt 35, BugPay 3; 592 public / 216 private (private names MD5-hashed upstream); USD 652, EUR 117, BRL 38, GBP 1. Raw comma-decimal strings kept as `*_raw`; numeric columns derived heuristically (`1.500,00`→1500.0, dot-only `2.000`→2000.0). |

**Cross-registry domain union** (`program_registry_domain_union.csv.gz`, domains only): **133,062** unique domains from vdp-hunter (30,160 valid), rix4uni (103,894 valid), lissy93 extracted hosts (8,473) and Atlas program hosts (56). Exact matches with the existing `normalized/bounty-targets/scope_domains.txt`: **5,509** (so **127,553 not in that file**); exact first-column matches with `normalized/hostname_universe.tsv.gz` (9,243,688 rows): **1,525**. Source overlaps: vdp∩rix 6,969; vdp∩lissy 1,022; rix∩lissy 2,334. These are exact-string metrics, not scope/ownership verdicts.

### 2.3 security.txt / VDP-discovery metadata

| Source | Scope | Counts measured |
|---|---:|---|
| OCODATA Security.txt Index, Nov 2026 | top 10,000 domains, published 2026-11-26 | answered 7,510; `has_file` **1,297**; **valid 943 (9.43%)**; expired **108** (11.45% of valid); location well-known 1,181 / root 116; platform top: HackerOne 177, Bugcrowd 59, Intigriti 30, YesWeHack 9; contact types mailto 557, https+mailto 177, https 169, platform 123, bare-email 98 |
| OCODATA Robots.txt Index | same top-10k panel | status: file 5,807, unreachable 2,577, not-found 1,094, html 522; `disallow_all` 171; sitemaps 2,516; AI rules 623; errors 972 |
| OCODATA Plain-fetch / Web Access Index | same top-10k panel | Chrome answered 7,476; blocked true 1,322 / false 6,154; top challenge vendors Cloudflare 841, DataDome 69, AWS WAF 44, HUMAN 27, Imperva 17, F5 9, Kasada 6; top `antibot_seen`: Cloudflare 1,452, Akamai 492, F5 81, DataDome 72. This is measured outcome metadata, **not** a fingerprint-signature database (wordlists lane owns webappanalyzer/whatweb/wappalyzergo/wafw00f). |
| Trickest Safe Harbour | commit 2023-09-25 (historical) | `all.csv` 4,901 hosts; `top.csv` 1,704 hosts; overlap 602 (86 rows differ) → union **6,003** hosts; 5,636 rows with a published Contact email, 2,735 with Policy, 1,762 Hiring, 2,896 Encryption. Raw email/URL fields are the published security.txt `Contact`/fields. |
| vdp-hunter RFC 9116 hits | 2026-11-21 crawl | 5,191 hit rows / 4,549 unique domains; all recorded HTTP 200; expiry valid 3,090 / missing 1,596 / expired 505; 3,736 rows with emails, 1,911 with contact URLs. This is a **hit log**, not a full negative test corpus. |
| **Cross-source union** | — | **9,661 unique hosts** from the four security.txt sources above (OCODATA has_file 1,297; Trickest 6,003 unique; vdp-hunter 4,549). Exact match in existing `scope_domains.txt`: 125; exact match in hostname universe: 54. `security_txt_host_union.csv.gz` has 16 columns and **no email/contact fields**. |
| AttackScout Website Security Index | daily aggregate panel, 1,000 domains | 11 rows 2026-12-09…2026-12-20 (2026-12-15 missing); latest: 648 HTTPS-answering, security.txt share **29.8%**, DMARC any 73.1%, DMARC reject 43.9%, HSTS 62.8%, CSP 46.9%, TLS 1.3 83.5%. Aggregate-only; no per-domain rows. |

### 2.4 Crawl / URL metadata

- **Common Crawl CC-MAIN-2026-51** (December 2026; latest collection from live `collinfo.json`): downloaded `cc-index.paths.gz` (**302** CDX shard paths, 637 B) and `cc-index-table.paths.gz` (**900** Parquet part paths: 300 each `crawldiagnostics`, `robotstxt`, `warc`; 2,223 B) plus a Terms-of-Use snapshot. Normalized to `commoncrawl_index_paths.csv.gz` and `commoncrawl_index_table_paths.csv.gz` with full `https://data.commoncrawl.org/...` URLs.
- **Why no URL samples:** the CDX API (`index.commoncrawl.org/CC-MAIN-2026-51-index?...`) was flaky: repeated bounded requests returned 504/503; on one run `url=example.com&output=json&limit=2` returned 200 with 2 homepage captures (921 B). Wildcard queries returned repeated homepage captures sorted by `urlkey`; `collapse=urlkey` and regex filters did not produce diverse URLs; pagination / `showNumPages` returned 400/503/504. The final probe snapshot recorded 504. Each CDX shard HEAD reports `content-length: 892,141,268` (~892 MB), over the raw budget; the 900 Parquet parts were not downloaded. No crawl URL body/sample corpus is claimed.
- **Licence caveat:** Common Crawl ToU (no SPDX licence). FAQ says "as few restrictions as possible"; ToU grants limited access/use and prohibits PII harvesting, spam, illegal use, etc.; the ToU also notes Crawled Content may be subject to third-party terms. Only CC-generated index path metadata is retained; attribution recommended.

## 3. Live access / licence / rejection evidence

Probe evidence: `raw/deep-web/probes.jsonl` (70 rows: probe, group, method, URL, status, bytes read, content type, 320-char excerpt, timestamp, assessment). 31 of these are 28 license-file probes (7 repos × LICENSE / LICENSE.md / LICENSE.txt / COPYING) plus 3 README probes. Licence text is retained in raw for every downloaded dataset.

| Candidate (probe, 2026-12-21) | Live result | Verdict / reason |
|---|---|---|
| HackerOne `api.hackerone.com/v1/hackers/programs` | **401** — "No credentials were provided. Authenticate with HTTP Basic auth…" | rejected (auth required) |
| HackerOne GraphQL (`hackerone.com/graphql`, POST `__typename`) | 200 (`{"data":{"__typename":"Query"}}`) | public GraphQL answers; platform ToS/no open dataset licence → candidate only; hacktivity already captured via MIT snapshot |
| HackerOne hacktivity / directory pages, robots.txt, terms | 200 HTML / sitemap-only robots | candidate only; no open licence |
| Bugcrowd `engagements.json` | **200** JSON, 21,040 B | candidate only — public data, no open redistribution licence; not downloaded |
| Bugcrowd `programs.json` / crowdstream / robots / terms | 404 / 200 HTML / 200 / 200 | candidate only (platform ToS) |
| Intigriti public programs page / API / robots | 200 / **401** (empty) / 200 | candidate directory only; API auth-gated |
| YesWeHack public `api.yeswehack.com/programs` | **200** JSON: nb_results **49**, 42/page, 2 pages, 60,472 B | candidate only — public endpoint, but no open redistribution licence; not downloaded |
| firebounty.com / robots | 200 HTML / 404 | candidate only; no API or open licence found |
| **Kaggle** search API `datasets/list?search=hackerone` | **200** JSON (3 results) | **not account-gated in live test**: `datasets/view` and `/api/v1/datasets/download/...` worked; download endpoint 302→signed GCS URL → 127,493 B xlsx / 8,231,808 B zip without auth. No Kaggle account/token used. |
| Kaggle `esatak/hackerone-hacktivity-2013-2026` | view JSON licenseName **MIT**; 8,231,808 B zip → 26,008,524 B CSV | **downloaded**; retained as privacy-minimised 22-column snapshot (see §2.1) |
| Kaggle `mohammedmahdiali/hackerone-hacktivity` | view JSON licenseName **Unknown**, 127,493 B xlsx (2022-01-26) | not retained — licence unknown / stale |
| Kaggle `hitbit/claude-powered-qwen-hackerone-data` | licenseName **CC0: Public Domain**, 4,959 B | not downloaded — synthetic/AI-derived tiny dataset, low recon value |
| HF `Hacker0x01/hackerone_disclosed_reports` (official org) | 200 API: gated=false, lastModified 2024-05-17; 12,618 rows (train 10,094 + test 1,262 + val 1,262), dataset 40.5 MB; **no license key**; README: "made available under HackerOne's Terms of Service" | **candidate only** — not an open redistribution licence; not downloaded |
| HF `Vasu911/h1-disclosed-kg` | 200 API: license `other` / `public-disclosure-aggregation`; >50,640 aggregated reports/writeups, 76 MB markdown | candidate only (licence not open) |
| HF `LANA-CyberSecurity/bugbounty-hunter-v1` | API gated=`manual`, license `other`; data resolve → **401** | rejected (gated) |
| HF `brdoors/hackerone00` | API gated=`manual` | rejected (gated) |
| HF `0xn0cta/bugbounty-hunter-v1` (also mirrors), `Kicaulah/bugbounty-reports-synthetic` | MIT / CC-BY tags but synthetic instruction/fine-tuning datasets ("bug bounty hunter", generated reports) | not used — synthetic, not disclosed-report corpora |
| HF `shohanursoikat/bugbounty` | Apache-2.0 tag, empty card/no provenance | not used — provenance unclear |
| URLScan search API | **200** JSON without a key for the query; ToS/rate limits prohibit bulk scraping/redistribution | candidate only, not downloaded |
| Crawlbase API without token | **400** "Request invalid. Please check Crawling API documentation"; paid commercial API | rejected |
| Google BigQuery `projects/httparchive/datasets` unauthenticated | **401** "Request is missing required authentication credential. Expected OAuth 2 access token…" | rejected — credentials/billing required |
| Wayback CDX (`web.archive.org/cdx/...`) | **200** JSON without auth; Internet Archive terms not an open redistribution licence | candidate only, not downloaded |
| Common Crawl CDX API / index shard | flaky 504/503/200; shard HEAD 200 with Content-Length **892,141,268 B** | index layout only; no URL sample corpus |
| Common Crawl Terms of Use | 200 (47,805 B snapshot retained) | no SPDX licence; ToU caveats (attribution; Crawled Content subject to third-party terms) |
| GitHub repos with **no LICENSE** | 28 probes (`LICENSE`, `LICENSE.md`, `LICENSE.txt`, `COPYING` → **404** for each of 7 repos) | candidate only, not downloaded |
| `coleleavitt/bountydb` | MIT code repo; README claims 33,288 reports / 121,030 scopes, but **no data files are committed** (17 files, ~95 KB code; builder needs gitignored `normalized/*.jsonl`) | candidate/tool only |
| `orgito1015/BB-intel`, `hackermondev/bugcrowd-tracker`, `hackermondev/hackerone-tracker` | MIT code-only repos; no corpus checked in | candidate/tool only |
| `astra-11/HackWithIndia-Bugcrowd-VDP-Triaged-Reports` | MIT, but repo contains README + LICENSE only (4 findings summarised in README, no full reports) | not used — no corpus files |
| `trickest/inventory` etc. | not probed; outsized/unspecified | out of scope for this pass |

**GitHub repos with no LICENSE (candidate only; not redistributed):** `reddelexc/hackerone-reports` (README mentions `data.csv`), `ngalongc/bug-bounty-reference`, `devanshbatham/Awesome-Bugbounty-Writeups`, `ARPSyndicate/bug-bounty-domains`, `aldaor/HackerOneReports`, `ajaysenr/HackerOne-Disclosed-Reports`, `B3nac/Android-Reports-and-Resources`. All seven are well-known corpora/lists, but without an explicit licence none were copied into raw or normalized output.

**Licence-blocked report/registry candidates worth revisiting if terms change:** official Hacker0x01 HF dataset (12,618 rows), `Vasu911/h1-disclosed-kg` (>50k rows), `reddelexc/hackerone-reports`, the 2022 Kaggle Hacktivity xlsx (`Unknown`), and public Bugcrowd engagements JSON / YesWeHack API / HackerOne GraphQL hacktivity. None was retained.

## 4. Normalized outputs (exact counts)

All files are in `normalized/deep-web/`; gzip members are deterministic (`mtime=0`); hashes are in `manifest.json`.

| File | Data rows | Bytes | What it is |
|---|---:|---:|---|
| `hackerone_reports_meta.csv.gz` | 9,950 | 727,336 | bugskill metadata; no reporter fields |
| `hackerone_reports_kaggle_meta.csv.gz` | 12,339 | 729,556 | Kaggle metadata snapshot (22 columns; no reporter/body) |
| `hackerone_reports_union.csv.gz` | 12,385 | 716,084 | union of the two; `sources` column |
| `hackerone_report_index.csv.gz` | 10,000 | 58,266 | 2024 report-ID index + in-bugskill / in-kaggle flags |
| `atlas_entries.csv.gz` | 1,302 | 62,365 | all Atlas entries (author byline field omitted) |
| `atlas_programs.csv.gz` | 468 | 11,870 | kind=program subset |
| `atlas_writeups.csv.gz` | 787 | 49,243 | kind=writeup subset |
| `malikhettige_writeups.csv.gz` | 17 | 2,306 | writeup metadata (title, category, report id/url, severity/bounty raw, words, sha256) |
| `vdp_hunter_programs.csv.gz` | 30,213 | 656,992 | merged programme registry, 24 columns incl. valid_domain |
| `vdp_hunter_securitytxt_hits.csv.gz` | 5,191 | 112,348 | RFC 9116 hit log (14 columns; email/contact counts only) |
| `vdp_hunter_intigriti_programs.csv.gz` | 121 | 18,420 | Intigriti snapshot with in/out-of-scope targets |
| `bugbountydata_domain_index.csv.gz` | 103,910 | 1,131,445 | rix4uni programme-domain index |
| `trickest_safe_harbour.csv.gz` | 6,605 | 164,116 | 4,901 `all` + 1,704 `top` rows, host/list/flags/fields |
| `ocodata_security_txt_index_2026_11.csv.gz` | 10,000 | 96,308 | OCODATA security.txt index, sorted by rank |
| `ocodata_robots_txt_index_2026_11.csv.gz` | 10,000 | 133,159 | OCODATA robots.txt index |
| `ocodata_plain_fetch_index_2026_11.csv.gz` | 10,000 | 102,304 | OCODATA web-access/anti-bot index |
| `attackscout_security_index_history.csv.gz` | 11 | 285 | daily aggregate series (latest appended from latest.json) |
| `bug_bounty_rewards.csv.gz` | 808 | 16,918 | lesis rewards; raw + numeric price columns |
| `bugcrowd_vrt_variants.csv.gz` | 437 | 13,830 | flattened VRT leaf paths + priority |
| `lissy93_programs.csv.gz` | 3,210 | 129,436 | parsed programme registry fields; raw YAML keeps unused free-text fields |
| `commoncrawl_index_paths.csv.gz` | 302 | 3,416 | CC-MAIN-2026-51 CDX shard paths |
| `commoncrawl_index_table_paths.csv.gz` | 900 | 8,308 | CC-MAIN-2026-51 Parquet part paths (300 diagnostics / 300 robotstxt / 300 warc) |
| `security_txt_host_union.csv.gz` | 9,661 | 76,745 | host-level union of OCODATA/Trickest/vdp-hunter hits, no emails |
| `program_registry_domain_union.csv.gz` | 133,062 | 831,795 | union of new registry domains + source flags + scope flag |
| `summary.json` | — | 40,676 | all stats, overlaps, probe counts, notes |
| `manifest.json` | — | 58,819 | raw/normalized file hashes, dataset licence metadata, counts |

## 5. Primary SHA-256 values

| Raw artifact | Bytes | SHA-256 |
|---|---:|---|
| `hackerone-bugskill-ai/hackerone_public_reports.json` | 13,703,644 | `7fa5d478ac0f2057f621b01a0a3c585a31b2016e7bca2f29d95da32f71340956` |
| `hackerone-kaggle-hacktivity/hacktivity_metadata.csv` | 3,976,605 | `c89a047cdd663264d88ec3f7a095371522f8e7e5580fe6f45210baa15b2e453e` |
| `hackerone-top-index/10000-h1reports.txt` | 373,096 | `d4a61fb9a3d4a49529d18f1101f42bce105ee4633d753b5808f081b93a61003c` |
| `bug-bounty-atlas/data/entries.json` | 555,960 | `bb691eaeac7160c2f6a1d81777ac7f9688d11c3c35555f0813d53f058bbfa71d` |
| `vdp-hunter/data/programs.jsonl` | 19,978,252 | `2082da948bde87283ed4b2d906e96bfb418c73cc1da1598e7603e97b3c9dd21e` |
| `vdp-hunter/data/hits.jsonl` | 2,491,933 | `d3c07f40e3ce10614e03c6bc475898fa88f6d3ec9c8014f2037225ecb5a25fe3` |
| `rix4uni-bugbountydata/index.json` | 20,783,642 | `9b307adf80be91db2d12268d3a01ab9cff808cdd0c06931ff85fddce316dc161` |
| `trickest-safe-harbour/all.csv` | 806,152 | `162148e5e18bea9b0db8e121c967dcb7f783898765d59bc27794d711900c021a` |
| `trickest-safe-harbour/top.csv` | 322,658 | `82d979fceb4c1c8eece800a4998f8cc10b7721847a49e1a920d28d40bb4ea8d8` |
| `ocodata-security-txt/security-txt-index-2026-11.csv` | 349,235 | `65a4cd942649ee8411c4e806f0894159e8a8a7c4ddaa99099f0328937ca494c7` |
| `ocodata-robots-txt/robots-txt-index-2026-11.csv` | 441,502 | `8277f3b4e3fb368c5fde214bbd504a2c2fdaf6666ccdac5e7da7889c7180648a` |
| `ocodata-plain-fetch/plain-fetch-index-2026-11.csv` | 464,982 | `fe0c67cb92b7003b1d27016a41b9ef388cdf9f04bfa2430af9880840b66ae5c6` |
| `bugcrowd-vrt/vulnerability-rating-taxonomy.json` | 105,483 | `de0ef852121210635be0f1571160d78253e51136fedd0cc92d5635804682a821` |
| `lissy93-bug-bounties/platform-programs.yml` | 664,069 | `0bac2aae59fef3183eceb38091299dd0f8c241bd9eacb022c08df661736cdc55` |
| `lesis-bug-bounty-programs-rewards/programs-data.csv` | 65,196 | `17b00394806eb110a7e0b4ba92feea31044820eadfed5db16c67e0958d4fdc10` |
| `commoncrawl-index-layout/cc-index.paths.gz` | 637 | `42b0dabb7bdd43fbae6c2048d67f5f46ccda6fedec3981256b768764229ed921` |
| `commoncrawl-index-layout/cc-index-table.paths.gz` | 2,223 | `9d273e406826154f61e345a7a20f5205861cc1a8a9624087cab95e748178dfa9` |

The exact per-file values for all 71 payloads (and the derived Kaggle snapshot) are in `raw/deep-web/provenance.jsonl`; `normalized/deep-web/manifest.json` lists SHA-256/bytes/rows for all normalized artifacts. Upstream Kaggle hashes verified during extraction: archive `d9265a72b985195db8ec3006134340e319b8aa052609e386b32be441fbf8e380` (8,231,808 B), member `hacktivity.csv` `bea473567d654b44a1fb20df5f3c6ddff9f56fb4e7dc45cd14d7eaa169306167` (26,008,524 B).

## 6. Caveats and quality notes

- **Freshness / different snapshots:** Kaggle last updated 2026-07-04 (newest disclosed 2026-07-03); bugskill newest disclosed 2026-08-08; 2024 report-ID list from Mar 2024; Trickest 2023-09-25; rix4uni stats 2025-06-23; OCODATA 2026-11-26; vdp-hunter hits 2026-11-21; Lissy93 commit 2026-12-19; Atlas built 2026-12-18; AttackScout latest 2026-12-20. Do not treat these as one contemporaneous snapshot.
- **No in-scope/ownership determination:** the domain union, security.txt union and overlap counts are exact-string metrics against pre-existing files (`scope_domains.txt`, `hostname_universe.tsv.gz`); they do not prove current scope, ownership, or safe-harbour status. `scope_domains.txt` is a platform-scope file, not a legal authorization list. rix4uni explicitly warns subdomain lists are unfiltered and contain unrelated look-alike domains.
- **Malformed upstream labels:** 53 vdp-hunter `domain` values and 16 rix4uni names are not valid hostnames (vdp-hunter examples: `(com|co.uk|ca)`, `(post.ch`, `avonao . com`, `žnidar.org`); they remain in the per-source normalized CSVs with `valid_domain=0` and are excluded from `program_registry_domain_union.csv.gz`. Lissy93 host extraction is heuristic (free-text scope lists can include prose); Atlas program hosts (56 valid) and vdp-hunter/lissy overlaps are approximate.
- **Domain-union newness vs existing files:** 133,062 union rows − 5,509 exact hits in `scope_domains.txt` = 127,553 not present there. Only 1,525/133,062 also occur as exact hostnames in the Chaos+CT hostname universe; suffix matching was not attempted, so absence is not evidence of no overlap.
- **Bug bounty amounts:** only populated where upstream has numeric fields (Kaggle 2,296 rows; bugskill 1,832; Atlas 7; not independently validated against programme pages). Currency is USD in both HackerOne corpora.
- **vdp-hunter source/redistribution caveat:** its README says the pipeline is MIT with upstream data keeping upstream licences (bounty-targets MIT, diodb CC0) and docs/sources.md lists a 28,115-org disclose.io directory merge and platform lists. It is included under the repo's MIT declaration; if the pack needs stricter per-upstream provenance, treat vdp-hunter as a separately caveated compiled layer and consult `docs/sources.md`.
- **Public contact data / PII:** vdp-hunter, Trickest and Lissy93 raw files contain public security.txt/`Contact` mailboxes (role addresses such as `security@…`, `aws-security@…`) intentionally published for vulnerability disclosure. Normalized vdp-hunter programme/hit files keep only counts; Trickest and Lissy93 normalized tables retain the published contact field (needed for disclosure-channel lookup); the security.txt host union and programme-domain union contain **no** email addresses. The bugskill raw JSON keeps public reporter display names/usernames; normalized tables drop them. The Kaggle report bodies and reporter column were dropped before retention. MalikHettige writeups contain only placeholder attacker emails; no keys/passwords found in a quick regex scan. No credential dumps or exploit payload libraries were collected.
- **Upstream licence completeness:** licences recorded here are the upstream declarations (README/LICENSE/dataset card/API). The pack does not provide legal advice; especially check the Common Crawl ToU (no SPDX licence), the vdp-hunter upstream-layer note, Atlas's unlicensed upstream lists, Kaggle's uploader-declared MIT licence and HF/HackerOne platform terms before commercial redistribution.
- **AttackScout** is aggregate-only (shares, not domains) and its history has no 2026-12-15 row; it was included only as adoption-trend metadata. **OCODATA** indices are a top-10k panel snapshot; `has_file` (1,297) and `valid` (943) differ — the README's 9.4% is the valid share.
- **Trickest** `top.csv` is not a subset of `all.csv` (602 shared hosts; 1,102 top-only; 4,299 all-only; 86 overlapping rows differ). Normalized output keeps both lists with a `list` column (6,605 rows), and the union file collapses to hosts.
- **Common Crawl ToU snapshot** is a website HTML snapshot (47,805 B) of `https://commoncrawl.org/terms-of-use`; it is evidence only, not a licence grant. No crawl URL content or WARC/WET data were downloaded.
- **YAML subset parser:** `platform-programs.yml`/`independent-programs.yml` were parsed with a purpose-built stdlib parser for the fields used (`company,url,contact,rewards,safe_harbor,managed,handle,domains,...`); long block scalars/descriptions and scope/out-of-scope free text are ignored in normalized output but remain in raw YAML. Multi-line list continuations are joined; reward marker `[]` is treated as empty. Counts reconcile to 3,210 entries (2,964 + 246).
- **Probe excerpts are only the first 320 characters**; full responses were not retained. Probe statuses are live observations at 2026-12-21 05:28–05:37 UTC and can change; the final stored `commoncrawl_cdx_example` result is 504 although an earlier attempt returned 200. No data was fabricated from probes.

## 7. Reproducibility and verification

- Script: `scripts/collect_deep_web.py` (stdlib only; no third-party packages).
  - `python3 scripts/collect_deep_web.py` — downloads any missing raw files (pinned URLs), reuses existing raw/probes, rebuilds normalized CSV.gz + summary/manifest, runs verification.
  - `python3 scripts/collect_deep_web.py --refresh` — re-downloads all raw files, re-runs the 70 live probes, rebuilds, verifies.
  - `python3 scripts/collect_deep_web.py --refresh-probes` — re-runs probes only, reuses raw, rebuilds.
  - `python3 scripts/collect_deep_web.py --verify-only` — no network; verifies raw and normalized hashes/bytes, raw budget, provenance count, probe rows, normalized CSV row counts and column counts.
- Verification run: `python3 scripts/collect_deep_web.py --verify-only` → **exit 0**, `VERIFY PASS: raw_files=71 raw_bytes=66210919 normalized_files=25 problems=0`; all raw payload files were HTTP 200 (fetched 2026-12-21T05:10:38Z–05:12:06Z; probes 05:28–05:29Z; rebuild 05:36:51Z UTC). Content-length headers matched for all 68 records where present (3 had none).
- Raw payload total **66,210,919 B <= 200,000,000 B**; raw tree **66,330,622 B** incl. provenance (70,268 B) + probes (49,435 B); normalized tree includes 24 CSV.gz (5,852,851 B), `summary.json` (40,676 B) and `manifest.json` (58,819 B).
- No root README/CATALOG/manifest/SHA256SUMS or other dataset directories were edited. The lead should add/merge this lane's manifest/hashes when regenerating the top-level pack manifest and SHA256SUMS.
