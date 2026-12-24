# Domain universes and DNS / CT / crawl registries — captured 2026-12-20 UTC, revalidated 2026-12-21 UTC

All eight raw artifacts were downloaded in one pass on 2026-12-20 between **19:54:02 and 20:34:04 UTC** (download-completion times; HTTP 200). Raw bytes are preserved under `raw/domains/`; full provenance (URL, HTTP status, bytes, SHA-256, Last-Modified, ETag) is in `raw/domains/provenance.json`. Raw artifacts total **226,882,045 bytes (216.37 MiB)** across 8 files (excluding `provenance.json`), within the ~300 MB budget.

Runtime timestamps in provenance are explicit:

- `fetched_at_utc` is the raw file's download-completion time, reconstructed from the raw file mtime after a reuse-mode rerun cleared the original capture timestamps; every record is labelled `fetched_at_basis: "raw_file_mtime_download_completion"`. It is not an HTTP request-start time.
- A HEAD revalidation at **2026-12-20 20:37:16 UTC** was recorded when provenance was first written. On **2026-12-21 07:11:26–07:11:30 UTC** a reuse-mode rerun (the normalization pass during which provenance handling was fixed) re-HEADed all eight URLs and recorded `revalidated_utc`, `revalidation_status`, `head_http_status`, `head_last_modified`, `head_etag`, `head_content_length`.
- **Freshness caveat:** the 2026-12-21 HEADs show that three daily ranking sources have newer upstream files than the preserved capture (Tranco 9,696,251 vs 9,696,843 captured bytes; Umbrella 12,787,834 vs 12,828,002; Majestic 80,246,246 vs 80,279,177). The raw files intentionally remain the 2026-12-20 capture and still hash-match provenance; run `python3 scripts/collect_domains.py --refresh` to capture the newer lists. The other five URLs (Open PageRank, CT log list, Common Crawl collinfo, Public Suffix List, latest Common Crawl WARC paths) were unchanged at HEAD on 2026-12-21.

## Ranking universes (seed domains)

| Source | Raw artifact | Raw bytes | Captured (UTC) | Last-Modified (capture) | Rows | Unique normalized | Rows after 2026-12-21 rerun |
|---|---|---:|---|---:|---:|---:|---:|
| Tranco top-1M | `tranco_top1m.csv.zip` | 9,696,843 | 2026-12-20 19:54:02 | 2026-12-19 22:20:51 | 1,000,000 | 1,000,000 | 1,000,000 |
| Cisco Umbrella top-1M | `umbrella_top1m.csv.zip` | 12,828,002 | 2026-12-20 19:54:19 | 2026-12-20 00:56:04 | 1,000,000 | 1,000,000 | 1,000,000 |
| Majestic Million | `majestic_million.csv` | 80,279,177 | 2026-12-20 19:56:20 | 2026-12-20 06:00:20 | 1,000,000 | 1,000,000 | 1,000,000 |
| Open PageRank top-10M | `openpagerank_top10m.csv.zip` | 123,417,212 | 2026-12-20 19:59:13 | 2026-12-05 09:26:42 | 10,000,000 | 10,000,000 | 10,000,000 |
| **Total** | | **226,882,045** | | | **13,000,000** | — | |

Raw artifacts retained byte-identical (verified 2026-12-21; all 8 byte counts and SHA-256 match `raw/domains/provenance.json`):

| Raw artifact | SHA-256 |
|---|---|
| `tranco_top1m.csv.zip` | `8ec80efad049f3f34865c6286f75f2a78bdc22757d9bfd6f115ea63f83a0cac5` |
| `umbrella_top1m.csv.zip` | `d9a751c08a46360543d64f05022d74ab92142bf20a46213aa3c0fd02b650780e` |
| `majestic_million.csv` | `38caad8477702d2fb759d3d66d83f3dfe6c8f3ba49ae134394b82716e9964ed8` |
| `openpagerank_top10m.csv.zip` | `612336539b3e4f2fc4aabb4e232edb0f2de95c26a6a435e293f3460af81063fd` |
| `ct_log_list_v3.json` | `1b1e60ab14cf1871161c57a19dd88dcc962e86da1ff154af4e7977b7b83b81db` |
| `common_crawl_collinfo.json` | `a893ee6fe880d6597d5b2d4617ce8412a86264a4e0d8df510769ce618f70ad2d` |
| `public_suffix_list.dat` | `6b5c49ce1c462b04ebeab445561f046fba96546de629df84c0b10765015d278c` |
| `common_crawl_latest_warc_paths.gz` | `89b796c7fd01bd87506c166ea2986081b5abda9304a985f2bb6b7bcaea192587` |

Normalized copies (compressed CSV, explicit headers; regenerated 2026-12-21 07:13:04 UTC):

- `normalized/domains/tranco_top1m.csv.gz` — `rank,domain`.
- `normalized/domains/umbrella_top1m.csv.gz` — `rank,domain`.
- `normalized/domains/majestic_million.csv.gz` — original 12 fields renamed to snake_case (`global_rank,tld_rank,domain,tld,ref_subnets,ref_ips,idn_domain,idn_tld,prev_global_rank,prev_tld_rank,prev_ref_subnets,prev_ref_ips`).
- `normalized/domains/openpagerank_top10m.csv.gz` — `rank,domain,extension,open_page_rank,referring_domains` (the source's `Open Page Rank` score is preserved; it is not a rank).
- `normalized/domains/domain_seed_union.tsv.gz` — header `domain tranco_rank umbrella_rank majestic_rank openpagerank_rank sources_count`; **11,281,139 unique domains**, 126,114,575 bytes compressed (120.27 MiB), 351,551,725 bytes decompressed (335.27 MiB).
- `normalized/domains/ct_logs.csv`, `common_crawl_crawls.csv`, `common_crawl_latest_warc_paths.txt.gz`, `public_suffix_rules.txt.gz`, `summary.json`, `manifest.json`.

### Normalization rules and quirks

Normalization is deliberately minimal: `strip()` + lowercase + strip trailing dot. **0** domains changed under this rule in all four sources; no uppercase, trailing dot, wildcard addition, `www.` removal, punycode conversion or eTLD+1/registrable-domain collapsing was applied. All 13,000,000 source rows parsed with zero bad rows, zero duplicate domains within a source and zero duplicate ranks. Every source's rank sequence is contiguous 1..N (N = 1,000,000/1,000,000/1,000,000/10,000,000), sorted ascending and rank-unique (checked independently). The union is therefore an **exact hostname-string match**, not a registrable-domain join; that matters because Umbrella lists subdomains (e.g. rank 2 is `d.centinel-analytica.com`) while Majestic/Tranco/Open PageRank skew to root domains. Overlap counts below should be read with that definition.

- **Tranco:** headerless raw CSV, CRLF, two fields `rank,domain`; 1,015 distinct last-label TLDs; top TLDs `com` 420,872, `net` 45,185, `org` 41,621, `uk` 36,431, `de` 33,890; **1,375** punycode (`xn--`) domains.
- **Cisco Umbrella:** headerless raw CSV, CRLF, `rank,domain`. Unlike the other lists it contains **4 wildcard-shaped entries** (all in Umbrella, e.g. `*.googleapis.com` rank 643,842; `*.hcaptcha.com` 388,779; `*.hctsportals.com.cdn.cloudflare.net` 534,489; `*.rf15.chase.com` 389,842) and subdomains; 807 distinct last-label TLDs; top TLDs `com` 514,154, `net` 128,911, `arpa` 62,122 (reverse-DNS names), `org` 23,586, `cn` 20,234; **344** punycode domains.
- **Majestic Million:** raw CSV has a 12-column header (`GlobalRank,TldRank,Domain,TLD,RefSubNets,RefIPs,IDN_Domain,IDN_TLD,PrevGlobalRank,PrevTldRank,PrevRefSubNets,PrevRefIPs`), LF; `TldRank` is rank within TLD, and `IDN_Domain`/`IDN_TLD` carry the IDN-form fields. 912 distinct TLDs; top TLDs `com` 419,894, `org` 78,670, `uk` 50,016, `de` 34,191, `nl` 32,580; **1,392** punycode domains.
- **Open PageRank top-10M:** raw CSV has header `Rank,Domain,Extension,Open Page Rank,Referring Domains`, LF. `Open Page Rank` is a score, not a rank: range **1.04–9.99** with **865** distinct values (scores tie heavily). `extension` equals the domain's last label on all 10,000,000 rows. 1,318 distinct last-label TLDs; top TLDs `com` 3,095,012, `org` 801,807, `de` 638,934, `jp` 448,401, `nl` 374,097; **27,405** punycode domains.
- **IDNs / encodings:** no source row contains raw non-ASCII characters; IDNs appear only as punycode labels (`xn--…`) and are left unchanged. The four source parsers consumed UTF-8 (`utf-8-sig` for the zipped CSVs, UTF-8 for Majestic) and reported zero bad rows.

### Union size and overlap

- **11,281,139** unique domains across **13,000,000** source rows.
- Present in exactly 1 source: 10,096,016; 2 sources: 757,854; 3 sources: 320,800; all 4 sources: 106,469.
- Overlap matrix (row = source; diagonal = source size; each off-diagonal cell = shared domains):

| | Tranco | Umbrella | Majestic | Open PageRank |
|---|---:|---:|---:|---:|
| **Tranco** | 1,000,000 | 229,593 | 423,449 | 581,108 |
| **Umbrella** | 229,593 | 1,000,000 | 108,869 | 174,975 |
| **Majestic** | 423,449 | 108,869 | 1,000,000 | 841,074 |
| **Open PageRank** | 581,108 | 174,975 | 841,074 | 10,000,000 |

The union is a convenient one-file seed table; keep provenance columns because the four rankings are built from different populations and cadences. Open PageRank's zip is dated 2026-12-05, while the other three are dated 2026-12-19/20, so cross-source comparisons have a freshness mismatch; in addition, the daily Tranco, Umbrella and Majestic lists updated upstream after this capture (see freshness caveat above).

### License / terms notes (official pages, re-checked 2026-12-21)

- **Tranco:** [homepage](https://tranco-list.eu/) documents upstream provider licenses rather than a single Tranco data license. Quoted attribution: *"We currently use the lists from five providers: Cisco Umbrella (available free of charge), and Majestic (available under a CC BY 3.0 license), Farsight (only for the default list), the Chrome User Experience Report (CrUX) (available under a CC BY-SA 4.0 license), and Cloudflare Radar (available under a CC BY-NC 4.0 license). Tranco is not affiliated with any of these providers."* Cite Tranco (NDSS 2019 paper, Le Pochat et al.) and upstream providers; do not assume an open license for the aggregate.
- **Cisco Umbrella:** the [index page](https://umbrella-static.s3-us-west-1.amazonaws.com/index.html) describes the Umbrella Popularity List and links the download but states **no explicit data license/reuse terms** (footer: *"© Cisco Umbrella, 2016"*). Tranco describes Umbrella as *"available free of charge"*. Cisco terms apply; attribute Cisco Umbrella and verify redistribution terms before republishing.
- **Majestic Million:** [page](https://majestic.com/reports/majestic-million) states *"Licensed under a Creative Commons Attribution 3.0 Unported License"* ([CC BY 3.0](https://creativecommons.org/licenses/by/3.0)). Attribution required.
- **Open PageRank:** the [Top domains page](https://keywordseverywhere.com/openpagerank/top-domains) (the `www.keywordseverywhere.com` URL redirects there) describes data *"ranked by Open Page Rank from Common Crawl's open web graph, as of 2026-11-01"*. It offers a download link (now `openpagerank.keywordseverywhere.com/downloads/top10milliondomains.csv.zip`) but **no explicit open-data license or reuse statement was found** on that page. `download.openpagerank.net/top10milliondomains.csv.zip` was live at capture. Treat as free-to-access with unverified redistribution terms; check Keywords Everywhere terms before republishing.
- **Public Suffix List:** the list's own header states *"This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0"* (MPL 2.0); shown in raw at `VERSION: 2026-12-18_13-31-53_UTC`, `COMMIT: 12c041cdee5e0c1f58bbb79e9b5bb8866d556023`. The [list page](https://publicsuffix.org/list/) asks consumers to download it no more than once per day. MPL 2.0 notice/attribution obligations apply.
- **Common Crawl:** [Terms of Use](https://commoncrawl.org/terms-of-use) (last updated March 7, 2024) grant *"a limited, non-assignable, non-transferable, non-sublicensable, non-exclusive, limited license to access and use the Service subject to the terms and conditions of these ToU"* and note Crawled Content may be subject to third-party terms. Keep the ToU with redistributed data; do not assume unrestricted use.
- **CT log list:** published by Google at `gstatic.com/ct/log_list/v3/log_list.json`; the JSON has no license field (top-level keys are `version`, `log_list_timestamp`, `operators` only). CT log data is public operational metadata; respect each log operator's terms.

## Certificate Transparency log metadata

Source: `https://www.gstatic.com/ct/log_list/v3/log_list.json` — 69,836 bytes, Last-Modified 2026-12-20 13:58:00 GMT, version **101.5**, log list timestamp **2026-12-20T13:43:14Z**.

Normalized `normalized/domains/ct_logs.csv` (89 rows + header): `operator,operator_email,log_kind,name,description,url,submission_url,monitoring_url,state,state_timestamp,final_tree_size,temporal_start,temporal_end,mmd,log_id`.

- The current schema nests logs as `operators[].logs` (26) and `operators[].tiled_logs` (63); there is no top-level `logs` list. `log_kind` is `legacy` for `logs` and `tiled` for `tiled_logs`.
- All 26 legacy logs have a `url`; all 63 tiled logs instead expose both `submission_url` and `monitoring_url` (no `url`). Normalized `url` = `url` or `monitoring_url` fallback, so every row has a non-empty URL. Legacy rows have empty `submission_url`/`monitoring_url`; tiled rows have both populated.
- `state` comes from the single-key `state` object; `state_timestamp` is that key's `timestamp`; `final_tree_size` is populated only for the 6 `readonly` legacy logs that carry `final_tree_head.tree_size` (absent elsewhere).
- State distribution: `usable` 60, `qualified` 20, `readonly` 6, `retired` 3. By kind: legacy = usable 17, readonly 6, retired 3; tiled = usable 43, qualified 20.
- Operator counts (legacy + tiled): Google 4+6, Cloudflare 2+0, DigiCert 6+0, Sectigo 8+8, Let's Encrypt 1+10, TrustAsia 3+5, Geomys 1+10, IPng Networks 1+10, Microsec 0+5, GoDaddy 0+5, HARICA 0+4 → **11 operators, 26 legacy + 63 tiled = 89 rows**.

Tiled logs' monitoring URLs are suitable for static CT tiles; legacy/tiled are both retained. This table is metadata only — no CT names were harvested in this task (see `normalized/ct-names/` for the separate bounded CT snapshot).

## Common Crawl crawl metadata

Sources: `https://index.commoncrawl.org/collinfo.json` — 36,053 bytes, Last-Modified 2026-12-18 16:25:59 GMT, **131 crawls**; and latest crawl WARC paths from `https://data.commoncrawl.org/crawl-data/CC-MAIN-2026-51/warc.paths.gz` — 201,072 bytes, Last-Modified 2026-12-17 19:06:53 GMT, HTTP 200.

Normalized:

- `normalized/domains/common_crawl_crawls.csv` — 131 rows + header: `id,name,timegate,cdx_api,from,to` (`cdx-api` in the source JSON is exposed as `cdx_api`; collinfo order is preserved, newest first).
- `normalized/domains/common_crawl_latest_warc_paths.txt.gz` — **100,000** unique WARC segment paths (line count and uniqueness checked) for **CC-MAIN-2026-51** ("December 2026 Index", crawl interval 2026-12-01T07:48:56 to 2026-12-14T08:38:56). First path: `crawl-data/CC-MAIN-2026-51/segments/1796106874220.62/warc/CC-MAIN-20261201074856-20261201104856-00000.warc.gz`; last: `crawl-data/CC-MAIN-2026-51/segments/1796107186877.93/warc/CC-MAIN-20261214053856-20261214083856-00999.warc.gz`.

Caveat: the current `collinfo.json` schema has only the keys `id,name,timegate,cdx-api,from,to` — **no `warc_paths` field** (earlier examples that read `.warc_paths` from collinfo will fail). The WARC paths URL was constructed as `/crawl-data/<latest-id>/warc.paths.gz` and verified HTTP 200; the raw gz was decompressed to 100,000 lines, identical to the normalized copy.

## Public Suffix List

Source: `https://publicsuffix.org/list/public_suffix_list.dat` — 353,850 bytes, Last-Modified 2026-12-18 13:32:02 GMT. Version line **2026-12-18_13-31-53_UTC**, commit `12c041cdee5e0c1f58bbb79e9b5bb8866d556023`; raw header carries the MPL 2.0 notice.

Normalized `normalized/domains/public_suffix_rules.txt.gz` contains **10,611** rules: **6,953** ICANN-section rules and **3,658** PRIVATE-section rules; 327 wildcard rules (`*.…`) and 8 exception rules (`!…`). Comments and section markers are excluded from the normalized rules file (the raw file is retained byte-identical); re-counting the raw data with the same parser reproduces 10,611.

## Reproducibility, rerun and verification

`python3 scripts/collect_domains.py` reuses existing raw files by default and regenerates all normalized outputs, `summary.json` and `manifest.json`; pass `--refresh` to refetch raw files first. On reuse the script performs a HEAD revalidation and records it in provenance without altering captured metadata (`http_status`, `last_modified`, `etag`, `content_length` always describe the stored bytes). Provenance is preserved across reuse-mode runs, so `fetched_at_utc` is not reset to null again.

State after the 2026-12-21 rerun (exit code 0; normalization completed):

- Raw files unchanged (8/8 byte counts and SHA-256 match provenance).
- All normalized outputs regenerated; **decompressed contents are byte-identical** to the 2026-12-20 outputs. What changed are gzip header mtimes in the 7 `.gz` outputs, plus `summary.json`/`manifest.json` `generated_at_utc` and the provenance metadata. Because gzip containers include an mtime, the SHA-256 of the 7 `.gz` files changed; `ct_logs.csv` and `common_crawl_crawls.csv` are byte-identical. On-disk data in `normalized/domains/` was regenerated deterministically (same rows/counts).
- Counts re-checked after the rerun: 4 ranking sources 1,000,000 + 1,000,000 + 1,000,000 + 10,000,000 = 13,000,000 rows; union 11,281,139 data rows + header; CT logs 89 rows; Common Crawl crawls 131; WARC paths 100,000; PSL rules 10,611. These match `summary.json` and the lead-side hardcoded assertions.

Independent checks performed (stdlib Python, not solely trusting `summary.json`):

- All 8 raw files: bytes and SHA-256 equal to `raw/domains/provenance.json`; ZIP members readable and CRCs checked; JSON parses; gzip decompresses fully.
- Each ranking output: rank set is exactly 1..N, rank-sorted, no duplicate rank/domain, 0 rows failing normalization; domain/TLD/punycode stats as listed above.
- Union recomputed from the four normalized sources into an independent in-memory map: 11,281,139 keys; streaming the union file gave **0** rank/membership mismatches, 0 missing/extra domains, and identical presence distribution and pairwise overlaps (including the two 3-way/4-way totals) to `summary.json`.
- CT: raw JSON → 89 rows across 11 operators (26 legacy + 63 tiled), states reconcile; normalized CSV matches.
- Common Crawl: 131 collinfo entries → 131 CSV rows; raw `warc.paths.gz` and normalized gz both yield 100,000 identical unique paths all under `CC-MAIN-2026-51`.
- PSL: raw parser and normalized rules file both yield 10,611 rules (ICANN 6,953 / PRIVATE 3,658; wildcard 327; exception 8).

After these edits, the root `SHA256SUMS`/`manifest.json` inventory must be rebuilt for the changed domain files (raw data files are unchanged; changed: `raw/domains/provenance.json`, `scripts/collect_domains.py`, `reports/domains.md`, and the regenerated normalized outputs). No count or schema asserted by `scripts/verify_pack.py` changes: its domains checks are provenance count == 8 and the row counts listed above.
