# recon-dataset — bug-bounty subdomain & reconnaissance pack

Curated, verified reconnaissance dataset pack (snapshot **2026-12-24 UTC**). This GitHub repository holds the **scripts, reports, manifests and small curated datasets** (Chaos-style per-programme index, hidden gems, probe samples, scope tables). The full **36.74 GB** raw + normalized dataset lives on Hugging Face Datasets (see [Full dataset](#full-dataset-hugging-face) below).

> ⚠️ Everything here is public reconnaissance data / candidates from the 2026-12-21 bounty-targets scope snapshot. **It is not authorization to test any host.** Always re-check the current programme scope, exclusions and rules on the platform before any interaction. A live host, login page, admin panel or API docs page is **not** a vulnerability finding.

## What's in this repository (20 MB, 107 files)

| Path | What |
|---|---|
| `normalized/chaos-like/index.json` | Chaos-style index of **910 bug-bounty programmes** (796 with subdomains): platform, program_id, url, bounty flags, scope domain/wildcard counts, subdomain/live/high-signal/http counts, zip path |
| `normalized/chaos-like/program_summary.csv.gz` | Flat per-programme summary (910 rows) |
| `normalized/chaos-like/program_wildcards.csv.gz` | Every programme's in-scope **wildcard targets** (3,727 rows) |
| `normalized/chaos-like/program_domains.csv.gz` | Every programme's in-scope **domain targets** (39,247 rows) |
| `normalized/hidden-gems/` | **389 ranked hidden gems** (52 top): deep-source-only live admin/login/dashboard/API-docs/CI-CD hosts absent from Chaos + CT snapshot |
| `normalized/targets/paypal-epicgames/` | PayPal (9,360 subdomains) and Epic Games (5,646 subdomains) extracts with DNS + HTTP metadata; paypalinc.com registry-only list |
| `normalized/bugbounty-probe/` | HTTP results for 38,311 high-signal hosts, 12,671 non-wildcard sample, 5,490 wildcard sample; wildcard-root table; DNS/HTTP stats |
| `normalized/bugbounty/` | High-signal in-scope hostnames (87,828) + summary |
| `normalized/bounty-targets/` | Scope snapshot metadata: `programs.jsonl` (910 programmes), `scope_domains.txt`, `scope_wildcards.txt` (MIT, arkadiyt/bounty-targets-data) |
| `normalized/deep-web/program_registry_domain_union.csv.gz` | Bug-bounty programme registry domain union |
| `normalized/deep-webgraph3/` | Phase-8 Common Crawl `cc-main-2025-apr-may-jun` (371.6M vertices, **36,662,975 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (226,793), `registry_candidates.csv.gz` (593,970), `high_signal_candidates.csv.gz` (149,838) + stats. Full `phase8_new_hostnames.txt.gz` (275 MB) in the full pack. |
| `normalized/deep-webgraph4/` | Phase-9 Common Crawl `cc-main-2025-mar-apr-may` (326.8M vertices, **38,657,289 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (209,342), `registry_candidates.csv.gz` (525,498), `high_signal_candidates.csv.gz` (286,216) + stats. Full `phase9_new_hostnames.txt.gz` (249 MB) in the full pack. |
| `normalized/deep-webgraph5/` | Phase-10 Common Crawl `cc-main-2024-oct-nov-dec` (283.7M vertices, **124,094,462 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (537,164), `registry_candidates.csv.gz` (1,377,525), `high_signal_candidates.csv.gz` (614,219) + stats. Full `phase10_new_hostnames.txt.gz` (855 MB) in the full pack. |
| `normalized/deep-webgraph6/` | Phase-11 Common Crawl `cc-main-2026-sep-oct-nov` (250.6M vertices, **25,450,644 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (120,834), `registry_candidates.csv.gz` (493,294), `high_signal_candidates.csv.gz` (93,937) + stats. Full `phase11_new_hostnames.txt.gz` (146 MB) in the full pack. |
| `normalized/deep-webgraph7/` | Phase-12 Common Crawl `cc-main-2024-may-jun-jul` (362.2M vertices, **163,273,772 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (715,160), `registry_candidates.csv.gz` (1,685,279), `high_signal_candidates.csv.gz` (599,944) + stats. Full `phase12_new_hostnames.txt.gz` (1.15 GB) in the full pack. |
| `normalized/deep-webgraph8/` | Phase-13 Common Crawl `cc-main-2024-aug-sep-oct` (299.9M vertices, **67,799,008 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (190,886), `registry_candidates.csv.gz` (468,484), `high_signal_candidates.csv.gz` (230,383) + stats. Full `phase13_new_hostnames.txt.gz` (473 MB) in the full pack. |
| `normalized/deep-webgraph9/` | Phase-14 Common Crawl `cc-main-2024-feb-apr-may` (336.6M vertices, **102,448,614 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (340,398), `registry_candidates.csv.gz` (1,294,832), `high_signal_candidates.csv.gz` (317,728) + stats. Full `phase14_new_hostnames.txt.gz` (728 MB) in the full pack. |
| `normalized/deep-webgraph10/` | Phase-15 Common Crawl `cc-main-2024-nov-feb-apr` (335.3M vertices, **47,443,050 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (406,057), `registry_candidates.csv.gz` (830,587), `high_signal_candidates.csv.gz` (231,482) + stats. Full `phase15_new_hostnames.txt.gz` (332 MB) in the full pack. |
| `normalized/deep-webgraph11/` | Phase-16 Common Crawl `cc-main-2023-mar-may-oct` (378.7M vertices, **147,603,107 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (2,211,353), `registry_candidates.csv.gz` (3,306,879), `high_signal_candidates.csv.gz` (782,476) + stats. Full `phase16_new_hostnames.txt.gz` (1.1 GB) in the full pack. |
| `normalized/deep-webgraph12/` | Phase-17 Common Crawl `cc-main-2023-24-sep-nov-feb` (348.4M vertices, **69,457,208 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (330,453), `registry_candidates.csv.gz` (749,747), `high_signal_candidates.csv.gz` (172,100) + stats. Full `phase17_new_hostnames.txt.gz` (465 MB) in the full pack. |
| `normalized/deep-webgraph13/` | Phase-18 Common Crawl `cc-main-2022-23-sep-nov-jan` (324.7M vertices, **166,879,710 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (1,152,362), `registry_candidates.csv.gz` (2,662,996), `high_signal_candidates.csv.gz` (582,918) + stats. Full `phase18_new_hostnames.txt.gz` (1.2 GB) in the full pack. |
| `normalized/deep-webgraph14/` | Phase-19 Common Crawl `cc-main-2022-may-jun-aug` (449.2M vertices, **284,556,157 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (900,465), `registry_candidates.csv.gz` (2,811,121), `high_signal_candidates.csv.gz` (606,465) + stats. Full `phase19_new_hostnames.txt.gz` (2.0 GB) in the full pack. |
| `normalized/deep-webgraph15/` | Phase-20 Common Crawl `cc-main-2026-aug-sep-oct` (242.8M vertices, **12,489,848 new hostnames**): candidate tables + stats. Full `phase20_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph16/` | Phase-21 Common Crawl `cc-main-2026-jul-aug-sep` (245.8M vertices, **10,696,257 new hostnames**): candidate tables + stats. Full `phase21_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph17/` | Phase-22 Common Crawl `cc-main-2026-jun-jul-aug` (235.0M vertices, **11,216,913 new hostnames**): candidate tables + stats. Full `phase22_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph18/` | Phase-23 Common Crawl `cc-main-2026-may-jun-jul` (240.4M vertices, **13,974,316 new hostnames**): candidate tables + stats. Full `phase23_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph19/` | Phase-24 Common Crawl `cc-main-2026-apr-may-jun` (247.3M vertices, **12,583,353 new hostnames**): candidate tables + stats. Full `phase24_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph20/` | Phase-25 Common Crawl `cc-main-2026-mar-apr-may` (262.4M vertices, **25,609,216 new hostnames**): candidate tables + stats. Full `phase25_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph21/` | Phase-26 Common Crawl `cc-main-2026-feb-mar-apr` (269.0M vertices, **12,229,735 new hostnames**): candidate tables + stats. Full `phase26_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph22/` | Phase-27 Common Crawl `cc-main-2026-jan-feb-mar` (270.2M vertices, **14,171,260 new hostnames**): candidate tables + stats. Full `phase27_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph23/` | Phase-28 Common Crawl `cc-main-2025-26-dec-jan-feb` (288.6M vertices, **32,827,743 new hostnames**): candidate tables + stats. Full `phase28_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph24/` | Phase-29 Common Crawl `cc-main-2025-26-nov-dec-jan` (279.4M vertices, **12,940,560 new hostnames**): candidate tables + stats. Full `phase29_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph25/` | Phase-30 Common Crawl `cc-main-2025-oct-nov-dec` (250.8M vertices, **838,147 new hostnames**): candidate tables + stats. Full `phase30_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph26/` | Phase-31 Common Crawl `cc-main-2025-feb-mar-apr` (309.2M vertices, **26,207,676 new hostnames**): candidate tables + stats. Full `phase31_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-webgraph27/` | Phase-32 Common Crawl `cc-main-2025-jan-feb-mar` (293.3M vertices, **26,115,367 new hostnames**): candidate tables + stats. Full `phase32_new_hostnames.txt.gz` in the full pack. |
| `normalized/deep-bounty/` | 2026-12-31 refresh: refreshed bug-bounty scope snapshot (889 programmes; 847 new domains / 36 new wildcards), disclosed HackerOne reports (15,316; 5,520 new), diodb reference (2,433 programmes) + ProjectDiscovery public-bugbounty-programs (805 programmes / 4,113 domains). |
| `normalized/deep-payloads/` | 2026-12-31: nuclei-templates index (14,985 templates, 4,912 CVEs) + PayloadsAllTheThings index (442 files). |
| `normalized/deep-domains/` | 2026-12-31: Tranco top 1M + Majestic Million + Cisco Umbrella top 10K (1,594,498 union domains; 3,385 in bug-bounty scope). |
| `normalized/deep-chaos/` | 2026-12-31 Chaos refresh: 114 new/changed programme zips → 5,248,785 subdomains; 1,052,876 new hostnames vs pack; 761,842 scope-matched new hostnames. |
| `normalized/deep-resolvers/` | 2026-12-31 DNS resolver refresh: Trickest resolvers + public-dns.info → 14,934 unique resolvers (10,795 new vs pack; IPv4 14,809 / IPv6 125). |
| `normalized/deep-subdomain-labels/` | 2026-12-31 subdomain label statistics (nyuuzyou/subdomains 2024-09, CC0): 19,191,870 labels / 170.8M occurrences; 18,729,755 new vs pack. |
| `normalized/deep-rir-delegated/` | 2027-01-01 RIR delegated stats (AFRINIC/APNIC/ARIN/LACNIC/RIPE NCC): 524,813 records; 3,687,679,584 allocated/assigned IPv4 addresses; 71,436 IPv6 prefixes; 123,845 ASNs (44,940 absent from ipasn union). |
| `normalized/deep-trickest-dns/` | 2027-01-01 Trickest Inventory DNS/server reports (commit 2025-02-14): 4,248,439 DNS rows / 395,067 server rows; **4,178,490 unique hosts**; 7,891,159 DNS host-IP pairs; 22,080 hosts absent from earlier Trickest snapshot. |
| `normalized/deep-webgraph28/` | Phase-33 Common Crawl `cc-main-2020-jul-aug-sep` (538.6M vertices, **398,635,395 new hostnames**): candidate tables `in_scope_candidates.csv.gz` (2,168,117), `registry_candidates.csv.gz` (4,432,573), `high_signal_candidates.csv.gz` (2,556,419) + stats. Full `phase33_new_hostnames.txt.gz` (2.2 GB) in the full pack. |
| `normalized/deep-webgraph2/` | Phase-7 Common Crawl 2025 host-level web graph releases (3 releases, 1.58B vertices, **104,740,785 new hostnames** → running total 1,449,369,596): candidate tables `in_scope_candidates.csv.gz` (779,970), `registry_candidates.csv.gz` (1,911,540), `high_signal_candidates.csv.gz` (571,511), `extract_stats.json`, `candidate_stats.json`. Full `phase7_new_hostnames.txt.gz` (797 MB, 104,740,785 rows) is in the full pack. |
| `normalized/queryable/` | **Typed Parquet tables** (small tables in git: `programs`, `program_wildcards`, `program_domains`, `hidden_gems`, `deep_high_signal_http`, `wildcard_roots`, `http_results`) + `README.md`, `DATA_DICTIONARY.md`, `examples.sql`, `query.py`. The 3 large tables (`in_scope_hosts` 10.4M rows, `program_subdomains` 14.87M rows, `dns_results` 10.4M rows) are in the [`v1.0-queryable` release asset](https://github.com/bugdxtexe/recon-dataset/releases/download/v1.0-queryable/recon-dataset-queryable.tar.zst) (446 MB, all 10 tables). |
| `scripts/` | All collector/prober/builder/verifier scripts (Python 3) |
| `reports/` | All reports, including `verification.md` + `verification.log` (21,237 assertions passed) |
| `manifest.full.json`, `SHA256SUMS.full` | Full-pack manifest and checksums for the 36.74 GB dataset on Hugging Face |

Headline numbers: **3,334,231,378 unique hostnames** in the full union · **10,446,603 in-scope bug-bounty hostnames** · **7,850,986 DNS-live** · **10,928,994 unique IPs** · **910 programmes**, **14,872,503 subdomain memberships** · **21,237 verification assertions**, 8,529 tracked files.

## Phase-7 deep web graphs — release `v1.0-phase7`

Three additional Common Crawl 2025 host-level web graph releases (`cc-main-2025-jul-aug-sep`, `cc-main-2025-aug-sep-oct`, `cc-main-2025-may-jun-jul`): **1,578,708,496 host vertices**, **104,740,785 new hostnames → 1,449,369,596 total**.

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase7
  - `phase7-new-hostnames.txt.gz.part-aa` + `.part-ab` (797 MB gzip, 104,740,785 sorted hostnames; `cat parts > phase7_new_hostnames.txt.gz`)
  - `phase7-candidates-and-stats.tar.gz` (in-scope 779,970; registry 1,911,540; high-signal 571,511 + stats/manifest)
  - `SHA256SUMS-phase7.txt`
- **In this repo:** `normalized/deep-webgraph2/` small candidate tables + stats; report `reports/deep-webgraph2.md`; raw CC vertex files (11.64 GB) remain in the local full pack only (Common Crawl Terms of Use).

## Phase-8/9 deep web graphs — release `v1.0-phase8-9`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase8-9 — `phase8_new_hostnames.txt.gz` (275 MB, 36,662,975 rows), `phase9_new_hostnames.txt.gz` (249 MB, 38,657,289 rows), `phase8-9-candidates-and-stats.tar.gz` (22 MB), `SHA256SUMS-phase8-9.txt`
- **Phase 8:** `cc-main-2025-apr-may-jun` 371.6M vertices → 36,662,975 new → 1,486,032,571; **Phase 9:** `cc-main-2025-mar-apr-may` 326.8M vertices → 38,657,289 new → 1,524,689,860.
- **Phase 10:** `cc-main-2024-oct-nov-dec` 283.7M vertices → **124,094,462 new** → 1,648,784,322 (candidate tables in repo; full hostnames in pack).
- **Phase 11:** `cc-main-2026-sep-oct-nov` 250.6M vertices → **25,450,644 new** → **1,674,234,966** (candidate tables in repo; full hostnames in pack).

## Phase-10/11 deep web graphs — release `v1.0-phase10-11`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase10-11 — `phase10_new_hostnames.txt.gz` (855 MB, 124,094,462 rows), `phase11_new_hostnames.txt.gz` (146 MB, 25,450,644 rows), `phase10-11-candidates-and-stats.tar.gz` (34 MB), `SHA256SUMS-phase10-11.txt`
- **Phase 12:** `cc-main-2024-may-jun-jul` 362.2M vertices → **163,273,772 new** → 1,837,508,738 (candidate tables in repo; full hostnames in pack).
- **Phase 13:** `cc-main-2024-aug-sep-oct` 299.9M vertices → **67,799,008 new** → **1,905,307,746** (candidate tables in repo; full hostnames in pack).

## Phase-14 deep web graphs — release `v1.0-phase14`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase14 — `phase14_new_hostnames.txt.gz` (728 MB, 102,448,614 rows), `phase14-candidates-and-stats.tar.gz` (22 MB), `SHA256SUMS-phase14.txt`
- **Go-loop cycle:** `scripts/dig_webgraphs.py` queue; adjacent releases `cc-main-2024-jun-jul-aug` and `cc-main-2024-apr-may-jun` tested → **0 new** (already covered by phases 12/13).
- **Phase 14:** `cc-main-2024-feb-apr-may` 336.6M vertices → **102,448,614 new** → **2,007,756,360** (candidate tables in repo; full hostnames in pack).

## Phase-15 deep web graphs — release `v1.0-phase15`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase15 — `phase15_new_hostnames.txt.gz` (332 MB, 47,443,050 rows), `phase15-candidates-and-stats.tar.gz` (16 MB), `SHA256SUMS-phase15.txt`
- **Phase 15:** `cc-main-2024-nov-feb-apr` 335.3M vertices → **47,443,050 new** → **2,055,199,410** (candidate tables in repo; full hostnames in pack).

## Phase-16/17/18/19 deep web graphs — release `v1.0-phase16-19`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase16-19 — `phase16_new_hostnames.txt.gz` (1.1 GB, 147,603,107 rows), `phase17_new_hostnames.txt.gz` (465 MB, 69,457,208 rows), `phase18_new_hostnames.txt.gz` (1.2 GB, 166,879,710 rows), `phase19_new_hostnames.txt.gz` (2.0 GB, 284,556,157 rows), `phase16-19-candidates-and-stats.tar.gz`, `SHA256SUMS-phase16-19.txt`
- **Phase 16:** `cc-main-2023-mar-may-oct` 378.7M vertices → **147,603,107 new** → **2,202,802,517**
- **Phase 17:** `cc-main-2023-24-sep-nov-feb` 348.4M vertices → **69,457,208 new** → **2,272,259,725**
- **Phase 18:** `cc-main-2022-23-sep-nov-jan` 324.7M vertices → **166,879,710 new** → **2,439,139,435**
- **Phase 19:** `cc-main-2022-may-jun-aug` 449.2M vertices → **284,556,157 new** → **2,723,695,592**

## Phase-20/32 deep web graphs — release `v1.0-phase20-32`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase20-32 — 13 hostname gzips (phases 20-32), `phase20-32-candidates-and-stats.tar.gz`, `SHA256SUMS-phase20-32.txt`
- **Go-loop cycle:** `scripts/dig_webgraphs.py` queue extended with 18 more Common Crawl releases (2024-2026); 13 positive, 4 zero-yield, 1 error (retried).
- **Phase 20-32:** 13 releases from `cc-main-2026-aug-sep-oct` through `cc-main-2025-jan-feb-mar` → **211,821,391 new hostnames** → **2,935,595,983 total**

## Deep bug-bounty refresh — release `v1.0-deep-bounty-2026-12-31`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-deep-bounty-2026-12-31 — `deep-bounty.tar.gz`, `deep-payloads.tar.gz`, `deep-domains.tar.gz`, `deep-chaos.tar.gz`, `DEEP-BOUNTY-README.md`, `SHA256SUMS-deep-bounty.txt`
- **deep-bounty:** refreshed scope snapshot (889 programmes; 847 new domains / 36 new wildcards / 10 new programmes) + 15,316 disclosed HackerOne reports (5,520 new; $4.95M total bounty) + diodb reference (2,433 programmes) + ProjectDiscovery public-bugbounty-programs (805 programmes / 4,113 domains)
- **deep-payloads:** 14,985 nuclei templates (4,912 CVEs; critical 2,269 / high 3,338) + 442 PayloadsAllTheThings files
- **deep-domains:** Tranco 1M + Majestic 1M + Umbrella 10K → 1,594,498 union domains, 3,385 in scope
- **deep-chaos:** 114 new/changed Chaos programmes → 5,248,785 subdomains, 1,052,876 new hostnames, 761,842 scope-matched

## Phase-33 deep web graph — release `v1.0-phase33`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase33 — `phase33_new_hostnames.txt.gz` (2.2 GB, 398,635,395 rows), `phase33-candidates-and-stats.tar.gz` (82 MB), `SHA256SUMS-phase33.txt`
- **Phase 33:** `cc-main-2020-jul-aug-sep` 538.6M vertices → **398,635,395 new** → **3,334,231,378** total hostnames

## Phase-12/13 deep web graphs — release `v1.0-phase12-13`

- **Release assets:** https://github.com/bugdxtexe/recon-dataset/releases/tag/v1.0-phase12-13 — `phase12_new_hostnames.txt.gz` (1.15 GB, 163,273,772 rows), `phase13_new_hostnames.txt.gz` (473 MB, 67,799,008 rows), `phase12-13-candidates-and-stats.tar.gz` (41 MB), `SHA256SUMS-phase12-13.txt`
- **Next tested releases:** `cc-main-2024-jun-jul-aug` (361,648,446 vertices) and `cc-main-2024-jul-aug-sep` (306,548,416 vertices) were downloaded, verified and compared: **0 new hostnames** — every hostname was already covered by the adjacent 2024 releases (phases 12/13). Raw copies removed after the check.

## Queryable datasets (Parquet) — release `v1.0-queryable`

Typed Parquet tables for DuckDB / pandas / Polars — extract and query directly instead of parsing gzip CSVs or unzipping 910 programme zips. **10 tables, 35,864,651 rows, 470 MB.**

- **All 10 tables (446 MB tar.zst):** https://github.com/bugdxtexe/recon-dataset/releases/download/v1.0-queryable/recon-dataset-queryable.tar.zst
- **Small tables in this repo:** `normalized/queryable/programs.parquet`, `program_wildcards.parquet`, `program_domains.parquet`, `hidden_gems.parquet`, `deep_high_signal_http.parquet`, `wildcard_roots.parquet`, `http_results.parquet`
- **Docs/helpers in this repo:** `normalized/queryable/README.md`, `DATA_DICTIONARY.md` (every column/type), `examples.sql` (10 ready queries), `query.py`

| Table | Rows | What |
|---|---:|---|
| `in_scope_hosts.parquet` | 10,446,603 | Master host table: scope metadata + phase/source + DNS + wildcard_root + HTTP + matching programme slugs |
| `program_subdomains.parquet` | 14,872,503 | Programme × subdomain membership: `program_slug`, `hostname`, `root_domain`, `first_label`, `high_signal`, `phase`, `dns_live`, `http_status`, `http_title`, `http_server`, `http_tech` |
| `programs.parquet` | 910 | Programme metadata + scope/subdomain/live/high-signal/HTTP counts + zip path |
| `program_wildcards.parquet` / `program_domains.parquet` | 3,727 / 39,247 | Programme in-scope wildcard/domain targets with eligibility flags |
| `dns_results.parquet` | 10,423,097 | Bulk DNS results (`dns_status`, `dns_live`, `dns_ips`, `dns_cname`, `dns_rcode`) |
| `http_results.parquet` | 54,179 | Unique HTTP-probed hosts with segment/scheme/status/title/server/tech/TLS |
| `wildcard_roots.parquet` | 9,714 | Root wildcard-DNS checks |
| `hidden_gems.parquet` / `deep_high_signal_http.parquet` | 389 / 14,282 | Ranked hidden gems + all deep high-signal HTTP rows |

```bash
# extract one programme (only needs duckdb: pip install duckdb)
python normalized/queryable/query.py --program automattic --live --high-signal --out automattic.csv
python normalized/queryable/query.py --sql "SELECT program_slug, count(*) FROM 'normalized/queryable/program_subdomains.parquet' GROUP BY 1 ORDER BY 2 DESC LIMIT 20"
python normalized/queryable/query.py --examples

# or download the full 10-table Parquet bundle from the release
curl -L -O https://github.com/bugdxtexe/recon-dataset/releases/download/v1.0-queryable/recon-dataset-queryable.tar.zst
tar --zstd -xf recon-dataset-queryable.tar.zst   # -> normalized/queryable/*.parquet
```

Caveats: candidates from the 2026-12-21 scope snapshot — **not authorization to test**. DNS liveness includes wildcard-DNS roots (filter `wildcard_root = FALSE`). HTTP fields are populated only for the 54,179 probed hosts; 4xx/5xx count as answered, not vulnerability evidence.

## Full dataset (Hugging Face)

The complete pack — raw provenance files, normalized hostname lists, 910 Chaos-style programme zips (130 MB), DNS/HTTP probe tables, all intermediate stats — is published as a Hugging Face Dataset repo:

```
REPO_ID="bugdxtexe/recon-dataset"   # replace if your Hugging Face username differs
```

Download options:

```bash
# whole dataset (git + xet)
pip install -U huggingface_hub
hf download bugdxtexe/recon-dataset --repo-type dataset --local-dir recon-dataset-full

# one programme zip via helper
python publish/fetch.py --repo-id bugdxtexe/recon-dataset --program automattic --out ./downloads

# a single file
hf download bugdxtexe/recon-dataset normalized/bugbounty-probe/http_high_signal.csv.gz --repo-type dataset --local-dir ./downloads
```

Verify a full download against `SHA256SUMS.full` from this repo:

```bash
cd recon-dataset-full && shasum -a 256 -c /path/to/SHA256SUMS.full
```

If a CDN mirror is configured (Cloudflare R2 / Backblaze B2), set `DATASET_BASE_URL` and use `python publish/fetch.py --base-url "$DATASET_BASE_URL" --program <slug>`.

### Parquet tables on Hugging Face (`parquet/`)

For the dataset viewer and DuckDB/SQL without downloading gigabytes, the following tables are also uploaded as Parquet (ZSTD, all columns VARCHAR): `in_scope_candidates.parquet` (10,446,603 rows), `dns_all.parquet` (10,423,097), `http_high_signal.parquet` (38,311), `http_nonwildcard_sample.parquet` (12,671), `http_wildcard_sample.parquet` (5,490), `wildcard_roots.parquet` (9,714), `high_signal_in_scope.parquet` (87,828), `hidden_gems_ranked.parquet` (389), `deep_high_signal_http.parquet` (14,282), `program_summary.parquet` (910), `program_wildcards.parquet` (3,727), `program_domains.parquet` (39,247). 273 MB total. Example:

```sql
-- DuckDB over the Parquet mirror
SELECT http_status, count(*) FROM 'parquet/http_high_signal.parquet' GROUP BY 1 ORDER BY 2 DESC;
SELECT * FROM 'parquet/hidden_gems_ranked.parquet' ORDER BY rank LIMIT 50;
```

### Chaos-style programme zips

`normalized/chaos-like/programs/<slug>.zip` (910 zips, 130,218,208 B total) each contain:

- `subdomains.txt` — sorted valid non-wildcard in-scope hostnames
- `subdomains_live.txt` — DNS-live subset (`resolved` / `cname_only`)
- `subdomains_high_signal.txt` — interesting first labels (admin, api, dev, staging, vpn, jenkins, …)
- `domains.txt` — programme in-scope domain targets
- `wildcards.txt` — programme in-scope wildcard patterns
- `http_probed.csv` — HTTP(S) probe rows for programme hosts (status, final_url, server, content_type, title, tech, error, elapsed_ms, TLS, remote_ip, body_bytes)

Top programmes: Automattic 3,784,333 · Alibaba VDP 1,420,921 · Slack 292,632 · Netflix 277,883 · OpenAI (Bugcrowd) 233,509 · MTN Group 232,266 · Etsy 228,291 · Seek 190,828 · Pixiv 188,880 · Deribit 161,850. See `normalized/chaos-like/index.json` for all 910.

## Go-loop digging (`scripts/dig_webgraphs.py`)

Background loop that downloads, validates, extracts and diffs additional Common Crawl host web-graph releases against the persistent phase-1..13 union (`/tmp/cc-dig/prior_union.txt`). Positive releases (new hostnames > 0) are staged under `/tmp/cc-dig/results/<release>/` with raw vertices under `/tmp/cc-dig/positive/<release>/`; zero-yield releases are deleted automatically. Current queue: `cc-main-2024-feb-apr-may`, `cc-main-2024-apr-may-jun`, `cc-main-2024-nov-feb-apr`, `cc-main-2023-24-sep-nov-feb`, `cc-main-2023-mar-may-oct`, `cc-main-2023-may-sep-nov`, `cc-main-2022-23-sep-nov-jan`, `cc-main-2022-may-jun-aug`.

```bash
python3 scripts/dig_webgraphs.py --work /tmp/cc-dig --workers 8
# log: /tmp/cc-dig/cycle.log · summary: /tmp/cc-dig/summary.json
```

## Publishing from the full pack

Run from the full pack directory (`/Users/bugdotexe/Desktop/recon-dataset`):

```bash
# Hugging Face (needs `hf auth login` or HF_TOKEN)
/tmp/hf-venv/bin/python publish/upload_hf.py --repo-id bugdxtexe/recon-dataset --private

# GitHub (needs `gh auth login`)
cd /Users/bugdotexe/Desktop/recon-dataset-git
gh repo create bugdxtexe/recon-dataset --public --source . --remote origin --push
gh release create v1.0 /Users/bugdotexe/Desktop/recon-dataset-release/chaos-like-programs-910-zips.tar.zst \
  /Users/bugdotexe/Desktop/recon-dataset-release/SHA256SUMS.txt --title "recon-dataset v1.0 (2026-12-24)" --notes-file RELEASE_NOTES.md
```

## Licensing / responsible use

Mixed upstream licences — see `reports/verification.md` and the per-lane reports. Argon 2018 CT archive is CC0-1.0; Trickest Inventory / Trickest Cloud SSL are MIT; arkadiyt/bounty-targets-data is MIT; **Common Crawl data is under the Common Crawl Terms of Use (limited licence — check redistribution terms before re-hosting raw Common Crawl files)**. Keep upstream LICENSE/ToU snapshots with any redistribution. Probe results are derived from public DNS/HTTP responses; 4xx/5xx responses are not vulnerability evidence. No vulnerability findings are included in this pack.
