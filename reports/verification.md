# Pack verification — 2026-12-25 17:56 UTC

Command:

```sh
python3 scripts/verify_pack.py
```

Result: **ALL CHECKS PASSED (18,442 assertions, exit 0)**. Full assertion log: [`reports/verification.log`](verification.log).

## What was verified

### Raw integrity

- **bounty-targets:** 8 raw files refreshed 2026-12-21 07:23:54 UTC (upstream commit `c5fe87a...`, 910 programmes); bytes and SHA-256 match `raw/bounty-targets/provenance.json`.
- **domains:** 8 raw files; bytes and SHA-256 match `raw/domains/provenance.json`. A 2026-12-21 HEAD revalidation found newer upstream Tranco/Umbrella/Majestic files; the raw pack intentionally retains the 2026-12-20 capture (counts unchanged).
- **ipasn:** **15 raw files**; bytes and SHA-256 match `raw/ipasn/provenance.json`. The audit added `iana_as_numbers_2.csv` (32-bit AS registry, 7,687 B) and `iptoasn_homepage.html` (PDDL licence evidence, 14,837 B); the original 13 raw files are unchanged.
- **ct-names:** 557 provenance-listed raw objects (1 log list + 63 checkpoints + 493 tiles); bytes and SHA-256 match every record. Every canonical tile under `raw/ct-names/tiles/` is accounted for; 493 files = 493 tile provenance records. 11 leftover tiles from an interrupted pass are in `raw/ct-names/unsampled-cache/` and excluded. Raw tiles/checkpoints are unchanged from the 493-tile snapshot.
- **chaos:** 736/736 ZIPs exist, match their byte/SHA-256 provenance, pass `zipfile.ZipFile.testzip()` CRC checks, and the index `count` sum matches parsed hostname lines exactly (**9,146,991**, zero mismatches).
- **extras:** all 33 raw provenance records match files under `raw/extras/`; all 19 normalized files listed in `normalized/extras/manifest.json` match recorded bytes and SHA-256. Extras normalization was re-run at 2026-12-21 07:33 UTC against the refreshed scope snapshot; overlap counts unchanged (226 PD domains overlap; 205 program-name matches).
- **deep-cloud:** 15 raw sources / 21 probes; every raw file matches provenance bytes and SHA-256 (payload 12,690,267 B). Headers: 15/15 HTTP 200.
- **deep-intel:** 59 raw provenance objects / 18 probes; every raw file matches bytes/SHA-256 (payload 239,843,685 B; raw tree 239,940,824 B). Manifest provenance and probe files match their recorded hashes.
- **deep-web:** 71 raw files (66,210,919 B) and 25 normalized artifacts (24 CSV.gz + summary) match manifest hashes; 70 probes.
- **deep-wordlists:** 242 raw payload files (182,944,554 B; raw tree 183,508,141 B) and 17 normalized artifacts match manifest hashes; 24 probes.
- **deep-hidden (phase 3):** 8 raw provenance records = 6 CT archives (4,277,219,972 B, each SHA-256 == Hugging Face LFS OID and line count == upstream dataset card) + README + HF tree snapshot; 14 probes. 15 normalized artifacts (399,215,281-line union hostname list, 6 per-log lists, three candidate tables, DNS results and stats) match the normalized manifest hashes.

### Normalized counts and reconciliation

| Check | Verified count |
|---|---:|
| Bug-bounty scope domains / wildcards / programs | 38,181 / 3,543 / 910 |
| Tranco, Umbrella, Majestic (rows + header each) | 1,000,001 each |
| Open PageRank rows + header | 10,000,001 |
| Domain seed union rows + header | 11,281,140 |
| CT log list rows (legacy + tiled) | 89 |
| Common Crawl crawls / latest WARC paths / PSL rules | 131 / 100,000 / 10,611 |
| IPtoASN IPv4 rows + header | 540,292 |
| IPtoASN IPv6 rows + header | 178,859 |
| IANA IPv4 prefixes + header | 257 |
| **IANA AS assignments + header** | **175 (174 data rows = 88 16-bit + 86 32-bit)** |
| AWS+GCP+Cloudflare cloud ranges + header | 19,182 |
| Azure ranges + header | 100,884 |
| Chaos programs JSONL / subdomain TSV rows + header / unique hostnames | 736 / 9,146,992 / 9,146,991 |
| CT names records / per-log hostname rows + header / unique hostnames | 121,380 / 139,115 / 96,731 |
| CT unique hostnames excluding wildcard-shaped | 84,007 (12,724 wildcard-shaped) |
| Unified hostname universe rows + header | 9,243,689 |

Deep-lane normalized counts verified against each normalized manifest: deep-cloud provider ranges **15,172** (incl. 7,268 Fastly agent-relay rows), bot ranges **9,774**, DB-IP Country Lite **711,243**, DB-IP ASN Lite **489,858** (83,557 ASNs); deep-intel 23 tables including blocklist domain union **980,931**, IP union **85,026**, NVD CVEs **161,827**, OSV **13,654**, Tor exit IPs **1,354**; deep-web 24 CSV.gz incl. report metadata union **12,385**, vdp-hunter **30,213**, registry domain union **133,062**, security.txt host union **9,661**; deep-wordlists 6,881,304 unique labels / 9,586 fingerprint records / 167,049 signature entries.

Deep-cloudcerts (phase 4) verified: 3,213 raw provenance records (3,210 CSVs + LICENSE + README + commit) match bytes/SHA-256 (1,476,943,039 B); source commit `950a0612` and MIT licence recorded; 13 probes; 18 normalized artifacts match the manifest hashes. Counts: 10,317,018 rows / 0 errors; 4,690,228 hostnames (4,690,228-line all-hostnames file), 954,240 wildcards, 9,751,005 IPs; 4,023,790 new hostnames; candidates in-scope 17,895 / registry 1,054,601 / high-signal 562,338; DNS 64,964 targets with 46,498 live non-wildcard (in-scope 10,100; high-signal∩registry 36,398), 4,866 wildcard roots checked / 398 detected; HTTP 10,100 targets, 8,393 responses, 2,717 2xx/3xx, class counts summing to 10,100.

Deep-cloudcerts phase-4 bulk follow-up verified: `trickest_dns_all_summary.json` reports 4,023,790 targets with status counts summing to 4,023,790 (resolved 2,759,470; NXDOMAIN 1,127,464; no-answer 119,241; cname-only 2,202; timeout 6,484; SERVFAIL 8,929), 2,761,672 live total / 2,747,921 non-wildcard (13,751 hosts excluded under the 398 prior wildcard roots), and live-by-class counts summing to the totals (non-wildcard: in-scope 10,101; high-signal 494,492; registry 486,564; other 1,756,764). `trickest_dns_all.csv.gz` has 4,023,790 rows and `trickest_dns_all_live.txt.gz` has 2,747,921 lines. P2 HTTP (`trickest_http_p2_summary.json`): 36,398 targets, 29,179 any response, 8,606 2xx/3xx, class counts summing to 36,398 (2xx 8,555; 3xx 51; 4xx 19,338; 5xx 1,234; no response 7,219; other 1); `trickest_http_high_signal_registry_live.csv.gz` has 36,398 rows. The normalized manifest now lists 18 artifacts (20 files including `manifest.json` and `summary.json`).

Deep-hostnames (phase 5) verified: `raw/deep-hostnames/provenance.jsonl` has 903 records — 3 Argon 2018 records, 50 Common Crawl web-graph records + 3 metadata, 840 Trickest Inventory hostname files + 7 metadata — totalling 9,230,088,440 B, all re-hashed (exists/bytes/SHA-256); argon2018 equals HF LFS OID `f8d707e6…` (7,201,849,625 B), and the normalized manifest lists 9 artifacts with matching hashes. Extraction: prior union 412,482,759; Argon 2018 1,405,659,037 lines → 251,815,422 unique → 185,577,731 new; Common Crawl cc-main-2026-oct-nov-dec 229,409,498 vertices → 1 invalid skipped → 229,409,497 unique → 188,596,332 new vs prior / 176,576,565 new after Argon; Trickest Inventory 840 files / 7,693,007 lines → 7,557,828 unique → 6,439,517 new vs prior / 6,395,979 after Argon + Common Crawl; phase-5 new union 368,550,275; prior + phase-5 = **781,033,034** unique hostnames. Candidate tables reconcile: 368,550,275 scanned (12,344,231 wildcard-shaped); in-scope 5,589,044, registry 15,906,211, high-signal 6,050,853; intersections 5,572,077 / 163,331 / 20,936; all three CSV row counts match. 14 probes recorded (`raw/deep-hostnames/probes.jsonl`).

Deep-webgraph (phase 6) verified: `raw/deep-webgraph/provenance.jsonl` has 18 records (release index + paths list + 16 host-vertex files) totalling 4,957,156,510 B, all re-hashed; the normalized manifest has 6 artifacts with matching hashes; 15 probes are recorded. Extraction: prior union 781,033,034; release `cc-main-2025-jun-jul-aug` 691,059,743 vertices → 1 invalid skipped → 691,059,742 unique valid → 563,595,777 new; running total 1,344,628,811. `phase6_new_hostnames.txt.gz` has 563,595,777 rows. Candidate tables reconcile: 563,595,777 scanned; in-scope 1,896,535, registry 4,296,206, high-signal 1,208,727; intersections 1,893,644 / 22,461 / 1,069; all three CSV row counts match (183.8 s scan).

Deep-webgraph2 (phase 7) verified: `raw/deep-webgraph2/provenance.jsonl` has 46 records (3 releases × index + paths + 40 host-vertex files) totalling 11,639,349,002 B, all re-hashed; normalized manifest has 6 artifacts with matching hashes; 7 probes recorded. Releases: `cc-main-2025-jul-aug-sep` 628,657,326 vertices → 1 invalid → 628,657,325 unique valid, 37,726,424 new vs prior; `cc-main-2025-aug-sep-oct` 468,402,348 → 1 invalid → 468,402,347 unique, 60,634,667 new; `cc-main-2025-may-jun-jul` 481,648,822 → 1 invalid → 481,648,821 unique, 47,983,552 new. All-release unique 807,368,645; phase-7 new union 104,740,785; running total 1,449,369,596. `phase7_new_hostnames.txt.gz` has 104,740,785 rows. Candidate tables reconcile: 104,740,785 scanned; in-scope 779,970, registry 1,911,540, high-signal 571,511; intersections 778,425 / 11,613 / 601; all three CSV row counts match (28.7 s scan).

Deep-webgraph3 (phase 8) verified: `raw/deep-webgraph3/provenance.jsonl` has 14 records (index + paths + 12 host-vertex files) totalling 2,954,761,807 B, all re-hashed; normalized manifest has 6 artifacts with matching hashes; 6 probes recorded. Release `cc-main-2025-apr-may-jun`: 371,605,733 vertices → 0 invalid → 371,605,733 unique valid → 36,662,975 new vs prior 1,449,369,596; running total 1,486,032,571; `phase8_new_hostnames.txt.gz` has 36,662,975 rows. Candidates: 36,662,975 scanned; in-scope 226,793, registry 593,970, high-signal 149,838; intersections 226,550 / 4,028 / 172; all three CSV row counts match (6.6 s scan).

Deep-webgraph4 (phase 9) verified: `raw/deep-webgraph4/provenance.jsonl` has 14 records (index + paths + 12 host-vertex files) totalling 2,593,242,745 B, all re-hashed; normalized manifest has 6 artifacts with matching hashes; 6 probes recorded. Release `cc-main-2025-mar-apr-may`: 326,803,320 vertices → 1 invalid → 326,803,319 unique valid → 38,657,289 new vs prior 1,486,032,571; running total 1,524,689,860; `phase9_new_hostnames.txt.gz` has 38,657,289 rows. Candidates: 38,657,289 scanned; in-scope 209,342, registry 525,498, high-signal 286,216; intersections 208,990 / 2,552 / 90; all three CSV row counts match (6.6 s scan).

Deep-webgraph5 (phase 10) verified: `raw/deep-webgraph5/provenance.jsonl` has 8 records (index + paths + 6 host-vertex files) totalling 2,176,925,547 B, all re-hashed; normalized manifest has 6 artifacts with matching hashes; 6 probes recorded. Release `cc-main-2024-oct-nov-dec`: 283,704,061 vertices → 1 invalid → 283,704,060 unique valid → 124,094,462 new vs prior 1,524,689,860; running total 1,648,784,322; `phase10_new_hostnames.txt.gz` has 124,094,462 rows. Candidates: 124,094,462 scanned; in-scope 537,164, registry 1,377,525, high-signal 614,219; intersections 536,548 / 7,005 / 309; all three CSV row counts match (16.1 s scan).

Deep-webgraph6 (phase 11) verified: `raw/deep-webgraph6/provenance.jsonl` has 50 records (index + paths + 48 host-vertex files) totalling 1,910,447,179 B, all re-hashed; normalized manifest has 6 artifacts with matching hashes; 6 probes recorded. Release `cc-main-2026-sep-oct-nov`: 250,557,393 vertex lines → 1 invalid → 250,557,392 unique valid → 25,450,644 new vs prior 1,648,784,322; running total 1,674,234,966; `phase11_new_hostnames.txt.gz` has 25,450,644 rows. Candidates: 25,450,644 scanned; in-scope 120,834, registry 493,294, high-signal 93,937; intersections 120,321 / 1,633 / 163; all three CSV row counts match (4.4 s scan).

Deep-webgraph7 (phase 12) verified: `raw/deep-webgraph7/provenance.jsonl` has 18 records (index + paths + 16 host-vertex files) totalling 2,761,431,163 B, all re-hashed; normalized manifest has 6 artifacts with matching hashes; 6 probes recorded. Release `cc-main-2024-may-jun-jul`: 362,168,422 vertices → 1 invalid → 362,168,421 unique valid → 163,273,772 new vs prior 1,674,234,966; running total 1,837,508,738; `phase12_new_hostnames.txt.gz` has 163,273,772 rows. Candidates: 163,273,772 scanned; in-scope 715,160, registry 1,685,279, high-signal 599,944; intersections 714,136 / 8,142 / 332; all three CSV row counts match (30.8 s scan).

Deep-webgraph8 (phase 13) verified: `raw/deep-webgraph8/provenance.jsonl` has 18 records (index + paths + 16 host-vertex files) totalling 2,233,959,852 B, all re-hashed; normalized manifest has 6 artifacts with matching hashes; 6 probes recorded. Release `cc-main-2024-aug-sep-oct`: 299,918,956 vertices → 0 invalid → 299,918,956 unique valid → 67,799,008 new vs prior 1,837,508,738; running total 1,905,307,746; `phase13_new_hostnames.txt.gz` has 67,799,008 rows. Candidates: 67,799,008 scanned; in-scope 190,886, registry 468,484, high-signal 230,383; intersections 190,712 / 3,253 / 184; all three CSV row counts match (9.0 s scan).

Bug-bounty subdomain lane (derived) verified: normalized manifest has 10 artifacts with matching SHA-256/bytes. In-scope: 10,446,603 unique rows (0 duplicates across phases 1/3/4/5/6), 10,423,097 valid non-wildcard, 10,415,401 subdomains, 87,828 high-signal, 62,107 DNS resolved/cname, 9,714 roots; by phase 2,793,398 / 149,731 / 17,895 / 5,589,044 / 1,896,535. Registry: 44,394,248 unique hostnames, 29,760,339 valid non-wildcard, 531,909 high-signal, 111,790 roots. All 10 CSV/txt row counts match (in_scope_candidates 10,446,603; in_scope_hostnames 10,446,603; valid non-wildcard 10,423,097; subdomains 10,415,401; high-signal in-scope 87,828; high-signal registry 531,909; registry_hostnames 44,394,248; by_root 9,714; registry_by_root 111,790).

Bug-bounty liveness probe lane verified: normalized manifest has 11 artifacts with matching SHA-256/bytes. DNS: 10,423,097 targets → live 7,850,986 (resolved 7,682,243 + cname_only 168,743); nxdomain 1,753,419; noanswer 529,902; rcode_2 145,270; timeout 131,920; rcode_5 11,325; error 275. Wildcard roots 1,263; hosts under wildcard roots 6,137,163 (live 5,957,935); non-wildcard hosts 4,285,934; live public-IP non-wildcard 1,509,415; non-public IP skipped 392,704; roots 6,530. High-signal 87,828 total / 40,696 live. HTTP rows: high-signal 38,311 probed / 28,579 responded; non-wildcard sample 12,671 / 10,394; wildcard sample 5,490 / 4,574. File row counts: dns_all.csv.gz 10,423,097; dns_live_nonwildcard_hosts.txt.gz 1,509,415; http_targets_nonwildcard.tsv.gz 1,509,415; http_targets_wildcard_sample.tsv.gz 5,490; wildcard_roots.csv.gz 9,714; HTTP CSVs 38,311 / 12,671 / 5,490.

Target extracts lane verified: normalized/targets/paypal-epicgames manifest has 11 artifacts with matching SHA-256/bytes. PayPal: in-scope rows 9,379; valid non-wildcard 9,364; subdomains 9,360; high-signal 1,137; DNS live 1,801; HTTP probed 1,789 → answered 962 (53.8%). Epic Games: rows 5,776; valid 5,648; subdomains 5,646; high-signal 241; DNS live 1,525; HTTP probed 1,143 → answered 801 (70.1%). paypalinc registry-only 2,528 hostnames / 2,525 valid. File row counts: paypal subdomains 9,360 / valid 9,364 / high-signal 1,137 / candidates 9,379; epicgames subdomains 5,646 / valid 5,648 / high-signal 241 / candidates 5,776; HTTP paypal 1,789 / epicgames 1,143; paypalinc 2,528.

Hidden-gems lane verified: normalized/hidden-gems manifest has 15 artifacts with matching SHA-256/bytes. Deep high-signal HTTP rows 14,282; deep answered 11,438; deep wildcard-root rows 2,574; ranked hidden gems 389 (score >= 8); top gems score >= 15: 52. By phase ranked: 5=196, 3=130, 4=53, 6=10. By status: 200=374, 403=9, 401=3, 302=3. Categories: admin_panel 160, login_portal 154, api_docs 54, cicd_observability 29, auth_required 12. File rows: deep_high_signal_http.csv.gz 14,282; hidden_gems_ranked.csv.gz 389; hidden_gems_ranked_hostnames.txt.gz 389; top_hidden_gems.csv.gz/.txt.gz 52; gems_admin_panel 160; gems_login_portal 154; gems_api_docs 54; gems_cicd_observability 29; gems_auth_required 12.

Chaos-style per-programme database verified: top-level manifest has 4 files with matching hashes; summary: 910 programmes, 796 with subdomains, 10,446,603 in-scope rows mapped, 14,872,503 subdomain memberships, 7,931,949 live memberships, 163,765 high-signal memberships, 59,137 HTTP-probed / 46,211 answered memberships, 340,024 multi-programme hostnames, 98 unmatched rows, 910 zips totalling 130,218,208 bytes. index.json has 910 entries and its sums reconcile (subdomains 14,872,503 / live 7,931,949 / high-signal 163,765); all 910 zip files exist with total bytes 130,218,208; CSV rows: program_summary 910, program_wildcards 3,727, program_domains 39,247; sample zip (Automattic) contains the 6 expected files and subdomains.txt has 3,784,333 rows matching the index.

Queryable Parquet layer verified: 14 artifacts in `normalized/queryable/manifest.json` with matching bytes and SHA-256 (10 Parquet tables + README + DATA_DICTIONARY + examples.sql + query.py); summary totals 10 tables / 35,864,651 rows / 470,374,011 bytes; per-table row counts: in_scope_hosts 10,446,603, program_subdomains 14,872,503, programs 910, program_wildcards 3,727, program_domains 39,247, dns_results 10,423,097, http_results 54,179, wildcard_roots 9,714, hidden_gems 389, deep_high_signal_http 14,282; all Parquet files carry valid PAR1 magic bytes; README/DATA_DICTIONARY/examples.sql/query.py present. `query.py` tested against the Parquet tables (per-programme extraction and SQL count returned expected rows).

Deep-hidden deeper checks verified: `http_live_in_scope_all.csv.gz` = 45,062 rows; `http_in_scope_summary.json` reports 2xx/3xx 8,591, any response 18,073, class counts summing to 45,062 (2xx 8,535, no-response 26,989); `http_live_in_scope_rest.csv.gz` = 40,758 rows. `shortlist_summary.json` reports 8,568 hosts, 1,330 high-signal, 8,387 TLS-ok, cert-age buckets summing to 8,568; `shortlist_ranked.csv.gz` and `tls_shortlist.csv.gz` both have 8,568 rows.

Deep-hidden live re-check verified: `dns_recheck_2026-12-21.csv.gz` has 81,976 rows; `dns_recheck_summary.json` reports 81,885 still live (99.89%) with status counts summing to 81,976 and 45,034 in-scope / 4,300 high-signal-in-scope still live. `http_live_high_signal_in_scope.csv.gz` has 4,304 rows; `http_live_summary.json` reports 2,936 any HTTP response and 1,330 2xx/3xx with class counts summing to 4,304.

Deep-hidden counts verified by streaming newline counts and stats reconciliation: union **399,215,281** hostnames; per-log unique-new counts (Argon 2017 27,953,941; Xenon 2018 1,089,568; Xenon 2019 2,772,325; TrustAsia 2022 1,598,498; Oak 2022 233,400,139; Nessie 2022 158,280,947); candidate tables **149,731** in-scope / **14,165,691** registry / **12,082,284** high-signal; DNS **250,000** checked (128,106 in-scope + 121,894 high-signal∩registry) with status counts summing to 250,000 and **81,976** live non-wildcard hosts reconciled between `dns_live.csv.gz`, `dns_summary.json` and `dns_live_hosts.json`.

Additional CT reconciliation: 493 canonical tile files = 493 tile provenance records; parsed records sum to 121,380 and equal expected record counts; 0 JSON parse errors; 63 checkpoints present. QA correction: 429 tiles are gzip, 64 HARICA tiles are uncompressed JSONL; encoding is handled and documented in `reports/ct-names.md`.

## What this does not prove

This verifies local integrity and the stated counts. It does not:

- certify that a source is current beyond the measured headers/timestamps, or that a third-party dataset is complete;
- grant permission to test any host, or validate program scope/exclusions against live program pages;
- constitute legal advice about licenses/redistribution — see each report and retained LICENSE/README files;
- imply that CT names or Chaos hostnames are live, resolvable, owned by a particular organization, or in scope for any program;
- validate that blocklist entries, ASN organisation labels or geofeeds are accurate or current; blocklists name reported infrastructure, not ownership.

After root docs and `SHA256SUMS` are generated, run `shasum -a 256 -c SHA256SUMS` from the workspace root to verify the complete file inventory.
