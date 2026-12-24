# Deep intel: threat-intelligence, malicious infrastructure and vulnerability enrichment

**Generated (UTC):** 2026-12-21T06:32:57Z · **task:** task-8 (phase-2 threat-intel teammate)  
**Scope written:** `raw/deep-intel/`, `normalized/deep-intel/`, `scripts/collect_deep_intel.py`, `reports/deep-intel.md`. No root docs/manifest/SHA256SUMS or other dataset directories were modified.

This lane deepens the existing CISA KEV + EPSS enrichment in `normalized/extras/` with licence-audited malicious-infrastructure blocklists, Tor exit infrastructure, NVD CVE metadata, OSV ecosystem advisories, MITRE ATT&CK graph data, MISP galaxy actor metadata, and CVE -> PoC-repository metadata. It contains **no leaked credentials, no PII dumps and no exploit payload code** (PoC links are metadata only and were not fetched).

## At a glance

- **Raw:** 59 provenance records; payloads sum to 239,843,685 B; the raw tree totals 239,940,824 B including provenance/probes = **96.0%** of the 250,000,000 B hard budget.
- **Normalized:** 23 gzip CSV tables (+ `summary.json`, `manifest.json`), 59,596,319 B compressed in total.
- **Blocklists:** 1,005,276 domain/source rows -> **980,931 unique domains** (24,339 seen in 2+ sources); 85,914 IP/CIDR/source rows -> **85,026 unique indicators** (888 seen in 2+ sources); 256,629 URLhaus URL rules over 61 URL hosts.
- **Tor exit:** 3,174 Exit-flagged relays in Onionoo; 1,354 unique exit IPs (bulk list 1,347, Onionoo 1,347, overlap 1,340).
- **NVD:** 161,827 unique CVEs from 176,065 feed rows (14,238 duplicate rows merged); 9,492 rows have no CVSS metric; 478 carry CISA KEV fields.
- **Enrichment join:** 158,273 of 161,827 NVD CVEs have EPSS; 476 match the extras KEV catalog; 5,725 have >=1 PoC link.
- **OSV:** 13,654 advisories (Go 10,276, crates.io 3,336, Hackage 42).
- **ATT&CK / MISP / PoC:** 867 techniques, 193 groups, 845 software objects, 21,822 relationships (ATT&CK v20.1); 1,132 MISP threat actors + 197 ATT&CK group crosswalk entries; 31,112 CVE->repo links for 13,133 CVEs.
- **Rejected/gated/deferred probes:** 18 live probes — candidate_only_unclear=1, deferred_size=3, deferred_size_overlap=2, empty_deprecated=2, merged=1, not_retained_environment=1, rejected_gated=3, rejected_license=5.

## Source, licence and verification table

| Dataset | Raw (files / bytes) | HTTP / freshness (UTC) | Licence / terms | Decision |
| --- | --- | --- | --- | --- |
| mitre-attack-stix | 4 files / 55,318,079 B | 200 (fetched 2026-12-21T05:39:20Z) | MITRE ATT&CK royalty-free licence; attribution required | INCLUDED |
| nvd-cve | 8 files / 88,841,879 B | 200 (fetched 2026-12-19T08:15:11Z) | NIST public domain; NVD attribution notice requested | INCLUDED (4 feeds) |
| cert-polska-warning-list | 1 files / 7,348,460 B | 200 (fetched 2026-12-21T05:35:04Z) | CERT Polska data policy: any use incl. commercial; attribution not required | INCLUDED |
| tor-exit | 2 files / 4,843,701 B | 200 (fetched 2026-12-21T05:10:32Z) | CC0 1.0 (Tor Metrics data) | INCLUDED |
| phishing-database | 4 files / 11,170,705 B | 200 (fetched 2026-12-21T05:40:12Z) | MIT | INCLUDED |
| malware-filter-urlhaus | 5 files / 26,953,301 B | 200 (fetched 2026-12-21T00:31:40Z) | CC0 1.0 + MIT repo; URLhaus upstream CC0 | INCLUDED |
| malware-filter-botnet | 4 files / 798,537 B | 200 (fetched 2026-12-21T00:31:36Z) | CC0 1.0 + MIT repo; upstream mix (caveat below) | INCLUDED with upstream caveat |
| malware-filter-phishing-audit | 3 files / 27,827 B | n/a (audit/licence docs only) | filters CC BY-SA 4.0 BUT OpenPhish NC -> data rejected | AUDIT ONLY — blocklist data rejected |
| blocklistproject | 7 files / 14,892,027 B | 200 (fetched 2026-12-21T05:40:38Z) | Unlicense repo; list headers say MIT; archived + stale | INCLUDED (5 lists; archived/stale caveat) |
| poc-in-github | 2 files / 8,558,395 B | 200 (fetched 2026-12-21T05:40:51Z) | CC0 1.0 (metadata only) | INCLUDED (metadata only) |
| misp-galaxy | 3 files / 2,510,126 B | 200 (fetched 2026-12-21T05:40:55Z) | CC0 1.0 OR BSD-2-Clause (dual, README) | INCLUDED (2 clusters; ransomware cluster not retained) |
| osv | 5 files / 17,645,702 B | 200 (fetched 2026-12-20T11:18:26Z) | Go/GHSA CC-BY 4.0; RustSec/Hackage CC0 1.0; osv.dev Apache-2.0 | INCLUDED (3 ecosystems; npm/PyPI/GIT deferred for budget) |
| spamhaus-drop | 1 files / 48,995 B | 200 (fetched 2026-12-17T20:51:04Z) | DROP Fair Use: free for any use; credit + (c)/date retention requested | INCLUDED |

`_evidence/` holds 10 licence/terms snapshots plus the generated quote snapshot (885,951 B); these are included in the raw totals above and excluded from the dataset table.

Primary raw artifacts and their SHA-256 checksums are listed below (full provenance for every file, including licences, ETag/Last-Modified headers and URLs, is in `raw/deep-intel/provenance.jsonl`; the manifest repeats the primary URLs):

| Raw primary artifact | Bytes | HTTP | SHA-256 (computed from the stored file) |
| --- | --- | --- | --- |
| mitre-attack-stix/enterprise-attack/enterprise-attack.json | 55,277,605 | 200 | 539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5 |
| nvd-cve/nvdcve-2.0-2025.json.gz | 25,993,327 | 200 | 2f5f0cab3d3252452ec69b498407c0405cd8568abf9af4eefc087c7fcff48500 |
| nvd-cve/nvdcve-2.0-2026.json.gz | 56,899,916 | 200 | 1a7aa0367ae9f41a4f5daabf0ff1352e693c21b7344f75a37ffd1d38955ee659 |
| nvd-cve/nvdcve-2.0-modified.json.gz | 3,968,552 | 200 | 883071c9be1bb524f79209a8ce37d34eb716713ecad662835dd71626c05b11ef |
| nvd-cve/nvdcve-2.0-recent.json.gz | 1,979,418 | 200 | 0bd1ba4a9a3c7affd8dce435cb3f167f8a08e4f230278bfa3c599c9bb9f74d35 |
| cert-polska-warning-list/domains.csv | 7,348,460 | 200 | 88e185332ac151cf9189e8165fdc1c3e274885862b564823985823903f6d81e7 |
| tor-exit/onionoo-relay-details.json | 4,824,539 | 200 | 16113d7efb68ffd27949a316e00a371e4346186f6316698d9f3f05c4831519b4 |
| tor-exit/torbulkexitlist | 19,162 | 200 | 9cfb40eb2e68a253e9f0506185a464a4c16b4b658bcf11c3879539e3c431eb26 |
| phishing-database/phishing-domains-ACTIVE.txt | 11,048,683 | 200 | 67dfb88c38ffe88fc8143d044b3aae0047f9d121cd88d13d15f101d8e0cc40ce |
| malware-filter-urlhaus/urlhaus-filter-agh-online.txt | 47,397 | 200 | a59cccaaa816edaddf0d71384050b4d03869ff973d467cfc83144f1227fd4968 |
| malware-filter-urlhaus/urlhaus-filter-online.txt | 26,870,628 | 200 | 2e6a93797152e4ab7ebbd331f32f18126d43f4e5a51ba517c798e864670ecd18 |
| malware-filter-botnet/botnet-filter.txt | 780,850 | 200 | 1ba6a0cdea380b15d50780431a430c97b933471a75b33ffb8877c7d54b1abe4c |
| blocklistproject/fraud.txt | 8,590,241 | 200 | 6bb74f2803e5fcf6e7fef7bd3bb71d89688d2277864bc0055d2e400f3891b3ab |
| blocklistproject/malware.ip | 300,771 | 200 | 5e68409f351c40108c53b36785bd75e1207025f9579f7540e7dfcb6f76cc1a8e |
| blocklistproject/phishing.txt | 5,686,136 | 200 | 4407e6b9af2fa1e4def92ed523643a3380448fde81837341ffc596c6e781f134 |
| blocklistproject/ransomware.txt | 66,764 | 200 | a5f777e07f2636c17f2f4027d65e2ce30782b5500da33c26660300847ca79f1b |
| blocklistproject/scam.txt | 223,675 | 200 | 0a8071ae6dfdb6b7f3e189efd01a0acc1ed55f85ec9d734c9ac0b2838f52e045 |
| poc-in-github/README.md | 8,551,347 | 200 | e98e6916ee6144ff2dce85147cfbdb6779787dda358cf4e58ee680061afabfb3 |
| misp-galaxy/clusters/mitre-intrusion-set.json | 974,281 | 200 | b00233b9f895769950d9795a2f58a22b4094e26ed842a08c33852d423a6914b5 |
| misp-galaxy/clusters/threat-actor.json | 1,471,538 | 200 | 181c77c58bab675074ed1c071eafebe01ee630b3f767b966f4950484fc2f36c6 |
| osv/Go/all.zip | 13,402,039 | 200 | 6b9ae255dc076322d55e228beb34b416b42e88e293130f191a3642c91d7987af |
| osv/Hackage/all.zip | 71,480 | 200 | bf13b5c401aa3900e01457435d788798ed9d66e25de8d52fa88cb2cc70b8f85b |
| osv/crates.io/all.zip | 4,149,811 | 200 | ae7489623d90d9ca78ebe75ed74746c38d23fafaf536e2e656bda9255bc6c426 |
| spamhaus-drop/drop.txt | 48,995 | 200 | 5194a4dcfcb3b77a2331b77ba2c7b357bd9db0274e3563bae112ff5b5be7344e |

NVD self-published metadata was additionally verified: each `.meta` `sha256`/`size` describes the **uncompressed** feed payload and `gzSize` the compressed file. All four feeds matched both digest and size:

| NVD feed | .gz bytes | meta gzSize | uncompressed bytes | sha256 match | meta sha256 | meta lastModifiedDate |
| --- | --- | --- | --- | --- | --- | --- |
| recent | 1,979,418 | 1979418 | 24,559,623 | yes | cb3478feb7afd04b1d14d216823b4b93c3b2c16b26646ab2ce4370673905d8bb | 2026-12-20T20:00:05-05:00 |
| modified | 3,968,552 | 3968552 | 52,230,874 | yes | ecfbd4c4f5a16940ad1e424b855eb1670ef683aa738f8c3c07b31ca0670fb13f | 2026-12-20T20:00:10-05:00 |
| 2025 | 25,993,327 | 25993327 | 297,157,818 | yes | cc426f146c81d04b75409a5a4621f7c2bb2949262255c8b5711eb1c1d9bc9166 | 2026-12-19T03:02:42-05:00 |
| 2026 | 56,899,916 | 56899916 | 685,138,636 | yes | 7ab969e2a2e4e7680bcb12977fefd2f84cb7cef664eeb6bbb5c870df1ca0d0c2 | 2026-12-20T03:00:36-05:00 |

## Blocklists

### Per-feed parsing / counts

- **URLhaus filter (host list):** AGH online list has 2,482 lines, 6 comments, 0 invalid; 675 domains + 1,801 IPs. Header `Updated: 2026-12-21T00:09:24Z`.
- **URLhaus filter (URL rules):** 259,111 lines, 6 comments; 256,629 URL rules + 2,476 host-only rules; 0 invalid, 0 duplicate URL rules; 256,629 unique URL rules over 61 hosts. Top hosts: raw.githubusercontent.com (201,440), github.com (53,719), img1.wsimg.com (1,098), drive.google.com (145), docs.google.com (34), gitlab.com (32).
  - Host-level blocking rows intentionally come from the domain-based AGH list, **not** from hosts extracted from URL rules: URL rules are dominated by file-sharing/raw-content hosts and blocking those hosts would over-block legitimate services. The 61 URL-only hosts (e.g. raw.githubusercontent.com, github.com) are therefore only URL-level indicators.
- **Botnet filter (IP/CIDR):** 54,321 lines, 6 comments, 0 invalid; 54,315 unique IP/CIDR indicators (IPv4/IPv6 incl. bracket-IPv6 and CIDR ranges). Header `Updated: 2026-12-21T00:02:58Z`; `Source: feodotracker.abuse.ch, stamparm/ipsum, binarydefense, Proofpoint emergingthreats, greensnow, threatview, myip.ms, firehol, ZEROF/ipextractor`.
- **Phishing.Database:** domains file 393,366 lines, 100 invalid, 15 duplicate domains; 387,785 unique domains. That file also carries 5,466 IP tokens; all of them are already in `phishing-IPs-ACTIVE.txt` (which has 7,129 IP lines, 0 invalid), so the IP union for this source stays 7,129. IP file adds 1,663 IPs not present in the domains file.
- **Blocklist Project:** `fraud.txt` 285,204 lines / 285,200 unique domains; `phishing.txt` 190,215 domains (header declares 190,215 — matches); `ransomware.txt` 1,904 (header declares 1,904 — matches); `scam.txt` 8,527 (header declares 8,527 — matches); `malware.ip` 20,907 IPs, but its header declares 456,254 network filters -> **header is stale/inconsistent** with the 20,922-line file; report the file count, not the header claim. Header dates: fraud Date 2026-07-20, phishing/ransomware Last modified 2026-07-06, scam Last modified 2026-07-18; repo archived, pushed 2026-10-27.
- **CERT Polska Warning List v2:** 130,970 parsed rows, 130,918 active and 52 removed-from-list rows (130,970 unique domains, 0 duplicate-domain rows, 0 invalid). InsertDate range 2026-06-21T05:53:31+00:00 .. 2026-12-21T03:58:40+00:00; largest removal date 2026-12-17T14:56:16+00:00. TSV-in-`.csv` with Polish headers (PozycjaRejestru, AdresDomeny, DataWpisu, DataWykreslenia) was mapped to register_position_id/domain/first_seen/last_seen/active.
- **Spamhaus DROP:** 1,763 IPv4 CIDR records, 0 invalid; prefix lengths /12../24; **15,240,960 IPv4 addresses covered (sum of CIDR sizes)**; list date 2026-12-21, header Last-Modified Thu, 17 Dec 2026 20:51:04 GMT, expires Mon, 21 Dec 2026 05:56:44 GMT. EDROP is merged into DROP (probe recorded).

### Deduped tables and overlaps

- `blocklist_domains.csv.gz`: **1,005,276 rows**; `blocklist_domains_union.csv.gz`: **980,931 unique domains** (24,345 duplicate source rows collapsed; 24,339 domains occur in >=2 sources). Unique-domain counts by category: fraud=285,200, malware-distribution=675, phishing=705,106, ransomware=1,904, scam=8,527.
- `blocklist_ips.csv.gz`: **85,914 rows**; `blocklist_ips_union.csv.gz`: **85,026 unique IP/CIDR indicators** (888 duplicate rows collapsed; 888 indicators in >=2 sources). Categories: botnet-c2=54,315, malicious-netblock=1,762, malware=20,907, malware-distribution=1,801, phishing-infra=7,129.
- Domain overlap pairs (top): blocklistproject:fraud ∩ cert-polska=20,120; blocklistproject:phishing ∩ phishing-database=3,843; blocklistproject:fraud ∩ blocklistproject:scam=221; blocklistproject:fraud ∩ phishing-database=81; blocklistproject:fraud ∩ blocklistproject:phishing=30; blocklistproject:phishing ∩ blocklistproject:scam=22.
- IP/CIDR overlap pairs (top): botnet-filter ∩ spamhaus-drop=796; blocklistproject:malware ∩ botnet-filter=45; botnet-filter ∩ urlhaus-filter=42; phishing-database ∩ urlhaus-filter=3; botnet-filter ∩ phishing-database=1; blocklistproject:malware ∩ phishing-database=1.

## Tor exit infrastructure

- `torbulkexitlist`: **1,347 unique IPs** from 1,347 non-empty lines, 0 invalid. (Check Tor's bulk list for current exit IPs.)
- Onionoo relay details: **10,822 relays** (`relays_published=2026-12-21 04:00:00`, version 8.0, build 89598ea); **3,174 relays carry the `Exit` flag**; 139 of those have no `exit_addresses` field; 3,036 exit-address entries collapse to **1,347 unique exit IPs**.
- Bulk vs Onionoo exit IP sets: overlap **1,340**; bulk-only **7**; Onionoo-only **7**; union **1,354** exit IPs. Normalized tables: `tor_exit_nodes.csv.gz` (3,174 rows) and `tor_exit_ips.csv.gz` (1,354 rows).
- Flag counts across all relays: Running=10,822, Valid=10,822, Fast=10,192, Stable=9,705, V2Dir=9,033, HSDir=7,321, Guard=5,941, Exit=3,174.

## Vulnerability metadata

### NVD CVE 2.0 feeds (NIST public domain)

| Feed | vulnerabilities rows | totalResults | count matches | feed timestamp | meta lastModifiedDate |
| --- | --- | --- | --- | --- | --- |
| recent | 5,253 | 5253 | yes | 2026-12-20T20:00:04.4734815 | 2026-12-20T20:00:05-05:00 |
| modified | 9,602 | 9602 | yes | 2026-12-20T20:00:08.7738205 | 2026-12-20T20:00:10-05:00 |
| 2025 | 45,775 | 45775 | yes | 2026-12-19T03:02:30.6596932 | 2026-12-19T03:02:42-05:00 |
| 2026 | 115,435 | 115435 | yes | 2026-12-20T03:00:05.9237428 | 2026-12-20T03:00:36-05:00 |

- **Total feed rows 176,065 -> 161,827 unique CVEs** (14,238 duplicate rows merged by CVE ID, newest `lastModified` kept; 9,524 CVEs appeared in >1 feed). Feed membership: 2025=45,775, 2026=115,435, modified=9,602, recent=5,253.
- Published range 2016-09-01T00:59:00.137 .. 2026-12-20T23:22:41.380; lastModified range 2025-02-08T01:15:07.947 .. 2026-12-20T23:27:24.613. Vulnerability status: Deferred=61,331, Analyzed=59,448, Awaiting Analysis=17,696, Modified=10,695, Received=8,061, Rejected=3,546, Undergoing Analysis=1,050.
  - Status counts include **Rejected=3,546** NVD records and many Deferred/Awaiting entries; filter `vuln_status` before scoring. `vuln_status` values above are raw upstream strings.
- CVSS selection: highest available version (4.0 > 3.1 > 3.0 > 2.0), preferring `type=Primary`. Version counts: 3.0=1,170, 3.1=101,831, 4.0=49,334, none=9,492. Severity counts: CRITICAL=15,836, HIGH=61,189, LOW=10,928, MEDIUM=64,300, NONE=82, none=9,492.
- 149,384 rows have CWE ids; 158,281 have >=1 reference; 478 rows carry CISA KEV fields (`cisaExploitAdd` etc.). No CPE configurations/affected arrays are stored (huge; out of scope).

### Enrichment join: NVD × KEV × EPSS × PoC metadata

- Reused existing extras sources (read-only): `normalized/extras/epss_scores.csv.gz` (431,160 rows, score_date 2026-12-20T12:00:21Z..2026-12-20T12:00:21Z) and `raw/extras/cisa-kev/known_exploited_vulnerabilities.json` (1,861 KEV entries; catalogVersion 2026.12.18, dateReleased 2026-12-18T19:46:51.5617Z).
- For the 161,827 NVD CVEs (2025-2026 + recent/modified): **158,273 have EPSS**, **476 are in KEV**, **5,725 have >=1 README PoC link**; 476 have both KEV+EPSS and 332 have KEV+EPSS+PoC. 1,385 KEV entries fall outside this 2025-2026 NVD set (older CVEs; join with extras for all KEV). Note: 478 NVD rows carry embedded CISA KEV fields vs 476 joined against the extras KEV snapshot (catalogVersion 2026.12.18; NVD feed 2026-12-20) -> a 2-CVE snapshot/revision difference, not a join error; treat KEV flags as snapshot-dependent.
- `cve_enrichment.csv.gz` columns: cve_id, published, last_modified, vuln_status, cvss_version, cvss_base_score, cvss_severity, cvss_vector, cwe_ids, reference_count, kev_added, kev_due_date, kev_ransomware, epss, epss_percentile, epss_date, poc_repo_count.

### OSV.dev exports

| Ecosystem | JSON entries | rows | withdrawn | invalid JSON | ID prefix counts |
| --- | --- | --- | --- | --- | --- |
| Go | 10,276 | 10,276 | 188 | 0 | GHSA=5,231, GO=5,018, MAL=26, OSV=1 |
| crates.io | 3,336 | 3,336 | 130 | 0 | GHSA=1,659, MAL=29, RUSTSEC=1,648 |
| Hackage | 42 | 42 | 0 | 0 | HSEC=42 |

- Total **13,654 advisories**; 13,643 distinct IDs across ecosystems (some GHSA IDs appear in both Go and crates.io); 7,094 carry a severity entry, 6,520 carry CWE ids; published range 2016-05-09T12:00:00Z..2026-12-20T02:57:19Z. Schema columns: id, ecosystem, summary, aliases, published, modified, withdrawn, severity, database_specific_severity, cwe_ids, affected_packages, affected_ecosystems, affected_package_count, reference_count.
- Licences: OSV docs/data.md per-ecosystem — Go export mixes GHSA (CC-BY 4.0), GO (CC-BY 4.0), MAL/OSV entries; crates.io mixes RUSTSEC (CC0 1.0), GHSA (CC-BY 4.0), MAL; Hackage is HSEC (CC0 1.0). npm (224.8 MB), PyPI (38.9 MB) and GIT (243.5 MB) exports were deferred for budget; Chainguard/Wolfi is CC-BY-NC-ND and was excluded.
- CVE Program `cvelistV5` was licence-checked (CVE Terms allow redistribution with MITRE copyright/licence notice) but is ~3.5 GB; deltaLog.json is 26.1 MB. It was deferred as duplicative of NVD 2025-2026 coverage and for raw budget.

## Threat-actor / technique metadata

### MITRE ATT&CK Enterprise STIX (v20.1, collection modified 2026-11-05)

Parsed 26,699 STIX objects: x-mitre-collection=1, campaign=57, course-of-action=268, intrusion-set=193, malware=750, tool=95, attack-pattern=867, x-mitre-matrix=1, x-mitre-tactic=15, x-mitre-analytic=1,773, x-mitre-data-component=109, x-mitre-data-source=38, x-mitre-detection-strategy=708, relationship=21,822, identity=1, marking-definition=1.

- `attack_techniques.csv.gz`: **867 techniques** (497 sub-techniques, 12 deprecated; all 867 have an ATT&CK ID).
- `attack_groups.csv.gz`: **193 intrusion sets** (all with Gxxxx ids; aliases/domains/description). `attack_software.csv.gz`: **845 objects** (750 malware, 95 tools). Campaigns 57, tactics 15.
- `attack_relationships.csv.gz`: **21,822 relationships** — uses=18,975, mitigates=1,477, subtechnique-of=481, detects=706, revoked-by=157, attributed-to=26. Derived tables: `attack_group_techniques.csv.gz` **4,815 group->technique pairs**; `attack_software_techniques.csv.gz` **11,608 software->technique pairs** (relationship `uses`).

### MISP galaxy clusters

- `misp_threat_actors.csv.gz`: **1,132 actors** (cluster version 362); 494 with country, 417 with synonyms, 1,113 with references. Top countries: CN=223, RU=84, IR=61, KP=26, PS=9, UA=8, TR=7, VN=6.
- `misp_mitre_intrusion_sets.csv.gz`: **197 ATT&CK group crosswalk rows** (cluster version 45; 197 with external_id, 195 with synonyms).
- `clusters/ransomware.json` was downloaded once (HTTP 200, 1,992,263 B) but the local environment immediately made the file unreadable and then removed it; it is excluded from raw/normalized outputs. This is an environment retention issue, not a licence one.

### PoC-in-GitHub README metadata (CC0 1.0; links only, no payloads)

- 13,133 README headings, 13,133 matched header patterns; **31,112 unique CVE->repo rows** for **13,133 CVE IDs** over **30,844 unique repos**; 0 non-GitHub URLs; listed dates 1999-09-29 .. 2026-12-20; 543 headings lack a date parenthetical (593 rows kept with blank `listed_date`).
- Top repo owners: googlesky=677, cveForge=238, RandomRobbieBF=185, HORKimhab=184, Nxploited=168, achrafzaryouh=164, oscerd=163, shoucheng3=113.

## Rejected / gated / deferred candidates (live HTTP evidence)

All rows below are live probes from this run (`raw/deep-intel/probes.jsonl`, 18 records, sha256 `bd955955082de324…`). Body prefixes are first ~600 bytes; full headers are in the probe record.

| Candidate | Probed URL | Observed HTTP evidence | Licence / ToS finding | Verdict |
| --- | --- | --- | --- | --- |
| abuse.ch URLhaus CSV export | https://urlhaus.abuse.ch/downloads/csv_online/ | HTTP 410; CL 283; read 283 B; LM 2026-12-09T16:29:55Z; ETag "11b-66235f8151d03"; body: `410 Gone: legacy URLhaus file exports are no longer available at this URL. Since 21 October 2026, abuse.ch fil` | abuse.ch ToS 3.1/3.2: 'Authenticated Users may access the Platforms for not-for-profit purposes, subject to usage limitations'; CC0 exception only for Feodo/SSLBL/YARAify (3.4). | rejected: retired export, Auth-Key required |
| abuse.ch MalwareBazaar CSV export | https://bazaar.abuse.ch/export/csv/recent/ | HTTP 410; CL 291; read 291 B; LM 2026-12-09T16:30:34Z; ETag "123-66235fa6dcf42"; body: `410 Gone: legacy MalwareBazaar file exports are no longer available at this URL. Since 21 October 2026, abuse.` | abuse.ch Terms of Use (https://abuse.ch/terms-of-use/). | rejected: retired export, Auth-Key required |
| abuse.ch ThreatFox CSV export | https://threatfox.abuse.ch/export/csv/recent/ | HTTP 410; CL 290; read 290 B; LM 2026-12-09T16:31:09Z; ETag "122-66235fc7fefcc"; body: `410 Gone: legacy ThreatFox file exports are no longer available at this URL. Since 21 October 2026, abuse.ch f` | abuse.ch Terms of Use (https://abuse.ch/terms-of-use/). | rejected: retired export, Auth-Key required |
| abuse.ch Feodo Tracker botnet C2 IP blocklist | https://feodotracker.abuse.ch/downloads/ipblocklist.txt | HTTP 200; CL 565; read 565 B; LM 2026-06-30T04:53:05Z; ETag "235-6557159bdc9f3"; body: `################################################################ # abuse.ch Feodo Tracker Botnet C2 IP Blockli` | abuse.ch ToS 3.4: Feodo Tracker, SSL Blacklist and YARAify are 'free to use without limitations according to Creative Commons principles (CC0) for both commercial and non-commercial purposes'. | not normalized: CC0, but dataset currently empty/stale |
| abuse.ch SSLBL botnet C2 IP blacklist | https://sslbl.abuse.ch/blacklist/sslipblacklist.txt | HTTP 200; CL 527; read 527 B; LM 2026-06-30T04:53:19Z; ETag "20f-655715a932bac"; body: `################################################################ # abuse.ch SSLBL Botnet C2 IP Blacklist (IPs ` | abuse.ch ToS 3.4: SSL Blacklist is CC0 for commercial and non-commercial use. | not normalized: deprecated list |
| OpenPhish public phishing feed | https://openphish.com/feed.txt | HTTP 200; CL 15,455; read 15,455 B; ETag "49b7e5e2f768d6f42a5cc8190b05c4f386f5a95118428a6082f1b6625da1712a"; body: `https://www.roblox.com.ss/users/7052906203/profile https://support-wallet-ledger-live-login-cd-five.vercel.app` | OpenPhish Terms: 'Services are provided solely for your personal use ... academic, independent, or personal research, provided that such research does not support your organization's business operations'; no commercial use; no distribution outside written permission. | rejected: personal/academic only - no commercial use or redistribution |
| PhishTank verified online phishing data dump | https://data.phishtank.com/data/online-valid.csv | HTTP 200; read 65,536 B; LM 2026-12-21T06:21:58Z; ETag W/"5eb908ce48833212ad1d30cd6713c1b5"; body: `phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target 9578815,https://allegro` | phishtank.org/terms.php: 'For current Cisco terms of service applicable to Phishtank please see: Cisco End User License Agreement'; archived 2006 OpenDNS terms: Data 'available for commercial use without charge' + CC BY-SA 2.5 footer. | not collected: current licence position ambiguous |
| FireHOL blocklist-ipsets licence file | https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/LICENSE | HTTP 404; CL 14; read 14 B; body: `404: Not Found` | firehol/blocklist-ipsets README: 'a few of these lists may have special licences attached. Before using them, please check their source site for any information regarding proper use.' | rejected: no blanket licence; README warns of special upstream licences |
| FireHOL firehol_level1.netset (example list) | https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset | HTTP 200; CL 73,572; read 65,536 B; ETag "bbd374b280b35f97137b4af5491e73967c0677e1871c4327624ddc0f22563b3f"; body: `# # firehol_level1 # # ipv4 hash:net ipset # # A firewall blacklist composed from IP lists, providing # maximu` | Same README statement; no repo LICENSE (HTTP 404). | not collected: mixed/unclear upstream licences (HTTP 200) |
| drb-ra/C2IntelFeeds repository | https://api.github.com/repos/drb-ra/C2IntelFeeds | HTTP 200; CL 5,334; read 5,334 B; LM 2026-12-18T22:57:28Z; ETag W/"297a48ca366c3bafd7677dbc3f76a03af7aaa2bf8fb9546ce86f46e4f6ac2bbf"; body: `{"id":189243571,"node_id":"MDEwOlJlcG9zaXRvcnkxODkyNDM1NzE=","name":"C2IntelFeeds","full_name":"drb-ra/C2Intel` | GitHub API license field null; no licence file identified. | rejected: no licence, ~22.9 GB repository |
| CVEProgram/cvelistV5 GitHub repository | https://api.github.com/repos/CVEProject/cvelistV5 | HTTP 200; CL 6,232; read 6,232 B; LM 2026-12-21T03:56:20Z; ETag W/"4c17fd0e042dd3ab2ce9894e5dc486aa3a8d017157f38aa65e6e91481405a8fa"; body: `{"id":457006774,"node_id":"R_kgDOGz1etg","name":"cvelistV5","full_name":"CVEProject/cvelistV5","private":false` | CVE Terms of Use: MITRE grants a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright licence to reproduce and distribute CVE, provided MITRE copyright designation and licence are reproduced. | deferred: licence OK (CVE Terms) but ~3.5 GB repo + duplicate with NVD |
| CVEProgram/cvelistV5 deltaLog.json | https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json | HTTP 200; CL 26,149,641; read 65,536 B; ETag "f998a047071c14eb643d3d7381de3a83a237b53784c81f82b316b70d9a0a3503"; body: `[ { "fetchTime": "2026-12-21T06:05:54.160Z", "numberOfChanges": 62, "new": [ { "cveId": "CVE-2026-137788", "cv` | Same CVE Program Terms of Use (royalty-free with attribution). | deferred: 26.1 MB delta log; overlap with NVD |
| OSV.dev npm ecosystem export | https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip | HTTP 200; CL 224,759,022; read 0 B; LM 2026-12-21T05:33:29Z; ETag "52937fedb45587d11dcb75a9db9b8535"; body: `` | OSV docs/data.md licence table (GitHub Advisory DB CC-BY 4.0, npm advisories). | deferred: 224.8 MB export exceeds remaining raw budget |
| OSV.dev PyPI ecosystem export | https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip | HTTP 200; CL 38,897,144; read 0 B; LM 2026-12-21T04:33:42Z; ETag "1722d3f72cfd88699bbe83b198267801"; body: `` | OSV docs/data.md: PyPI Advisory Database CC-BY 4.0; Python Software Foundation Database CC-BY 4.0. | deferred: 38.9 MB export kept out for budget |
| OSV.dev GIT ecosystem export | https://osv-vulnerabilities.storage.googleapis.com/GIT/all.zip | HTTP 200; CL 243,474,524; read 0 B; LM 2026-12-21T06:03:36Z; ETag "f067d3a9819898734cd57a6a321c6e40"; body: `` | OSV docs/data.md licence table. | deferred: 243.5 MB export exceeds budget |
| Proofpoint / Emerging Threats compromised-IPs blocklist | https://rules.emergingthreats.net/blockrules/compromised-ips.txt | HTTP 200; CL 25,965; read 25,965 B; LM 2026-12-18T22:14:26Z; ETag "6b25b042-656d"; body: `101.32.189.19 101.32.240.31 101.32.241.122 101.33.81.189 101.35.218.172 101.36.114.181 101.36.118.49 101.36.11` | botnet-filter README credits Proofpoint Emerging Threats without stating a licence; ET Open ruleset licence not independently verified in this run. | not separately collected: upstream licence not verified |
| MISP galaxy ransomware cluster JSON | https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json | HTTP 200; CL 1,992,263; read 65,536 B; ETag "6d00d8eddfa3482e939bc96623a2ada0c5b8703754803d5e80e194aead95af8e"; body: `{ "authors": [ "https://docs.google.com/spreadsheets/d/1TWS238xacAto-fLKh1n5uTsdijWdCEsGIM0Y0Hvmc5g/pubhtml", ` | MISP galaxy README dual licence CC0 1.0 or BSD-2-Clause. | not retained: downloaded file was unreadable/removed by this environment |
| Spamhaus EDROP list | https://www.spamhaus.org/drop/edrop.txt | HTTP 200; CL 277; read 277 B; LM 2026-12-21T05:56:44Z; body: `; This list has been merged into https://www.spamhaus.org/drop/drop.txt ; Spamhaus EDROP List 2026/12/21 - (c)` | Spamhaus DROP Fair Use Policy: DROP is free for any use; credit/© retention requested. | not separately collected: merged into DROP |

Additional rejections already documented in `reports/extras.md` / `manifests/scout-probes.jsonl` (urlscan.io, Cloudflare Radar, OpenINTEL, Chrome UX, Rapid7, HTTP Archive bulk, etc.) were not re-run here; they remain excluded.

## Licence audit notes and caveats

- **NVD / NIST:** public domain under 17 U.S.C.; the NVD asks products using its API to display "This product uses data from the NVD API but is not endorsed or certified by the NVD." No endorsement is implied. NVD's terms page is an Angular app; the quoted text was extracted from its live JS bundle (snapshot: `_evidence/license_quotes.txt`).
- **CVE Program:** MITRE grants a perpetual, worldwide, royalty-free copyright licence to reproduce/redistribute CVE, provided MITRE's copyright designation and licence are reproduced and CVE is not modified. No cvelistV5 bulk data was redistributed here.
- **MITRE ATT&CK:** licence requires reproducing MITRE's copyright designation and licence; `LICENSE.txt` is kept in the raw dataset. ATT&CK is a trademark of The MITRE Corporation; no endorsement is implied.
- **CERT Polska Warning List:** the live data-usage policy allows any user to use the list for any purpose, including commercial, with no attribution required and no warranty; it is a public policy statement rather than an SPDX licence. This is a Polish-targeted phishing list; it was treated as licence-clear.
- **Tor Metrics data:** CC0 1.0 per metrics.torproject.org; graphs are CC BY 3.0 US but no graphs are included.
- **Spamhaus DROP:** DROP page says the list is 'free for any use', at no cost regardless of business type, and asks for credit to Spamhaus Project with the date/© text retained. That attribution request is honoured by keeping `drop.txt` byte-identical (its header carries the ©/date) and by this notice. Other Spamhaus commercial datasets are not used.
- **urlhaus-filter:** repository CC0 1.0/MIT; upstream URLhaus is CC0 per its README. README states it is not endorsed by abuse.ch. The direct abuse.ch URLhaus export is gated by Auth-Key/fair-use ToS; only the open-source derived filter is redistributed here.
- **botnet-filter (caveat):** repository licence is CC0 1.0/MIT. README explicitly licenses Feodo Tracker (CC0), IPsum (Unlicense) and IPEx DBL (Apache-2.0), but also credits Binary Defense, Proofpoint Emerging Threats, GreenSnow, Threatview.io, Myip.ms, FireHOL and dibdot banip without an explicit upstream licence in the README. We rely on the repository's CC0/MIT grant for the compilation; re-users with strict upstream-provenance requirements should treat those six credited sources as unaudited. Feodo's own CC0/empty status and abuse.ch's fair-use ToS further support the CC0 upstream component.
- **Blocklist Project:** repository LICENSE is the Unlicense (public domain), while several list headers say 'License: MIT' (another permissive licence). Repo is archived (pushed 2026-10-27); headers show the data is ~5 months old at collection (2026-07-06..2026-07-20) and `malware.ip`'s declared count (456,254) contradicts its 20,922-line body. Treat as stale snapshot; `abuse.txt` (12,905,916 B) and `malware.txt` (72,161,681 B) were not downloaded for budget reasons.
- **phishing-filter audit:** the repo's filters are CC BY-SA 4.0, but its sources are OpenPhish, IPThreat and PhishTank. OpenPhish's terms are personal/academic-only, prohibit commercial use and prohibit redistribution without written consent; therefore the blocklist data was **rejected** even though the repository code is CC/MIT. Only README/LICENSE audit evidence is kept.
- **PhishTank:** the live terms page now points to Cisco's current EULA and labels the old OpenDNS licence text (CC BY-SA 2.5 footer, data available for commercial use without charge) as 'Archived Terms of Use'. Because the current governing terms are the Cisco EULA and no unambiguous redistribution grant was found, the 7.9 MB bulk dump was **not collected**.
- **abuse.ch:** URLhaus/MalwareBazaar/ThreatFox exports are gated (Auth-Key, authenticated non-profit fair use since 2026-10-21); Feodo Tracker, SSL Blacklist and YARAify are CC0 per ToS 3.4, but Feodo's datasets are currently empty (5 stale IPs, last updated 2026-03-04) and SSLBL's IP list was deprecated 2025-01-03. No abuse.ch raw feeds were collected; the CC0-derived urlhaus-filter is included.
- **FireHOL blocklists:** no blanket repo licence; README warns that some aggregated lists carry special upstream licences. Excluded entirely (lead also instructed to avoid FireHOL); no FireHOL files were downloaded.
- **OSV / NVD output caveats:** OSV Go export includes GHSA + GO + MAL identifiers; crates.io includes RUSTSEC + GHSA + MAL; Hackage is HSEC. Only licence-clear ecosystems were selected; OSV exports include withdrawn records (flagged in the table) and we do not include the full advisory `details` text. NVD CVSS is a single 'best available' metric (Primary preferred).
- **PoC links are metadata only:** we did not fetch any linked repository or exploit payload; link presence is not a guarantee of a working/unique PoC, and dates come from README headings (543 headings with no date are blank).
- **Shared-host caveat for blocklists:** blocklist entries identify reported malicious infrastructure, not ownership. Many entries are shared hosting/CDN addresses (URLhaus URL rules are dominated by raw.githubusercontent.com/github.com). Do not block/attribute without independent validation; treat hits as enrichment leads.

## Normalized outputs

| File (normalized/deep-intel/) | Rows | Bytes (gzip) | SHA-256 prefix |
| --- | --- | --- | --- |
| attack_campaigns.csv.gz | 57 | 17,043 | ce468a2956c238f7… |
| attack_group_techniques.csv.gz | 4,815 | 29,398 | 8c72417da8611b95… |
| attack_groups.csv.gz | 193 | 45,657 | b4a464e48fe1e9fc… |
| attack_relationships.csv.gz | 21,822 | 541,863 | c0dc6c637b33eace… |
| attack_software.csv.gz | 845 | 126,204 | c0f8b7afd46e7d4c… |
| attack_software_techniques.csv.gz | 11,608 | 70,996 | f759049723697faa… |
| attack_tactics.csv.gz | 15 | 3,836 | 988ef41eac2c7d13… |
| attack_techniques.csv.gz | 867 | 394,394 | 92744e70fc6cb43a… |
| blocklist_domains.csv.gz | 1,005,276 | 9,282,198 | 1d7a1a972d22a6e9… |
| blocklist_domains_union.csv.gz | 980,931 | 9,286,024 | a9a528f83699b5eb… |
| blocklist_ips.csv.gz | 85,914 | 403,658 | 5f3002e9830640a4… |
| blocklist_ips_union.csv.gz | 85,026 | 384,171 | 7923e8deaade1452… |
| cert_polska_domains.csv.gz | 130,970 | 2,209,644 | be6837552ac85328… |
| cve_enrichment.csv.gz | 161,827 | 4,035,732 | b9a48a31ffe48b40… |
| misp_mitre_intrusion_sets.csv.gz | 197 | 163,247 | f5253195174e82e5… |
| misp_threat_actors.csv.gz | 1,132 | 389,569 | ed3e99e4b2348c54… |
| nvd_cves.csv.gz | 161,827 | 25,720,294 | 75f69918a4b3ecbb… |
| osv_advisories.csv.gz | 13,654 | 1,057,271 | 7fed6ad16c1e248f… |
| poc_repos.csv.gz | 31,112 | 704,233 | 153825f1e7a6ab7d… |
| spamhaus_drop.csv.gz | 1,763 | 23,528 | f33646b5ce87574c… |
| tor_exit_ips.csv.gz | 1,354 | 84,289 | e56be34f3b259917… |
| tor_exit_nodes.csv.gz | 3,174 | 191,673 | a5227b11ec54e896… |
| urlhaus_filter_urls.csv.gz | 256,629 | 4,431,397 | c31ecc5a55130277… |

Columns by table:

- `blocklist_domains.csv.gz`: domain, source, category, label, status, first_seen, last_seen. `blocklist_domains_union.csv.gz`: domain, sources, categories, source_count, first_seen, last_seen.
- `blocklist_ips.csv.gz`: indicator, indicator_type (ip|cidr), source, category, label, status. `blocklist_ips_union.csv.gz`: indicator, indicator_type, sources, categories, source_count.
- `urlhaus_filter_urls.csv.gz`: host, host_type, url_path, adblock_rule, source, category.
- `cert_polska_domains.csv.gz`: domain, register_position_id, first_seen, last_seen, active. first_seen = InsertDate (when listed); last_seen = DataWykreslenia (removal from the list; blank if active) — these are list-lifecycle timestamps, not observation/compromise timestamps.
- `tor_exit_nodes.csv.gz`: fingerprint, nickname, country, country_name, as, as_name, first_seen, last_seen, version, consensus_weight, flags, exit_addresses, or_addresses, verified_host_names. `tor_exit_ips.csv.gz`: ip, sources, onionoo_fingerprints, country, as, in_onionoo, in_torbulkexitlist.
- `spamhaus_drop.csv.gz`: cidr, prefix_len, start_ip, end_ip, ip_count, sbl_id, list_date.
- `nvd_cves.csv.gz`: cve_id, source_identifier, published, last_modified, vuln_status, description_en, cvss_version, cvss_base_score, cvss_severity, cvss_vector, cvss_source_type, cvss_source, cwe_ids, reference_count, cisa_exploit_add, cisa_action_due, cisa_vulnerability_name, cisa_required_action.
- `cve_enrichment.csv.gz`: cve_id, published, last_modified, vuln_status, cvss_version, cvss_base_score, cvss_severity, cvss_vector, cwe_ids, reference_count, kev_added, kev_due_date, kev_ransomware, epss, epss_percentile, epss_date, poc_repo_count.
- `osv_advisories.csv.gz`: id, ecosystem, summary, aliases, published, modified, withdrawn, severity, database_specific_severity, cwe_ids, affected_packages, affected_ecosystems, affected_package_count, reference_count.
- `attack_techniques.csv.gz`: technique_id, name, stix_id, is_subtechnique, tactics, platforms, domains, deprecated, revoked, created, modified, external_reference_count, description. `attack_groups.csv.gz` and `attack_software.csv.gz`: ATT&CK external id, name, stix_id, aliases, platforms/domains, flags, dates, description. `attack_campaigns.csv.gz`, `attack_tactics.csv.gz`, `attack_relationships.csv.gz`, `attack_group_techniques.csv.gz`, `attack_software_techniques.csv.gz` similarly.
- `misp_threat_actors.csv.gz`: actor, description, country, synonyms, refs, related, uuid, attribution_confidence, suspected_state_sponsor, incident_type, target_category, suspected_victims, name_attribution. `misp_mitre_intrusion_sets.csv.gz`: actor, external_id, description, synonyms, refs, related, uuid.
- `poc_repos.csv.gz`: cve_id, listed_date, repo_url, repo_owner, repo_name, link_text.

Sample rows:

```text
blocklist_domains: domain=0utpusetup.tos-cn-shanghai.volces.com; source=urlhaus-filter; category=malware-distribution; status=online-listed ...
blocklist_domains_union: domain=0-0-----------------------------------------------------------0.com; sources=blocklistproject:fraud; categories=fraud; source_count=1
cert_polska_domains: domain=0-ilxrc-w285.p9bckp.sbs; register_position_id=665069; first_seen=2026-08-12T12:22:21+00:00; last_seen=; active=yes
tor_exit_nodes: nickname=Quintex152; fingerprint=0008D9640FE4947F73E355F67E20C2D290BBC72C; country=us; as=AS62744; as_name=Quintex Alliance Consulting; first_seen=2026-07-03 01:00:00; flags=Exit|Fast|Guard|HSDir|Running|Stable|V2Dir|Valid
nvd_cves: cve_id=CVE-2003-20002; published=2026-12-14T15:17:54.327; vuln_status=Deferred; cvss_version=4.0; cvss_base_score=4.8; cvss_severity=MEDIUM; cwe_ids=CWE-121
cve_enrichment: cve_id=CVE-2003-20002; published=2026-12-14T15:17:54.327; last_modified=2026-12-17T21:55:56.113; vuln_status=Deferred; cvss_version=4.0; cvss_base_score=4.8; cvss_severity=MEDIUM; cvss_vector=CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:L/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI; cwe_ids=CWE-121; reference_count=8; kev_added=; kev_due_date=; kev_ransomware=; epss=0.00216; epss_percentile=0.12373; epss_date=2026-12-20T12:00:21Z; poc_repo_count=0
osv_advisories: id=GHSA-227x-7mh8-3cf6; ecosystem=Go; summary=Gardener provider extensions vulnerable to code injection when Terraform is used for infrastructure ; aliases=CVE-2025-59823|GO-2025-3981; affected_package_count=4
attack_techniques: technique_id=T1001; name=Data Obfuscation; tactics=command-and-control; platforms=ESXi|Linux|macOS|Windows; deprecated=no
misp_threat_actors: actor= Stealth Mango and Tangelo ; country=PK; synonyms=; attribution_confidence=50
poc_repos: cve_id=CVE-1999-0016; listed_date=1999-09-29; repo_url=https://github.com/Pommaq/CVE-1999-0016-POC; repo_owner=Pommaq; repo_name=CVE-1999-0016-POC; link_text=Pommaq/CVE-1999-0016-POC
```

## Verification and reproducibility

- **Raw provenance:** 59 records in `raw/deep-intel/provenance.jsonl`; every raw file exists with the recorded byte count and SHA-256. Primary artifact hashes are in the table above; all raw file hashes are in provenance.
- **Normalized files:** 23 files checked (bytes + SHA-256 recorded in `normalized/deep-intel/manifest.json`); failures: 0. `verify` result: **PASS** (166 assertions).
- **Raw budget:** raw tree **239,940,824 B** / 250,000,000 B = **96.0%**; budget OK = True.
- **NVD meta:** all four `.meta` sha256/size pairs matched the uncompressed feed payload (table above). All four gzip feeds parsed as JSON and `len(vulnerabilities) == totalResults` for every feed.
- **Count reconciliation:** blocklist domain rows = urlhaus-filter 675, blocklistproject:fraud 285,200, blocklistproject:phishing 190,215, blocklistproject:ransomware 1,904, blocklistproject:scam 8,527, phishing-database 387,785, cert-polska 130,970 = 1,005,276 rows -> 980,931 unique domains. IP/CIDR rows = urlhaus-filter 1,801, botnet-filter 54,315, phishing-database 7,129, blocklistproject:malware 20,907, spamhaus-drop 1,762 = 85,914 -> 85,026 unique. URL rules 256,629 = parsed unique URL rules. CERT rows 130,970 = raw data rows. NVD 176,065 feed rows - 14,238 duplicates = 161,827 unique. OSV 13,654 rows; PoC 31,112 rows / 13,133 headings.
- **Reproduce:** `python3 scripts/collect_deep_intel.py` (reuse verified raw, renormalize, re-probe) or `--refresh` (re-download; upstream sizes/dates can change, then hashes change), `--skip-probes` (keep existing probes.jsonl), `--fetch-only`, `--skip-report`, or `--verify-only` (re-hash everything against the manifest/provenance without network).

## Limitations / notes

- Feeds are snapshots: NVD/URLhaus/botnet/CERT Polska update hourly/daily; re-running `--refresh` later changes hashes and counts. All counts here are exact for the recorded fetch timestamps.
- Blocklist feeds were not live-validated (no domain/IP resolution or reputation check); false positives and sinkholed/parked domains are inherent. Some sources are archived/stale (Blocklist Project) or geographically targeted (CERT Polska).
- URLhaus URL rules are ad-block rules (`||host/path^$all`), not normalized URLs with scheme; `adblock_rule` preserves the exact upstream rule and `url_path` gives the path for enrichment. Host-level union uses only the domain-based AGH list.
- Co-occurrence/overlap counts are set intersections on normalised strings; no fuzzy matching on IDNs/punycode/uppercase beyond lower-casing and trailing-dot stripping. IP/CIDR strings are kept canonicalized but not network-expanded for overlap counts.
- MISP ransomware cluster and cvelistV5/OSV npm/PyPI/GIT and several blocklists were deliberately not retained (environment/block-size/budget). See the rejected/deferred table for exact evidence.

