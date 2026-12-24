# IP / ASN / RDAP / cloud-range datasets — snapshot 2026-12-20 UTC, audited 2026-12-21 UTC

Raw inputs live under `raw/ipasn/` with provenance in `raw/ipasn/provenance.json` (15 records). Normalized outputs live under `normalized/ipasn/`, with aggregates in `normalized/ipasn/summary.json` and an inventory in `normalized/ipasn/manifest.json`.

The initial 13 raw files were fetched 2026-12-20 19:56:38–21:54:27 UTC. On 2026-12-21 an audit added `raw/ipasn/iana_as_numbers_2.csv` and `raw/ipasn/iptoasn_homepage.html` (fetched 2026-12-21T07:08:13Z), added `license_note` (and where available `license_url`) to every provenance record, and fixed the fetch-time text in this report. The original 13 raw files were not modified: their bytes, SHA-256, `Last-Modified`, and `fetched_at_utc` values match the prior provenance. The collector was re-run at 2026-12-21T07:08:24Z and completed without errors; see **Audit delta** below.

## IP-to-ASN (iptoasn.com)

Raw sources (both HTTP 200, `Last-Modified` **Sun, 01 Nov 2026 09:38:43 GMT**):

- `raw/ipasn/ip2asn-v4-u32.tsv.gz` — fetched 2026-12-20T19:56:38Z, **9,439,400 bytes**, SHA-256 `792035e6d9780e603128d41d7b0bfde31c7a9646b64f9ac2dd96d717e8813297`.
- `raw/ipasn/ip2asn-v6.tsv.gz` — fetched 2026-12-20T19:57:00Z, **2,258,661 bytes**, SHA-256 `fcb95a83b58114873c87fdad6a92807c50818acc22df8b2c7a8bb00871907495`.
- `raw/ipasn/iptoasn_homepage.html` — homepage snapshot fetched 2026-12-21T07:08:13Z, HTTP 200, 14,837 bytes, SHA-256 `ab4d5848a610cb22e7175737c738363026f31389714a4a9f2262cadf7eda83b4`, `Last-Modified` Tue, 11 Aug 2026 11:13:44 GMT. It records the license footer, the "Updated hourly" claim, and the list of offered downloads.

The homepage says "Free IP to ASN & Country mapping database. Updated hourly." and its footer says "Licensed under Public Domain (PDDL v1.0)" with a link to the [PDDL 1.0 deed](https://opendatacommons.org/licenses/pddl/1.0/). The files' measured `Last-Modified` was **2026-11-01 09:38:43 GMT** when fetched on 2026-12-20 (49.4 days / ~7 weeks earlier); the homepage snapshot fetched on 2026-12-21 still carried the same hourly-update claim. Treat the hourly claim with caution and re-check freshness at use time.

### ASN names / AS_description

The homepage offers no standalone ASN-name download — only the `ip2asn-v4`, `ip2asn-v4-u32`, `ip2country-v4`, `ip2country-v4-u32`, `ip2asn-v6`, `ip2country-v6`, and `ip2asn-combined` files. AS names/descriptions are embedded in the fifth column, `AS_description`, of the `ip2asn` files and are carried into the normalized `as_name` column under the same PDDL terms. No separate external ASN-name source was used.

Validation of the raw TSV: the files have **no header row**; the documented field order is `range_start range_end AS_number country_code AS_description` and every line has exactly 5 tab-separated fields. All 459,655 allocated IPv4 rows and all 119,798 allocated IPv6 rows (579,453 total) have a non-empty `AS_description` and country code; 0 are missing. ASN-0 rows carry the literal upstream values `country=None` and `as_name=Not routed`. These descriptions are iptoasn's BGP-derived labels, not an independently verified registry name source; use RDAP/WHOIS for authoritative holder data.

### Normalized schema

- `normalized/ipasn/ipasn_v4.tsv.gz`: header `start_u32, end_u32, start_ip, end_ip, cidrs, asn, country, as_name`; **540,291 data rows** (540,292 lines incl. header); 16,433,791 gzip bytes (63,428,526 uncompressed).
- `normalized/ipasn/ipasn_v6.tsv.gz`: header `start_ip, end_ip, cidrs, asn, country, as_name`; **178,858 data rows** (178,859 lines incl. header); 4,540,981 gzip bytes (27,823,795 uncompressed).

`start_*` / `end_*` are inclusive. `start_u32`/`end_u32` are unsigned 32-bit integers and `start_ip`/`end_ip` are dotted quads for IPv4; IPv6 uses textual addresses and has no u32 columns. `cidrs` is a semicolon-separated minimal CIDR decomposition of the inclusive range (`ipaddress.summarize_address_range`). Every one of the 719,149 normalized rows re-expands to exactly its inclusive range size; 0 bad rows, 0 overlaps, and 0 gaps between rows. Very large ranges produce long `cidrs` fields (the largest normalized IPv6 row expands to 121 CIDRs); this is expected. `asn=0` rows are upstream "Not routed"/unallocated ranges and are retained, not discarded.

### IPv4 aggregates

| Metric | Value |
|---|---:|
| Ranges | 540,291 |
| Allocated (`asn != 0`) ranges / addresses | 459,655 / 3,133,671,387 |
| ASN 0 (not routed) ranges / addresses | 80,636 / 607,647,525 |
| Total addresses in rows | 3,741,318,912 |
| Coverage of all 2^32 IPv4 space | **87.1094%** |
| Allocated share of all IPv4 space | **72.9615%** |
| First / last covered address | 1.0.0.0 / 223.255.254.255 |
| Unique nonzero ASNs / distinct upstream country codes | 79,396 / 242 |
| Bad rows / overlaps / gaps inside the covered span | 0 / 0 / 0 |

Coverage is `(allocated + ASN-0 addresses) / 2^32`. It is address-space coverage of rows, **not** a claim that 87.11% of IPv4 is routed, allocated, or reachable. The 12.8906% without a row is `0.0.0.0/8`, `223.255.255.0/24`, and `224.0.0.0/3` (553,648,384 addresses; the latter includes multicast/reserved/broadcast space). Rows are contiguous between 1.0.0.0 and 223.255.254.255.

Country codes are upstream labels, not a canonical country list: 242 distinct codes carry allocated IPv4 space and include `Unknown` (697 rows / 864,146 addresses); IPv6 has 225 codes including `Unknown` (55 rows).

Top countries by allocated IPv4 addresses: US 1,362,791,673; CN 292,235,135; JP 161,326,399; DE 113,403,669; KR 107,394,174. Top ASNs: AS749 (DNIC-AS-00749 / United States Department of Defense, 222,038,272 addresses), AS16509 (AMAZON-02 / Amazon.com, Inc., 157,393,150), AS4134 (CHINANET-BACKBONE, 99,036,416). The top-15 country, ASN, and organisation-description arrays are in `summary.json`.

### IPv6 aggregates

| Metric | Value |
|---|---:|
| Ranges | 178,858 |
| Allocated (`asn != 0`) ranges | 119,798 |
| ASN 0 ranges | 59,060 |
| Coverage of 2^128 space (all rows) | **99.8458885821%** |
| Allocated share of 2^128 space | **0.004044888%** |
| Unique nonzero ASNs / distinct upstream country codes | 37,728 / 225 |
| Bad rows / overlaps | 0 / 0 |
| Gaps | 1 gap: `::2` through `64:ff9b::ffff:ffff` |

The 99.8458885821% is the mathematical share of the full 128-bit address space present in any row (allocated or ASN 0); it is dominated by very large ASN-0/special-use ranges. The single gap between `::1` and `64:ff9b::1:0:0` covers IPv4-mapped, NAT64, discard/special-use and other reserved blocks. Neither figure is a utilization or routability measure. Top countries by allocated IPv6 addresses: US, CN, DE, JP, BR. Top ASNs: AS3320 (DTAG Deutsche Telekom AG), AS17676 (GIGAINFRA / SoftBank Corp.), AS7922 (COMCAST-7922 / Comcast Cable Communications, LLC).

## IANA and RDAP bootstrap

Raw: `iana_ipv4_address_space.csv`, `iana_as_numbers_1.csv`, `iana_as_numbers_2.csv`, and `rdap_{dns,ipv4,ipv6,asn}.json` in `raw/ipasn/`.

IANA's AS-number registry is published as two CSV tables on <https://www.iana.org/assignments/as-numbers/as-numbers.xhtml>:

- `iana_as_numbers_1.csv` — 16-bit AS numbers, `https://www.iana.org/assignments/as-numbers/as-numbers-1.csv`; 8,037 bytes, Last-Modified Tue, 13 Oct 2026 20:07:16 GMT, fetched 2026-12-20T19:57:09Z.
- `iana_as_numbers_2.csv` — 32-bit AS numbers, `https://www.iana.org/assignments/as-numbers/as-numbers-2.csv`; 7,687 bytes, Last-Modified Tue, 13 Oct 2026 20:07:16 GMT, fetched 2026-12-21T07:08:13Z.

Normalized outputs:

- `normalized/ipasn/iana_ipv4_prefixes.csv.gz` — header `prefix, designation, date, whois, rdap, status, note`; **256 data rows** (257 lines incl. header): 129 ALLOCATED, 92 LEGACY, 35 RESERVED; gzip 1,955 bytes (23,085 uncompressed). Raw `iana_ipv4_address_space.csv` is 23,323 bytes, fetched 2026-12-20T19:57:08Z, Last-Modified 2026-10-13 20:06:55 GMT.
- `normalized/ipasn/iana_as_assignments.csv.gz` — header `registry, number, range_start, range_end, description, whois, rdap, reference, registration_date`; **174 data rows** (175 lines incl. header; gzip 2,853 bytes / 19,029 uncompressed), combining the **88-row 16-bit table** and the **86-row 32-bit table**. All 174 descriptions are non-empty; 122 registration dates are non-empty (45 in 16-bit, 77 in 32-bit); 0 unparseable AS-number ranges. Multi-line quoted RDAP fields are flattened to single spaces.
- Each source table is contiguous and non-overlapping within its own claimed bounds (16-bit: 0–65,535; 32-bit: 0–4,294,967,295) with 0 gaps/overlaps. The 32-bit table's first row, `0-65535`, is a pointer to `See Sub-registry 16-bit AS numbers`; it is retained. When joining an ASN to its RIR responsibility, prefer the 16-bit rows for 0–65535 and the 32-bit rows for >=65536, or filter the pointer row explicitly. IANA records top-level RIR-assigned blocks, not every ASN holder or allocated prefix.

RDAP bootstrap files are preserved raw (fetched 2026-12-20 19:57:11–19:57:14 UTC, all HTTP 200). Parsed summary:

| Registry | Publication | Service groups | Resource keys in groups | Endpoint URLs |
|---|---|---:|---:|---:|
| DNS | 2026-12-02T20:00:03Z | 594 | 1,205 | 594 |
| IPv4 | 2019-06-07T19:00:02Z | 5 | 221 | 7 |
| IPv6 | 2024-11-01T22:00:01Z | 5 | 34 | 7 |
| ASN | 2026-06-01T20:00:01Z | 5 | 159 | 7 |

RDAP bootstrap rows are intentionally sparse metadata/pointers, not query results. The IPv4 bootstrap publication is dated 2019-06-07 and may lag current allocation changes; RDAP responses are authoritative at query time.

### IANA licensing note

IANA's [Joint Statement on Copyright Rights in the Protocol Registries](https://www.iana.org/help/licensing-terms) says IANA/IETF intend protocol registries to be freely usable by any party for any purpose. It defines Protocol Registries as technical registry data linked from IANA Protocols/IETF Assignments; the IPv4 address-space and AS-number registries here sit under IANA Numbers. Do not treat that statement as an explicit open-data license finding for every numbers registry; verify IANA terms before bulk redistribution. `license_note` and `license_url` fields on the IANA provenance records record this caveat.

## Cloud provider IP ranges

**License caveat:** these are publicly served operational range files, but no explicit open-data license was found in the files or their download/landing pages. Attribute the provider and verify current provider terms before redistribution or commercial use. They are included as first-party operational snapshots for enrichment. The provenance records carry the same caveat in `license_note`.

Normalized `normalized/ipasn/cloud_ranges.csv.gz` — header `provider, source_group, cidr, ip_version, scope, service, region, network_border_group`; **19,181 data rows** (19,182 lines incl. header; 121,486 gzip bytes, 1,402,033 uncompressed), all CIDRs parse as valid networks. Provider rows are kept as source rows (not deduplicated): the same CIDR can appear under multiple service/region groups.

| Provider | Source snapshot | Rows | IPv4 / IPv6 rows | Unique CIDRs | IPv4 address sum across rows* |
|---|---|---:|---:|---:|---:|
| AWS | `createDate` 2026-12-20-12-47-05, syncToken 1797770825 | 17,990 | 10,898 / 7,092 | 11,623 | 188,824,963 |
| GCP | `creationTime` 2026-12-20T06:14:00.286821 (as stored), syncToken 1797776040286 | 1,169 | 1,074 / 95 | 1,169 | 19,415,680 |
| Cloudflare | `ips-v4` / `ips-v6` (both fetched 2026-12-20; Last-Modified 2026-12-20) | 22 | 15 / 7 | 22 | 1,524,736 |
| **Total** | | **19,181** | | | |

\* Address sums are row-wise totals and can double-count a CIDR repeated under multiple service/region groups or tags; they are coverage indicators, not deduplicated address counts.

AWS top service groups by prefix rows: AMAZON 9,493; EC2 4,523; S3 1,154; ROUTE53_RESOLVER 638; IVS_REALTIME 254; CLOUDFRONT 252; API_GATEWAY 216. AWS raw snapshot: 17,990 rows (10,898 `prefixes` + 7,092 `ipv6_prefixes`). GCP raw snapshot: 1,169 prefixes, each one IPv4 or IPv6 prefix. Cloudflare raw: 15 IPv4 prefixes and 7 IPv6 prefixes.

### Azure Service Tags (added after the initial cloud pass)

- Raw: `raw/ipasn/azure_service_tags.json` — `ServiceTags_Public_20261214.json`, fetched 2026-12-20T21:54:27Z, HTTP 200, 4,511,266 bytes, `Last-Modified` **Wed, 16 Dec 2026 12:24:11 GMT**, SHA-256 `511f57b354e0ff652915f03a6d0d1470729466c9d38f80cf02d44239aa06216c`; `changeNumber` **431**, cloud `Public`, **3,398** Service Tag objects.
- Normalized: `normalized/ipasn/azure_ranges.csv.gz` — header `tag_name, region, region_id, platform, system_service, ip_version, cidr, change_number`; **100,883 data rows** (100,884 lines incl. header; 595,387 gzip bytes): 73,325 IPv4 + 27,558 IPv6, **65,161 distinct CIDRs**, 0 invalid prefixes, 0 empty tags. IPv4 address sum across rows 122,009,518 (overlaps across tags not deduplicated; same caveat as above).
- Top Service Tags by prefix rows: AzureMonitor 3,201; MicrosoftCloudAppSecurity 2,299; AzureCloud 2,258; LogicApps 1,921; AzureDatabricksServerless 1,822; AzureCloud.eastus2 1,539; PowerPlatformInfra 1,535; Sql 1,517.
- License caveat: Azure Service Tags are publicly published operational range data from Microsoft, but no explicit open-data license was found on the Microsoft Download Center page (generic Terms of Use only). Attribute Microsoft and verify current terms before redistribution or commercial use.

## Provenance, verification, and reproduction

- `raw/ipasn/provenance.json` has **15 records**, one per raw file. Each record contains `source_url`, `local_path`, `fetched_at_utc`, `http_status`, `final_url`, `content_type`, `last_modified`, `etag` (where returned), `bytes`, `sha256`, and `license_note`; 10 records also carry `license_url` (iptoasn/PDDL and IANA terms pages).
- All 15 raw files returned HTTP 200 and match the byte counts and SHA-256 hashes in `raw/ipasn/provenance.json` (full table below). Raw files are stored byte-for-byte as served; none of the original 13 was replaced during the audit.
- Verified normalized row counts (excluding headers): IPv4 540,291; IPv6 178,858; IANA IPv4 256; IANA AS 174 (88 16-bit + 86 32-bit); cloud ranges 19,181; Azure ranges 100,883. Raw and normalized IP-to-ASN row counts match exactly.
- Independent audit checks on 2026-12-21: raw IPv4 540,291 and IPv6 178,858 lines each have exactly 5 tab-separated fields; normalized TSV CIDR expansion sums to the inclusive range size for all 719,149 rows (0 mismatches); IPv4 and IPv6 range ordering/overlap checks pass (IPv6 has exactly 1 gap); IANA 16-bit and 32-bit AS ranges are contiguous with 0 gaps/overlaps; RDAP JSON parses with the publications shown above; cloud/Azure prefix counts and IPv4/IPv6 splits match the sources.
- Reproduce with `python3 scripts/collect_ipasn.py` (reuses existing raw files and only fetches missing ones; use `--refresh` to re-fetch all, which will change timestamps/hashes and possibly content). The script is standard-library only. It writes `summary.json` and `manifest.json`; `generated_at_utc` in this snapshot is **2026-12-21T07:08:24+00:00**.
- Snapshot caveats: source files change over time; IPv4/IPv6 coverage figures are counts derived from these snapshots, not live routing or ownership claims. Cloud address sums are row-wise and not deduplicated; `as_name` is the upstream AS description; country fields are upstream codes and include `Unknown`; RDAP bootstraps are pointers, not query results.

### Audit delta — 2026-12-21 UTC

1. Added raw `raw/ipasn/iana_as_numbers_2.csv` (`https://www.iana.org/assignments/as-numbers/as-numbers-2.csv`, fetched 2026-12-21T07:08:13Z, HTTP 200, 7,687 bytes, Last-Modified Tue, 13 Oct 2026 20:07:16 GMT, SHA-256 `edffb254f566c2b284535dfb4779872f44911ecba32890e6485b9015f1b5a967`).
2. Added raw `raw/ipasn/iptoasn_homepage.html` (`https://iptoasn.com/`, fetched 2026-12-21T07:08:13Z, HTTP 200, 14,837 bytes, Last-Modified Tue, 11 Aug 2026 11:13:44 GMT, SHA-256 `ab4d5848a610cb22e7175737c738363026f31389714a4a9f2262cadf7eda83b4`) as reproducible evidence for the PDDL footer and the absence of a standalone ASN-name download.
3. Extended `raw/ipasn/provenance.json` to 15 records and added `license_note`/`license_url`; existing 13 records kept their original fetch times, HTTP metadata, byte counts, and SHA-256 values.
4. Extended `scripts/collect_ipasn.py` to fetch the two new sources, attach license notes, and parse both IANA AS-number CSVs into the combined `normalized/ipasn/iana_as_assignments.csv.gz`: 88 -> **174** rows, new columns `registry, range_start, range_end` (plus existing fields); summary gains per-registry stats.
5. Re-generated all normalized outputs. Uncompressed data contents of the other IP-to-ASN, IANA IPv4, cloud, and Azure outputs are unchanged, but their `.gz` files (and therefore compressed SHA-256s) changed because gzip embeds a modification time; `summary.json` and `manifest.json` changed for the new IANA rows and new `generated_at_utc`.

## Appendix A — raw provenance inventory

All paths below are relative to the workspace root.

| Raw file | Source URL | Fetched (UTC) | HTTP | Bytes | Last-Modified | SHA-256 |
|---|---|---|---:|---:|---|---|
| `raw/ipasn/ip2asn-v4-u32.tsv.gz` | <https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz> | 2026-12-20T19:56:38+00:00 | 200 | 9,439,400 | Sun, 01 Nov 2026 09:38:43 GMT | `792035e6d9780e603128d41d7b0bfde31c7a9646b64f9ac2dd96d717e8813297` |
| `raw/ipasn/ip2asn-v6.tsv.gz` | <https://iptoasn.com/data/ip2asn-v6.tsv.gz> | 2026-12-20T19:57:00+00:00 | 200 | 2,258,661 | Sun, 01 Nov 2026 09:38:43 GMT | `fcb95a83b58114873c87fdad6a92807c50818acc22df8b2c7a8bb00871907495` |
| `raw/ipasn/iptoasn_homepage.html` | <https://iptoasn.com/> | 2026-12-21T07:08:13+00:00 | 200 | 14,837 | Tue, 11 Aug 2026 11:13:44 GMT | `ab4d5848a610cb22e7175737c738363026f31389714a4a9f2262cadf7eda83b4` |
| `raw/ipasn/iana_ipv4_address_space.csv` | <https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv> | 2026-12-20T19:57:08+00:00 | 200 | 23,323 | Tue, 13 Oct 2026 20:06:55 GMT | `3cc77afcbc7a26c1716813a9b08c168e078f82ada22f3855d2466ba085b6d051` |
| `raw/ipasn/iana_as_numbers_1.csv` | <https://www.iana.org/assignments/as-numbers/as-numbers-1.csv> | 2026-12-20T19:57:09+00:00 | 200 | 8,037 | Tue, 13 Oct 2026 20:07:16 GMT | `00d1c53a1f594054c52d063227be028796160ad45a60c95b143544b1a4faedbe` |
| `raw/ipasn/iana_as_numbers_2.csv` | <https://www.iana.org/assignments/as-numbers/as-numbers-2.csv> | 2026-12-21T07:08:13+00:00 | 200 | 7,687 | Tue, 13 Oct 2026 20:07:16 GMT | `edffb254f566c2b284535dfb4779872f44911ecba32890e6485b9015f1b5a967` |
| `raw/ipasn/rdap_dns.json` | <https://data.iana.org/rdap/dns.json> | 2026-12-20T19:57:11+00:00 | 200 | 71,504 | Wed, 02 Dec 2026 20:00:03 GMT | `18cbb40fc575062599a4be8e1fdecd84717cf512cab3b31dfdc785023020926c` |
| `raw/ipasn/rdap_ipv4.json` | <https://data.iana.org/rdap/ipv4.json> | 2026-12-20T19:57:12+00:00 | 200 | 5,629 | Fri, 07 Jun 2019 19:00:02 GMT | `f6ad30d1ebbd16fed6121e1eb54ae7db86edbf5e425345a040aa7893b0447d78` |
| `raw/ipasn/rdap_ipv6.json` | <https://data.iana.org/rdap/ipv6.json> | 2026-12-20T19:57:13+00:00 | 200 | 1,476 | Fri, 01 Nov 2024 22:00:01 GMT | `3292eb71787b903f7a6798ff31f7f2239fb61ce346be142a3719ffa26deaf080` |
| `raw/ipasn/rdap_asn.json` | <https://data.iana.org/rdap/asn.json> | 2026-12-20T19:57:14+00:00 | 200 | 4,408 | Mon, 01 Jun 2026 20:00:01 GMT | `80a0659f933b45130435c0bc7d6143ca2b815b3c5d2ef80c769b985a7821bb65` |
| `raw/ipasn/aws_ip_ranges.json` | <https://ip-ranges.amazonaws.com/ip-ranges.json> | 2026-12-20T19:57:14+00:00 | 200 | 2,782,303 | Sun, 20 Dec 2026 14:57:20 GMT | `db33eafe106bae279ca1186fa7faf629eb67e3e7a003c3b7c29ae7e9114497b3` |
| `raw/ipasn/gcp_cloud.json` | <https://www.gstatic.com/ipranges/cloud.json> | 2026-12-20T19:57:23+00:00 | 200 | 119,575 | Sun, 20 Dec 2026 14:18:00 GMT | `af35541ea7799cf40398b9de2d247ed3c93184723e947931e0799ca2d893522f` |
| `raw/ipasn/cloudflare_ips_v4.txt` | <https://www.cloudflare.com/ips-v4> | 2026-12-20T19:57:24+00:00 | 200 | 230 | Sun, 20 Dec 2026 09:53:52 GMT | `f02c6d83bc01ab0ae8577160e036d700c7455359bce054df884e5d7d9e4e9e7b` |
| `raw/ipasn/cloudflare_ips_v6.txt` | <https://www.cloudflare.com/ips-v6> | 2026-12-20T19:57:25+00:00 | 200 | 104 | Sun, 20 Dec 2026 15:57:05 GMT | `9e9d39e3e83bad00c4decafd53c63fa62029f3d95db68de937d2be28234ca0a9` |
| `raw/ipasn/azure_service_tags.json` | <https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261214.json> | 2026-12-20T21:54:27+00:00 | 200 | 4,511,266 | Wed, 16 Dec 2026 12:24:11 GMT | `511f57b354e0ff652915f03a6d0d1470729466c9d38f80cf02d44239aa06216c` |

`raw/ipasn/provenance.json` itself: 11,857 bytes, SHA-256 `e24db4b140c14ee2a76b74b213cb142f46b13d10d564553e6beeb6f9cba0c6fb` (as regenerated 2026-12-21T07:08:13Z).

## Appendix B — normalized inventory (2026-12-21T07:08:24Z run)

| Normalized file (under `normalized/ipasn/`) | Data rows | Bytes | SHA-256 |
|---|---:|---:|---|
| `ipasn_v4.tsv.gz` | 540,291 | 16,433,791 | `e32ebb321e866057a36fb95b36faf5a30a093036fb166bd31ae6a79c506d6768` |
| `ipasn_v6.tsv.gz` | 178,858 | 4,540,981 | `9c1987edcb4dfda4e0bda5b19d9cf6c4991bdd37cf881cddf9b7037283ecd852` |
| `iana_ipv4_prefixes.csv.gz` | 256 | 1,955 | `3e91bac3cfd1948ef5252f2b634d6250a02151c5fe1cb38d98b55de13a8d8c16` |
| `iana_as_assignments.csv.gz` | 174 | 2,853 | `6d07b0b901b45c2eac9376f44a7c30a8b6b99479c971a2ef096956ca2aaf46f0` |
| `cloud_ranges.csv.gz` | 19,181 | 121,486 | `041a9b456c6a9e983fb662b16dc35a4d293e49c862b2f9c1d80144e229c60400` |
| `azure_ranges.csv.gz` | 100,883 | 595,387 | `5a287d2a190a0ba70a1f7ba15175cbe0bd614be61d94ca13b992b3345a2eaddb` |
| `summary.json` | n/a | 22,061 | `0b0c1741cc4a9569c84ef9ae1c69cf5713c5d3753e949994272e3fa262c6e093` |
| `manifest.json` | n/a | 12,542 | `41132caa1a02f4c8fc82f114b37dcae5793aecf62fdbc7f9049ad0b9caa07bfd` |
