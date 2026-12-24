# Deep cloud-cert hostnames — Trickest Cloud SSL certificate database (MIT)

**Generated (UTC):** 2026-12-22T05:18:47+00:00 · **lane:** `deep-cloudcerts` · **script:** `scripts/collect_deep_cloudcerts.py`

## Why this lane exists

Chaos and CT archives are certificate/DNS-name corpora. This lane adds a *third* kind of hostname source: **TLS certificates observed by scanning cloud IP ranges** (AWS EC2 and GCP). Every hostname below came from a `Common Name` or `Subject Alternative DNS Name` in a certificate that a live HTTPS server on a cloud IP presented at scan time — so these are cloud-hosted names, including ephemeral/origin hosts that never show up in Chaos or classic CT log archives.

**Source:** [`trickest/cloud`](https://github.com/trickest/cloud) · **license:** MIT (Copyright (c) 2023 Trickest) · **commit:** `950a06122aa4cf14328a4a88b9823aad2dac9c33` · **commit date:** 2026-12-16 22:35:00 +0000 (`ssl update Wed Dec 16 22:35:00 UTC 2026`)

## Raw data

- `raw/deep-cloudcerts/trickest-cloud/ssl/*.csv` — **3,210 CSV files**, 1,476,934,396 B, **10,317,018 data rows** (0 malformed rows).
- Columns: `IP Address, Common Name, Organization, Country, Locality, Province, Subject Alternative DNS Name` (pipe-separated)`, Subject Alternative IP address, Self-signed`.
- Provenance: `raw/deep-cloudcerts/provenance.jsonl` (SHA-256 per CSV + LICENSE/README/commit) and `source_meta.json`; upstream README and MIT LICENSE retained.
- Note: Trickest's README describes scanning AWS EC2 (and GCP) ranges daily with zgrab2 and publishing certificate CSVs; the repo is the original, current source (last update 2026-12-16).

## Extracted hostnames

| Measure | Count |
|---|---:|
| Unique valid hostnames from CN and/or SAN DNS names | **4,690,228** |
| — appearing as Common Name | 2,499,592 |
| — appearing in Subject Alternative DNS Name | 4,349,803 |
| Wildcard-shaped names (`*.example.com`, flagged, not counted as hosts) | 954,240 |
| Unique IP addresses in the CSVs | 9,751,005 |
| Rows with self-signed = true | 391,074 |
| Hostnames already in Chaos | 32,207 |
| Hostnames already in the CT names-tile snapshot | 205 |
| New vs Chaos + CT snapshot | 4,657,827 |
| Overlap with the phase-3 CT archive union (399,215,281 hostnames) | 634,037 |
| **New vs Chaos + CT snapshot + CT archive union** | **4,023,790** |

Output: `normalized/deep-cloudcerts/trickest_new_hostnames.txt.gz` (4,023,790 sorted hostnames), `trickest_hostnames_all.txt.gz` (4,690,228), `trickest_wildcards.txt.gz` (954,240). Top organizations by row count: Acme Co (66,561), CloudFlare, Inc. (65,272), Amazon.com Inc. (49,305), Splunk LLC (35,462), Adobe Inc. (34,139), Organization (22,152), Magento Cloud (21,747), Google LLC (20,894), Cisco Systems Inc. (18,826), Unspecified (13,385).

## Prioritised candidates (exact string matching over the new hostnames)

| Candidate class | Unique hostnames | File |
|---|---:|---|
| **In-scope** — suffix/wildcard match against the 2026-12-21 scope snapshot (public-suffix-only entries excluded) | **17,895** | `trickest_in_scope_candidates.csv.gz` |
| Registry — registrable root in the vdp-hunter/lissy93/rix4uni/Atlas union | 1,054,601 | `trickest_registry_candidates.csv.gz` |
| High-signal first label (api, dev, staging, admin, …) | 562,338 | `trickest_high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 17,202 | |
| high-signal ∩ registry | 48,515 | |
| high-signal ∩ in-scope | 1,582 | |

Top matched scope rules: `amazon.com` 3,068, `thomsonreuters.com` 2,108, `vodafone.com` 1,184, `telegraph.co.uk` 813, `mheducation.com` 650, `unity3d.com` 522, `zebra.com` 504, `merck.com` 356, `neustar.biz` 256, `ups.com` 250, `brightspeed.com` 204, `gitlab.net` 202, `ui.com` 187, `trellix.com` 175, `vfc.com` 170, `dhl.com` 155, `getdbt.com` 151, `intuit.com` 146, `appslatam.com` 142, `dell.com` 131.

Top in-scope roots: `amazon.com` 3,068, `thomsonreuters.com` 2,108, `vodafone.com` 1,184, `telegraph.co.uk` 813, `mheducation.com` 650, `zebra.com` 561, `unity3d.com` 522, `merck.com` 356, `neustar.biz` 261, `ups.com` 250, `brightspeed.com` 204, `gitlab.net` 202, `ui.com` 188, `trellix.com` 175, `vfc.com` 170, `dhl.com` 155, `getdbt.com` 151, `intuit.com` 146, `appslatam.com` 144, `dell.com` 131.

Top high-signal roots: `(root not computed)` 475,738, `aws.dev` 7,753, `amazon.dev` 3,576, `herokuspace.com` 3,164, `a2z.com` 3,035, `openshiftapps.com` 1,791, `amazonaws.com` 1,185, `api.aws` 716, `autodesk.com` 579, `siemens.cloud` 562, `nip.io` 537, `opentlc.com` 444, `qad.com` 390, `uci.edu` 325, `material.security` 324, `bbc.co.uk` 320, `nicecloudsvc.com` 308, `theplatform.com` 260, `a2z.org.cn` 256, `snowflakecomputing.com` 250.

Candidate tables carry the certificate IP(s) and organization(s) from the source CSV (up to 8 IPs / 3 orgs per host), plus `from_cn`, `from_san`, `self_signed` flags for in-scope rows.

## DNS liveness of candidates

Targets: **64,964** hostnames — all 17,895 in-scope candidates (priority 1) + 47,069 high-signal ∩ registry candidates (priority 2). Raw-UDP DNS A query with AAAA/CNAME fallback, retry pass for timeouts, wildcard-DNS check via random `zz-<hex>.<root>` label; no HTTP/TCP probing.

| Status | Hostnames |
|---|---:|
| resolved | 50,037 |
| nxdomain | 11,098 |
| noanswer | 3,602 |
| rcode_2 | 89 |
| timeout | 81 |
| cname_only | 57 |

| Priority | Checked | Live non-wildcard |
|---|---:|---:|
| 1 | 17,895 | 10,100 |
| 2 | 47,069 | 36,398 |

**Live non-wildcard hosts: 46,498**. Wildcard roots checked: 4,866; wildcard roots detected: 398. Output: `normalized/deep-cloudcerts/trickest_dns_live.csv.gz` (hostname, priority, status, ips, cname, rcode, root_domain, in_scope, scope_rule, in_registry, high_signal, wildcard_dns, cert_ips, organizations); live host list: `trickest_dns_live_hosts.txt`.

## HTTP(S) check of live in-scope cloud-cert hosts

All **10,100** in-scope DNS-live non-wildcard hosts from the trickest candidate set were HTTP-checked (one GET per host, https then http fallback, redirects followed, body read capped at 64 KiB for `<title>`, no payloads/auth/fuzzing).

| Outcome | Hosts | % |
|---|---:|---:|
| 2xx | 2,671 | 26.4% |
| 3xx | 46 | 0.5% |
| 4xx | 5,069 | 50.2% |
| 5xx | 607 | 6.0% |
| no_http_response | 1,707 | 16.9% |
| **Any HTTP response** | **8,393** | 83.1% |
| **2xx/3xx (usable response)** | **2,717** | 26.9% |

Top roots among 2xx/3xx: `thomsonreuters.com` 196, `trellix.com` 160, `vodafone.com` 95, `mheducation.com` 88, `anduril.com` 75, `getdbt.com` 69, `dell.com` 66, `abb.com` 58, `appslatam.com` 55, `ups.com` 51, `zebra.com` 51, `toasttab.com` 50, `gitlab.net` 43, `iongroup.com` 42, `securiti.ai` 40.

Top first labels among 2xx/3xx: `www` 87, `cloud` 33, `api` 27, `dev` 24, `sso` 23, `staging` 21, `app` 14, `eu` 13, `prod` 13, `res` 11, `stage` 11, `m` 10, `t` 10, `wf-mt` 10, `admin` 9, `eap` 9, `events` 9, `edc` 7, `emea` 7, `qa` 7.

Examples of HTTP 200 hosts: `1pw-scim.transferwise.com` (1Password SCIM bridge), `65eb13a52c9088af0bbaf492a53a2776.origin.appslatam.com` (Airtalk), `a202967-prod-workpapers-ui.tax.aws.thomsonreuters.com` (NgExcelAddin), `abacus.thomsonreuters.com` (IIS Windows Server), `ac.andurildev.com` (Lattice | Unsupported Browser), `accountmanager.ford.ca` (Account Manager | Ford Credit), `accounts.creditkarma.co.uk` (Credit Score & Credit Reports at Intuit ), `accounts.timgroup.com` (TIM), `accounts.welcomesoftware.com` (Optimizely CMP), `aclibrary.pub.automation.dell.com` (Sign In | Dell US), `acndataanalytics-dev.state.gov` (Streamlit), `acndataanalytics.state.gov` (Streamlit), `acronis.com` (AI-Powered Cybersecurity, Data Protectio), `acushnetgolf.pub.automation.dell.com` (Sign In | Dell US).

Output: `normalized/deep-cloudcerts/trickest_http_in_scope_live.csv.gz` (hostname, scheme, http_status, final_url, server, content_type, title, error, elapsed_ms); summary: `trickest_http_summary.json`. Note: 4xx/5xx/no-response hosts still resolve at DNS; many 403/404/timeout results are CDN/WAF/geo/SNI behaviour or slow servers, not proof of a dead host.

## Bulk DNS liveness — all new hostnames

Every one of the **4,023,790** new cloud-cert hostnames was DNS-checked (A query, AAAA fallback, CNAME recorded; 7 public resolvers; 800 workers; 2 s timeout; one retry pass for timeout/SERVFAIL hosts).

| Status | Hostnames |
|---|---:|
| resolved | 2,759,470 |
| nxdomain | 1,127,464 |
| noanswer | 119,241 |
| rcode_2 | 8,929 |
| timeout | 6,484 |
| cname_only | 2,202 |

**Live (resolved / cname-only): 2,761,672** (68.6%). Of these, **2,747,921** are outside the 398 wildcard roots detected in the prioritised pass (13,751 excluded as wildcard-root hosts; no new per-root wildcard sweep was run in the bulk pass).

Live hosts by candidate class (raw live / live non-wildcard): **other** 1,756,772 / 1,756,764; **high_signal** 497,042 / 494,492; **registry** 496,722 / 486,564; **in_scope** 11,136 / 10,101.

Top live roots: `amazonaws.com` 223,360, `aws.dev` 45,505, `sgvps.net` 26,683, `splunkcloud.com` 19,565, `a2z.com` 18,060, `cisco.com` 16,642, `api.aws` 14,544, `amazon.dev` 11,241, `nip.io` 11,201, `cribl.cloud` 11,057, `sourcemanager.dev` 10,876, `lookerservices.goog` 10,029, `vertexai.goog` 9,935, `on.aws` 9,909, `ccaiplatform.com` 9,352, `sslip.io` 8,832, `dropcam.com` 8,565, `siemplify-soar.com` 8,292, `3cx.us` 4,578, `3cx.com.au` 4,335.

Outputs: `normalized/deep-cloudcerts/trickest_dns_all.csv.gz` (4,023,790 rows: hostname, status, ips, cname, rcode), `trickest_dns_all_live.txt.gz` (live non-wildcard hostnames), `trickest_dns_all_summary.json`.

## HTTP(S) check — live high-signal ∩ registry cloud-cert hosts

Targets: **36,398** live non-wildcard high-signal ∩ registry hostnames (priority 2 of the prioritised DNS pass).

| Outcome | Hosts | % |
|---|---:|---:|
| 2xx | 8,555 | 23.5% |
| 3xx | 51 | 0.1% |
| 4xx | 19,338 | 53.1% |
| 5xx | 1,234 | 3.4% |
| no_http_response | 7,219 | 19.8% |
| **Any HTTP response** | **29,179** | 80.2% |
| **2xx/3xx** | **8,606** | 23.64% |

Top roots among 2xx/3xx: `amazon.dev` 1,064, `aws.dev` 530, `material.security` 320, `a2z.com` 214, `nip.io` 213, `uci.edu` 143, `nicecloudsvc.com` 136, `bayer.com` 94, `mozgcp.net` 82, `amperebezorgt.nl` 76, `api.aws` 67, `trendmicro.com` 62, `atos.net` 59, `otto.de` 57, `cisco.com` 53.

Output: `normalized/deep-cloudcerts/trickest_http_high_signal_registry_live.csv.gz` (hostname, scheme, http_status, final_url, server, content_type, title, error, elapsed_ms); summary: `trickest_http_p2_summary.json`.

## Files

| File | Bytes | Rows | SHA-256 (prefix) |
|---|---:|---:|---|
| `candidate_stats.json` | 11,286 |  | `e57a7072ef8fdc52…` |
| `extract_stats.json` | 1,512 |  | `f7ec4541117c3102…` |
| `trickest_dns_all.csv.gz` | 74,446,384 | 4,023,790 | `bb023651401863a9…` |
| `trickest_dns_all_live.txt.gz` | 23,977,292 | 2,747,921 | `a5c6cc56a62d2060…` |
| `trickest_dns_all_summary.json` | 4,017 |  | `ee72c80fa8610273…` |
| `trickest_dns_live.csv.gz` | 2,303,831 | 64,964 | `77734ca8ba7c704e…` |
| `trickest_dns_live_hosts.txt` | 1,722,856 |  | `9304978acf2d6a63…` |
| `trickest_dns_summary.json` | 970 |  | `a4233397db7712c3…` |
| `trickest_high_signal_candidates.csv.gz` | 10,594,715 | 562,338 | `27dee37e4955eb9b…` |
| `trickest_hostnames_all.txt.gz` | 36,702,262 | 4,690,228 | `f93be9dfa83ca602…` |
| `trickest_http_high_signal_registry_live.csv.gz` | 2,117,850 | 36,398 | `37027f83c9687b34…` |
| `trickest_http_in_scope_live.csv.gz` | 593,326 | 10,100 | `48f1d2c0d2c40644…` |
| `trickest_http_p2_summary.json` | 2,696 |  | `fb9d10ec9c30c779…` |
| `trickest_http_summary.json` | 9,162 |  | `4c3b3f62e5ebcb49…` |
| `trickest_in_scope_candidates.csv.gz` | 407,944 | 17,895 | `025a648090a19e40…` |
| `trickest_new_hostnames.txt.gz` | 32,678,872 | 4,023,790 | `c0c5ae5eb08feeff…` |
| `trickest_registry_candidates.csv.gz` | 24,167,865 | 1,054,601 | `4ab4e24667ee4a07…` |
| `trickest_wildcards.txt.gz` | 6,327,713 | 954,240 | `74cf9fbc06ba9e44…` |

## Probed candidates (not included) — `raw/deep-cloudcerts/probes.jsonl`

| Candidate | Probe | Verdict | Reason |
|---|---|---|---|
| `trickest-cloud` | 200 · 1476934396 B | included | Original source: MIT-licensed repo, commit 950a06122aa4cf14328a4a88b9823aad2dac9c33 (2026-12-16 22:35 UTC). 3,210 ssl/*.csv files, 1.477 GB, 10,317,018 rows of SSL certificate data from AWS EC2 and GCP IP ranges. Included as this lane's source. |
| `4d-Ptr-Records` | 200 · None B | rejected_license_provenance | README.md is 28 B (license tag only); dataset/README.md says 'This is personal dataset for dns'. Files: six ~2.8 GB fdns_a.json.gz (FDNS A-format JSON {id,IPv4}), known_ptr_records*.json.zip (~15.8 GB each), domains_project.zip (7.0 GB), new dataset.zip (8.3 G |
| `notsahil-dns-records` | 200 · None B | rejected_no_license | 22 JSONL shards (100M-1B rows): hostname + A/AAAA/CAA query results with 2024-10-22 timestamps. No license tag, no README or licence file found. Not retained. |
| `pierrebarre-dns-records` | 200 · None B | rejected_noncommercial | Merklemap DNS records; CC BY-NC 4.0 (non-commercial) — not retained. |
| `ibnuxali-Fdns` | 200 · None B | rejected_no_license | 35 zip archives (monthly-looking dumps, likely FDNS); no license tag, no README; not retained. |
| `justsahil-dns-records-database` | 200 · None B | deferred_size | DNS records database sourced from merklemap.com; CC BY-SA 4.0; 44.0 GB — deferred for size (too large for this pass). |
| `wotschofsky-171m-domains` | 200 · None B | deferred_size_domain_level | 171,212,578 domains collected from CT logs with DNSSEC/registrar/NS/DS/DNSKEY; domain-level only; 25.9 GB — deferred. |
| `aedininsight-parsed-subdomains` | 200 · None B | rejected_quality | Downloaded and parsed: 2,599,593 rows of hostnames with DMOZ category paths (2020 snapshot), mostly www.* directory hosts; not a curated subdomain/liveness corpus. Not retained. |
| `jacob327-subdomain-dataset-top-tech` | 200 · None B | candidate_small | Downloaded and parsed: 130,503 unique subdomains with IP + cloudflare flag across 14 companies (22,558 unique IPs). Small curated JSON; license wording ambiguous. Not retained in this lane. |
| `andreiwidcorrea-censo-gov-br` | 200 · None B | candidate_ccbysa | Downloaded and parsed: 195,383 unique .gov.br subdomains from CT logs with HTTPS/HTTP status (Feb 2026); share-alike licence; Brazil government namespace only. Not retained in this lane. |
| `ocodata-ct-logs-brand-certs` | 200 · None B | rejected_not_hostnames | 100-row aggregate brand certificate statistics (CSV), not hostnames. |
| `commoncrawl-eot2024-hostlevel` | 401 · None B | rejected_gated | HF resolve returned 401/144-byte access-restricted message (already noted in phase-3 probes). |
| `rapid7-sonar-fdns` | 200 · None B | rejected_gated | Existing Sonar Data users sign in for access; policies changed 2022-02-10; fdns_any 92.5 GB, fdns_a 47.8 GB (already noted in phase-3 probes). |

## Caveats

- **Cloud-certificate vantage, not DNS.** Hostnames were extracted from TLS certificates that HTTPS servers on scanned cloud IPs presented (last repo update 2026-12-16). A name existing here means a certificate named it at scan time; it does not prove the name resolves in DNS or serves HTTP today. The DNS pass above measures current resolvability only for the prioritised candidates.
- **IPs/orgs are certificate fields** from the source CSV (up to 8 IPs / 3 orgs kept per host); shared cloud IPs and wildcard/SNI certificates mean an IP may serve many unrelated names.
- **Wildcard-shaped SANs** (`*.example.com`) are flagged separately and excluded from hostname counts and DNS checks.
- **Scope matches are candidates, not authorisation.** Matching is exact suffix/wildcard string matching against the 2026-12-21 scope snapshot; verify programme rules, exclusions, ownership and safe-harbour terms before any testing.
- **Licence:** the repository is MIT (LICENSE retained). Candidate tables that reference registry domains inherit upstream registry licences (vdp-hunter MIT pipeline with upstream licences retained; lissy93 MIT; rix4uni MIT; Bug Bounty Atlas MIT). DNS results are our own measurements.
- No accounts, API keys, HTTP/TCP probing or scanning were used; only public DNS queries.

## Reproduce

```sh
git clone --depth 1 https://github.com/trickest/cloud raw/deep-cloudcerts/trickest-cloud   # MIT repo; raw/ssl/*.csv + LICENSE + README
python3 scripts/collect_deep_cloudcerts.py --stage build     # parse CSVs, merge-join with Chaos/CT snapshot/CT archive, candidate tables
python3 scripts/collect_deep_cloudcerts.py --stage dns       # bounded DNS liveness on in-scope + high-signal∩registry
python3 scripts/collect_deep_cloudcerts.py --stage report    # summary.json + manifest.json + this report
```
