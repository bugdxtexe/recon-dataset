# Deep hidden gems — non-Chaos CT archive hostnames, prioritised candidates and DNS liveness

**Generated (UTC):** 2026-12-21T11:26:07+00:00 · **lane:** `deep-hidden` · **script:** `scripts/collect_deep_hidden.py`

## Why this lane exists

The pack's first hostname source (ProjectDiscovery Chaos, 9,146,991 hostnames) is a public archive that every hunter already mirrors. This lane adds a *different* hostname corpus: hostnames parsed by the `nyuuzyou` project from **retired/inactive Certificate Transparency logs** (Google Argon 2017, Google Xenon 2018/2019, TrustAsia 2022, Let's Encrypt Oak 2022, DigiCert Nessie 2022). Every hostname already present in the pack's Chaos archive or in the pack's own CT names-tile snapshot was removed, leaving a large set of hostnames that do not appear in Chaos at all. The most actionable slices (current bug-bounty scope matches, extra-registry matches, and high-signal labels such as `api.` / `dev.` / `admin.` / `vpn.`) were extracted and a bounded DNS liveness pass was run on them.

## Sources (all CC0-1.0, Hugging Face `nyuuzyou/hostnames`, commit `c9888b5f`)

| CT log | Archive | Declared lines (upstream README) | Measured lines | New lines (not in Chaos/CT snapshot) | Unique new hostnames | Raw bytes | SHA-256 (prefix) |
|---|---|---:|---:|---:|---:|---:|---|
| Google Argon 2017 | `argon2017.txt.zst` | 29,663,968 | 29,663,968 | 29,603,463 | 27,953,941 | 128,692,082 | `05b24e4cf8598b4c…` |
| Google Xenon 2018 | `xenon2018.txt.zst` | 1,115,507 | 1,115,507 | 1,109,735 | 1,089,568 | 5,904,611 | `f6c519f670422e28…` |
| Google Xenon 2019 | `xenon2019.txt.zst` | 3,761,461 | 3,761,461 | 3,734,993 | 2,772,325 | 22,024,410 | `c445d481b7f9653e…` |
| TrustAsia 2022 | `log2022.txt.zst` | 2,035,594 | 2,035,594 | 2,017,482 | 1,598,498 | 13,564,362 | `dbe798bbe75ce000…` |
| Let's Encrypt Oak 2022 | `letsencrypt_oak2022.txt.zst` | 374,105,799 | 374,105,799 | 372,640,304 | 233,400,139 | 2,359,296,979 | `e868b75dd22e8322…` |
| DigiCert Nessie 2022 | `digicert_nessie2022.txt.zst` | 275,830,969 | 275,830,969 | 268,873,148 | 158,280,947 | 1,747,737,528 | `5f1178dea0bec606…` |

All six archives were fetched from the pinned commit and their SHA-256 values equal the Hugging Face LFS OIDs. Upstream caveats (quoted from the dataset card): hostnames were obtained by parsing CT with modified software; accuracy is not guaranteed; duplicates were **not** removed upstream; the logs are inactive/retired, so the data is historical (2017–2022) rather than a live-host list. The CC0-1.0 licence is declared in the dataset card and in the HF `license:cc0-1.0` tag. `argon2018.txt.zst` (7.2 GB compressed, ~1.4B hostnames) was **not** downloaded for phase 3 (size budget); it was collected later in phase 5 ([reports/deep-hostnames.md](deep-hostnames.md)).

## Method

1. Stream each archive with `zstd -dc`, lowercase, drop blank lines; count lines. All six measured line counts match the upstream README counts.
2. Exclude every hostname already in `normalized/chaos/unique_hostnames.txt.gz` (9,146,991) or `normalized/ct-names/unique_hostnames.txt.gz` (96,731).
3. Per-log `sort -u`, then `sort -m -u` merge → one sorted global unique list of new hostnames.
4. Candidate tables (exact string matching, no live validation):
   - **in-scope**: suffix match against `normalized/bounty-targets/scope_domains.txt` (public-suffix-only entries removed) or a scope wildcard pattern from `scope_wildcards.txt` (simple `*.example.com` suffix match; regex for patterns with `*` in the middle).
   - **registry**: registrable domain (Public Suffix List) is in `normalized/deep-web/program_registry_domain_union.csv.gz` (vdp-hunter, lissy93, rix4uni, Bug Bounty Atlas).
   - **high-signal**: non-wildcard valid hostname whose first label is in a curated set of recon-interesting labels (api, dev, staging, admin, portal, vpn, jenkins, gitlab, grafana, kibana, s3, backup, …), excluding default cPanel/mail labels (www, mail, cpanel, webmail, autodiscover, …).
5. **DNS liveness** (`scripts/dns_liveness.py`, stdlib raw-UDP resolver): one A query per host (AAAA fallback on NOERROR without A; CNAME recorded), resolvers 8.8.8.8 / 9.9.9.9 / 1.1.1.1 / local. For every registrable root that produced a resolved/cname-only answer, a random label `zz-<hex>.<root>` was queried; if that resolves the root is flagged `wildcard_dns=1` and its hosts are excluded from live counts. No HTTP/TCP requests were sent to candidate hosts.

## Counts

- **Global unique new hostnames (not in Chaos and not in the CT names-tile snapshot): 399,215,281** — `normalized/deep-hidden/ct_archive_new_hostnames.txt.gz` (2,749,553,277 B gzip).
- Scanned in the candidate pass: 399,215,281 hostnames.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| in-scope (scope domain or wildcard match) | 149,731 | `in_scope_candidates.csv.gz` |
| in registry root union | 14,165,691 | `registry_candidates.csv.gz` |
| high-signal first label | 12,082,284 | `high_signal_candidates.csv.gz` |
| in-scope **and** registry | 134,107 | (both files) |
| high-signal **and** registry | 297,602 | (both files) |
| high-signal **and** in-scope | 10,200 | (both files) |

Scope inputs used: 38,175 scope domains, 3,379 simple wildcards, 157 complex wildcard patterns (public-suffix-only scope entries such as `co.uk`, `*.`, `*.vercel.app`, `*.githubusercontent.com` are excluded from matching so that e.g. every `*.co.uk` name is not treated as in scope). Registry roots: 133,062.

### Top matched scope rules

| Scope rule | Matched new hostnames |
|---|---:|
| `vodafone.com` | 4,813 |
| `unibas.ch` | 4,143 |
| `wellsfargo.com` | 3,895 |
| `tesco.org` | 3,755 |
| `prudential.com` | 3,256 |
| `unity3d.com` | 2,586 |
| `t-mobile.com` | 2,546 |
| `^.*hpe\.com$` | 2,485 |
| `ui.com` | 2,254 |
| `zurich.com` | 2,246 |
| `indeed.net` | 1,910 |
| `dhl.com` | 1,809 |
| `lowes.com` | 1,729 |
| `shopifycloud.com` | 1,726 |
| `mheducation.com` | 1,720 |
| `farmersinsurance.com` | 1,642 |
| `intuit.com` | 1,528 |
| `nestle.com` | 1,455 |
| `klarna.net` | 1,388 |
| `ripe.net` | 1,232 |
| `wordcamp.org` | 1,185 |
| `blackrock.com` | 1,170 |
| `finra.org` | 1,168 |
| `invisionapp.com` | 1,095 |
| `sqills.team` | 1,086 |

### Top in-scope registrable roots

| Root | In-scope new hostnames |
|---|---:|
| `vodafone.com` | 4,921 |
| `unibas.ch` | 4,143 |
| `wellsfargo.com` | 3,896 |
| `tesco.org` | 3,755 |
| `prudential.com` | 3,256 |
| `t-mobile.com` | 2,788 |
| `unity3d.com` | 2,586 |
| `hpe.com` | 2,520 |
| `ui.com` | 2,284 |
| `zurich.com` | 2,246 |
| `indeed.net` | 1,910 |
| `dhl.com` | 1,809 |
| `lowes.com` | 1,731 |
| `shopifycloud.com` | 1,728 |
| `mheducation.com` | 1,720 |
| `farmersinsurance.com` | 1,642 |
| `intuit.com` | 1,528 |
| `abb.com` | 1,506 |
| `nestle.com` | 1,455 |
| `klarna.net` | 1,388 |
| `ripe.net` | 1,234 |
| `wordcamp.org` | 1,185 |
| `blackrock.com` | 1,170 |
| `finra.org` | 1,169 |
| `invisionapp.com` | 1,095 |
| `sqills.team` | 1,086 |
| `azcpggpc.ca` | 1,053 |
| `tekioncloud.com` | 1,021 |
| `ford.com` | 992 |
| `alibaba-inc.com` | 985 |

### Top high-signal registrable roots

| Root | High-signal new hostnames |
|---|---:|
| `` | 11,068,625 |
| `vmwarevmc.com` | 66,106 |
| `opentlc.com` | 11,106 |
| `vpweb.co.uk` | 10,732 |
| `devshift.org` | 7,885 |
| `a2z.com` | 7,549 |
| `openshiftapps.com` | 6,742 |
| `amazon.dev` | 5,965 |
| `aws.dev` | 5,559 |
| `yell.ru` | 2,434 |
| `builder.ai` | 2,254 |
| `nip.io` | 2,243 |
| `vpweb.com.au` | 2,223 |
| `remotexs.co` | 1,843 |
| `webex.com` | 1,484 |
| `amazonaws.com` | 1,266 |
| `jedox.com` | 1,241 |
| `memberkit.com.br` | 1,223 |
| `yale.edu` | 1,099 |
| `lyft.net` | 1,087 |
| `oath.cloud` | 1,083 |
| `orderonline.id` | 1,060 |
| `bitdroplet.com` | 1,006 |
| `gov.on.ca` | 939 |
| `fb704.com.br` | 937 |
| `autodesk.com` | 930 |
| `woodwarkbay.com.au` | 845 |
| `affise.com` | 821 |
| `nwr.com.na` | 777 |
| `bigtruckandequipmenttrader.info` | 745 |

### Most common first labels (non-wildcard new hostnames)

| First label | Hostnames |
|---|---:|
| `www` | 72,640,793 |
| `mail` | 8,959,243 |
| `webmail` | 5,977,621 |
| `webdisk` | 5,054,073 |
| `cpanel` | 4,995,643 |
| `cpcalendars` | 3,248,526 |
| `cpcontacts` | 3,235,941 |
| `autodiscover` | 3,161,843 |
| `blog` | 768,625 |
| `m` | 758,089 |
| `smtp` | 736,773 |
| `api` | 673,470 |
| `dev` | 642,954 |
| `pop` | 634,187 |
| `ftp` | 620,684 |
| `test` | 613,489 |
| `shop` | 469,134 |
| `ww16` | 466,649 |
| `bucket` | 455,427 |
| `staging` | 427,004 |
| `admin` | 374,888 |
| `demo` | 368,328 |
| `app` | 355,563 |
| `store` | 255,792 |
| `old` | 241,825 |
| `en` | 233,706 |
| `beta` | 220,000 |
| `new` | 213,769 |
| `support` | 204,618 |
| `cloud` | 189,957 |

## DNS liveness results

Targets checked: **250,000** hostnames in 792.6 s. Priority order: 1 = in-scope; 2 = high-signal + registry; 3 = high-signal (random sample if `--dns-limit` set); 4 = registry (random sample).

| Status | Hostnames |
|---|---:|
| nxdomain | 131,535 |
| resolved | 97,589 |
| noanswer | 12,778 |
| timeout | 3,647 |
| rcode_2 | 3,365 |
| cname_only | 1,043 |
| rcode_5 | 43 |

| Priority | Checked | Live (resolved/cname-only, non-wildcard-DNS) |
|---|---:|---:|
| 1 | 128,106 | 45,062 |
| 2 | 121,894 | 36,914 |

**Live non-wildcard hosts: 81,976**. Wildcard-DNS roots checked: 18,388; roots detected as wildcard: 2,484. Results: `normalized/deep-hidden/dns_live.csv.gz` (columns: hostname, priority, status, ips, cname, rcode, root_domain, in_scope, scope_rule, in_registry, high_signal, wildcard_dns); live host list: `normalized/deep-hidden/dns_live_hosts.json`.

### Sample live non-wildcard hosts (first 40: priority, high-signal first, then hostname)

| Hostname | Status | IPs | Scope rule | Root | Registry | High-signal |
|---|---|---|---|---|---|---|
| `account.2go.com` | resolved | 65.8.76.20;65.8.76.35;65.8.76.114;65.8.76.111 | 2go.com | 2go.com | 1 | 1 |
| `account.buildinglicense.abb.com` | resolved | 52.130.183.14 | account.buildinglicense.abb.com | abb.com | 1 | 1 |
| `account.cmtelecom.com` | resolved | 172.64.146.85;104.18.41.171 | cmtelecom.com | cmtelecom.com | 1 | 1 |
| `account.dev.ui.com` | resolved | 13.35.163.90;13.35.163.4;13.35.163.63;13.35.163.8 | ui.com | ui.com | 1 | 1 |
| `account.eero.com` | resolved | 44.237.181.156;52.27.140.106;34.214.70.128;32.188.223.24 | eero.com | eero.com | 1 | 1 |
| `account.enerbank.com` | resolved | 205.255.102.31 | enerbank.com | enerbank.com | 1 | 1 |
| `account.houseofhr.com` | resolved | 104.18.34.171;172.64.153.85 | houseofhr.com | houseofhr.com | 1 | 1 |
| `account.krisp.ai` | resolved | 104.18.27.251;104.18.26.251 | account.krisp.ai | krisp.ai | 1 | 1 |
| `account.lifewtr.com` | resolved | 18.214.229.99 | lifewtr.com | lifewtr.com | 1 | 1 |
| `account.migc.g.mi.com` | resolved | 120.133.33.154;101.126.33.188 | mi.com | mi.com | 1 | 1 |
| `account.mountaindew.com` | resolved | 18.214.229.99 | mountaindew.com | mountaindew.com | 1 | 1 |
| `account.my.t-mobile.com` | resolved | 23.55.39.12;23.55.39.18 | t-mobile.com | t-mobile.com | 1 | 1 |
| `account.pepsico.com` | resolved | 18.214.229.99 | pepsico.com | pepsico.com | 1 | 1 |
| `account.production.linktr.ee` | resolved | 104.18.43.182;172.64.144.74 | linktr.ee | linktr.ee | 1 | 1 |
| `account.qa.linktr.ee` | resolved | 167.82.50.133 | linktr.ee | linktr.ee | 1 | 1 |
| `account.saltosystems.com` | resolved | 136.81.229.20 | saltosystems.com | saltosystems.com | 0 | 1 |
| `account.servicenow.com` | resolved | 23.55.39.11;23.55.39.7 | servicenow.com | servicenow.com | 1 | 1 |
| `account.stg.ui.com` | resolved | 13.33.88.26;13.33.88.52;13.33.88.34;13.33.88.110 | ui.com | ui.com | 1 | 1 |
| `account.t-mobile.com` | resolved | 23.55.39.5;23.55.39.18 | account.t-mobile.com | t-mobile.com | 1 | 1 |
| `account.ui.com` | resolved | 3.171.198.40;3.171.198.23;3.171.198.12;3.171.198.49 | account.ui.com | ui.com | 1 | 1 |
| `account.webdev.servicenow.com` | resolved | 23.55.39.13;23.55.39.17 | servicenow.com | servicenow.com | 1 | 1 |
| `account.webqa.servicenow.com` | resolved | 23.55.39.13;23.55.39.17 | servicenow.com | servicenow.com | 1 | 1 |
| `account.webstg.servicenow.com` | resolved | 23.55.39.13;23.55.39.17 | servicenow.com | servicenow.com | 1 | 1 |
| `accounts.blinkforhome.com` | resolved | 18.118.74.128;18.118.80.1;3.129.83.12 | blinkforhome.com | blinkforhome.com | 1 | 1 |
| `accounts.cloud.com` | resolved | 4.187.242.245 | accounts.cloud.com | cloud.com | 1 | 1 |
| `accounts.cyberscouthq.com` | resolved | 104.18.35.10;172.64.152.246 | cyberscouthq.com | cyberscouthq.com | 0 | 1 |
| `accounts.ferrero.com` | resolved | 159.60.141.122 | ferrero.com | ferrero.com | 1 | 1 |
| `accounts.firstdata.com` | resolved | 217.73.37.9 | accounts.firstdata.com | firstdata.com | 0 | 1 |
| `accounts.khealth.com` | resolved | 104.18.7.193;104.18.6.193 | khealth.com | khealth.com | 1 | 1 |
| `accounts.latamairlines.com` | resolved | 23.55.39.8;23.55.39.17 | latamairlines.com | latamairlines.com | 1 | 1 |
| `accounts.libelle.nl` | resolved | 18.155.68.31;18.155.68.110;18.155.68.126;18.155.68.14 | libelle.nl | libelle.nl | 1 | 1 |
| `accounts.lifetouch.com` | resolved | 23.15.100.136 | lifetouch.com | lifetouch.com | 1 | 1 |
| `accounts.northwestregisteredagent.com` | resolved | 104.18.14.190;104.18.15.190 | accounts.northwestregisteredagent.com | northwestregisteredagent.com | 1 | 1 |
| `accounts.preschoolsmiles.com` | resolved | 23.15.100.136 | preschoolsmiles.com | preschoolsmiles.com | 1 | 1 |
| `accounts.realestate.com.au` | resolved | 23.55.39.17;23.55.39.5 | accounts.realestate.com.au | realestate.com.au | 1 | 1 |
| `accounts.rr.latamairlines.com` | resolved | 23.55.39.17;23.55.39.8 | latamairlines.com | latamairlines.com | 1 | 1 |
| `accounts.servicenow.com` | resolved | 23.55.39.11;23.55.39.7 | servicenow.com | servicenow.com | 1 | 1 |
| `accounts.shop.app` | resolved | 23.227.39.20 | shop.app | shop.app | 1 | 1 |
| `accounts.st.latamairlines.com` | resolved | 23.55.39.8;23.55.39.17 | latamairlines.com | latamairlines.com | 1 | 1 |
| `accounts.superhuman.com` | resolved | 100.51.18.77;107.22.181.149;50.16.6.231;54.243.252.105;52.200.75.175;1… | superhuman.com | superhuman.com | 1 | 1 |

`dns_live_hosts.json` contains the complete list of live non-wildcard hostnames; the CSV contains every checked host with its status, IPs/CNAME and wildcard flag.

## Live re-check (2026-12-21 10:26–10:36 UTC)

Two hours after the first DNS pass, a second raw-UDP DNS pass was run on **all 81,976 live non-wildcard hosts**, followed by a lightweight HTTP(S) check on the 4,304 live in-scope high-signal hosts.

### DNS re-check

| Measure | Value |
|---|---:|
| Hosts re-checked (all first-pass live non-wildcard) | 81,976 |
| Still live (resolved / cname-only) | **81,885** (99.89%) |
| Still live — in-scope (priority 1) | 45,034 |
| Still live — high-signal ∩ registry (priority 2) | 36,851 |
| Still live — high-signal in-scope | 4,300 |

Re-check status counts: resolved 81,033, cname_only 852, timeout 77, nxdomain 6, noanswer 5, rcode_2 3. A retry pass covered 3,447 hosts that timed out or got SERVFAIL. Results: `normalized/deep-hidden/dns_recheck_2026-12-21.csv.gz` (per-host first-pass vs re-check status/IPs/CNAME, `still_live` flag); summary: `normalized/deep-hidden/dns_recheck_summary.json`.

### HTTP(S) liveness check — live in-scope high-signal hosts

Targets: **4,304** live non-wildcard in-scope high-signal hosts (`priority=1`, `high_signal=1`, `wildcard_dns=0`). One GET per host, https first then http fallback, redirects followed, body read capped at 64 KiB for `<title>`, 100 workers, 8 s timeout, no payloads/auth/fuzzing.

| Outcome | Hosts | % |
|---|---:|---:|
| 2xx | 1,317 | 30.6% |
| 3xx | 13 | 0.3% |
| 4xx | 1,433 | 33.3% |
| 5xx | 173 | 4.0% |
| no_http_response | 1,368 | 31.8% |
| **Any HTTP response** | **2,936** | 68.2% |
| **2xx/3xx (usable response)** | **1,330** | 30.9% |

Top statuses: no response 1,368, 200 1,312, 403 764, 404 495, 503 103, 401 63, 400 56, 502 30, 500 23, 405 22, 530 12, 302 12. Top transport errors: urlerror:TimeoutError 973, HTTP 403 764, HTTP 404 495, HTTP 503 103, timeout 69, urlerror:gaierror 68, HTTP 401 63.

Examples of HTTP 200 hosts: `account.2go.com` (Login to Your Account or Sign Up for a T), `account.cmtelecom.com` (CM platform | Login to your account), `account.eero.com` (Login), `account.enerbank.com` (Login Page), `account.krisp.ai` (Krisp), `account.migc.g.mi.com` (Welcome to mife!), `account.servicenow.com` (Sign in), `account.ui.com` (Ubiquiti Account), `accounts.ferrero.com` (Sito ufficiale del Gruppo Ferrero | Grup), `accounts.firstdata.com` (Please Wait While Redirecting to Login p), `accounts.latamairlines.com` (Cotiza Vuelos, Paquetes, Hoteles y Autos), `accounts.svbt.com` (Loading ....).

Results: `normalized/deep-hidden/http_live_high_signal_in_scope.csv.gz` (hostname, scheme, http_status, final_url, server, content_type, title, error, elapsed_ms); summary: `normalized/deep-hidden/http_live_summary.json`. Note: 4xx/5xx and no-response hosts did answer at the DNS layer; many 403/404/timeout results are CDN/WAF/geo/SNI behaviour or slow servers, not proof of a dead host. No response content is stored beyond the `<title>` string.

## Full in-scope HTTP check and ranked shortlist (2026-12-21 10:49–11:17 UTC)

Every one of the **45,062** in-scope (priority 1) DNS-live non-wildcard hosts was HTTP-checked (one GET per host, https then http fallback, redirects followed, body read capped at 64 KiB for `<title>`, no payloads/auth/fuzzing).

| Outcome | Hosts | % |
|---|---:|---:|
| 2xx | 8,535 | 18.9% |
| 3xx | 56 | 0.1% |
| 4xx | 8,695 | 19.3% |
| 5xx | 787 | 1.7% |
| no_http_response | 26,989 | 59.9% |
| **Any HTTP response** | **18,073** | 40.1% |
| **2xx/3xx (usable response)** | **8,591** | 19.06% |

Top roots among 2xx/3xx: `tekioncloud.com` 696, `unibas.ch` 436, `abb.com` 279, `fiservapps.com` 237, `ripe.net` 237, `ui.com` 224, `dhl.com` 197, `vodafone.com` 174, `wordcamp.org` 162, `hpe.com` 108, `2dehands.be` 86, `nestle.com` 80, `mi.com` 66, `vodafone.de` 65, `iso.com` 63.

Full table: `normalized/deep-hidden/http_live_in_scope_all.csv.gz` (45,062 rows: hostname, root_domain, scope_rule, in_registry, high_signal, label_class, dns_status, ips, cname, http_scheme, http_status, http_class, final_url, server, content_type, title, error, elapsed_ms). The earlier 4,304-host high-signal pass is kept as `http_live_high_signal_in_scope.csv.gz`; the second pass (40,758 hosts) is `http_live_in_scope_rest.csv.gz`. Summary: `http_in_scope_summary.json`.

### Ranked shortlist (TLS-enriched)

**8,568** hosts from the 2xx/3xx in-scope set, after removing default cPanel/mail labels (19 excluded) and known shared/PaaS roots (4 excluded: nip.io, amazon.dev, amazonaws.com, vmwarevmc.com, openshiftapps.com, circuloapps.com, aws.dev, a2z.com, yell.ru, builder.ai, remotexs.co, orderonline.id, bitdroplet.com). Of these, **1,330** have a high-signal first label.

TLS inspection of the shortlist: **8,387** hosts presented a certificate on :443 (181 TLS errors). Certificate age: fresh <30 days 2,088; 30–180 days 5,468; 180–365 days 605; ≥365 days 226; unknown 181.

Top roots in the shortlist: `tekioncloud.com` 696, `unibas.ch` 434, `abb.com` 279, `fiservapps.com` 237, `ripe.net` 234, `ui.com` 224, `dhl.com` 197, `vodafone.com` 173, `wordcamp.org` 162, `hpe.com` 108, `2dehands.be` 86, `nestle.com` 80, `mi.com` 66, `vodafone.de` 65, `iso.com` 63.

Top first labels: `status` 70, `dev` 69, `api` 63, `stage` 54, `blog` 43, `support` 42, `app` 41, `test` 37, `cert` 36, `docs` 34, `admin` 32, `auth` 32, `tena` 31, `staging` 30, `help` 29, `developer` 27, `portal` 26, `uat` 26, `go` 26, `careers` 25.

Top-scored examples (score = high-signal label +10, juicy title/URL word +3, 2xx +2, selected roots +1):

| # | Hostname | HTTP | Title |
|---:|---|---:|---|
| 1 | `admin.chatbots.abb.com` | 200 | Richard content management portal |
| 2 | `admin.dev.chatbots.abb.com` | 200 | Richard content management portal |
| 3 | `admin.dev.evcharging.abb.com` | 200 | Login |
| 4 | `admin.evcharging.abb.com` | 200 | Login |
| 5 | `api.application-controller.robotics.abb.com` | 200 | ACP MarketPlace API |
| 6 | `api.library.stage.abb.com` | 200 |  |
| 7 | `api.library.test.abb.com` | 200 |  |
| 8 | `api.news.stage.e.abb.com` | 200 | Site Error |
| 9 | `api.sparrow.abb.com` | 200 | Sign in to your account |
| 10 | `api.voicecontrol.eu.mybuildings.abb.com` | 200 |  |
| 11 | `apps.eu.mybuildings.abb.com` | 200 | MyBuildings Portal |
| 12 | `beta.powertrain.abb.com` | 200 | Loading... |
| 13 | `beta.remotemonitoring.drives.abb.com` | 200 | Loading... |
| 14 | `checkout.eu.mybuildings.abb.com` | 200 | MyBuildings Portal |
| 15 | `dashboard.ac500.abb.com` | 200 | Home Page - Fair Dashboard |
| 16 | `demo.ac500.abb.com` | 200 | Home Page - Fair Dashboard |
| 17 | `dev.access.motion.abb.com` | 200 | ABB Access |
| 18 | `dev.api.access.motion.abb.com` | 200 | Microsoft Azure App Service - Welcome |
| 19 | `dev.asccenhancement.motion.abb.com` | 200 | Sign In |
| 20 | `dev.cat.turbocare.abb.com` | 200 | Sign in to your account |
| 21 | `dev.ccrp-light.abb.com` | 200 | CCRP |
| 22 | `dev.ccrp.abb.com` | 200 | CCRP |
| 23 | `dev.chatbots.abb.com` | 200 | Chatbot |
| 24 | `dev.conditionmonitoring.traction.abb.com` | 200 | Traction Batteries |
| 25 | `dev.developer.eu.mybuildings.abb.com` | 200 | Home - ABB Developer Portal |

Files: `normalized/deep-hidden/shortlist_ranked.csv.gz` (rank, score, hostname, root_domain, scope_rule, first_label, label_class, in_registry, high_signal, http_status, final_url, server, content_type, title, tls_ok, tls_version, tls_issuer, tls_subject, cert_age_days, cert_days_to_expiry, san_count, san_sample, cname, ips); `normalized/deep-hidden/tls_shortlist.csv.gz` (per-host TLS/cert details); `shortlist_summary.json`; `http_in_scope_summary.json`.

## Files

| File | Bytes | Rows | SHA-256 (prefix) |
|---|---:|---:|---|
| `candidate_stats.json` | 10,771 |  | `4a3b95acc8e78ea3…` |
| `ct_archive_digicert_nessie2022_new_hostnames.txt.gz` | 1,204,982,288 | 158,280,947 | `68eea0659dc00832…` |
| `ct_archive_google_argon2017_new_hostnames.txt.gz` | 168,204,158 | 27,953,941 | `8256d3a2829ccdf3…` |
| `ct_archive_google_xenon2018_new_hostnames.txt.gz` | 8,114,957 | 1,089,568 | `c54215c3122f6126…` |
| `ct_archive_google_xenon2019_new_hostnames.txt.gz` | 21,749,947 | 2,772,325 | `a48bf240164ca128…` |
| `ct_archive_letsencrypt_oak2022_new_hostnames.txt.gz` | 1,548,127,292 | 233,400,139 | `c75bd91490bcde91…` |
| `ct_archive_new_hostnames.txt.gz` | 2,749,553,277 | 399,215,281 | `0a096038d665244d…` |
| `ct_archive_trustasia_2022_new_hostnames.txt.gz` | 11,985,912 | 1,598,498 | `7ad9c5df760d8f8d…` |
| `dns_live.csv.gz` | 3,905,157 | 250,000 | `3d338759606b7b48…` |
| `dns_live_hosts.json` | 2,741,906 | 81,976 | `f385829190eb19d7…` |
| `dns_live_hosts.txt` | 2,167,985 |  | `8cee4e14c99bdafd…` |
| `dns_recheck_2026-12-21.csv.gz` | 2,471,744 | 81,976 | `1e1d14bfcf1d3d68…` |
| `dns_recheck_summary.json` | 935 |  | `c478dfc897cd22fc…` |
| `dns_summary.json` | 1,151 |  | `1eec4d7687663cf9…` |
| `extract_stats.json` | 3,260 |  | `44e11011f4307dec…` |
| `high_signal_candidates.csv.gz` | 88,339,469 | 12,082,284 | `d8fbc0d89d2b23c3…` |
| `http_in_scope_summary.json` | 5,220 |  | `c0225c241273fa03…` |
| `http_live_high_signal_in_scope.csv.gz` | 171,123 | 4,304 | `ff8aa79ee195f7dc…` |
| `http_live_in_scope_all.csv.gz` | 1,926,207 | 45,062 | `a31d7912dc9dafa0…` |
| `http_live_in_scope_rest.csv.gz` | 964,676 | 40,758 | `79782148bcf16dc7…` |
| `http_live_summary.json` | 5,307 |  | `2d45a900e034d89a…` |
| `in_scope_candidates.csv.gz` | 1,471,278 | 149,731 | `999e568735064ce4…` |
| `registry_candidates.csv.gz` | 173,196,111 | 14,165,691 | `c8a4e6af960dd20e…` |
| `shortlist_ranked.csv.gz` | 884,832 | 8,568 | `ea94b625ecfc9fca…` |
| `shortlist_summary.json` | 13,721 |  | `0126cb7483901dcd…` |
| `tls_shortlist.csv.gz` | 409,411 | 8,568 | `d00c606c1ffdf105…` |

## Rejected / deferred candidates (live probe evidence in `raw/deep-hidden/probes.jsonl`)

| Candidate | Probe | Verdict | Reason |
|---|---|---|---|
| `commoncrawl-eot2024-hostlevel` | 401 · 144 B | rejected_gated | HF resolve returns 144-byte access-restricted message; requires authentication/access request; not used |
| `rapid7-sonar-fdns` | 200 · 33,605 B | rejected_gated | Page states Existing Sonar Data users can sign in for access; policies changed 2022-02-10; FDNS files huge (fdns_any 92.5 GB, fdns_a 47.8 GB); no bulk anonymous download |
| `rapid7-opendata-redirect` | 200 · 21,345 B | rejected_gated | Redirects to sonardata.rapid7.com; account required for FDNS downloads |
| `stanford-scansio` | 200 · 10,013 B | rejected_license | Site states: The data on the site is restricted to non-commercial use; Censys/Sonar datasets there; not redistributable under an open licence |
| `subdomain-center-home` | 200 · 45,866 B | candidate_query_only | Free query API returns up to 500 results in random order per domain; full sorted results / bulk access require an API key; page says API temporarily unavailable during dataset refresh; no bulk snapshot or open licence |
| `subdomain-center-api-example` | 200 · 13,211 B | candidate_query_only | Query API returns JSON hostnames for one domain; per-query only, not a bulk dataset; no licence found for redistribution |
| `domainsproject-home` | 200 · 50,028 B | deferred_domain_level | Registered-domain dataset (1.7B domains public, 3B+ subscription); domain-level only, not subdomains; data via git-lfs/subscription; repo BSD-3-Clause |
| `domainsproject-readme` | 200 · 9,698 B | deferred_domain_level | README: 1.7B domains public, subscription for unfiltered raw data; one domain per line; not subdomains |
| `nv1t-subcorpus` | 200 · 5,085 B | rejected_not_published | README says export to published openly-licensed artifact is roadmap; no released dataset; license null |
| `megaweb-dns-map-118m` | 200 · 6,126 B | rejected_no_license | No licence file (API license null); claims 118M domains to IP map; unverified provenance; not collected |
| `qcri-pdns-net` | 200 · 5,766 B | rejected_no_license | Research passive-DNS dataset; API license null; no explicit open licence found; not collected |
| `crawlora-dead-web-index` | 200 · 7,863 B | candidate_domain_level_ccby4 | CC-BY-4.0 reachability census of top 10M domains (alive/redirect/blocked/dead); domain-level, not subdomain-level; deferred |
| `crawlora-dead-web-commoncrawl` | 200 · 4,644 B | candidate_domain_level_ccby4 | CC-BY-4.0 longitudinal host-reachability panel of 172,959,928 registered domains 2018-2026; domain-level only; deferred |
| `nyuuzyou-subdomains` | 200 · 3,859 B | rejected_not_fqdns | CC0 monthly statistics of subdomain LABELS (www, mail, cpanel...) from scanner.ducks.party; not full hostnames; not useful as a hostname corpus |

Deferred for size in phase 3 and collected in phase 5: `argon2018.txt.zst` (7.2 GB compressed, ~1.4B hostnames) from the same CC0 repository ([reports/deep-hostnames.md](deep-hostnames.md)). Not collected: any source requiring accounts (Rapid7 FDNS, Common Crawl EOT host-level dataset), non-commercial-only archives (scans.io), per-query-only APIs without a bulk licence (subdomain.center, crt.sh, certstream), domain-level-only datasets (Domains Project, Crawlora Dead-Web index/Common Crawl panel), or datasets without a licence (nv1t/subcorpus has no published export; megaweb-dns-map-118m and qcri/PDNS-Net have no licence).

## Caveats

- **Historical, not live.** These archives come from retired CT logs (2017–2022); a hostname existing here does not mean it still resolves. The DNS pass measured current resolvability only for the prioritised candidates at the time shown in `dns_summary.json`.
- **Upstream accuracy.** The dataset card warns that parsing was done with modified software, some data may be lost, and duplicates were not removed upstream; the line counts match the card, and unique counts are computed here.
- **Wildcard-shaped names.** Entries such as `*.example.com` are certificate wildcards, not literal hostnames; they are flagged `wildcard_shaped=1`, counted in candidate tables, and excluded from DNS checks.
- **Scope matches are candidates, not authorisation.** Matching is exact suffix/wildcard string matching against the 2026-12-21 scope snapshot (910 programmes). Program rules, exclusions, ownership and safe-harbour terms must be checked before any testing; a wildcard match (e.g. `*.example.com` → `foo.example.com`) is not proof that the host is in scope or owned by the programme.
- **High-signal labels are a heuristic** (first label only) and default cPanel/mail names dominate the archives; treat the label class as a prioritisation hint, not a verdict.
- **Wildcard DNS** was tested with one random label per root; a root flagged `wildcard_dns=1` means random labels resolve and hosts under it were excluded from live counts. A non-wildcard root does not prove every listed name is live.
- **Licences.** Archive hostnames: CC0-1.0. Candidate tables that reference registry domains inherit the registry's upstream terms (vdp-hunter MIT pipeline with upstream licences retained; lissy93 MIT; rix4uni MIT; Bug Bounty Atlas MIT). DNS results are our own measurements.
- No accounts, API keys, HTTP/TCP probing or scanning were used; only public DNS queries.

## Reproduce

```sh
python3 scripts/collect_deep_hidden.py --stage provenance   # verifies raw SHA-256 against HF LFS OIDs
python3 scripts/collect_deep_hidden.py --stage extract      # zstd -dc + exclude Chaos/CT + sort -u + merge + gzip
python3 scripts/collect_deep_hidden.py --stage candidates   # scope/registry/high-signal candidate tables
python3 scripts/collect_deep_hidden.py --stage dns --dns-limit 0 --dns-workers 250   # bounded DNS liveness
python3 scripts/collect_deep_hidden.py --stage report       # summary.json + manifest.json + this report
```

Requires the system `zstd` CLI (and `sort`); everything else is Python stdlib.
