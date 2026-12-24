# Deep wordlists, endpoint dictionaries & technology fingerprints (task-7)

**Teammate:** `words2` · **Status:** complete · **Build time (UTC):** 2026-12-21T05:32:46Z

**Write scope used:** `raw/deep-wordlists/`, `normalized/deep-wordlists/`, `scripts/collect_deep_wordlists.py`, `reports/deep-wordlists.md`. Root docs, root manifest, `SHA256SUMS`, `manifests/`, and all other dataset directories were not modified.

**Raw budget:** 182,944,554 B (174.47 MiB) of downloaded payload; whole raw tree (including provenance sidecars and probes) 183,508,141 B (175.01 MiB) ≤ **262,144,000 B (250.00 MiB)** — PASS.

## 1. Result at a glance

- **242 raw files / 11 dataset families** downloaded byte-identical from upstream; **182,944,554 B (174.47 MiB)** payload (183,508,141 B (175.01 MiB) raw tree). All raw SHA-256 values were re-read and verified.
- **182 wordlist sources** normalized into **10 categories**; 10,125,265 raw lines → 10,125,150 accepted labels → **6,881,304 unique labels** (case-sensitive; 6,749,066 unique casefolded).
- **9,586 unified technology fingerprint records** from five databases (9,481 with detection signatures; 167,049 signature entries).
- **24 live candidate probes** recorded (rejected / alternative / scope-excluded), including licence evidence probes; all selected sources were anonymously downloadable — **no accounts, API keys or paywalls were used**.
- Primary wordlist additions: Assetnote automated 2026-02-27 HTTP-Archive directories / API routes / parameters / file-extension lists, Assetnote .bak backups and two GitHub-derived wordlists; SecLists raft/DirBuster/API/GraphQL/parameter/backup/tech-specific lists; dirsearch db; FuzzDB discovery subsets; Escape GraphQL 10k+100k tiers.
- Primary fingerprint additions: enthec/webappanalyzer (GPL-3.0), ProjectDiscovery wappalyzergo (MIT), WhatWeb active plugins (GPL-2.0), wafw00f plugins (BSD-3-Clause), cdncheck CDN/WAF/cloud ranges + CNAMEs (MIT); httpx dependency provenance recorded (no standalone DB).

## 2. Live verification & method

- Every raw URL was fetched over HTTPS with Python `urllib` (stdlib only). Raw files are the exact response bodies; SHA-256, byte count, HTTP status, content-type, ETag/Last-Modified (when sent), final URL and UTC fetch timestamps are in `raw/deep-wordlists/provenance.jsonl` and per-dataset `PROVENANCE.json`.
- Candidate/rejected sources were probed live with `HEAD`/`GET`; records are in `raw/deep-wordlists/probes.jsonl`. `--probe` re-runs them; default runs reuse the saved probe JSON.
- Normalization is deterministic and offline: `python3 scripts/collect_deep_wordlists.py` re-verifies raw hashes and regenerates all normalized outputs, summary, manifest and this report. `--refresh` re-downloads raw files; `--probe` re-probes candidates.
- Initial discovery used the GitHub REST API (unauthenticated; no token) and raw/codeload URLs. `web_search` returned HTTP 402 *Insufficient Balance* on this host, so discovery relied on GitHub API tree/metadata calls and direct repository/raw probes. GitHub's unauthenticated search limit was hit intermittently (HTTP 403); no fact depends on the failed search tool.
- Licence audit: every dataset has a stored licence file or README/copyright notice; exact evidence is quoted in §3, §6 and in each `raw/deep-wordlists/<dataset>/PROVENANCE.json`.

## 3. Raw sources downloaded (all HTTP 200 at fetch time)

| Dataset (raw dir) | Files | Raw payload | Licence | Why selected |
|---|---:|---:|---|---|
| `assetnote-wordlists` | 17 | 131,659,772 B | **Apache-2.0** | 13 curated high-signal lists: httparchive_directories_1m (703k lines), apiroutes (364k), parameters (376k), php/html/aspx/jsp/cgi/txt/xml filename dictionaries, .bak backups, and two GitHub-derived general wordlists (no-underscores and with-underscores). Automated lists are the 2026-02-27 snapshot. |
| `seclists-web-content` | 88 | 24,329,047 B | **MIT** | Curated 85-file selection: common/combined/DirBuster lists (small/medium/big), raft directories/words/files/extensions (small/medium/large), API endpoints/actions/objects, GraphQL names, Burp parameter names, DB backups, quickhits and technology-specific paths (Service-Specific, Web-Servers, SAP, Roundcube, AD, coldfusion, domino, hashicorp, oauth scopes, MCP server). |
| `dirsearch` | 44 | 296,481 B | **GPL-2.0 (README license section; no standalone LICENSE file in repo tree)** | 43 curated db lists: dicc.txt (143,534 B), category dictionaries (common, web, backups, conf, db, extensions, logs, vcs, keys, dotnet/java/node/php/python/infra) and templates (api/admin/auth/backups/crud/db/logs). keys.txt contains only file names (.key, .pem, .ssh/id_rsa ...), not credential material. |
| `fuzzdb-discovery` | 19 | 191,015 B | **BSD-style + CC-BY-3.0 + Apache-2.0 + MIT (mixed; _copyright.txt)** | 17 small discovery files: KitchensinkDirectories, Skipfish wordlist, common extensions/backup/compressed extensions, 3-char extension brute, Unix dotfiles, well-known RFC 5785, proxy-conf, TFTP, common HTTP methods, URI schemes, WebSocket subprotocols, WordPress and top-225 WordPress plugin paths. |
| `graphql-wordlist` | 26 | 12,817,608 B | **AGPL-3.0** | 10k and 100k tier wordlists (12 TXT files per tier): argument/field/mutationField/mutationType/operationField/operationType/overall/queryField/queryType/subscriptionField/subscriptionType/type names. Root single-file wordlists and CSVs (19.2 MB and 42.2 MB) were not downloaded to stay within budget. |
| `webappanalyzer` | 32 | 3,415,991 B | **GPL-3.0** | Upstream technology fingerprint database: 27 per-letter src/technologies/*.json files (3.35 MB), category and group maps, schema and core metadata. Icon/image tree (69 MB) intentionally not downloaded. |
| `wappalyzergo` | 4 | 3,864,087 B | **MIT** | fingerprints_data.json (7,756 apps, 3,849,126 B) and categories_data.json (108 categories). This is the technology database consumed by ProjectDiscovery httpx. |
| `whatweb` | 3 | 3,719,935 B | **GPL-2.0** | Repository snapshot tarball (3,675,352 B compressed) contains 1,834 active plugins/*.rb. Normalized index extracts plugin names, descriptions, websites, versions, indicator-key counts and passive/aggressive flags; raw Ruby signatures remain authoritative in the tarball. |
| `wafw00f` | 3 | 70,268 B | **BSD-3-Clause** | Repository snapshot tarball (56,160 B compressed) with 172 plugin modules. Normalized index extracts NAME and matchHeader/matchCookie/matchContent/matchStatus/matchReason call literals into a WAF vendor signature index. |
| `cdncheck` | 3 | 2,544,664 B | **MIT** | sources_data.json (2,536,031 B) with cdn/waf/cloud provider ranges and common CNAME suffixes. Used to build CDN/WAF/cloud fingerprints; CIDR validity is checked during normalization. |
| `httpx-deps` | 3 | 35,686 B | **MIT** | Fetched go.mod, README.md and LICENSE.md to document that httpx tech detection is delegated to wappalyzergo (fingerprints) and cdncheck (CDN/WAF/cloud). No duplicate tech DB was downloaded. |
| **Total** | **242** | **182,944,554 B** | | |

**Licence evidence (compact):**

- **assetnote-wordlists** — Apache-2.0. Repo LICENSE is the Apache License 2.0 (Copyright 2020 Assetnote); README.md 'License' block declares Apache-2.0. The automated lists are generated from HTTP Archive crawl data; HTTP Archive's own dataset licence was not separately verified (same caveat as the phase-1 extras pack). Evidence URL: <https://raw.githubusercontent.com/assetnote/wordlists/master/LICENSE>
- **seclists-web-content** — MIT. LICENSE = MIT (Copyright 2018 Daniel Miessler); repository README states MIT. Only curated Discovery/Web-Content lists were copied; password/login fuzz lists, CMS dumps and exploit payload libraries were excluded. Evidence URL: <https://raw.githubusercontent.com/danielmiessler/SecLists/master/LICENSE>
- **dirsearch** — GPL-2.0 (README license section; no standalone LICENSE file in repo tree). GitHub API repo metadata has license=null and the master tree contains no LICENSE file. README.md 'License' section: 'Copyright (C) Mauro Soria (maurosoria@gmail.com) / License: GNU General Public License, version 2.' and the README badge says GNU General Public License. Accepted with this README-only license-evidence caveat; raw README is stored next to db/. Evidence URL: <https://raw.githubusercontent.com/maurosoria/dirsearch/master/README.md>
- **fuzzdb-discovery** — BSD-style + CC-BY-3.0 + Apache-2.0 + MIT (mixed; _copyright.txt). _copyright.txt contains BSD-style terms for fuzzdb (Copyright 2010-2019 Adam Muntner), a CC-BY-3.0 statement, Apache-2.0 for Skipfish-derived dictionaries and an MIT block. Only non-backdoor discovery/predictable-filepaths subsets were selected; attack/, web-backdoors/ and wordlists-user-passwd/ were excluded by scope policy. Evidence URL: <https://raw.githubusercontent.com/fuzzdb-project/fuzzdb/master/_copyright.txt>
- **graphql-wordlist** — AGPL-3.0. LICENSE is the GNU Affero General Public License v3.0 (35,523 B); GitHub API spdx_id=AGPL-3.0. The README does not separately state a licence. Copyleft: redistribution of the raw files or derivatives must comply with AGPL-3.0. Evidence URL: <https://raw.githubusercontent.com/Escape-Technologies/graphql-wordlist/main/LICENSE>
- **webappanalyzer** — GPL-3.0. LICENSE is GNU GPL v3.0 (35,149 B); GitHub API spdx_id=GPL-3.0; README badge links GPL-3.0 and calls the project a continuation of Wappalyzer after it went private in August 2023. Evidence URL: <https://raw.githubusercontent.com/enthec/webappanalyzer/main/LICENSE>
- **wappalyzergo** — MIT. LICENSE.md is MIT (Copyright 2021 ProjectDiscovery, Inc.); GitHub API spdx_id=MIT; README describes normalized regexes and an auto-updating Wappalyzer fingerprint database. Evidence URL: <https://raw.githubusercontent.com/projectdiscovery/wappalyzergo/main/LICENSE.md>
- **whatweb** — GPL-2.0. LICENSE is GNU GPL v2 (18,092 B); README.md states 'License: GPLv2'; GitHub API spdx_id=GPL-2.0. Active plugins/ indexed; plugins-disabled/ (30 plugins) not indexed. Evidence URL: <https://raw.githubusercontent.com/urbanadventurer/WhatWeb/master/LICENSE>
- **wafw00f** — BSD-3-Clause. LICENSE is BSD 3-Clause (Copyright 2009-2026 WAFW00F Developers); GitHub API spdx_id=BSD-3-Clause; plugin file headers point to LICENSE. Evidence URL: <https://raw.githubusercontent.com/EnableSecurity/wafw00f/master/LICENSE>
- **cdncheck** — MIT. LICENSE.md is MIT (Copyright 2021 ProjectDiscovery, Inc.); README badge license-MIT; GitHub API spdx_id=MIT. Evidence URL: <https://raw.githubusercontent.com/projectdiscovery/cdncheck/main/LICENSE.md>
- **httpx-deps** — MIT. LICENSE.md is MIT; go.mod pins github.com/projectdiscovery/wappalyzergo v0.3.14 and github.com/projectdiscovery/cdncheck v1.4.0. The httpx tree contains no standalone tech JSON/Go data file: it consumes wappalyzergo and cdncheck, both collected as separate datasets. Evidence URL: <https://raw.githubusercontent.com/projectdiscovery/httpx/dev/LICENSE.md>

Key raw SHA-256 values (all files are re-hashed by the script; complete list in `raw/deep-wordlists/provenance.jsonl`):

| Raw artifact | Bytes | SHA-256 |
|---|---:|---|
| `assetnote-wordlists/data/automated/httparchive_directories_1m_2026_02_27.txt` | 20,449,590 | `98cd59c9853e5203e61169cc2df5c4c20f64bbb6868c012f13e777133fe9eff3` |
| `assetnote-wordlists/data/automated/httparchive_apiroutes_2026_02_27.txt` | 11,252,683 | `0dcf22b116d2e09f98cbd571ff1bdbfc3838d16ea4c72fd0e49610bc8ecffc8e` |
| `assetnote-wordlists/data/automated/httparchive_parameters_top_1m_2026_02_27.txt` | 4,415,271 | `5ccb37205804691ba1cd037a0d577940b1145e1c8248d7755ed70325007dfb34` |
| `assetnote-wordlists/data/automated/httparchive_html_htm_2026_02_27.txt` | 21,180,954 | `152d3811599f43026e9a0dbf6d49a85aaf58a48ddf19f59f3f03db7e734559dc` |
| `assetnote-wordlists/data/manual/wordlist_no_underscores.txt` | 26,733,510 | `5e16cfd4fcfe2181eef08cdb20e81528fecdd197c6487672c6ec4b219ba94ed6` |
| `assetnote-wordlists/data/manual/wordlist_with_underscores.txt` | 40,377,089 | `7889338ad79dcd300f4ac27cd71a352baed889a006fe640c68eba098fcf54ca3` |
| `seclists-web-content/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-big.txt` | 14,802,784 | `236f19b14dc26cd78d15f883bbcf43a5c3d5fd14f0736eae5afeafbdfec61b34` |
| `seclists-web-content/Discovery/Web-Content/api/api-endpoints.txt` | 4,523 | `7860e451bec345a022018a4f76c820d2e7e130df480e31b80dc35dda06762a46` |
| `seclists-web-content/Discovery/Web-Content/burp-parameter-names.txt` | 54,157 | `91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f` |
| `dirsearch/db/dicc.txt` | 143,534 | `ed8a353f559d8296f595b5097e11a6959d49f1c85ffa7ad376cf765aff975602` |
| `fuzzdb-discovery/discovery/predictable-filepaths/KitchensinkDirectories.txt` | 21,260 | `ffe5e5180c7e358ebc7c0e124b9b560378b8365884aeb3e9dc5a1694e5b3d7db` |
| `graphql-wordlist/wordlists/100k/overallWordlist-100k.txt` | 1,756,531 | `f3d5682e88e98e0d1ec8cfab8b44aa2acd9cebc3a6f6f322fecefa6f7c7a0e59` |
| `webappanalyzer/src/technologies/a.json` | 259,897 | `598d43da989c6841c63b087d04acf1f6a51be018dc6e5b36f85a7c1d7f997284` |
| `wappalyzergo/fingerprints_data.json` | 3,849,126 | `6775d59995b7ffa749f5fb30cccd072ff3c47b97afeb853023b36e07f323febc` |
| `whatweb/whatweb-master.tar.gz` | 3,675,352 | `3fa319df8970fc9e9409a1284d978a576871b759d10d2bfb8fd1b4621b9be552` |
| `wafw00f/wafw00f-master.tar.gz` | 56,160 | `37a7a0829272d8cae3b2306d82721a44c33d7a1245f8edf9ec1ec48d46577a02` |
| `cdncheck/sources_data.json` | 2,536,031 | `3a4b7b095ac69f657b727acea82184f79e67c162e94754fd2587fb77a21ec5ae` |
| `httpx-deps/go.mod` | 8,434 | `e05ce5d4d75d2ce2b89cf0294e0e5f9e291a1d95fd721f12b006db3210c213ff` |

## 4. Normalized wordlists — exact counts

Rules: decode UTF-8 with replacement and splitlines; strip surrounding whitespace; skip blank lines, lines beginning with `#` and slash-only entries; strip leading/trailing `/`; drop labels containing control characters or longer than 4096 chars; allow internal spaces (e.g. DirBuster entries such as `video games`); dedupe case-sensitively; preserve case, query strings, percent-encoding and internal slashes. Gzip output is deterministic (`mtime=0`).

| Category | Sources | Accepted label lines | **Unique labels** | Unique (casefolded) | gzip bytes | Sample (sorted first 5) |
|---|---:|---:|---:|---:|---:|---|
| `api_routes` | 14 | 389,072 | **372,894** | 369,623 | 2,779,929 | `!`, `!=`, `%API_VERSION%/%SUBJECT%`, `%SUBJECT%.json`, `&&` |
| `backups` | 3 | 32,168 | **32,151** | 31,752 | 197,662 | `---nile-university.html.bak`, `--web.xml.bak`, `-2.html.bak`, `-Arquitetura.png.bak`, `-cache.bak` |
| `cloud_infra` | 8 | 444 | **418** | 418 | 2,534 | `.aws`, `.aws/config`, `.aws/credentials`, `.docker`, `.dockerignore` |
| `directories` | 16 | 2,552,753 | **2,042,191** | 1,976,048 | 10,034,350 | `!`, `! Cabella's Big Game Hunter - Alaskan Adventure`, `! SmartRipper 2`, `!!`, `!!!` |
| `files` | 26 | 1,233,873 | **1,182,282** | 1,162,584 | 10,250,162 | `!access_setup.asp`, `!capcha.php`, `!mssql_setup.asp`, `!mysql_setup.asp`, `!setup.asp` |
| `graphql` | 25 | 689,864 | **305,069** | 299,606 | 1,490,293 | `ABN`, `ACCAll`, `ACCPages`, `ACCUniqueValues`, `ACC_accreditationChange` |
| `high_signal` | 21 | 5,369 | **4,922** | 4,823 | 21,549 | `!.gitignore`, `!.htaccess`, `!.htpasswd`, `%3f`, `%ADMIN_OP%-%SUBJECT%.%EXT%` |
| `parameters` | 2 | 382,218 | **378,870** | 361,011 | 1,548,379 | `"`, `""`, `"Ativo"`, `"CIDADE"`, `"])` |
| `tech_specific` | 62 | 22,532 | **21,467** | 21,376 | 90,215 | `$defaultnav`, `%NETHOOD%`, `*`, `*.do`, `*.gif` |
| `words` | 5 | 4,816,857 | **2,802,102** | 2,788,899 | 13,377,460 | `-`, `--`, `---`, `-----`, `---------------------thing` |
| **Union `all_labels`** | — | — | **6,881,304** | 6,749,066 | 39,487,004 | deduped across every category/source |

Totals: raw lines **10,125,265**; accepted label lines **10,125,150**; skipped blank **20**, comments **85**, slash-only **3**, control-character **7**, too-long **0**. Duplicates removed across sources: **3,243,846** label lines (plus case-only duplicates counted separately by casefold).

Category totals overlap where lists overlap (e.g. a path can appear in directories and high_signal sources); the union column is deduped across all sources. Pairwise overlaps are recorded in `wordlist_stats.json` → `category_pairwise_overlap`.

### 4.1 Assetnote selected lists (Apache-2.0; automated snapshot 2026-02-27)

| Raw file (under `raw/deep-wordlists/assetnote-wordlists/`) | Category | Raw lines | Accepted labels | Unique | Index line count | Delta |
|---|---|---:|---:|---:|---:|---:|
| `data/automated/httparchive_directories_1m_2026_02_27.txt` | directories | 703,323 | 703,320 | 701,165 | 703323 | 0 |
| `data/automated/httparchive_apiroutes_2026_02_27.txt` | api_routes | 364,056 | 364,055 | 359,644 | 364056 | 0 |
| `data/automated/httparchive_parameters_top_1m_2026_02_27.txt` | parameters | 375,798 | 375,765 | 375,760 | 375798 | 0 |
| `data/automated/httparchive_php_2026_02_27.txt` | files | 177,015 | 177,015 | 177,015 | 177015 | 0 |
| `data/automated/httparchive_html_htm_2026_02_27.txt` | files | 754,575 | 754,575 | 754,575 | 754575 | 0 |
| `data/automated/httparchive_aspx_asp_cfm_svc_ashx_asmx_2026_02_27.txt` | files | 80,989 | 80,989 | 80,989 | 80989 | 0 |
| `data/automated/httparchive_jsp_jspa_do_action_2026_02_27.txt` | files | 20,670 | 20,670 | 20,670 | 20670 | 0 |
| `data/automated/httparchive_cgi_pl_2026_02_27.txt` | files | 11,652 | 11,652 | 11,652 | 11652 | 0 |
| `data/automated/httparchive_txt_2026_02_27.txt` | files | 18,665 | 18,665 | 18,665 | 18665 | 0 |
| `data/automated/httparchive_xml_2026_02_27.txt` | files | 10,179 | 10,179 | 10,179 | 10179 | 0 |
| `data/manual/bak.txt` | backups | 31,725 | 31,725 | 31,725 | 31725 | 0 |
| `data/manual/wordlist_no_underscores.txt` | words | 1,916,730 | 1,916,729 | 1,916,729 | 1916730 | 0 |
| `data/manual/wordlist_with_underscores.txt` | words | 2,674,434 | 2,674,433 | 2,674,433 | 2674434 | 0 |

`Delta = raw splitlines − index Line Count`. Small deltas are trailing-newline/blank-line accounting differences; raw files are unmodified.

**Assetnote files rejected as oversized / duplicate coverage** (probed live; see §8): `best-dns-wordlist.txt` (140,842,282 B), `httparchive_js_2026_02_27.txt` (64,725,653 B), `dot_filenames.txt` (74,750,104 B), `html.txt` (112,913,040 B actual; index says 107.7mb), `php.txt` (85,270,800 B; index 81.3mb), `xml_filenames.txt` (53,246,555 B; index 50.8mb), `phpmillion.txt` (57,803,859 B; index 55.1mb). Older manual `raft-*` lists were not duplicated because the same MIT-licensed raft source is collected directly from SecLists.

Assetnote index coverage note: the 2026 `automated.json` (12 entries) and `manual.json` (41 entries) contain directory, route, parameter, file-extension and DNS dictionaries, but no dedicated cloud-provider or technology-name wordlists. That layer is covered here by cdncheck (cloud/CDN/WAF provider ranges), wafw00f/WhatWeb/Wappalyzer tech names, and SecLists cloud/tech-specific paths (Kubernetes, Docker-API, Elasticsearch-Kibana, hashicorp, Service-Specific, Web-Servers).

### 4.2 SecLists Discovery/Web-Content selection (MIT)

Selected **85** files. Library/GitHub paths are relative to `raw/deep-wordlists/seclists-web-content/Discovery/Web-Content/`. Groups:

- Directories/content discovery: `common.txt`, `common_directories.txt`, `combined_directories.txt`, DirBuster 2.3 small/medium/big, raft small/medium/large directories, `quickhits.txt` (high-signal category).
- Word stems and files/extensions: raft small/medium/large words, files and extensions; `web-all-content-types.txt`, `web-extensions-big.txt`, `web-extensions.txt`; `dsstorewordlist.txt`, `UnixDotfiles.fuzz.txt`, `versioning_metafiles.txt`, `rssfeed-files.txt`, `reverse-proxy-inconsistencies.txt`.
- API routes/objects/actions: `api/actions*.txt`, `api/objects*.txt`, `api/api-endpoints.txt`, `api/api-endpoints-res.txt`, `api/api-seen-in-wild.txt`, `api/ispsystem_billmanager_api.txt`, `api/salesforce-aura-objects.txt`, `common-api-endpoints-mazen160.txt`.
- GraphQL: `graphql.txt`. Parameters: `burp-parameter-names.txt`. Backups: `Common-DB-Backups.txt`.
- Cloud/infra: `hashicorp-consul-api.txt`, `hashicorp-vault.txt`, `Service-Specific/{Docker-API,Kubernetes,Elasticsearch-Kibana}.txt`.
- Technology-specific: `Service-Specific/*` (GitLab, Grafana, Jenkins-Hudson, Keycloak, Swagger, WebLogic, WebSphere, Prometheus, PulseSecure, Forefront, openwrt, rstp, confluence, SAP), `Web-Servers/*`, `SAP-NetWeaver.txt`, `Roundcube-123.txt`, `ActiveDirectory-small.txt`, `coldfusion.txt`, `domino-*`, `netware.txt`, `ntlm-directories.txt`, `mcp-server.txt`, `oauth-oidc-scopes.txt`, `sap-analytics-cloud.txt`, `wso2-enterprise-integrator.txt`.
- Excluded by policy (live-probed, not downloaded): `Passwords.fuzz.txt` (527 B) and `Logins.fuzz.txt` (1,078 B). Oversized CMS dump `CMS/trickest-cms-wordlist/magento-all-levels.txt` (18,117,734 B) and lowercase DirBuster duplicates were rejected.

### 4.3 Other dictionaries

- **dirsearch (GPL-2.0; README-only licence evidence):** 43 files — `db/dicc.txt` (143,534 B) + 35 category files + 7 templates; categories cover common/web/aggressive directories, backups, conf/db/extensions/logs, vcs/keys filenames, dotnet/java/node/php/python tech paths, infra aws/docker/k8s, and template placeholders. `keys.txt` is filename-only (`.key`, `.pem`, `.ssh/id_rsa`, …), not credential material.
- **FuzzDB discovery subset (mixed permissive licences; `_copyright.txt`):** 17 discovery lists (KitchensinkDirectories, Skipfish wordlist, extension sets, 3-char extension brute, dotfiles, RFC5785, proxy-conf, TFTP, HTTP methods, URI schemes, WebSocket subprotocols, WordPress + top-225 plugins). No attack payloads, backdoors, webshells or username/password lists were downloaded.
- **GraphQL wordlist (AGPL-3.0):** 10k and 100k tiers, 12 TXT files each (argument/field/mutation/operation/query/subscription/type/overall). Root combined TXT (19.2 MB) and CSV (42.2 MB) were rejected as oversized/superseded.
- **OpenAPI/Swagger coverage:** `Service-Specific/Swagger.txt` (94,380 B) plus API actions/objects/endpoint dictionaries; the standalone `z5jt/API-documentation-Wordlist` and `ayoubfathi/leaky-paths` repositories were rejected for having no licence (live HEAD/API probes in §8).

## 5. Normative counts per wordlist source

| Source (dataset/path) | Category | Raw lines | Accepted | Unique | Dups |
|---|---|---:|---:|---:|---:|
| `assetnote-wordlists/data/automated/httparchive_directories_1m_2026_02_27.txt` | directories | 703,323 | 703,320 | 701,165 | 2,155 |
| `assetnote-wordlists/data/automated/httparchive_apiroutes_2026_02_27.txt` | api_routes | 364,056 | 364,055 | 359,644 | 4,411 |
| `assetnote-wordlists/data/automated/httparchive_parameters_top_1m_2026_02_27.txt` | parameters | 375,798 | 375,765 | 375,760 | 5 |
| `assetnote-wordlists/data/automated/httparchive_php_2026_02_27.txt` | files | 177,015 | 177,015 | 177,015 | 0 |
| `assetnote-wordlists/data/automated/httparchive_html_htm_2026_02_27.txt` | files | 754,575 | 754,575 | 754,575 | 0 |
| `assetnote-wordlists/data/automated/httparchive_aspx_asp_cfm_svc_ashx_asmx_2026_02_27.txt` | files | 80,989 | 80,989 | 80,989 | 0 |
| `assetnote-wordlists/data/automated/httparchive_jsp_jspa_do_action_2026_02_27.txt` | files | 20,670 | 20,670 | 20,670 | 0 |
| `assetnote-wordlists/data/automated/httparchive_cgi_pl_2026_02_27.txt` | files | 11,652 | 11,652 | 11,652 | 0 |
| `assetnote-wordlists/data/automated/httparchive_txt_2026_02_27.txt` | files | 18,665 | 18,665 | 18,665 | 0 |
| `assetnote-wordlists/data/automated/httparchive_xml_2026_02_27.txt` | files | 10,179 | 10,179 | 10,179 | 0 |
| `assetnote-wordlists/data/manual/bak.txt` | backups | 31,725 | 31,725 | 31,725 | 0 |
| `assetnote-wordlists/data/manual/wordlist_no_underscores.txt` | words | 1,916,730 | 1,916,729 | 1,916,729 | 0 |
| `assetnote-wordlists/data/manual/wordlist_with_underscores.txt` | words | 2,674,434 | 2,674,433 | 2,674,433 | 0 |
| `seclists-web-content/Discovery/Web-Content/common.txt` | directories | 4,752 | 4,752 | 4,750 | 2 |
| `seclists-web-content/Discovery/Web-Content/common_directories.txt` | directories | 10 | 10 | 10 | 0 |
| `seclists-web-content/Discovery/Web-Content/combined_directories.txt` | directories | 128,628 | 128,627 | 128,626 | 1 |
| `seclists-web-content/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-small.txt` | directories | 87,663 | 87,649 | 87,649 | 0 |
| `seclists-web-content/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt` | directories | 220,559 | 220,544 | 220,544 | 0 |
| `seclists-web-content/Discovery/Web-Content/DirBuster-2007_directory-list-2.3-big.txt` | directories | 1,273,832 | 1,273,817 | 1,273,784 | 33 |
| `seclists-web-content/Discovery/Web-Content/raft-small-directories.txt` | directories | 20,115 | 20,115 | 20,115 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-medium-directories.txt` | directories | 29,999 | 29,998 | 29,998 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-large-directories.txt` | directories | 62,281 | 62,281 | 62,274 | 7 |
| `seclists-web-content/Discovery/Web-Content/quickhits.txt` | high_signal | 2,571 | 2,571 | 2,528 | 43 |
| `seclists-web-content/Discovery/Web-Content/raft-small-words.txt` | words | 43,007 | 43,007 | 43,007 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-medium-words.txt` | words | 63,088 | 63,088 | 63,088 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-large-words.txt` | words | 119,600 | 119,600 | 119,600 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-small-files.txt` | files | 11,424 | 11,424 | 11,424 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-medium-files.txt` | files | 17,129 | 17,129 | 17,129 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-large-files.txt` | files | 37,050 | 37,050 | 37,045 | 5 |
| `seclists-web-content/Discovery/Web-Content/raft-small-extensions.txt` | files | 963 | 963 | 963 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-medium-extensions.txt` | files | 1,290 | 1,290 | 1,290 | 0 |
| `seclists-web-content/Discovery/Web-Content/raft-large-extensions.txt` | files | 2,450 | 2,450 | 2,448 | 2 |
| `seclists-web-content/Discovery/Web-Content/web-all-content-types.txt` | files | 2,387 | 2,387 | 2,387 | 0 |
| `seclists-web-content/Discovery/Web-Content/web-extensions-big.txt` | files | 66,886 | 66,884 | 59,447 | 7,437 |
| `seclists-web-content/Discovery/Web-Content/web-extensions.txt` | files | 43 | 43 | 43 | 0 |
| `seclists-web-content/Discovery/Web-Content/dsstorewordlist.txt` | high_signal | 1,828 | 1,828 | 1,828 | 0 |
| `seclists-web-content/Discovery/Web-Content/UnixDotfiles.fuzz.txt` | high_signal | 39 | 39 | 39 | 0 |
| `seclists-web-content/Discovery/Web-Content/versioning_metafiles.txt` | high_signal | 118 | 118 | 109 | 9 |
| `seclists-web-content/Discovery/Web-Content/rssfeed-files.txt` | high_signal | 26 | 26 | 26 | 0 |
| `seclists-web-content/Discovery/Web-Content/reverse-proxy-inconsistencies.txt` | high_signal | 30 | 18 | 12 | 6 |
| `seclists-web-content/Discovery/Web-Content/common-api-endpoints-mazen160.txt` | api_routes | 174 | 174 | 174 | 0 |
| `seclists-web-content/Discovery/Web-Content/api/actions.txt` | api_routes | 224 | 224 | 224 | 0 |
| `seclists-web-content/Discovery/Web-Content/api/actions-lowercase.txt` | api_routes | 112 | 112 | 112 | 0 |
| `seclists-web-content/Discovery/Web-Content/api/actions-uppercase.txt` | api_routes | 112 | 112 | 112 | 0 |
| `seclists-web-content/Discovery/Web-Content/api/api-endpoints.txt` | api_routes | 295 | 295 | 294 | 1 |
| `seclists-web-content/Discovery/Web-Content/api/api-endpoints-res.txt` | api_routes | 10,879 | 10,879 | 10,878 | 1 |
| `seclists-web-content/Discovery/Web-Content/api/api-seen-in-wild.txt` | api_routes | 7,615 | 7,615 | 7,615 | 0 |
| `seclists-web-content/Discovery/Web-Content/api/ispsystem_billmanager_api.txt` | api_routes | 989 | 989 | 989 | 0 |
| `seclists-web-content/Discovery/Web-Content/api/objects.txt` | api_routes | 3,133 | 3,133 | 3,129 | 4 |
| `seclists-web-content/Discovery/Web-Content/api/objects-lowercase.txt` | api_routes | 98 | 98 | 98 | 0 |
| `seclists-web-content/Discovery/Web-Content/api/objects-uppercase.txt` | api_routes | 96 | 96 | 96 | 0 |
| `seclists-web-content/Discovery/Web-Content/api/salesforce-aura-objects.txt` | api_routes | 1,285 | 1,285 | 1,285 | 0 |
| `seclists-web-content/Discovery/Web-Content/graphql.txt` | graphql | 106 | 106 | 106 | 0 |
| `seclists-web-content/Discovery/Web-Content/burp-parameter-names.txt` | parameters | 6,453 | 6,453 | 6,453 | 0 |
| `seclists-web-content/Discovery/Web-Content/Common-DB-Backups.txt` | backups | 336 | 335 | 334 | 1 |
| `seclists-web-content/Discovery/Web-Content/hashicorp-consul-api.txt` | cloud_infra | 92 | 92 | 92 | 0 |
| `seclists-web-content/Discovery/Web-Content/hashicorp-vault.txt` | cloud_infra | 67 | 67 | 67 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Docker-API.txt` | cloud_infra | 49 | 49 | 40 | 9 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Kubernetes.txt` | cloud_infra | 92 | 92 | 88 | 4 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Elasticsearch-Kibana.txt` | cloud_infra | 117 | 117 | 117 | 0 |
| `seclists-web-content/Discovery/Web-Content/mcp-server.txt` | tech_specific | 4 | 4 | 4 | 0 |
| `seclists-web-content/Discovery/Web-Content/oauth-oidc-scopes.txt` | tech_specific | 592 | 591 | 591 | 0 |
| `seclists-web-content/Discovery/Web-Content/sap-analytics-cloud.txt` | tech_specific | 15 | 15 | 15 | 0 |
| `seclists-web-content/Discovery/Web-Content/wso2-enterprise-integrator.txt` | tech_specific | 75 | 75 | 75 | 0 |
| `seclists-web-content/Discovery/Web-Content/SAP-NetWeaver.txt` | tech_specific | 1,099 | 1,099 | 1,035 | 64 |
| `seclists-web-content/Discovery/Web-Content/Roundcube-123.txt` | tech_specific | 2,379 | 2,379 | 2,379 | 0 |
| `seclists-web-content/Discovery/Web-Content/coldfusion.txt` | tech_specific | 22 | 22 | 22 | 0 |
| `seclists-web-content/Discovery/Web-Content/domino-dirs-coldfusion39.txt` | tech_specific | 68 | 68 | 68 | 0 |
| `seclists-web-content/Discovery/Web-Content/domino-endpoints-coldfusion39.txt` | tech_specific | 475 | 475 | 475 | 0 |
| `seclists-web-content/Discovery/Web-Content/ActiveDirectory-small.txt` | tech_specific | 12 | 12 | 12 | 0 |
| `seclists-web-content/Discovery/Web-Content/Microsoft-Frontpage.txt` | tech_specific | 43 | 43 | 43 | 0 |
| `seclists-web-content/Discovery/Web-Content/netware.txt` | tech_specific | 60 | 60 | 60 | 0 |
| `seclists-web-content/Discovery/Web-Content/ntlm-directories.txt` | tech_specific | 48 | 48 | 48 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/GitLab.txt` | tech_specific | 100 | 100 | 100 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Grafana.txt` | tech_specific | 86 | 86 | 86 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/HP-System-Management-Homepage.txt` | tech_specific | 238 | 238 | 238 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/IBM-WebSphere-Application-Server.txt` | tech_specific | 520 | 519 | 517 | 2 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Jenkins-Hudson.txt` | tech_specific | 40 | 40 | 40 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Keycloak-Identity-Access-Management.txt` | tech_specific | 25 | 25 | 25 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Microsoft-Forefront-Identity-Manager.txt` | tech_specific | 461 | 461 | 424 | 37 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Oracle-WebLogic.txt` | tech_specific | 371 | 371 | 363 | 8 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Prometheus-Alertmanager.txt` | tech_specific | 54 | 54 | 54 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/PulseSecure-VPN.txt` | tech_specific | 171 | 171 | 168 | 3 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/Swagger.txt` | tech_specific | 3,916 | 3,916 | 3,324 | 592 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/confluence-administration.txt` | tech_specific | 22 | 22 | 22 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/openwrt-luci-enpoints.txt` | tech_specific | 183 | 183 | 183 | 0 |
| `seclists-web-content/Discovery/Web-Content/Service-Specific/rstp.txt` | tech_specific | 193 | 193 | 192 | 1 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/Apache-Axis.txt` | tech_specific | 17 | 17 | 17 | 0 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/Apache-Tomcat.txt` | tech_specific | 145 | 145 | 136 | 9 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/Apache.txt` | tech_specific | 8,533 | 8,533 | 8,533 | 0 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/Glassfish-Sun-Microsystems.txt` | tech_specific | 51 | 51 | 51 | 0 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/IIS-POST.txt` | tech_specific | 1 | 1 | 1 | 0 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/IIS-systemweb.txt` | tech_specific | 68 | 68 | 68 | 0 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/IIS.txt` | tech_specific | 216 | 215 | 215 | 0 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/JBoss.txt` | tech_specific | 19 | 19 | 17 | 2 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/Java-Servlet-Runner-Adobe-JRun.txt` | tech_specific | 13 | 13 | 13 | 0 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/Oracle-Sun-iPlanet.txt` | tech_specific | 35 | 35 | 35 | 0 |
| `seclists-web-content/Discovery/Web-Content/Web-Servers/nginx.txt` | tech_specific | 58 | 58 | 51 | 7 |
| `dirsearch/db/dicc.txt` | directories | 9,680 | 9,680 | 9,079 | 601 |
| `dirsearch/db/categories/common.txt` | directories | 6,717 | 6,717 | 6,125 | 592 |
| `dirsearch/db/categories/aggressive.txt` | directories | 1 | 1 | 1 | 0 |
| `dirsearch/db/categories/web.txt` | directories | 978 | 978 | 978 | 0 |
| `dirsearch/db/categories/backups.txt` | backups | 108 | 108 | 108 | 0 |
| `dirsearch/db/categories/conf.txt` | files | 873 | 873 | 873 | 0 |
| `dirsearch/db/categories/db.txt` | files | 127 | 127 | 127 | 0 |
| `dirsearch/db/categories/extensions.txt` | files | 558 | 558 | 558 | 0 |
| `dirsearch/db/categories/logs.txt` | files | 199 | 199 | 199 | 0 |
| `dirsearch/db/categories/vcs.txt` | high_signal | 96 | 96 | 92 | 4 |
| `dirsearch/db/categories/keys.txt` | high_signal | 22 | 22 | 22 | 0 |
| `dirsearch/db/templates/api.txt` | api_routes | 5 | 5 | 5 | 0 |
| `dirsearch/db/templates/admin.txt` | high_signal | 5 | 5 | 5 | 0 |
| `dirsearch/db/templates/auth.txt` | high_signal | 5 | 5 | 5 | 0 |
| `dirsearch/db/templates/backups.txt` | high_signal | 5 | 5 | 5 | 0 |
| `dirsearch/db/templates/crud.txt` | high_signal | 5 | 5 | 5 | 0 |
| `dirsearch/db/templates/db.txt` | high_signal | 5 | 5 | 5 | 0 |
| `dirsearch/db/templates/logs.txt` | high_signal | 5 | 5 | 5 | 0 |
| `dirsearch/db/categories/coldfusion/coldfusion.txt` | tech_specific | 13 | 13 | 13 | 0 |
| `dirsearch/db/categories/dotnet/aspx.txt` | tech_specific | 17 | 17 | 17 | 0 |
| `dirsearch/db/categories/dotnet/core.txt` | tech_specific | 11 | 11 | 11 | 0 |
| `dirsearch/db/categories/dotnet/mvc.txt` | tech_specific | 12 | 12 | 12 | 0 |
| `dirsearch/db/categories/java/jsf.txt` | tech_specific | 9 | 9 | 9 | 0 |
| `dirsearch/db/categories/java/jsp.txt` | tech_specific | 11 | 11 | 11 | 0 |
| `dirsearch/db/categories/java/spring.txt` | tech_specific | 15 | 15 | 15 | 0 |
| `dirsearch/db/categories/node/express.txt` | tech_specific | 14 | 14 | 14 | 0 |
| `dirsearch/db/categories/php/cakephp.txt` | tech_specific | 14 | 14 | 14 | 0 |
| `dirsearch/db/categories/php/codeigniter.txt` | tech_specific | 11 | 11 | 11 | 0 |
| `dirsearch/db/categories/php/drupal.txt` | tech_specific | 15 | 15 | 15 | 0 |
| `dirsearch/db/categories/php/joomla.txt` | tech_specific | 19 | 19 | 19 | 0 |
| `dirsearch/db/categories/php/laravel.txt` | tech_specific | 25 | 24 | 24 | 0 |
| `dirsearch/db/categories/php/magento.txt` | tech_specific | 19 | 19 | 19 | 0 |
| `dirsearch/db/categories/php/plugins-full.txt` | tech_specific | 6 | 6 | 6 | 0 |
| `dirsearch/db/categories/php/plugins-vulnerable.txt` | tech_specific | 9 | 9 | 9 | 0 |
| `dirsearch/db/categories/php/symfony.txt` | tech_specific | 15 | 15 | 15 | 0 |
| `dirsearch/db/categories/php/wordpress.txt` | tech_specific | 19 | 19 | 19 | 0 |
| `dirsearch/db/categories/php/yii.txt` | tech_specific | 28 | 27 | 27 | 0 |
| `dirsearch/db/categories/python/django.txt` | tech_specific | 13 | 13 | 13 | 0 |
| `dirsearch/db/categories/python/fastapi.txt` | tech_specific | 13 | 13 | 13 | 0 |
| `dirsearch/db/categories/python/flask.txt` | tech_specific | 10 | 10 | 10 | 0 |
| `dirsearch/db/categories/infra/aws.txt` | cloud_infra | 11 | 11 | 11 | 0 |
| `dirsearch/db/categories/infra/docker.txt` | cloud_infra | 6 | 6 | 6 | 0 |
| `dirsearch/db/categories/infra/k8s.txt` | cloud_infra | 10 | 10 | 10 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/KitchensinkDirectories.txt` | directories | 2,346 | 2,346 | 2,346 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/filename-dirname-bruteforce/WordlistSkipfish.txt` | directories | 1,918 | 1,918 | 1,918 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/filename-dirname-bruteforce/CommonWebExtensions.txt` | files | 80 | 80 | 77 | 3 |
| `fuzzdb-discovery/discovery/predictable-filepaths/filename-dirname-bruteforce/Extensions.Common.txt` | files | 865 | 865 | 865 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/filename-dirname-bruteforce/Extensions.Compressed.txt` | files | 186 | 186 | 186 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/filename-dirname-bruteforce/Extensions.Mostcommon.txt` | files | 30 | 30 | 30 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/filename-dirname-bruteforce/Extensions.Backup.txt` | files | 14 | 14 | 14 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/filename-dirname-bruteforce/3CharExtBrute.txt` | files | 17,576 | 17,576 | 17,576 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/UnixDotfiles.txt` | high_signal | 52 | 52 | 40 | 12 |
| `fuzzdb-discovery/discovery/predictable-filepaths/wellknown-rfc5785.txt` | high_signal | 30 | 30 | 30 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/proxy-conf.txt` | high_signal | 31 | 31 | 30 | 1 |
| `fuzzdb-discovery/discovery/predictable-filepaths/tftp.txt` | high_signal | 79 | 78 | 77 | 1 |
| `fuzzdb-discovery/discovery/common-methods/common-methods.txt` | high_signal | 101 | 101 | 98 | 3 |
| `fuzzdb-discovery/discovery/URI_SCHEMES/IANA_registerd_URI_schemes.txt` | high_signal | 290 | 290 | 290 | 0 |
| `fuzzdb-discovery/discovery/WebSocket/WebSocket-subprotocols.txt` | high_signal | 48 | 39 | 39 | 0 |
| `fuzzdb-discovery/discovery/predictable-filepaths/cms/wordpress.txt` | tech_specific | 1,566 | 1,566 | 1,550 | 16 |
| `fuzzdb-discovery/discovery/predictable-filepaths/cms/wp_plugins_top225.txt` | tech_specific | 225 | 225 | 195 | 30 |
| `graphql-wordlist/wordlists/10k/argumentWordlist-10k.txt` | graphql | 10,000 | 10,000 | 10,000 | 0 |
| `graphql-wordlist/wordlists/10k/fieldWordlist-10k.txt` | graphql | 10,000 | 10,000 | 10,000 | 0 |
| `graphql-wordlist/wordlists/10k/mutationFieldWordlist-10k.txt` | graphql | 10,000 | 10,000 | 10,000 | 0 |
| `graphql-wordlist/wordlists/10k/mutationTypeWordlist-10k.txt` | graphql | 142 | 142 | 142 | 0 |
| `graphql-wordlist/wordlists/10k/operationFieldWordlist-10k.txt` | graphql | 10,000 | 10,000 | 10,000 | 0 |
| `graphql-wordlist/wordlists/10k/operationTypeWordlist-10k.txt` | graphql | 347 | 347 | 347 | 0 |
| `graphql-wordlist/wordlists/10k/overallWordlist-10k.txt` | graphql | 10,000 | 10,000 | 10,000 | 0 |
| `graphql-wordlist/wordlists/10k/queryFieldWordlist-10k.txt` | graphql | 10,000 | 10,000 | 10,000 | 0 |
| `graphql-wordlist/wordlists/10k/queryTypeWordlist-10k.txt` | graphql | 176 | 176 | 176 | 0 |
| `graphql-wordlist/wordlists/10k/subscriptionFieldWordlist-10k.txt` | graphql | 10,000 | 10,000 | 10,000 | 0 |
| `graphql-wordlist/wordlists/10k/subscriptionTypeWordlist-10k.txt` | graphql | 32 | 32 | 32 | 0 |
| `graphql-wordlist/wordlists/10k/typeWordlist-10k.txt` | graphql | 347 | 347 | 347 | 0 |
| `graphql-wordlist/wordlists/100k/argumentWordlist-100k.txt` | graphql | 100,000 | 100,000 | 100,000 | 0 |
| `graphql-wordlist/wordlists/100k/fieldWordlist-100k.txt` | graphql | 100,000 | 100,000 | 100,000 | 0 |
| `graphql-wordlist/wordlists/100k/mutationFieldWordlist-100k.txt` | graphql | 100,000 | 100,000 | 100,000 | 0 |
| `graphql-wordlist/wordlists/100k/mutationTypeWordlist-100k.txt` | graphql | 142 | 142 | 142 | 0 |
| `graphql-wordlist/wordlists/100k/operationFieldWordlist-100k.txt` | graphql | 100,000 | 100,000 | 100,000 | 0 |
| `graphql-wordlist/wordlists/100k/operationTypeWordlist-100k.txt` | graphql | 347 | 347 | 347 | 0 |
| `graphql-wordlist/wordlists/100k/overallWordlist-100k.txt` | graphql | 100,000 | 100,000 | 100,000 | 0 |
| `graphql-wordlist/wordlists/100k/queryFieldWordlist-100k.txt` | graphql | 100,000 | 100,000 | 100,000 | 0 |
| `graphql-wordlist/wordlists/100k/queryTypeWordlist-100k.txt` | graphql | 176 | 176 | 176 | 0 |
| `graphql-wordlist/wordlists/100k/subscriptionFieldWordlist-100k.txt` | graphql | 17,670 | 17,670 | 17,670 | 0 |
| `graphql-wordlist/wordlists/100k/subscriptionTypeWordlist-100k.txt` | graphql | 32 | 32 | 32 | 0 |
| `graphql-wordlist/wordlists/100k/typeWordlist-100k.txt` | graphql | 347 | 347 | 347 | 0 |

## 6. Technology fingerprint databases — normalized index

### 6.1 Source coverage

| Source | Raw records | Indexed coverage | Categories / structure | Signature entries | Licence |
|---|---:|---|---|---:|---|
| enthec/webappanalyzer | 7,731 technologies (27 letter files) | all tech names, categories, signature maps | 109 categories, 17 groups; signature types: certIssuer (6), cookies (384), css (22), dns (150), dom (1,657), headers (678), html (358), js (3,377) … | 15,895 | GPL-3.0 |
| wappalyzergo | 7,756 apps | all apps | 108 categories; signature types: cookies (361), css (22), dom (1,517), headers (673), html (363), js (3,341), meta (761), scriptSrc (3,918) … | 14,939 | MIT |
| WhatWeb | 1,834 active plugins (of 1,944 tar files; 30 plugins-disabled skipped) | plugin name/version/description/website + signature key counts | 30 indicator key types; matches block in 1,721 plugins | 10,615 | GPL-2.0 |
| wafw00f | 172 plugins | NAME + WAF match calls | header 147, cookie 54, content 290, status 16, reason 4 | 511 | BSD-3-Clause |
| cdncheck | 53 providers | provider keys in cdn/waf/cloud/common | {'cdn': 20, 'waf': 4, 'cloud': 12, 'common': 34} | {'cdn': 7737, 'waf': 1146, 'cloud': 116097, 'common': 109} | MIT |
| httpx | dependency provenance only | go.mod pins wappalyzergo v0.3.14 and cdncheck v1.4.0 | no standalone tech DB | — | MIT |

### 6.2 Unified index statistics

- **Unified records:** 9,586; source union check: 9,586 (`True`).
- Records by source multiplicity: {'1': 1851, '2': 7541, '3': 185, '4': 8, '5': 1}.
- Records with ≥1 detection signature: **9,481**; without: 105; with categories: 7,928; collapsed name variants: 68.
- Total signature entries: **167,049**. Definition: webappanalyzer/wappalyzergo detection-map/list entries; WhatWeb `:key=>` indicator literals (excluding `name`/`certainty`/`string`); wafw00f extracted call literals; cdncheck CIDR/CNAME entries. Per-source counts are not semantically identical.
- Source pair overlaps:

| Pair | Shared normalized keys |
|---|---:|
| webappanalyzer × wappalyzergo | 7,723 |
| webappanalyzer × whatweb | 170 |
| webappanalyzer × wafw00f | 22 |
| webappanalyzer × cdncheck | 11 |
| wappalyzergo × whatweb | 170 |
| wappalyzergo × wafw00f | 22 |
| wappalyzergo × cdncheck | 11 |
| whatweb × wafw00f | 10 |
| whatweb × cdncheck | 2 |
| wafw00f × cdncheck | 13 |

- Top categories (number of unified records; categories are unioned across sources): Ecommerce (817), Marketing automation (551), CMS (517), Analytics (440), Live chat (382), CRM (316), WordPress plugins (272), Advertising (264), JavaScript libraries (258), Page builders (251), Widgets (234), Shopify apps (183), Personalisation (182), Payment processors (176), WAF (173).
- `cdncheck` CIDR sanity: 124,980 valid CIDR entries, 0 invalid.
- `whatweb` missing fields (absent in upstream plugin): {"description": 13, "matches_block": 113, "website": 257}.
- `wafw00f` parse errors: none.
- Category-id caveat: wappalyzergo references category id `112` for 13 apps but its `categories_data.json` has no id 112; those names are left unresolved (raw category ids remain in the per-source payload). webappanalyzer has no unresolved category ids.

### 6.3 Output schema

- `normalized/deep-wordlists/fingerprints.json.gz`: `{schema_version, generated_at_utc, description, stats, records:[...]}`. Each record: `key`, `name`, `name_variants`, `sources`, `categories`, `description`, `website`, `implies`, `requires`, `excludes`, `cpe`, `flags`, `signature_types`, `signature_count`, `signatures` (per source: `webappanalyzer`/`wappalyzergo` raw detection maps + category ids; `whatweb` plugin file, version, indicator counts, passive/aggressive flags; `wafw00f` extracted header/cookie/content/status/reason literals; `cdncheck` role → CIDR/CNAME lists).
- `normalized/deep-wordlists/fingerprints.csv.gz`: one row per unified record: `key,name,sources,source_count,categories,signature_types,signature_count,implies,website,description,whatweb_files,wafw00f_files,cdncheck_roles`.
- `normalized/deep-wordlists/tech_names.txt.gz`: sorted unique canonical technology names.
- Merge key: casefolded + whitespace-collapsed name; for wafw00f only, a trailing parenthetical vendor qualifier is stripped before keying (e.g. `Cloudflare (Cloudflare Inc.)` → `cloudflare`). No fuzzy aliasing beyond this; names differing by wording (e.g. `Apache` vs `Apache HTTP Server`) remain separate records.
- Licences are retained per source and per raw dataset. The unified index is a mixed-licence derivative: GPL-3.0 (webappanalyzer), GPL-2.0 (WhatWeb), AGPL-3.0 (graphql wordlists), MIT (wappalyzergo, cdncheck, httpx), BSD-3-Clause (wafw00f). Do not redistribute the combined index without honouring each source's terms; copyleft sources are clearly identified in `manifest.json` and `fingerprint_stats.json`.

## 7. Normalized outputs (hashes re-verified)

| File (under `normalized/deep-wordlists/`) | Bytes | Records / lines | SHA-256 |
|---|---:|---:|---|
| `fingerprint_stats.json` | 10,002 | — | `823e54da7da76b7f513f2e4863c8bb8f1e00caf4d2935040d565db9471fb7b88` |
| `fingerprints.csv.gz` | 598,034 | 9586 | `069ccd358a6bdc34aa4a42572225d90dc4992f5fa4936b1b0632072d4a3882cc` |
| `fingerprints.json.gz` | 1,684,220 | 9586 | `97110789f1013662a127d2e6265c705e990e907bf3bbe08fd7889eea3dde1968` |
| `summary.json` | 12,895 | — | `3bb253bf1f0f221ebc0cc95ea48b621fc686bd7e9bab357a4370cd8d815b40fe` |
| `tech_names.txt.gz` | 49,373 | 9586 | `b4abd0280d21e48974f228b54e8b0ef567fe54c5bc3403c9f01190178ea17e6d` |
| `wordlist_stats.json` | 173,870 | — | `f2a2074509c64136d3593f71b4dfc84c3fabc2b07430de9211a42e68fb8d181f` |
| `wordlists/all_labels.txt.gz` | 39,487,004 | 6881304 | `766bb9a2115f2c88394a3809d2afdb7c83bd03dab61e198b0465e5618970941e` |
| `wordlists/api_routes.txt.gz` | 2,779,929 | 372894 | `4973766ba80859e0759b80d93c09d1f7105b3ab709fa7d27fabfaace34624039` |
| `wordlists/backups.txt.gz` | 197,662 | 32151 | `22c7d96143df64eb7aee94cc00df6f90a4fb54f185b42baa5fee4bdbc4f01b42` |
| `wordlists/cloud_infra.txt.gz` | 2,534 | 418 | `bde68b30b0768838755e014bd35daac4983014a7619ec22f812a3bab4d7da5e2` |
| `wordlists/directories.txt.gz` | 10,034,350 | 2042191 | `7496b98cdd003e5236a22db2f31cb3fd019c390253c15d73cdfcf0b6182084fe` |
| `wordlists/files.txt.gz` | 10,250,162 | 1182282 | `c9c33b6e3392318674866d0af4edcf7b2f862a9d5363b779e93fed4d1b1e500e` |
| `wordlists/graphql.txt.gz` | 1,490,293 | 305069 | `a3467f0b3e0465024a36758802cfddb317eeda8c1003c38ef0efd4360a532124` |
| `wordlists/high_signal.txt.gz` | 21,549 | 4922 | `dcd4792522160c40fae226081900c8a19d221a80fa6d03ac1f1f2303f142adb6` |
| `wordlists/parameters.txt.gz` | 1,548,379 | 378870 | `25bcc9ed1c03ca5baa2e056fac214f5cc4999f5309c686bbbaf23d2be3d19f96` |
| `wordlists/tech_specific.txt.gz` | 90,215 | 21467 | `985783b3f969bb684f236caddc706a60be5820e37fafad03f945d3d7e3abed6b` |
| `wordlists/words.txt.gz` | 13,377,460 | 2802102 | `5a1b50fb5783f14d55540764a0163ab8272bd6a0d94311bc533a5a5d59f46dd5` |
| `manifest.json` | 18,014 | — | `2422a22a13628183c0a95a76836abee7dcc05841bf3bc724e25081fdd2feb310` |

`manifest.json` lists every normalized file except itself; it includes raw counts, licences, probe counts and verification results. `summary.json` is the machine-readable roll-up.

## 8. Rejected / alternative / scope-excluded candidates (live probes)

24 probe records were recorded in `raw/deep-wordlists/probes.jsonl`; decisions: alternative=2, excluded_by_scope=3, rejected=19. HTTP status counts: 200=21, 404=3.

| Probe id | Candidate | HTTP | Size (B) | Licence status | Decision / reason |
|---|---|---:|---:|---|---|
| `assetnote-best-dns-wordlist` | Assetnote manual/best-dns-wordlist.txt | 200 | 140,842,282 | clear — Apache-2.0 (Assetnote repo) | **rejected** (oversized+duplicate-coverage): 140.8 MB / 9,996,122 lines would consume most of the 250 MB raw budget and duplicates phase-1 DNS label coverage (SecLists + Assetnote subdomain labels in raw/extras). |
| `assetnote-httparchive-js-2026-02-27` | Assetnote automated httparchive_js_2026_02_27.txt | 200 | 64,725,653 | clear — Apache-2.0 (Assetnote repo) | **rejected** (oversized+lower-signal): 64.7 MB / 3,292,760 lines; would consume ~26% of budget while php/html/aspx/jsp lists already cover file-extension discovery. |
| `assetnote-dot-filenames` | Assetnote manual/dot_filenames.txt | 200 | 74,750,104 | clear — Apache-2.0 (Assetnote repo) | **rejected** (oversized+duplicate-coverage): 74.75 MB / 3,191,712 lines; dotfile discovery is covered by smaller UnixDotfiles lists in SecLists/FuzzDB and dirsearch. |
| `assetnote-manual-html` | Assetnote manual/html.txt | 200 | 112,913,040 | clear — Apache-2.0 (Assetnote repo) | **rejected** (oversized+duplicate): 112.9 MB actual (112,913,040 B; index says 107.7mb) / 4,227,526 lines (2020); superseded by the selected 2026 httparchive_html_htm_2026_02_27 list (21,180,954 B). |
| `assetnote-manual-php` | Assetnote manual/php.txt | 200 | 85,270,800 | clear — Apache-2.0 (Assetnote repo) | **rejected** (oversized+duplicate): 85.3 MB actual (85,270,800 B; index says 81.3mb) / 3,174,758 lines (2020); superseded by the selected 2026 httparchive_php_2026_02_27 list (3,437,829 B). |
| `assetnote-manual-xml-filenames` | Assetnote manual/xml_filenames.txt | 200 | 53,246,555 | clear — Apache-2.0 (Assetnote repo) | **rejected** (oversized+duplicate): 53.2 MB actual (53,246,555 B; index says 50.8mb) / 2,270,059 lines (2020); superseded by the selected 2026 httparchive_xml_2026_02_27 list (183,497 B). |
| `assetnote-phpmillion` | Assetnote manual/phpmillion.txt | 200 | 57,803,859 | clear — Apache-2.0 (Assetnote repo) | **rejected** (oversized+duplicate): 57.8 MB actual (57,803,859 B; index says 55.1mb) / 1,000,000 lines (2020); superseded by selected httparchive_php_2026_02_27 list (3,437,829 B). |
| `assetnote-2m-subdomains` | Assetnote manual/2m-subdomains.txt | 200 | 29,395,757 | clear — Apache-2.0 (Assetnote repo) | **rejected** (duplicate-coverage): 29.4 MB actual (29,395,757 B; index says 28.0mb) DNS label list (2020); phase-1 extras already includes the newer 3.24M-label Assetnote HTTP-Archive subdomain list (raw/extras/assetnote-wordlists). |
| `assetnote-httparchive-subdomains-2026-02-27` | Assetnote automated httparchive_subdomains_2026_02_27.txt | 200 | 48,351,834 | clear — Apache-2.0 (Assetnote repo) | **alternative** (already-in-phase1-extras): Already downloaded byte-identically at raw/extras/assetnote-wordlists/data/automated/httparchive_subdomains_2026_02_27.txt; not duplicated in this pack. |
| `seclists-dirbuster-lowercase-big` | SecLists DirBuster-2007_directory-list-lowercase-2.3-big.txt | 200 | 13,192,445 | clear — MIT | **rejected** (duplicate-lowercase-variant): 13.19 MB lowercase duplicate of the selected DirBuster big list; case variants are preserved in the selected list and dedupe/coverage is handled at normalization. |
| `seclists-passwords-fuzz` | SecLists Passwords.fuzz.txt | 200 | 527 | clear — MIT | **excluded_by_scope** (credential-origin-list): Credential/password-focused fuzz list; excluded per task policy (no password/credential lists). |
| `seclists-logins-fuzz` | SecLists Logins.fuzz.txt | 200 | 1,078 | clear — MIT | **excluded_by_scope** (credential-origin-list): Login/credential-focused fuzz list; excluded per task policy. |
| `seclists-trickest-magento-all-levels` | SecLists CMS/trickest-cms-wordlist/magento-all-levels.txt | 200 | 18,117,734 | clear — MIT | **rejected** (oversized+niche-cms-dump): 18.12 MB for one CMS level dump; the full trickest-cms-wordlist directory is much larger (>150 MB) and duplicates dedicated CMS discovery effort outside this recon pack's budget. |
| `onelistforall-onelistforallmicro` | six2dez/OneListForAll onelistforallmicro.txt | 200 | 559,035 | missing — none found (repo metadata license=null; no LICENSE file; README has no license statement) | **rejected** (no-license): Live file (559,035 B) but no explicit licence grant: GitHub API license=null, raw LICENSE path returns 404, README contains no license section. Aggregated from ~36 upstream repos with heterogeneous licences. Rejected for unclear licensing. |
| `onelistforall-onelistforallshort` | six2dez/OneListForAll onelistforallshort.txt | 200 | 38,888,519 | missing — none found (repo metadata license=null; no LICENSE file; README has no license statement) | **rejected** (no-license): Live 38.89 MB aggregate wordlist, but repo has no LICENSE file and GitHub API license=null; rejected for unclear licensing regardless of size. |
| `bowordlist-repo` | Bo0oM/BoWordlist (GitHub repository) | 404 | 118 | not-available — not retrievable (repo 404) | **rejected** (gone-404): BoWordlist repository and raw paths no longer resolve (404 Not Found); GitHub repository search returned 0 results. Cannot verify licence or obtain content. |
| `api-documentation-wordlist` | z5jt/API-documentation-Wordlist | 200 | 98,369 | missing — none found (GitHub API license=null; no LICENSE file) | **rejected** (no-license): Live API-documentation endpoint list (98,369 B) but repo metadata license=null and no LICENSE file/licence statement found; rejected for unclear licensing. |
| `leaky-paths` | ayoubfathi/leaky-paths | 200 | 40,242 | missing — none found (GitHub API license=null; no LICENSE file) | **rejected** (no-license): Live high-signal path list (40,242 B) but repo metadata license=null and no LICENSE file/licence statement found; rejected for unclear licensing. |
| `graphql-root-overall` | graphql-wordlist root wordlists/overallWordlist.txt | 200 | 19,210,992 | clear — AGPL-3.0 | **rejected** (oversized-superseded): 19.21 MB single combined list; the 10k and 100k tier category lists (12.8 MB total) are included and supersede it for curated use. |
| `graphql-root-csv` | graphql-wordlist root wordlists/wordlist.csv | 200 | 42,153,159 | clear — AGPL-3.0 | **rejected** (oversized-superseded): 42.15 MB aggregate CSV; tiered TXT lists are included, CSV adds columns not needed for wordlist use. |
| `wappalyzer-original-repo` | wappalyzer/wappalyzer original repository | 404 | 118 | not-available — not retrievable (404; original project went private) | **rejected** (gone-private): Original Wappalyzer repository returns 404 (went private in August 2023, per enthec/webappanalyzer README). The maintained enthec/webappanalyzer continuation (GPL-3.0) is collected instead. |
| `wappalyzer-official-api` | Wappalyzer official technology API (api.wappalyzer.com/v2/technologies/) | 200 | 1,529,079 | unclear-or-service-gated — proprietary/service terms; no open redistribution licence found | **rejected** (gated+license-unclear): GET returned ~1.5 MB JSON anonymously, but the response advertises x-api-key/authorization/payment headers, HEAD returns 403, and no explicit open-data redistribution licence was found. Not downloaded; enthec/webappanalyzer (GPL-3.0) is used instead. |
| `httpx-standalone-tech-db` | projectdiscovery/httpx standalone tech data (common/httpx/tech.go) | 404 | 14 | clear — MIT | **alternative** (no-standalone-db): 404: httpx has no standalone technology database. Its go.mod pins wappalyzergo v0.3.14 and cdncheck v1.4.0, so those two databases (both collected) are the httpx tech data. |
| `fuzzdb-excluded-directories` | FuzzDB attack/, web-backdoors/, wordlists-user-passwd/ | 200 | — | clear-but-scope-excluded — mixed (see _copyright.txt) | **excluded_by_scope** (payload-or-credential-corpus): The FuzzDB discovery selection is limited to non-backdoor predictable-filepaths, extensions, methods/URI schemes; attack payloads, web backdoors and username/password lists are excluded by task policy. |

Additional licence probes embedded in the JSONL (HTTP status shown; API `license` field is readable there):

- `onelistforall-onelistforallmicro` → repo metadata (GitHub API): HTTP 200 (license_spdx=None) — <https://api.github.com/repos/six2dez/OneListForAll>
- `onelistforall-onelistforallmicro` → LICENSE path: HTTP 404 (no body metadata) — <https://raw.githubusercontent.com/six2dez/OneListForAll/main/LICENSE>
- `onelistforall-onelistforallmicro` → README license mentions: HTTP 200 (README license-keyword mentions=0) — <https://raw.githubusercontent.com/six2dez/OneListForAll/main/README.md>
- `bowordlist-repo` → GitHub web page: HTTP 404 (no body metadata) — <https://github.com/Bo0oM/BoWordlist>
- `bowordlist-repo` → raw master BoWordlist.txt: HTTP 404 (no body metadata) — <https://raw.githubusercontent.com/Bo0oM/BoWordlist/master/BoWordlist.txt>
- `bowordlist-repo` → raw main BoWordlist.txt: HTTP 404 (no body metadata) — <https://raw.githubusercontent.com/Bo0oM/BoWordlist/main/BoWordlist.txt>
- `api-documentation-wordlist` → repo metadata (GitHub API): HTTP 200 (license_spdx=None) — <https://api.github.com/repos/z5jt/API-documentation-Wordlist>
- `api-documentation-wordlist` → README license mentions: HTTP 200 (README license-keyword mentions=0) — <https://raw.githubusercontent.com/z5jt/API-documentation-Wordlist/main/README.md>
- `leaky-paths` → repo metadata (GitHub API): HTTP 200 (license_spdx=None) — <https://api.github.com/repos/ayoubfathi/leaky-paths>
- `leaky-paths` → README license mentions: HTTP 200 (README license-keyword mentions=0) — <https://raw.githubusercontent.com/ayoubfathi/leaky-paths/main/README.md>
- `wappalyzer-original-repo` → original technologies.json raw path: HTTP 404 (no body metadata) — <https://raw.githubusercontent.com/wappalyzer/wappalyzer/master/src/technologies.json>
- `wappalyzer-official-api` → HEAD (API gate behaviour): HTTP 403 (no body metadata) — <https://api.wappalyzer.com/v2/technologies/>

**Scope exclusions (not probes, policy):** SecLists `Passwords.fuzz.txt`, `Logins.fuzz.txt`, and CMS/credential dumps; FuzzDB `attack/`, `web-backdoors/`, `wordlists-user-passwd/`, backdoor/shell lists; Assetnote DNS lists already covered in phase-1; `OneListForAll` (no licence); `BoWordlist` (404/removed); API-doc wordlist and leaky-paths (no licence). No password/JWT-secret/credential dumps, exploit payload libraries, backdoors or botnet data were downloaded.

## 9. Verification summary

- **Result: PASS** — 884 assertions.
- Assertions include: for every raw record — file exists, exact byte count and SHA-256 match; every dataset sidecar count/bytes; raw tree ≤ 250 MiB; every category gzip — bytes, SHA-256, decompressed line count, sorted/unique; category ⊆ union; per-source accepted-line sum equals totals; fingerprint JSON records/signature sums/source union; CSV data-row count; tech-name line count; probe JSON has HTTP status and decision; manifest lists every normalized file with matching bytes/SHA-256.
- Raw payload verified: **182,944,554 B** over **242** files; raw tree: **183,508,141 B / 262,144,000 B** budget (70.0% used).
- Wordlists verified: 10 category files + `all_labels.txt.gz`; union 6,881,304 lines; fingerprint outputs: fingerprints.json.gz (9,586 records), fingerprints.csv.gz (9,586 data rows), tech_names.txt.gz (9,586 lines).
- Reproduce offline: `python3 scripts/collect_deep_wordlists.py` (checks raw hashes; rewrites normalized outputs, manifest and report). Re-download: add `--refresh`. Refresh candidate probes: add `--probe`.

Independent quick re-check:

```sh
python3 - <<'PY'
import gzip, hashlib, json
from pathlib import Path
R = Path('raw/deep-wordlists')
prov = [json.loads(l) for l in open(R / 'provenance.jsonl')]
assert all(hashlib.sha256((R / p['path']).read_bytes()).hexdigest() == p['sha256'] for p in prov)
m = json.load(open('normalized/deep-wordlists/manifest.json'))
for f in m['normalized_files']:
    b = Path(f['path']).read_bytes()
    assert len(b) == f['bytes'] and hashlib.sha256(b).hexdigest() == f['sha256']
s = json.load(open('normalized/deep-wordlists/summary.json'))
print('raw files', len(prov), 'payload bytes', sum(p['bytes'] for p in prov))
print('wordlist union', s['wordlists']['union_unique_labels'], 'labels; fingerprints', s['fingerprints']['unified_records'])
PY
```

## 10. Caveats and limitations

1. **Mixed licences in a unified index.** webappanalyzer is GPL-3.0, WhatWeb GPL-2.0, graphql-wordlist AGPL-3.0, wappalyzergo/cdncheck/httpx MIT, wafw00f BSD-3-Clause, FuzzDB mixed permissive. Raw files are kept under their own licences; per-record `sources` and per-dataset evidence are retained. Do not assume the combined normalized fingerprint index is MIT-only.
2. **dirsearch licence evidence is README-only** (no LICENSE file; GitHub API license=null). README states GPLv2; if a standalone licence file is required, drop `raw/deep-wordlists/dirsearch` and its normalized contributions. `OneListForAll` was rejected for exactly this reason (no licence statement).
3. **Assetnote / HTTP Archive:** repo is Apache-2.0; automated lists are derived from HTTP Archive crawl data (HTTP Archive's own dataset licence not separately verified). Wordlists are snapshots (2026-02-27); raw filenames encode the date.
4. **WhatWeb index is not a reimplementation of WhatWeb.** It normalizes plugin names/metadata and indicator-key *counts*; raw Ruby plugin regexes/URLs/MD5s remain in the tarball and are authoritative. Active `plugins/` (1,834) indexed; 30 `plugins-disabled/` not indexed. 13 plugins lack a description and 257 lack a website in upstream.
5. **wafw00f signatures** are extracted safely with `ast.literal_eval` from plugin `matchHeader`/`matchCookie`/`matchContent`/`matchStatus`/`matchReason` calls (all literal arguments validated; 172 plugins, 0 parse errors). All are vendor-detection probes, not payloads.
6. **Fingerprint merge is exact-key only** (casefold + whitespace collapse; WAF trailing vendor qualifier stripped). Different names for the same product across sources are not fuzzy-merged. Check all source payloads per record before relying on a single canonical name.
7. **cdncheck ranges are large** (116,097 cloud CIDR entries; 7,737 CDN; 1,146 WAF; 109 CNAME entries). CIDR validity was checked; semantics are provider attribution, not ownership proof. `common` entries are CNAME-like suffixes, not IP ranges.
8. **Category assignment is heuristic and source-oriented.** Each source has one primary category (some tokens may belong to multiple categories across sources); category totals therefore overlap. The union file is deduped across all sources. Category names are not upstream labels.
9. **Wordlist normalization** strips a single leading/trailing slash, drops blank/comment/slash-only and control-character tokens, preserves internal spaces (human-readable DirBuster entries) and case/query/percent-encoding. Raw files remain byte-identical; use them when exact formatting matters. Very long (>4096) or control-character lines (if any) are counted in `wordlist_stats.json` and excluded from normalized labels.
10. **Wordlist line counts vs Assetnote index:** per-file deltas are recorded in `wordlist_stats.json`; raw splitlines may differ from the site's Line Count by trailing blank lines. No content was edited.
11. **GitHub API rate limits** apply to unauthenticated metadata calls; candidate license probes succeeded at build time, but a later `--probe` run may receive HTTP 403 and record it as such. Saved probe JSON is reused by default, so offline regeneration stays deterministic.
12. **Raw budget interpretation:** budget check covers the whole `raw/deep-wordlists` tree (payload + provenance + probes + sidecars) = 183,508,141 B ≤ 262,144,000 B. Normalized outputs are derived and regenerable, not counted against the raw budget.
13. **No accounts/API keys** were used. `web_search` was unavailable (HTTP 402) and GitHub search was rate-limited intermittently; discovery/licence facts come from live raw/GitHub API/Codeload probes and downloaded files. Gated-API candidate check: Wappalyzer's official `api.wappalyzer.com/v2/technologies/` returned JSON on anonymous GET (~1.5 MB) while HEAD returned 403 and response headers advertise `x-api-key`/payment fields; it was rejected for unclear redistribution terms and replaced by the open enthec/webappanalyzer fork.

## 11. Files delivered (all within task-7 write scope)

```
raw/deep-wordlists/provenance.jsonl                 # one provenance record per raw file (URL, status, bytes, sha256, licence, timestamps)
raw/deep-wordlists/PROVENANCE.json                  # dataset roll-up + licence evidence
raw/deep-wordlists/probes.jsonl                     # live candidate probes (rejected/alternative/scope-excluded + licence evidence)
raw/deep-wordlists/<dataset>/PROVENANCE.json        # per-dataset sidecar
raw/deep-wordlists/<dataset>/...                    # byte-identical upstream files
normalized/deep-wordlists/wordlists/*.txt.gz       # 10 category lists + all_labels.txt.gz (deduped, sorted)
normalized/deep-wordlists/fingerprints.json.gz     # unified technology fingerprint index
normalized/deep-wordlists/fingerprints.csv.gz      # compact one-row-per-record CSV index
normalized/deep-wordlists/tech_names.txt.gz        # sorted unique canonical technology names
normalized/deep-wordlists/wordlist_stats.json      # per-source + per-category + union counts and rules
normalized/deep-wordlists/fingerprint_stats.json   # source + unified fingerprint statistics
normalized/deep-wordlists/summary.json             # machine-readable roll-up
normalized/deep-wordlists/manifest.json            # normalized file manifest with bytes/sha256/counts
scripts/collect_deep_wordlists.py                  # stdlib-only rerunnable collector/normalizer/verifier
reports/deep-wordlists.md                         # this report
```

_Build/report generated by `scripts/collect_deep_wordlists.py`; raw snapshot times and per-file ETags/Last-Modified are in provenance._
