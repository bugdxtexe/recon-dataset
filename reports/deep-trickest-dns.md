# Deep Trickest DNS lane — per-programme DNS and server reports

**Generated (UTC):** 2027-01-01 · **lane:** `deep-trickest-dns`

## Source

- `trickest/inventory` (MIT) — Asset inventory of public bug bounty programmes. Pinned commit `6bf2fd954cf7c859087dd68e1bc00b216fde4470` (2025-02-14T20:23:52Z).
- 1,457 raw report files: **733 `dns-report.csv`** + **724 `server-report.csv`** across 733 programme directories; **3,614,647,850 raw bytes**.
- The repository has three case-only programme pairs (`FetLife`/`Fetlife`, `SideFX`/`Sidefx`, `Intigriti`/`intigriti`). macOS collapses those paths; the six files that would be overwritten are preserved under `raw/deep-trickest-dns-casefix/` with `mapping.json` and `variant_hashes.json`, so all 1,457 reports are represented.

## DNS report results

- **4,248,439 DNS rows**, all with a host and `NOERROR` status.
- **4,155,969 unique concrete hostnames** (58 invalid host strings skipped; 0 wildcard rows in DNS reports).
- **7,891,159 unique host–IP pairs** (A, AAAA and internal-IP columns).
- Field coverage: A 3,245,099 · AAAA 677,089 · CNAME 2,113,155 · NS 525,918 · MX 204,089 · TXT 509,573 · CAA 69,965 · PTR 34 · SOA 4,196,303 · TTL 3,110,427.
- CDN-flagged rows: 346,802 · internal-IP-flagged rows: 194,862.
- Unique addresses: A 237,444 · AAAA 52,146 · IPv4 (all sources) 237,496 · IPv6 (all sources) 52,145.
- Unique CNAME targets: 96,144 · unique NS targets: 4,914.
- Top CDN names: cloudfront 233,619 · google 92,957 · fastly 13,631 · cloudflare 4,035 · azure 2,526 · oracle 25 · incapsula 9.
- Top programmes by DNS rows: Speakap Responsible Disclosure 203,444 · OpenAI 192,808 · Sqills 160,015 · Deribit 130,899 · EFF 121,942 · AmoCRM 109,396 · Xfinity Home & xFi 104,553 · Cloudinary 98,138.

## Server report results

- **395,067 server rows** · 393,044 unique inputs · **392,138 unique concrete hostnames** (192 wildcard rows; 1,015 invalid host strings).
- **632,823 unique host–IP pairs** · unique IPv4 23,352 · unique IPv6 3,633 · **12,642 unique TLS SHA-256 fingerprints**.
- HTTP status counts include: 200 → 113,186 · 404 → 140,461 · 403 → 69,304 · 400 → 38,459 · 405 → 20,695 · 429 → 6,420 · 503 → 1,102 · 301 → 813.
- TLS versions: tls12 145,410 · tls13 169,053 · tls11 1 · tls10 12.
- Schemes: https 308,272 · http 86,795.
- Top webservers: ghs 73,946 · nginx 44,674 · cloudflare 31,392 · awselb/2.0 31,387 · nginx/1.18.0 (Ubuntu) 20,386 · AkamaiGHost 13,862 · fwe 13,116 · router/2.32.0 12,300.
- Top technology tags: HSTS 125,275 · Nginx 37,973 · Amazon Web Services 33,345 · HTTP/3 24,732 · Ubuntu 20,497 · Ruby on Rails 8,420 · Envoy 6,069 · Python 4,496.
- Top TLS issuers: DigiCert TLS RSA SHA256 2020 CA1 56,351 · R10 47,973 · R11 36,173 · Amazon RSA 2048 M02 32,955 · WR1 18,153 · Amazon RSA 2048 M01 17,472 · R3 15,599.
- Top server CDN names: cloudflare 28,816 · google 20,755 · cloudfront 4,948 · azure 1,894 · fastly 577.
- Top programmes by server rows: Muslim Pro 75,468 · Teleport 37,902 · Lacework 36,288 · Odoo 34,786 · Speakap Responsible Disclosure 21,553 · AAX 20,304 · Quora 17,815 · Freshworks 15,229.

## Union and novelty

- **4,178,490 unique concrete hostnames** in the union of DNS and server reports (DNS 4,155,969; server 392,138; overlap 369,617).
- **22,080 hosts** are absent from the earlier phase-5 Trickest hostname snapshot (`raw/deep-hostnames/trickest-inventory/hostnames/`, 840 files, 7,558,122 unique hosts).
- This is a comparison against the earlier Trickest snapshot only — not against the full 3.334B Common Crawl/CT union. The Trickest reports are dated by the pinned 2025-02-14 repository commit, not 2027-01-01.

## Files

- `normalized/deep-trickest-dns/trickest_dns_records.csv.gz` — 4,248,439 DNS rows (programme, host, status, A, AAAA, CNAME, NS, MX, TXT, CAA, SOA, PTR, TTL, CDN, internal-IP flags)
- `normalized/deep-trickest-dns/trickest_dns_host_ips.csv.gz` — 7,891,159 unique host–IP pairs with family, source and programme
- `normalized/deep-trickest-dns/trickest_dns_hosts.txt.gz` — 4,155,969 DNS hostnames
- `normalized/deep-trickest-dns/trickest_server_records.csv.gz` — 395,067 server rows (HTTP, TLS, technology, CDN, redirect and CSP fields)
- `normalized/deep-trickest-dns/trickest_server_host_ips.csv.gz` — 632,823 unique host–IP pairs from server reports
- `normalized/deep-trickest-dns/trickest_server_hosts.txt.gz` — 392,138 server hostnames
- `normalized/deep-trickest-dns/trickest_hosts_union.txt.gz` — 4,178,490 unique hostnames
- `normalized/deep-trickest-dns/trickest_new_hosts_vs_hostnames_snapshot.txt.gz` — 22,080 hosts absent from the earlier Trickest snapshot
- `normalized/deep-trickest-dns/summary.json`, `manifest.json`
- Raw reports + per-file SHA-256 provenance: `raw/deep-trickest-dns/` (1,451 files) + `raw/deep-trickest-dns-casefix/` (6 case-collision files + mappings)

## Caveats

- These are passive/active reconnaissance observations from Trickest's inventory snapshot (commit dated 2025-02-14), not live 2027 measurements. DNS rows in the reports are `NOERROR` records; NXDOMAIN/timeouts are not present.
- HTTP status, title, TLS and technology fields are observations at collection time; 4xx/5xx responses are not vulnerability evidence and do not authorize testing.
- Hostnames are normalized lowercase without trailing dots; wildcard and invalid host strings are excluded from the concrete host lists.
- No vulnerability findings are included. Use only within authorized programme scope.
