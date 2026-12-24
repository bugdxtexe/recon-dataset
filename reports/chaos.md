# ProjectDiscovery Chaos — public bug-bounty subdomain archive (mirrored)

**Fetched:** 2026-12-20 20:23–20:25 UTC (index `Last-Modified` 2026-12-20 00:11:05 GMT). **Status:** all 736 program archives downloaded anonymously with HTTP 200, CRC-checked, parsed, and normalized.

## Why this is the headline source

The Chaos website's "Public Bug Bounty Data" is backed by a public, no-auth object store:

- Index: `https://chaos-data.projectdiscovery.io/index.json` — **265,542 bytes**, 736 program objects.
- Archives: one `https://chaos-data.projectdiscovery.io/<name>.zip` per program — **73,348,808 bytes total across 736 ZIPs**.
- The separate live API at `https://dns.projectdiscovery.io` requires an API token. An anonymous `GET https://dns.projectdiscovery.io/dns/example.com/subdomains` measured **HTTP 401**, with the response pointing to `https://cloud.projectdiscovery.io` for an access token. No token was used or collected here.
- Docs: [Chaos overview](https://docs.projectdiscovery.io/opensource/chaos/overview) and [usage](https://docs.projectdiscovery.io/opensource/chaos/usage); [ProjectDiscovery Chaos launch post](https://blog.projectdiscovery.io/introducing-chaos-bug-bounty-recon-data-api/). The public program list is maintained in the MIT-licensed [`projectdiscovery/public-bugbounty-programs`](https://github.com/projectdiscovery/public-bugbounty-programs) repo.

**Important scale distinction:** the public archive is the curated public-bug-bounty subset. The live `https://dns.projectdiscovery.io/dns/stats` endpoint returned:

```json
{"domains":{"new_last_24hour":1079494,"new_last_hour":34416,"new_last_week":12725188,"total":895204934},
 "subdomains":{"new_last_24hour":7949938,"new_last_hour":301405,"new_last_week":67323883,"total":9198081771}}
```

That reports **8.95B domains and 9.198B subdomains** in the global live dataset — about 1,000× the 9.15M hostname lines in the public archive. Do not describe the archive mirror as the entire Chaos database.

## Measured archive coverage

| Metric | Value |
|---|---:|
| Programs in index | **736** |
| Programs with a downloadable archive | **736 / 736** |
| Index `count` sum | **9,146,991** |
| Actual hostname lines in archives | **9,146,991** |
| Count mismatches vs. index | **0** |
| Globally unique normalized hostnames | **9,146,991** |
| Program archives with zero hostname lines | **32** |
| Programs with `bounty: true` | **487** |
| Programs with `swag: true` | **28** |
| Archive bytes | **73,348,808** |
| Archive CRC / parse issues | **0** |

Every archive counted in the index matched its line count exactly and all 9,146,991 hostname lines were distinct after conservative normalization (strip whitespace, lowercase, strip trailing dot). Some lines are not clean DNS hostnames and are preserved as raw values with these counts:

- **13** lines contain `*` (for example `*.facebook.com`-like wildcard patterns and odd forms in Google/Salesforce/Facebook archives).
- **15** lines begin with `.` (for example `.google.com`).
- **58** lines are non-ASCII (for example `futuroenespañol.es.ssl.sc.omtrdc.net` and emoji-bearing Cloudflare/Amazon lines).
- **2** lines are URLs rather than hostnames (`https://www.acorns.com`, `https://us-east-1.console.aws.amazon.com`).

Treat wildcard/leading-dot lines as discovery hints, not literal resolvable names.

### Programs by platform (from index metadata)

| Platform | Programs | Sum of `count` |
|---|---:|---:|
| hackerone | 304 | 5,149,261 |
| *(blank / other)* | 203 | 2,517,327 |
| bugcrowd | 95 | 1,312,569 |
| hackenproof | 91 | 10,924 |
| yeswehack | 20 | 124,356 |
| bugbountych | 12 | 13,556 |
| intigriti | 11 | 18,998 |

Largest programs: Alibaba (935,242), Epic Games (885,130), IBM (566,310), Jimdo (503,062), Microsoft Online Services (422,005), AT&T (325,888), Stanford University (323,186), Netflix (266,252), MTN Group (214,303), Eventbrite (192,446).

## Files

Raw (byte-identical downloads):

- `raw/chaos/index.json` — public program index (SHA-256 `7c401750…`).
- `raw/chaos/stats.json` — live API counters snapshot (SHA-256 `59db0a20…`).
- `raw/chaos/zips/*.zip` — all **736** public program archives.
- `raw/chaos/zip-provenance.jsonl` — per-archive URL, encoded URL, HTTP status, fetched-at UTC, bytes, SHA-256, Last-Modified, ETag, local path.
- `normalized/chaos/manifest.json` — index/stats provenance and normalized file inventory.

Normalized:

- `normalized/chaos/chaos_subdomains.tsv.gz` — header `program\thostname\tarchive_file`; **9,146,991 data rows**, 73 MB compressed. Raw hostname casing/format is preserved.
- `normalized/chaos/unique_hostnames.txt.gz` — **9,146,991** globally unique lowercase host keys (52 MB compressed).
- `normalized/chaos/programs.csv` — one row per program: platform, bounty/swag flags, timestamps, index count, parsed line/unique counts, zip entries/bytes/SHA-256, source URLs.
- `normalized/chaos/programs.jsonl` — full per-program object with index fields, ZIP metadata, per-file stats, and validation issues.
- `normalized/chaos/summary.json` — measured counts, aggregates, anomaly counts, top programs.

## License / use caveats

- No explicit open-data license or redistribution grant was found on the `chaos-data.projectdiscovery.io` endpoint or Chaos download page. The public program list repo is MIT-licensed, but that does not by itself establish a license for the generated subdomain archives. Treat the archive as **publicly downloadable recon data**; credit ProjectDiscovery/Chaos, verify ProjectDiscovery terms and any applicable program rules before redistribution or commercial use, and do not represent it as MIT-licensed data without checking.
- Chaos data is compiled from public bug-bounty/VDP programs, but presence in an archive is **not authorization to test**. Scope can change, and programs may exclude assets. Confirm the official program rules before any active probing.
- The archive contains historical/passive discovery data and is not a live-host list. Resolve/validate before use.
- All archive URLs were fetched anonymously and politely (8 workers, retries, no tokens). The index contained two non-ASCII archive names, which required RFC 3986 percent-encoding; both returned HTTP 200.
- Reproduce with `python3 scripts/collect_chaos.py --refresh` (reuses existing archives unless `--refresh` is passed).

## Verification performed

1. Parsed `index.json` → 736 records; `count` sums to 9,146,991; 32 zero-count programs.
2. Downloaded all 736 ZIP archives; all returned HTTP 200, `zipfile.testzip()` found no CRC errors, and no archive produced parse issues.
3. Summed archive text lines → **9,146,991**, matching every per-program `count` in the index with **zero mismatches**.
4. Recomputed the global distinct-host set → **9,146,991**; line count of `unique_hostnames.txt.gz` matches.
5. Confirmed `normalized/chaos/chaos_subdomains.tsv.gz` row count is 9,146,991 after its header.
