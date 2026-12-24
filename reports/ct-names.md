# Static Certificate Transparency names-tile snapshot — 2026-12-20 UTC

**What it is:** a bounded, live sample of hostnames extracted from the public static CT `names` tiles of the tiled logs in Google's CT log list. It is **not** a full historical CT export and it is **not** a list of live hosts.

- Snapshot window (provenance `fetched_at`, UTC): **2026-12-20T21:14:57Z → 2026-12-20T21:43:04Z**.
- Log-list snapshot: version **101.5**, `log_list_timestamp` **2026-12-20T13:43:14Z**.

## Access path (verified live)

- Log list: `https://www.gstatic.com/ct/log_list/v3/log_list.json` — HTTP 200, 69,836 B, SHA-256 `1b1e60ab…b81db`; 11 operators, **26 legacy logs + 63 tiled logs**. Re-fetched **2026-12-21T06:22Z** and still byte-identical (v101.5, same timestamp and SHA-256).
- Per tiled log: `GET <monitoring_url>/checkpoint`, then `GET <monitoring_url>/tile/names/<tile-index>`.
- Tile index path encoding is zero-padded three-digit groups with `x` prefixes for all but the last group (e.g. index `4488886` → `x004/x488/886`; index `21` → `021`).
- A partial final tile uses `.p/<width>` (e.g. `…/tile/names/x004/x488/887.p/101`; `…/022.p/35`). Requesting `/tile/names/<index>` without the partial suffix for a partial tail returns 403/404 — a trap if you assume every tile index is a full 256-record tile.
- All requests were anonymous (no API key/token). Log-list and checkpoint responses are plain text.
- **Tile body encoding:** 429 of 493 raw tile bodies are gzip-compressed (`content-encoding: gzip`, magic `1f 8b`). The 64 HARICA tiles were served as **plain UTF-8 JSONL** (`application/jsonl; charset=utf-8`, no `Content-Encoding`) even though `Accept-Encoding: gzip` was sent. This was re-probed live on 2026-12-21T06:09:59Z for `harica_selene2027h1` index 2,173,733: HTTP 200, 33,062 B, plain JSONL, identical SHA-256. Raw bodies are stored unchanged; HARICA files keep the uniform `.jsonl.gz` name although they are uncompressed. The collector handles both gzip and plain bodies and validates every line as JSON.
- A post-snapshot spot-check of a Let's Encrypt partial tile (`…/x004/x488/887.p/101`, 3,920 B, gzip, SHA-256 `836e0ce9…`) on 2026-12-21T06:10:01Z also matched the stored raw body.
- The prior read-only reference `../rowena/free-recon-lab/ct_tiles.py` was used for static-CT context only; this harvest uses the names-tile endpoint, not data/level-0 tiles.

## Coverage and exact counts

| Metric | Value |
|---|---:|
| Tiled logs in log list (legacy logs not harvested) | 63 |
| Logs probed (checkpoint + latest names tiles) | 63 |
| Eligible logs with names tiles collected | **37** |
| Eligible by state | 29 usable, 8 qualified |
| Logs with no names endpoint / 404 candidates | 24 |
| Logs skipped on first names request by HTTP 429 | 2 |
| Logs partially collected due to HTTP 429 mid-log | 8 |
| Names tiles fetched | **493** |
| — full tiles (256 records) | 457 |
| — partial tail tiles (widths 12–246) | 36 |
| Names tiles selected (including rate-limited stops) | 501 |
| Parsed log records | **121,380** (116,992 full + 4,388 partial) |
| DNS-name occurrences (SAN entries) | **207,352** |
| Global unique hostnames (normalized) | **96,731** |
| — excluding wildcard-shaped hostnames | **84,007** |
| — wildcard-shaped (`*.` prefix, not expanded) | **12,724** |
| Unique hostname/log pairs (TSV rows) | **139,114** |
| Hostnames seen in >1 sampled log | **22,257** |
| Non-ASCII hostnames | 0 |
| Invalid-like hostnames (empty / whitespace / slash) | 0 |
| Records with no DNS SANs | 1,915 |
| Records with IP SANs | 1,723 (1,753 IP entries; excluded from hostnames) |
| Record timestamp range (UTC) | **2026-10-11T15:58:58.948Z → 2026-12-20T21:42:18.290Z** |

The 37 eligible logs span:

- Let's Encrypt: 10 logs × 16 tiles (Sycamore/Willow, 2026h2–2028h2), all 16/16 fetched; 160 tiles.
- Microsec: 5 logs × 16 tiles, all complete; 80 tiles.
- GoDaddy: 5 logs × 16 tiles, all complete; 80 tiles.
- HARICA: 4 logs × 16 tiles, all complete; 64 tiles (plain JSONL, not gzip).
- Geomys: 8 eligible logs; 2 complete at 16 tiles, 6 partial (1–2 tiles each) due to HTTP 429; 40 tiles.
- IPng Networks: 5 eligible Gouda logs; 3 complete at 16 tiles, 2 partial (7 and 14 tiles) due to HTTP 429; 69 tiles.

The 24 logs without usable names tiles are Google ParcelYard/PlumbersArms (6), Sectigo Monument/Statue (8), TrustAsia Luoshu/Taiji (5), and IPng Halloumi (5); their latest names candidates returned HTTP 404 (both the partial-tail candidate and the preceding full-tile candidate). Two additional logs (`geomys_tuscolo2028h1`, `geomys_trastevere2027h2`) returned HTTP 429 on the first names candidate and were skipped. Eight eligible logs stopped partway when a subsequent tile request returned 429; no retries were forced against those hosts. All 37 eligible logs are represented in the normalized output.

One sampling-edge detail: `geomys_tuscolo2026h2` had tree size 1,120,408,691, so its latest tail tile is index 4,376,596 with width 115. That partial candidate was not usable at harvest time, so the collector fell back to the preceding full tile index 4,376,595 (256 records) and then 4,376,594 before HTTP 429. The failed candidate's HTTP status was not retained, and its 115 tail records are therefore absent; the 36 partial tiles belong to the other 36 logs.

## Sampling design (bounded, not exhaustive)

For each tiled log, the script reads the checkpoint tree size `S`, computes the latest tile index `floor((S-1)/256)` and partial width `S mod 256`, and walks backward up to `--tiles 16` tile indexes (using the preceding full tile if the latest partial tail was unusable). Every tile body is validated as UTF-8 JSONL with exactly the expected record count (256 for full tiles, `<width>` for partial tails). 121,380 expected records matched 121,380 parsed records with **0 JSON parse errors**. The latest 16 tiles per log were chosen to bound request volume; this is a snapshot of recent issuance, not a random or full-history sample. The harvest is sequential (one request at a time, 0.05–0.08 s pauses, bounded short backoff on the log list/checkpoints, HTTP 429 on a names tile stops that log and is recorded).

### What is inside a names tile record

Each JSONL line is a `TrimmedEntry`: `Timestamp` (integer ms since epoch), optional `Subject` object, optional `DNS` array of DNS SANs, and optional `IP` array. Across the 121,380 records: `Timestamp` 121,380; `Subject` 118,276 (keys `CommonName` 118,268, `Organization` 58,549, `Country` 57,740, `Locality` 57,565, `OrganizationalUnit` 44,819, `Province` 12,831); `DNS` list 119,465 (missing/null 1,915); `IP` list 1,723 (missing/null 119,657). Subject fields are not used to expand the hostname list: the 1,915 DNS-less records include 227 with a `Subject.CommonName` (61 distinct strings, mostly CA/certificate subjects plus five IP literals and three `.invalid` names), which are retained in `ct_names.jsonl.gz` but not promoted to hostnames.

### Normalization and column semantics

- **Hostnames come from `DNS` SAN entries only.** Each entry is stripped, ASCII-lowercased, and has a trailing dot removed. In this snapshot 1,147 raw entries differed only by case; there were 0 trailing-dot entries, 0 empty results, 0 Unicode names, and no whitespace/comma-packed SAN strings (DNS is already a JSON array). No IDNA/punycode conversion or eTLD+1 folding is done. IP SANs and CommonName are excluded.
- **Wildcards are preserved verbatim and never expanded.** All 12,724 wildcard-shaped keys start with `*.` and contain a single `*`; they are counted separately (`summary.json → hostnames.wildcard_hosts`) and are identifiable in every hostname file by the `*.` prefix. `unique_hostnames.txt.gz` contains all 96,731 global keys, including those wildcard keys; **84,007** keys are non-wildcard.
- **`ct_hostnames.tsv.gz`** has header `hostname, source_log, operator, earliest_timestamp_ms, latest_timestamp_ms, occurrences` and **139,114 data rows**, one per `(hostname, source_log)` pair (not deduplicated across logs — cross-log provenance is preserved). `occurrences` = count of DNS SAN entries for that pair in the sampled tile records (207,352 in total; no record in this snapshot repeats a SAN, so this also equals the number of sampled certificates listing the name). `earliest_timestamp_ms` / `latest_timestamp_ms` = min/max record `Timestamp` for the pair. `ct_names.jsonl.gz` is the 121,380-record normalized view (`source_log`, `operator`, `state_at_collection`, `tile_index`, `timestamp_ms`, `subject_cn`, `dns_names`).
- **Cross-log dedupe:** `unique_hostnames.txt.gz` is the globally unique normalized set (96,731 keys, 84,007 excluding wildcard keys); 22,257 hostnames occur in more than one sampled log. Absence from this snapshot is not evidence that a name was never certified; presence is not evidence that it resolves or serves traffic.
- Top names are dominated by CA test/canary names — `flowers-to-the-world.com` (44,765 occurrences across 16 logs), `flowers-to-gophers.com` (808 across 10), `nr-monitor.symauth.net` (590 across 8). Occurrence counts reflect sampling frequency, not risk or popularity.

## Raw and normalized files

Raw (`raw/ct-names/`, 5,897,089 bytes tracked = ~5.9 MB; 7.1 MB on disk allocation):

- `log_list_v3.json` — Google CT log list snapshot (69,836 B, SHA-256 `1b1e60ab14cf1871161c57a19dd88dcc962e86da1ff154af4e7977b7b83b81db`).
- `checkpoints/<log-name>.txt` — **63** checkpoint files (origin, tree size, root; 154,240 B total).
- `tiles/<log-name>/<zero-padded-index>[.p<width>].jsonl.gz` — **493** raw tile bodies (5,673,013 B) as served; 429 gzip, 64 plain-JSONL HARICA tiles as noted above. The suffix is uniform naming only; detect encoding by magic/headers.
- `provenance.jsonl` — **557** records: 1 log list + 63 checkpoints + 493 tiles, each with URL, `fetched_at_utc`, HTTP status, route-local bytes, SHA-256, content type/encoding, Last-Modified/ETag where available, cache-reuse flag. Tile rows use `bytes_downloaded`/`bytes_decoded`/`sha256_downloaded` plus `expected_records`, `parsed_records`, `jsonl_lines`, `json_parse_errors`, and `schema_keys`. There are no provenance rows for failed probes; failure codes are in `summary.json`.
- `unsampled-cache/` — 11 valid leftover raw tile bodies (59,375 B; 59,658 B including its `README.txt`) from an interrupted first attempt, **excluded** from provenance, counts, and normalized output. Retained only for transparency.

Normalized (`normalized/ct-names/`, 5,511,768 bytes = ~5.3 MB):

- `ct_names.jsonl.gz` — **121,380** normalized certificate records.
- `ct_hostnames.tsv.gz` — **139,114** per-`(hostname, source_log)` rows + header; columns `hostname, source_log, operator, earliest_timestamp_ms, latest_timestamp_ms, occurrences`.
- `unique_hostnames.txt.gz` — **96,731** globally unique normalized keys (wildcards included; filter on leading `*.` for 84,007 non-wildcard keys).
- `summary.json` — log-list metadata, per-log eligibility/checkpoint/tree size/tile counts/record counts/errors, aggregate metrics (including `unique_hostnames_excluding_wildcards`), timestamp range, top hosts.
- `manifest.json` — raw log-list hash, provenance path, normalized inventory.

## Verification (independent QA, 2026-12-21 UTC)

- All **557** provenance-listed raw objects exist, match recorded byte counts, and match recorded SHA-256; all returned HTTP 200. 493 provenance tiles == 493 files under `raw/ct-names/tiles/`; 63 checkpoints on disk.
- All 493 tile bodies decompress/parse: 457 full tiles have 256 records and 36 partial tiles have their expected widths; `parsed_records == expected_records` for every tile; 0 JSON errors. Decoded JSONL totals 121,380 lines.
- Normalized tables reconcile to raw: 121,380 records, 207,352 DNS occurrences, 139,114 TSV rows, occurrence sum 207,352, 96,731 unique keys, 12,724 wildcard keys (all `*.`-prefixed, single `*`), 84,007 non-wildcard, 22,257 hosts in >1 log; timestamps 2026-10-11T15:58:58.948Z → 2026-12-20T21:42:18.290Z.
- Each eligible log's tile indexes are contiguous backward from its start tile; every expected width matches the checkpoint `tree_size` (the `geomys_tuscolo2026h2` tail fallback described above is the one documented exception to starting at the tree-edge tile).
- Live re-checks on 2026-12-21: log list byte-identical (v101.5); HARICA plain-JSONL tile and Let's Encrypt gzip partial tile matched stored SHA-256; the Geomys partial-tail URL still returned HTTP 429 (not re-fetched into raw).
- Rerun/resume with `python3 scripts/collect_ct_names.py --tiles 16` (reuses cached checkpoints/tiles unless `--no-cache` is passed, fetches the log list fresh; HTTP 429 stops the current log and is recorded). A rerun is a **live resume/refresh**, not a byte-identical replay: in a scratch-copy test on 2026-12-21 the rate-limit picture had shifted, so cached checkpoints plus newly fetched tiles produced a different, larger snapshot (505 tiles / 124,452 records, net +12 tiles). The canonical snapshot in this pack remains the 493-tile harvest described above; keep a preserved copy of `raw/ct-names/` if you need exact reproduction.

## License / caveats

- CT logs are public transparency infrastructure. The log list JSON contains no license field; each log operator's terms apply to its endpoints. Attribute the log operator(s) and cite the source log names in derived work; verify terms before commercial redistribution.
- This is a **sample**, not a complete CT census: only the latest 16 names tiles were requested per eligible log (less for rate-limited logs), 24 logs did not expose usable names tiles on this probe, 2 were rate-limited before any tile, and 8 were partial. Do not infer total certificate or domain counts from this snapshot.
- `names` tiles are trimmed entries (Subject, DNS/IP SANs) for recent certificates, not full X.509 records; they may omit certificates the log does not include; some logs are `qualified` rather than `usable`. HARICA serves plain JSONL rather than gzip — do not assume gzip magic. Partial-tile URLs are only valid at the exact width suffix; a stale tree edge can 404/429. Repeated back-to-back requests to Geomys/IPng were rate-limited (HTTP 429), so a rerun should keep the cache/delays or back off politely.
- All 37 eligible logs are represented, but timestamp range and counts describe only the sampled tiles. Presence in CT is not proof of current DNS resolution, ownership, or reachability, and wildcard entries are not expanded to concrete subdomains.
