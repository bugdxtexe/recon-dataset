# Bug-bounty scope datasets — arkadiyt/bounty-targets-data (verified 2026-12-21 UTC)

Source: [`arkadiyt/bounty-targets-data`](https://github.com/arkadiyt/bounty-targets-data), `main` branch. **Snapshot fetched 2026-12-21 07:23:54 UTC** (8/8 HTTP 200; HTTP `Date` headers 07:23:54–07:23:57 GMT). This supersedes the earlier 2026-12-20 19:43 UTC snapshot in this pack.

## Freshness and upstream identity

- Upstream commit: **`c5fe87a419630fe5b2dc5f5f2d0f9793f93a27f2`**, committer timestamp **2026-12-21T07:05:08Z**, message `Chumpish Excelente (12-21-2026 07:00)` (GitHub commits API, observed 2026-12-21T07:24:01Z). The SHA was identical before and after the refresh (`head_unchanged_during_refresh: true` in `normalized/bounty-targets/manifest.json`).
- Upstream README status at fetch: **“The last change was detected on `Monday 12/21/2026 07:00 (UTC)`. New changes (if any) are picked up every 30 minutes.”**
- `raw.githubusercontent.com` returned an **ETag on all 8 files but no `Last-Modified` header on any of them** (all `content-type: text/plain; charset=utf-8`). Freshness therefore rests on the README's own timestamp, the GitHub commit timestamp, and our UTC fetch time — not on a server `Last-Modified`.
- Raw snapshot changed relative to the 2026-12-20 19:43 UTC snapshot: **`domains.txt`, `wildcards.txt`, `hackerone_data.json`, `intigriti_data.json`, `README.md`** (5 files). Unchanged: `bugcrowd_data.json`, `yeswehack_data.json`, `LICENSE.md`. Intigriti lost one program (Here Technologies) and the flat lists shrank.
- **Later upstream check (2026-12-21T07:36Z):** `main` had already advanced to `8e1c42c3efe7deab7addd0e2df05eb5379b3bb02` (committer 2026-12-21T07:34:55Z, message `Flyeater Adevism (12-21-2026 07:30)`). This pack intentionally pins the earlier, fully verified snapshot **`c5fe87a…`**; re-run the collector to move to a newer commit and update all counts.
- `raw/bounty-targets/provenance.json` has one record per raw artifact with `source_url`, `local_path`, `fetched_at_utc` (`2026-12-21T07:23:54+00:00` batch timestamp), `http_status`, `bytes`, `sha256`, `last_modified` (`null`), `etag`, `content_type`, and `http_date` (07:23:54–07:23:57 GMT).

### Raw artifacts (byte-identical upstream bodies)

| Raw artifact (`raw/bounty-targets/…`) | Bytes | SHA-256 |
|---|---:|---|
| `data/domains.txt` | 954,852 | `2624d01bd90490321dab7ec4cd6793e46efb4058a5c885a9967148e6ccd78052` |
| `data/wildcards.txt` | 63,725 | `486c8acc7ee8b010d11010e71a92b5af83d8dcbfc5832ab2596b56d47024f438` |
| `data/hackerone_data.json` | 18,912,649 | `b08195fbf0c13821797f5c9e2e900f39102da51d620db6c65ac49961edfa95a5` |
| `data/bugcrowd_data.json` | 1,243,719 | `f7ea19e750e0d926a601b388ef9359ba07269fd4f91784258f146f6012d7daa2` |
| `data/intigriti_data.json` | 522,988 | `06f690b87d96ad7348815c1cf86fae4481ccc80b2804a5371910f598c9c0c854` |
| `data/yeswehack_data.json` | 117,536 | `89ea4339e8b96a6c06db9d23282bbd6ec62abdb027e5cf4002f0cf4d17dfa92c` |
| `README.md` | 2,226 | `cb8b275db375b328d31a1bb1e520dce62c7cf72446cb8ba06cbf54e80abb5880` |
| `LICENSE.md` | 1,060 | `5570c7251ec35b12f11b335243410c7f345d52b67df58de47eac387a2a4a05f3` |

All 8 ETags are recorded in `provenance.json`; `last_modified` is `null` for each.

## License

Upstream `LICENSE.md` is **MIT**: “Copyright (c) 2017 Arkadiy Tetelman”. It grants permission to use, copy, modify, merge, publish, distribute, sublicense and/or sell the software, on condition that the copyright and permission notice are included in all copies or substantial portions; the software is provided **“AS IS”, without warranty of any kind**. Keep `LICENSE.md` (and attribution) with redistributed raw or normalized extracts. The MIT license covers this repository; it does not override platform terms or program rules for the underlying scope data.

## Normalized outputs (`normalized/bounty-targets/`)

| File | Lines / records | Bytes | SHA-256 |
|---|---:|---:|---|
| `scope_domains.txt` | 38,181 | 954,853 | `abadf29c8ddc0a6af7a5808e46de611d2f03ec7a3703e8bf2ad04c5d5c4096d6` |
| `scope_wildcards.txt` | 3,543 | 63,726 | `6de886f9f2e32a36b8b81d260a8cd108fdc20e43c57d18e5b1ab4a6624155cee` |
| `programs.jsonl` | 910 | 8,943,214 | `b883c258e2cd09726250507aeca3caf244d99f5355373b6b82fd3281b954ed2a` |
| `platform_summary.json` | — | 7,854 | `5b7dc1d39355bdf0f43d32b2baa826410e4c5547800d5eec34eab9e669a954fb` |

`scope_domains.txt` and `scope_wildcards.txt` are exact sorted-`set()` views of the upstream flat lists (no filtering beyond dropping blank lines and adding a single trailing newline, which upstream lacks). `scope_domains.txt` therefore still contains upstream's non-hostname tokens (see caveats). `normalized/bounty-targets/manifest.json` records the upstream commit, per-raw provenance, and byte counts/SHA-256 of the four normalized files.

### `programs.jsonl` record schema (one line per program)

```
platform, program_id, program_id_source, name, url, state, state_source, confidentiality,
bounty{...}, counts{in_scope,out_of_scope}, in_scope[], out_of_scope[], platform_fields{...}
```

- `in_scope[]` / `out_of_scope[]` rows: `raw`, `type` (upstream's declared asset type verbatim), `host` (extracted hostname/IP pattern or `null`), `host_kind` (`domain|wildcard|ip|cidr|other`). HackerOne rows additionally keep `eligible_for_bounty` and `eligible_for_submission`; Intigriti rows keep `impact` only when upstream supplies a truthy value.
- `platform_fields{}` holds **every top-level upstream program field except `targets` verbatim** (so fields such as HackerOne `website`, `managed_program`, Bugcrowd `safe_harbor`, Intigriti `company_handle` are not lost). Full raw target objects (descriptions, instructions, severity requirements) are **not** duplicated in normalized targets; they remain in the raw JSON.
- `program_id`: HackerOne `handle`; Intigriti `id`; YesWeHack `id`; **Bugcrowd has no id field in this snapshot**, so `program_id` is the program URL and `program_id_source` says `url_fallback (no id field in upstream schema)`.
- `url`: upstream `url`, else `website`; **all 49 YesWeHack records have `url: null` because upstream supplies no URL field** — no URL was invented. `program_id_source`, `state_source` make derived values explicit.
- `state`: HackerOne `submission_state`; Intigriti `status`; Bugcrowd has no state field → `null`; YesWeHack `state` is **derived** from its `public`/`disabled` booleans (`state_source` labels this; all 49 are `public`). `confidentiality` exists only for Intigriti (`confidentiality_level`).
- `bounty{}` copies only fields present upstream: HackerOne `offers_bounties`, `offers_swag`; Bugcrowd `max_payout`; Intigriti & YesWeHack `min_bounty`, `max_bounty`. Nulls/missing values are left as upstream (not filled in or normalized by currency).

### Parsing assumptions (verified against the live schemas)

- All four JSON files are top-level arrays; every program has a `targets` object with `in_scope` and `out_of_scope` arrays. HackerOne target value = `asset_identifier`, declared type = `asset_type`; Bugcrowd = `target` (falling back to `uri`), type `type`; Intigriti = `endpoint`, type `type` (19 in-scope rows have `type: null`); YesWeHack = `target`, type `type`.
- Host extraction runs only on that value: URLs → `urlsplit().hostname`; otherwise strip path/query/fragment, port and `user@`; lowercase and strip a trailing dot. Classify as `ip` (IPv4/IPv6), `cidr`, `domain` (hostname regex), `wildcard` (leading `*.` with valid suffix, or any `*` that becomes a valid host when replaced by `wild`), else `other`. This is a **string heuristic, not a web-asset assertion**.

## Programs and targets (exact counts)

| Platform | Programs | In-scope targets | Out-of-scope targets | Unique parsed domain-like hosts | Unique parsed wildcard-like hosts |
|---|---:|---:|---:|---:|---:|
| HackerOne | 435 | 42,961 | 2,871 | 36,404 | 2,868 |
| Bugcrowd | 296 | 3,085 | 1,181 | 1,044 | 182 |
| Intigriti | 130 | 1,763 | 305 | 832 | 575 |
| YesWeHack | 49 | 648 | 231 | 414 | 57 |
| **Total** | **910** | **48,457** | **4,588** | **38,677 (union)** | **3,682 (union)** |

Per-platform unique host counts sum to 38,694 domain-like (17 hosts shared across platforms) and 3,682 wildcard-like (no cross-platform duplicates). Parsed in-scope `host_kind` totals — HackerOne: domain 37,367, wildcard 2,916, other 2,090, ip 358, cidr 230; Bugcrowd: domain 2,177, other 566, wildcard 183, ip 128, cidr 31; Intigriti: domain 918, wildcard 577, other 233, cidr 35; YesWeHack: domain 519, other 71, wildcard 58.

Declared in-scope types (upstream labels, full maps in `platform_summary.json`): **HackerOne** — URL 36,623; WILDCARD 2,638; OTHER 1,315; GOOGLE_PLAY_APP_ID 481; APPLE_STORE_APP_ID 441; IP_ADDRESS 330; SOURCE_CODE 288; HARDWARE 246; CIDR 230; DOWNLOADABLE_EXECUTABLES 164; API 80; OTHER_APK 59; SMART_CONTRACT 41; AI_MODEL 12; WINDOWS_APP_STORE_APP_ID 6; TESTFLIGHT 5; OTHER_IPA 2. **Bugcrowd** — website 1,762; other 543; api 305; network 138; ios 131; android 130; hardware 26; ip_address 26; iot 23; collection 1. **Intigriti** — url 859; wildcard 601; other 78; android 72; ios 69; iprange 39; device 26; null 19. **YesWeHack** — web-application 374; api 83; mobile-application-android 44; mobile-application-ios 43; other 37; wildcard 25; application 20; mobile-application 11; hardware 10; challenge 1.

### Available bounty / submission flags

- **HackerOne (program):** `offers_bounties` true 212 / false 223; `offers_swag` true 66 / false 369; `submission_state` open 435; `managed_program` true 302 / false 133; `allows_bounty_splitting` true 209 / false 226. **Target level (in-scope 42,961):** `eligible_for_bounty` true 4,559 / false 38,402; `eligible_for_submission` true 42,961. All 2,871 out-of-scope targets have both flags false.
- **Bugcrowd:** `max_payout` non-null 291 / 296 (raw numeric value, no currency normalization); `allows_disclosure` true 93 / false 203; `managed_by_bugcrowd` true 296; `safe_harbor` full 221, partial 51, null 24. No submission-state or target-level eligibility flag exists in this schema.
- **Intigriti:** `status` open 130; `confidentiality_level` public 130; `min_bounty` and `max_bounty` present on 130; `tacRequired` false 130; `twoFactorRequired` false 130.
- **YesWeHack:** `public` true 49; `disabled` false 49; `managed` null 49; `min_bounty` / `max_bounty` non-null 47 / 49. No URL field.
- A flag is absent or null when upstream does not supply it — that is not a negative signal. “No state field” is different from “closed”.

## Reconciliation and caveats

- **Flat files vs per-program JSON are not the same projection.** Upstream `domains.txt` (38,181 unique lines, no duplicates, no trailing newline) and `wildcards.txt` (3,543 unique lines, no duplicates, no trailing newline) are deduplicated aggregates. Parsing all in-scope JSON targets yields **38,677 unique domain-like hosts and 3,682 wildcard-like hosts**. Of those, **742 domain-like hosts and 147 wildcard-like hosts are absent from the flat lists**; **246 flat domain entries and 8 flat wildcard entries are not produced by the in-scope JSON parse** (intersection: 37,935 domain-like and 3,535 wildcard-like strings). Do not assume either view is complete.
- **Why the gap exists (measured):** of the 742 absent domain-like hosts, **617 carry only non-web declared types** — overwhelmingly reverse-DNS mobile app identifiers that match the hostname regex, e.g. `GOOGLE_PLAY_APP_ID` 340, `APPLE_STORE_APP_ID` 100, `OTHER_APK` 58, `android` 32, mobile-application* 13, `ios` 5, `TESTFLIGHT` 3, `OTHER_IPA` 1. Another **125 carry a web-ish declared type** (`API` 63, `network` 25, `url` 22, `website` 11, `api` 3, `URL` 2; one host is also declared under a non-web type) — genuine JSON-vs-flat differences. By-declared-type counts are unique hosts per type and overlap where a host has multiple types (`platform_summary.json` has the full map). Of the 147 absent wildcard-like hosts: `OTHER` 110, `wildcard` 28, `other` 3, `website` 3, `application` 2, `network` 1.
- **Flat lists contain noise and non-standard patterns.** 38,181 flat domain entries classify as 37,944 hostname-like, **45 IP-like**, and **192 other/non-hostname tokens** (166 `_dmarc…`/`_domainkey…` entries; `.com`; `.uk`; punycode TLD forms such as `theipplatform.xn--kpry57d`, etc.). All are preserved verbatim in `scope_domains.txt` because it is an exact deduplication of upstream. 3,543 flat wildcard entries include **130 patterns not starting with `*.`** (e.g. `*-dev.finnair.com`, `www.amazon.*`, `merchants.*.example`) and the literal `*.`; 9 flat-only domain entries are hostname-like. Treat these as raw tokens, not validated DNS names.
- **Wildcard exclusions are not represented by the flat lists.** Upstream's README explicitly warns that a program may have `*.example.com` in scope while `excluded.example.com` is out of scope. The per-program `out_of_scope` arrays are only what each platform exposes: HackerOne/Bugcrowd/Intigriti rows are structured, while all 231 YesWeHack out-of-scope rows are `type: other` prose (no host extracted). Programs also change scope on their own pages.
- **`in_scope` is scope metadata, not authorization.** 38,402 of HackerOne's 42,961 in-scope targets are explicitly not bounty-eligible; 19 HackerOne programs have zero in-scope targets in this snapshot. No targets were resolved, probed, or scanned while building this pack.
- **Freshness:** upstream states changes are picked up every 30 minutes. Counts moved between the previous snapshot and this one (e.g. flat domains 38,190→38,181; wildcards 3,551→3,543; Intigriti programs 131→130). Re-run the collector and compare `provenance.json` / `manifest.json` before relying on counts.
- **Schema opacity:** YesWeHack URL is absent; Bugcrowd has no id/state; Intigriti has 19 null target types; some `OTHER` targets are prose rather than hosts. The normalizer records `null`/`other` instead of inventing values.

## Verification performed (after the final refresh)

1. **Raw integrity:** for all 8 files, disk size and SHA-256 equal `provenance.json`; HTTP status 200 was recorded for each; ETags present; `Last-Modified` absent. `provenance.json` itself has 8 records.
2. **JSON parse:** all four snapshots parse as JSON arrays of 435 / 296 / 130 / 49 program objects (total 910).
3. **Normalized lists:** `scope_domains.txt` equals `sorted(set(domains.txt))` (38,181 lines); `scope_wildcards.txt` equals `sorted(set(wildcards.txt))` (3,543 lines); upstream raw lists have zero duplicate non-empty lines.
4. **Program records:** `programs.jsonl` has 910 lines; per-platform counts match raw (435/296/130/49); per-record `counts` equal array lengths; sums are 48,457 in-scope and 4,588 out-of-scope; every record's `platform_fields` equals its raw program object minus `targets`; program IDs are unique within each platform; HackerOne target eligibility flags match raw for all 45,832 HackerOne target rows (42,961 in-scope + 2,871 out-of-scope).
5. **Derived-host reconciliation:** union/sets re-derived from raw JSON reproduce 38,677 domain-like / 3,682 wildcard-like hosts, 742 / 147 not in flat files, 246 / 8 flat-only strings. `platform_summary.json` reconciles with the raw counts and with `manifest.json["normalized_file_stats"]`.
6. **Determinism:** a reuse run (`python3 -B scripts/collect_bounty_targets.py`, no raw download, GitHub metadata lookup only) reproduced identical SHA-256 for all four normalized data files; `--refresh --workers 4` finished in ~55 s with all 8 files written only after every download succeeded.

Re-run:

```bash
python3 scripts/collect_bounty_targets.py --refresh --workers 4   # re-download + re-normalize
python3 scripts/collect_bounty_targets.py                         # rebuild normalized files from existing raw
```

The script uses only the Python standard library, sends unauthenticated direct GETs (proxy environment variables ignored), limits concurrency to 1–8 workers (default 4), retries up to 3 times, and does not commit anything. Root-level `README.md`/`CATALOG.md`/`manifest.json`/`SHA256SUMS` and other teammates' files were not modified by this task (lead-side regeneration handles them). Lead-side, `normalized/extras/overlap_with_bounty_targets.json` was regenerated at 2026-12-21 07:33 UTC from these refreshed scope files (**38,181 domains / 910 programmes**; 226/3,887 domain overlap and 205 program-name overlap unchanged) and `scripts/verify_pack.py` was updated to 38,181 / 3,543 / 910.
