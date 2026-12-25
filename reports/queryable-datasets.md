# Queryable datasets — typed Parquet tables, data dictionary and SQL examples

**Generated (UTC):** 2026-12-25T00:24:56+00:00 · **lane:** `queryable` · **script:** `scripts/build_queryable.py`

Converts the flagship bug-bounty datasets into typed Parquet tables with a data dictionary, ready-made SQL and a `query.py` helper so data can be extracted and queried directly instead of untangling gzip CSVs and per-programme zips.

## Tables

| Table | Rows | Bytes | Description |
|---|---:|---:|---|
| `in_scope_hosts.parquet` | 10,446,603 | 176,883,063 | Master in-scope bug-bounty host table: one row per in-scope hostname with scope metadata, phase/source, DNS result, wildcard-root flag, HTTP probe result and matching programme slugs. |
| `program_subdomains.parquet` | 14,872,503 | 175,515,291 | Programme × subdomain membership table (one row per matching programme): the queryable equivalent of the 910 Chaos-style programme zips. |
| `programs.parquet` | 910 | 57,516 | One row per bug-bounty programme (910) with platform, scope counts, subdomain/live/high-signal/HTTP counts and zip path. |
| `program_wildcards.parquet` | 3,727 | 44,643 | Programme in-scope wildcard targets (3,727 rows) with eligibility flags. |
| `program_domains.parquet` | 39,247 | 307,699 | Programme in-scope domain targets (39,247 rows) with eligibility flags. |
| `dns_results.parquet` | 10,423,097 | 114,882,535 | Bulk DNS result for every valid in-scope non-wildcard hostname (10,423,097 rows). |
| `http_results.parquet` | 54,179 | 1,754,414 | Combined unique HTTP(S) probe rows (high-signal + non-wildcard sample + wildcard sample) with title/server/tech/TLS fields. |
| `wildcard_roots.parquet` | 9,714 | 223,084 | Random-label wildcard-DNS check per in-scope registrable root (9,714 rows). |
| `hidden_gems.parquet` | 389 | 37,551 | 389 ranked deep-source-only hidden gems with score/categories/title/tech. |
| `deep_high_signal_http.parquet` | 14,282 | 668,215 | All 14,282 deep (phase 3-6) high-signal HTTP rows with gem score/categories. |

Total: **35,864,651 rows**, **470,374,011 bytes**.

## How to query

```bash
pip install duckdb
python normalized/queryable/query.py --examples
python normalized/queryable/query.py --program automattic --live --high-signal --out automattic.csv
duckdb -c "SELECT program_slug, count(*) FROM 'normalized/queryable/program_subdomains.parquet' GROUP BY 1 ORDER BY 2 DESC LIMIT 20;"
```

See `normalized/queryable/DATA_DICTIONARY.md` for every column/type and `normalized/queryable/examples.sql` for 10 ready queries (per-programme subdomains, live high-signal, hidden gems, wildcard roots, tech distribution, CSV export).

## Caveats

- Candidates from the 2026-12-21 scope snapshot — **not authorization to test**.
- DNS liveness includes wildcard-DNS roots; filter `wildcard_root = FALSE` for real evidence.
- HTTP fields are populated only for the 54,179 probed hosts; 4xx/5xx count as answered, not vulnerability evidence.
- `programs` is a semicolon-separated slug list; a hostname can match multiple programmes.
