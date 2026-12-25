# Queryable datasets — `normalized/queryable/`

Typed **Parquet** tables designed for fast extraction and SQL queries (DuckDB / Polars / pandas / PyArrow). Generated 2026-12-25T00:24:56+00:00 UTC by `scripts/build_queryable.py`.

## Tables

| Table | Rows | What it is |
|---|---:|---|
| `in_scope_hosts.parquet` | 10,446,603 | Master in-scope bug-bounty host table: one row per in-scope hostname with scope metadata, phase/source, DNS result, wildcard-root flag, HTTP probe result and matching programme slugs. |
| `program_subdomains.parquet` | 14,872,503 | Programme × subdomain membership table (one row per matching programme): the queryable equivalent of the 910 Chaos-style programme zips. |
| `programs.parquet` | 910 | One row per bug-bounty programme (910) with platform, scope counts, subdomain/live/high-signal/HTTP counts and zip path. |
| `program_wildcards.parquet` | 3,727 | Programme in-scope wildcard targets (3,727 rows) with eligibility flags. |
| `program_domains.parquet` | 39,247 | Programme in-scope domain targets (39,247 rows) with eligibility flags. |
| `dns_results.parquet` | 10,423,097 | Bulk DNS result for every valid in-scope non-wildcard hostname (10,423,097 rows). |
| `http_results.parquet` | 54,179 | Combined unique HTTP(S) probe rows (high-signal + non-wildcard sample + wildcard sample) with title/server/tech/TLS fields. |
| `wildcard_roots.parquet` | 9,714 | Random-label wildcard-DNS check per in-scope registrable root (9,714 rows). |
| `hidden_gems.parquet` | 389 | 389 ranked deep-source-only hidden gems with score/categories/title/tech. |
| `deep_high_signal_http.parquet` | 14,282 | All 14,282 deep (phase 3-6) high-signal HTTP rows with gem score/categories. |

Total: **35,864,651 rows**, **470,374,011 bytes** across 10 Parquet tables. See [DATA_DICTIONARY.md](DATA_DICTIONARY.md) for every column and type, and [examples.sql](examples.sql) for ready-made queries.

## Quick start

```bash
pip install duckdb
# interactive SQL over the folder
python normalized/queryable/query.py --examples
python normalized/queryable/query.py --program automattic --live --high-signal --out automattic.csv
python normalized/queryable/query.py --table programs --limit 20
duckdb -c "SELECT count(*) FROM 'normalized/queryable/in_scope_hosts.parquet' WHERE deep_source AND dns_live AND http_status = 200;"
```

Per-programme extraction is one SQL query:

```sql
SELECT hostname FROM 'normalized/queryable/program_subdomains.parquet' WHERE program_slug = 'automattic';
```

Master host table (10,446,603 rows) already joins scope metadata + DNS + HTTP + wildcard-root flag + matching programme slugs:

```sql
SELECT hostname, root_domain, phase, source, dns_status, dns_ips, http_status, http_title, http_server, http_tech, n_programs, programs
FROM 'normalized/queryable/in_scope_hosts.parquet'
WHERE deep_source AND dns_live AND high_signal
ORDER BY hostname LIMIT 100;
```

## Caveats

- Candidates from the 2026-12-21 scope snapshot — **not authorization to test**; re-check current programme scope/exclusions.
- DNS liveness includes wildcard-DNS roots; filter `wildcard_root = FALSE` for real evidence (or join `wildcard_roots.parquet`).
- `http_status` is populated only for the 54,179 HTTP-probed hosts (high-signal + samples); NULL elsewhere. 4xx/5xx count as answered and are not vulnerability evidence.
- `programs` in `in_scope_hosts` is a semicolon-separated list of programme slugs; a hostname can belong to several programmes.
