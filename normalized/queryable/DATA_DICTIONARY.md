# Data dictionary — normalized/queryable Parquet tables

Generated 2026-12-25T00:24:56+00:00 UTC. All tables are typed Parquet (ZSTD).

## `in_scope_hosts.parquet` — 10,446,603 rows, 176,883,063 bytes

Master in-scope bug-bounty host table: one row per in-scope hostname with scope metadata, phase/source, DNS result, wildcard-root flag, HTTP probe result and matching programme slugs.

| Column | Type |
|---|---|
| `hostname` | VARCHAR |
| `root_domain` | VARCHAR |
| `matched_scope_rule` | VARCHAR |
| `first_label` | VARCHAR |
| `label_class` | VARCHAR |
| `high_signal` | BOOLEAN |
| `valid_hostname` | BOOLEAN |
| `wildcard_shaped` | BOOLEAN |
| `in_registry` | BOOLEAN |
| `is_subdomain` | BOOLEAN |
| `phase` | VARCHAR |
| `source` | VARCHAR |
| `deep_source` | BOOLEAN |
| `wildcard_root` | BOOLEAN |
| `dns_status` | VARCHAR |
| `dns_live` | BOOLEAN |
| `dns_ips` | VARCHAR |
| `dns_cname` | VARCHAR |
| `http_probed` | BOOLEAN |
| `http_segment` | VARCHAR |
| `http_scheme` | VARCHAR |
| `http_status` | INTEGER |
| `http_final_url` | VARCHAR |
| `http_server` | VARCHAR |
| `http_content_type` | VARCHAR |
| `http_title` | VARCHAR |
| `http_tech` | VARCHAR |
| `http_error` | VARCHAR |
| `http_elapsed_ms` | INTEGER |
| `tls_version` | VARCHAR |
| `tls_cipher` | VARCHAR |
| `remote_ip` | VARCHAR |
| `n_programs` | BIGINT |
| `programs` | VARCHAR |

## `program_subdomains.parquet` — 14,872,503 rows, 175,515,291 bytes

Programme × subdomain membership table (one row per matching programme): the queryable equivalent of the 910 Chaos-style programme zips.

| Column | Type |
|---|---|
| `program_slug` | VARCHAR |
| `platform` | VARCHAR |
| `program_id` | VARCHAR |
| `program_name` | VARCHAR |
| `hostname` | VARCHAR |
| `root_domain` | VARCHAR |
| `first_label` | VARCHAR |
| `high_signal` | BOOLEAN |
| `phase` | VARCHAR |
| `dns_live` | BOOLEAN |
| `http_status` | INTEGER |
| `http_title` | VARCHAR |
| `http_server` | VARCHAR |
| `http_tech` | VARCHAR |

## `programs.parquet` — 910 rows, 57,516 bytes

One row per bug-bounty programme (910) with platform, scope counts, subdomain/live/high-signal/HTTP counts and zip path.

| Column | Type |
|---|---|
| `platform` | VARCHAR |
| `program_id` | VARCHAR |
| `name` | VARCHAR |
| `slug` | VARCHAR |
| `url` | VARCHAR |
| `state` | VARCHAR |
| `offers_bounties` | BOOLEAN |
| `offers_swag` | BOOLEAN |
| `in_scope_targets` | INTEGER |
| `out_of_scope_targets` | INTEGER |
| `scope_domains` | INTEGER |
| `scope_wildcards` | INTEGER |
| `subdomains` | INTEGER |
| `subdomains_live` | INTEGER |
| `subdomains_high_signal` | INTEGER |
| `http_probed` | INTEGER |
| `http_answered` | INTEGER |
| `zip_path` | VARCHAR |

## `program_wildcards.parquet` — 3,727 rows, 44,643 bytes

Programme in-scope wildcard targets (3,727 rows) with eligibility flags.

| Column | Type |
|---|---|
| `platform` | VARCHAR |
| `program_id` | VARCHAR |
| `name` | VARCHAR |
| `slug` | VARCHAR |
| `wildcard` | VARCHAR |
| `type` | VARCHAR |
| `eligible_for_bounty` | BOOLEAN |
| `eligible_for_submission` | BOOLEAN |

## `program_domains.parquet` — 39,247 rows, 307,699 bytes

Programme in-scope domain targets (39,247 rows) with eligibility flags.

| Column | Type |
|---|---|
| `platform` | VARCHAR |
| `program_id` | VARCHAR |
| `name` | VARCHAR |
| `slug` | VARCHAR |
| `domain` | VARCHAR |
| `type` | VARCHAR |
| `eligible_for_bounty` | BOOLEAN |
| `eligible_for_submission` | BOOLEAN |

## `dns_results.parquet` — 10,423,097 rows, 114,882,535 bytes

Bulk DNS result for every valid in-scope non-wildcard hostname (10,423,097 rows).

| Column | Type |
|---|---|
| `hostname` | VARCHAR |
| `dns_status` | VARCHAR |
| `dns_live` | BOOLEAN |
| `dns_ips` | VARCHAR |
| `dns_cname` | VARCHAR |
| `dns_rcode` | VARCHAR |

## `http_results.parquet` — 54,179 rows, 1,754,414 bytes

Combined unique HTTP(S) probe rows (high-signal + non-wildcard sample + wildcard sample) with title/server/tech/TLS fields.

| Column | Type |
|---|---|
| `hostname` | VARCHAR |
| `segment` | VARCHAR |
| `scheme` | VARCHAR |
| `http_status` | INTEGER |
| `final_url` | VARCHAR |
| `redirect_count` | INTEGER |
| `server` | VARCHAR |
| `content_type` | VARCHAR |
| `title` | VARCHAR |
| `tech` | VARCHAR |
| `error` | VARCHAR |
| `elapsed_ms` | INTEGER |
| `tls_version` | VARCHAR |
| `tls_cipher` | VARCHAR |
| `remote_ip` | VARCHAR |
| `body_bytes` | INTEGER |

## `wildcard_roots.parquet` — 9,714 rows, 223,084 bytes

Random-label wildcard-DNS check per in-scope registrable root (9,714 rows).

| Column | Type |
|---|---|
| `root_domain` | VARCHAR |
| `query_hostname` | VARCHAR |
| `status` | VARCHAR |
| `wildcard_dns` | BOOLEAN |
| `ips` | VARCHAR |
| `cname` | VARCHAR |
| `rcode` | VARCHAR |

## `hidden_gems.parquet` — 389 rows, 37,551 bytes

389 ranked deep-source-only hidden gems with score/categories/title/tech.

| Column | Type |
|---|---|
| `rank` | INTEGER |
| `gem_score` | INTEGER |
| `categories` | VARCHAR |
| `hostname` | VARCHAR |
| `root_domain` | VARCHAR |
| `phase` | VARCHAR |
| `deep_source` | VARCHAR |
| `first_label` | VARCHAR |
| `matched_scope_rule` | VARCHAR |
| `in_registry` | BOOLEAN |
| `wildcard_root` | BOOLEAN |
| `http_scheme` | VARCHAR |
| `http_status` | INTEGER |
| `final_url` | VARCHAR |
| `server` | VARCHAR |
| `content_type` | VARCHAR |
| `title` | VARCHAR |
| `tech` | VARCHAR |
| `error` | VARCHAR |
| `elapsed_ms` | INTEGER |
| `tls_version` | VARCHAR |
| `tls_cipher` | VARCHAR |
| `remote_ip` | VARCHAR |
| `dns_ips` | VARCHAR |
| `generic_title` | BOOLEAN |

## `deep_high_signal_http.parquet` — 14,282 rows, 668,215 bytes

All 14,282 deep (phase 3-6) high-signal HTTP rows with gem score/categories.

| Column | Type |
|---|---|
| `hostname` | VARCHAR |
| `root_domain` | VARCHAR |
| `phase` | VARCHAR |
| `deep_source` | VARCHAR |
| `first_label` | VARCHAR |
| `matched_scope_rule` | VARCHAR |
| `in_registry` | BOOLEAN |
| `wildcard_root` | BOOLEAN |
| `http_scheme` | VARCHAR |
| `http_status` | INTEGER |
| `final_url` | VARCHAR |
| `server` | VARCHAR |
| `content_type` | VARCHAR |
| `title` | VARCHAR |
| `tech` | VARCHAR |
| `error` | VARCHAR |
| `elapsed_ms` | INTEGER |
| `tls_version` | VARCHAR |
| `tls_cipher` | VARCHAR |
| `remote_ip` | VARCHAR |
| `dns_ips` | VARCHAR |
| `gem_score` | INTEGER |
| `categories` | VARCHAR |
| `generic_title` | BOOLEAN |

