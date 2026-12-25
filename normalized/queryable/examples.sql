-- recon-dataset queryable examples (DuckDB)
-- Run: duckdb -c ".read normalized/queryable/examples.sql"   or use query.py

-- 1) All subdomains of one programme (e.g. Automattic)
SELECT hostname, dns_live, high_signal, http_status, http_title, http_tech
FROM 'normalized/queryable/program_subdomains.parquet'
WHERE program_slug = 'automattic'
ORDER BY hostname
LIMIT 100;

-- 2) Per-programme counts for every programme
SELECT p.name, p.platform, p.subdomains, p.subdomains_live, p.subdomains_high_signal, p.http_answered
FROM 'normalized/queryable/programs.parquet' p
ORDER BY p.subdomains DESC
LIMIT 50;

-- 3) Live high-signal hosts of one programme that answered HTTP 200 with a login/admin/dashboard title
SELECT hostname, http_status, http_title, http_server, http_tech
FROM 'normalized/queryable/program_subdomains.parquet'
WHERE program_slug = 'automattic'
  AND high_signal AND dns_live AND http_status = 200
ORDER BY hostname;

-- 4) Hidden gems (ranked)
SELECT rank, gem_score, hostname, phase, http_status, http_title, http_server, http_tech, categories
FROM 'normalized/queryable/hidden_gems.parquet'
ORDER BY rank
LIMIT 50;

-- 5) Wildcard roots to exclude from liveness claims
SELECT root_domain, query_hostname, status, ips, cname
FROM 'normalized/queryable/wildcard_roots.parquet'
WHERE wildcard_dns
ORDER BY root_domain;

-- 6) Deep-source-only live hosts with admin/login titles (not in Chaos/CT snapshot)
SELECT hostname, phase, source, http_status, http_title, http_tech, programs
FROM 'normalized/queryable/in_scope_hosts.parquet'
WHERE deep_source AND dns_live AND http_status IN (200, 401, 403)
  AND lower(COALESCE(http_title,'')) ~ 'admin|login|sign in|dashboard|portal|console|grafana|jenkins|gitlab|kibana|swagger'
ORDER BY hostname
LIMIT 200;

-- 7) Tech distribution among HTTP-answered high-signal hosts
SELECT tech, count(*) AS n
FROM 'normalized/queryable/http_results.parquet'
WHERE segment = 'high_signal' AND http_status IS NOT NULL
GROUP BY tech
ORDER BY n DESC
LIMIT 30;

-- 8) Programme wildcards and domains for one programme
SELECT 'wildcard' AS kind, wildcard AS target, type, eligible_for_bounty, eligible_for_submission
FROM 'normalized/queryable/program_wildcards.parquet' WHERE slug = 'automattic'
UNION ALL
SELECT 'domain', domain, type, eligible_for_bounty, eligible_for_submission
FROM 'normalized/queryable/program_domains.parquet' WHERE slug = 'automattic';

-- 9) Export one programme to CSV from the Parquet table
COPY (SELECT hostname FROM 'normalized/queryable/program_subdomains.parquet' WHERE program_slug = 'automattic' ORDER BY hostname)
TO 'automattic_subdomains.csv' (HEADER, DELIMITER ',');

-- 10) Per-phase and per-source coverage
SELECT phase, source, count(*) AS hosts, sum(CASE WHEN dns_live THEN 1 ELSE 0 END) AS dns_live,
       sum(CASE WHEN high_signal THEN 1 ELSE 0 END) AS high_signal, sum(CASE WHEN http_probed THEN 1 ELSE 0 END) AS http_probed
FROM 'normalized/queryable/in_scope_hosts.parquet'
GROUP BY 1,2 ORDER BY 1;
