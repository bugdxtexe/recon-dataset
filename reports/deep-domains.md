# Deep domains lane — Tranco top 1M, Majestic Million, Cisco Umbrella top domains

**Generated (UTC):** 2026-12-31 · **lane:** `deep-domains`

## Sources

- **Tranco top 1M** (`tranco-list.eu/download/daily/top-1m.csv.zip`, daily list fetched 2026-12-31) — 1,000,000 ranked domains; 3,167 match current bug-bounty scope (exact domain or wildcard suffix).
- **Majestic Million** (`downloads.majestic.com/majestic_million.csv`) — 1,000,000 ranked domains with TLD, referring subnets/IPs; 2,214 match bug-bounty scope.
- **Cisco Umbrella top domains** (`opendns/public-domain-lists`) — 10,000 domains; 296 match bug-bounty scope.

## Derived

- Union of all three lists: **1,594,498 unique domains**; **3,385 in bug-bounty scope**; **1,591,113 new vs current scope**.
- `normalized/deep-domains/scope_overlap_domains.txt.gz` — the 3,385 in-scope domains.

## Files

- `normalized/deep-domains/tranco_top1m.csv.gz` — rank, domain
- `normalized/deep-domains/majestic_million.csv.gz` — global_rank, domain, tld, ref_subnets, ref_ips, prev_global_rank
- `normalized/deep-domains/umbrella_top_domains.txt.gz` — 10,000 domains
- `normalized/deep-domains/scope_overlap_domains.txt.gz` — 3,385 in-scope domains
- `normalized/deep-domains/summary.json`, `manifest.json`
- Raw files + provenance: `raw/deep-domains/` (3 files)
