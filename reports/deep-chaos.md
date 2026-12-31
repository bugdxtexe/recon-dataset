# Deep Chaos refresh — ProjectDiscovery Chaos public bug-bounty subdomains (2026-12-31)

**Generated (UTC):** 2026-12-31 · **lane:** `deep-chaos`

## Source

- `https://chaos-data.projectdiscovery.io/index.json` — 794 public bug-bounty programmes (up from 736 in the 2026-12-20 snapshot).
- Downloaded the **114 new/changed programme zips** (43,485,038 bytes total; 58 new programme names, 59 with `change>0`, 21 `is_new`).

## Results

- **114 programmes**, **5,248,785** unique subdomain rows.
- **1,052,876 new hostnames** vs the existing pack Chaos snapshot (`normalized/chaos/unique_hostnames.txt.gz`, 9,146,991 hostnames).
- **761,842** of the new hostnames match the current bug-bounty scope (exact domain / wildcard suffix / in-scope root).

## Files

- `normalized/deep-chaos/programs_refresh.csv.gz` — 114 rows: programme metadata, zip bytes, hostname counts
- `normalized/deep-chaos/subdomains_refresh.tsv.gz` — 5,248,785 rows: programme, hostname
- `normalized/deep-chaos/new_hostnames_vs_pack.txt.gz` — 1,052,876 new hostnames
- `normalized/deep-chaos/scope_matched_new_hostnames.txt.gz` — 761,842 scope-matched new hostnames
- `normalized/deep-chaos/summary.json`, `manifest.json`
- Raw index + zips + provenance: `raw/deep-chaos/` (114 zips + index)
