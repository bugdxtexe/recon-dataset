# Deep bounty lane — bug-bounty scope refresh + disclosed HackerOne reports

**Generated (UTC):** 2026-12-31 · **lane:** `deep-bounty`

This lane adds a refreshed bug-bounty scope snapshot (arkadiyt/bounty-targets-data, fetched 2026-12-31) and the reddelexc/hackerone-reports disclosed-report index, plus the disclose/diodb program database for reference (already present in `normalized/extras/diodb_programs.csv.gz`).

## Sources

- `reddelexc/hackerone-reports` `data.csv` — 15,316 disclosed HackerOne reports across 430 programmes; 5,520 report IDs are new vs the existing pack index (10,000 IDs).
- `arkadiyt/bounty-targets-data` `data/` — refreshed 2026-12-31: 38,065 domains, 2,847 wildcards, 889 platform programme entries (HackerOne 422, Bugcrowd 296, Intigriti 124, YesWeHack 47). New vs pack: 847 domains, 36 wildcards, 10 programmes.
- `disclose/diodb` `program-list.json` — 2,433 programmes (437 offer bounty; 589 full safe harbor, 590 partial).
- `projectdiscovery/public-bugbounty-programs` `dist/data.json` — 805 public programmes, 4,113 root domains, 530 bounty programmes.

## Files

- `normalized/deep-bounty/hackerone_reports.csv.gz` — 15,316 rows: `report_id, program, title, url, upvotes, bounty, vuln_type, is_new_vs_pack`
- `normalized/deep-bounty/bounty_targets_programs.csv.gz` — 889 rows: platform, program_id, name, url, state, in/out scope counts, bounty info, is_new_vs_pack
- `normalized/deep-bounty/bounty_targets_domains_new.txt.gz` — 847 new scope domains
- `normalized/deep-bounty/bounty_targets_wildcards_new.txt.gz` — 36 new scope wildcards
- `normalized/deep-bounty/pd_programs.csv.gz` — 805 rows: name, url, bounty, swag, domains_count, domains
- `normalized/deep-bounty/summary.json`, `manifest.json`
- Raw snapshots + provenance: `raw/deep-bounty/` (12 files / 25,167,266 B)

## Caveats

Scope data is a point-in-time snapshot from public aggregators; re-check the current programme scope before testing. Disclosed reports are historical public metadata, not authorisation.
