# Deep subdomain-labels lane — scanner.ducks.party label statistics (2024-09, CC0)

**Generated (UTC):** 2027-01-01 · **lane:** `deep-subdomain-labels`

## Source

- `nyuuzyou/subdomains` (`subdomains_2024_09.csv`, CC0-1.0): monthly subdomain label statistics from scanner.ducks.party — columns `Subdomain,Count` (first label, occurrence count).
- 19,191,870 label rows; total count 170,792,927; top labels: www 53,038,490 · mail 4,565,596 · webmail 3,547,033 · cpanel 3,498,381 · cpcalendars 2,918,739 · cpcontacts 2,886,828 · webdisk 2,862,528 · autodiscover 2,681,396 · ww38 1,057,828 · lawfilter 988,529.

## Result

- **18,729,755 new labels** vs the existing pack label union (`normalized/extras/subdomain_labels_union.txt.gz`, 3,322,017 labels).
- Files: `normalized/deep-subdomain-labels/subdomain_labels_2024_09.csv.gz` (label, count, new_vs_pack), `new_labels_vs_pack.txt.gz` (18,729,755 labels), `summary.json`, `manifest.json`; raw 373 MB under `raw/deep-subdomain-labels/`.
- Caveats: label statistics are not resolved hostnames; useful as subdomain brute-force wordlist candidates. Data reflects scanner.ducks.party vantage (Russia).
