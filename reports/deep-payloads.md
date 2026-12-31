# Deep payloads lane — nuclei templates + PayloadsAllTheThings index

**Generated (UTC):** 2026-12-31 · **lane:** `deep-payloads`

## Sources

- `projectdiscovery/nuclei-templates` (main, fetched 2026-12-31) — 14,985 YAML templates (14,984 unique IDs); severity distribution: critical 2,269, high 3,338, medium 3,023, low 525, info 5,520, unknown 59; 4,912 unique CVE IDs referenced.
- `swisskyrepo/PayloadsAllTheThings` (master, fetched 2026-12-31) — 442 regular files across 20+ payload categories (Upload Insecure Files, XSS Injection, SQL Injection, Methodology and Resources, File Inclusion, SSRF, SSTI, XSLT Injection, Insecure Deserialization, XXE, etc.).

## Files

- `normalized/deep-payloads/nuclei_templates.csv.gz` — 14,985 rows: template_id, name, severity, category, subcategory, tags, cve_ids, cwe_ids, cvss_score, references, path, bytes, lines
- `normalized/deep-payloads/payloads_index.csv.gz` — 442 rows: path, category, extension, bytes, lines
- `normalized/deep-payloads/summary.json`, `manifest.json`
- Raw tarballs + provenance: `raw/deep-payloads/` (2 files)

## Caveats

Template and payload indexes are metadata only (no payload content stored). Use in accordance with upstream licences (nuclei-templates MIT; PayloadsAllTheThings MIT).
