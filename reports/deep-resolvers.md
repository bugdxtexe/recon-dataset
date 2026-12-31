# Deep resolvers lane — Trickest DNS resolvers + public-dns.info nameservers (2026-12-31)

**Generated (UTC):** 2026-12-31 · **lane:** `deep-resolvers`

## Sources

- `trickest/resolvers` (main, fetched 2026-12-31): `resolvers.txt` (12,123), `resolvers-extended.txt` (12,123), `resolvers-trusted.txt` (31), `resolvers-community.txt` (6,281).
- `public-dns.info/nameservers.csv` — 6,160 public DNS servers with ASN/org/country/reliability metadata.

## Result

- **14,934 unique resolvers** (IPv4 14,809 / IPv6 125); **10,795 new** vs the existing pack resolver list (`normalized/extras/dns_resolvers.csv.gz`, 4,608).
- `normalized/deep-resolvers/resolvers_union.csv.gz` — columns: ip, family, sources, name, as_number, as_org, country_code, city, dnssec, reliability, checked_at, new_vs_pack.
- Raw 5 files / 1,409,434 B under `raw/deep-resolvers/`.
