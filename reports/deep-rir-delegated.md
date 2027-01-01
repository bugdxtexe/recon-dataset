# Deep RIR delegated lane — five RIR delegation snapshots (IP/ASN allocations)

**Generated (UTC):** 2027-01-01 · **lane:** `deep-rir-delegated`

## Sources

Official RIR delegated statistics files, fetched anonymously over HTTPS on 2027-01-01:

| RIR | File | Bytes | Header |
|---|---|---:|---|
| AFRINIC | `delegated-afrinic-latest` | 498,550 | `2\|afrinic\|20270101\|10090\|00000000\|20270101\|00000` |
| APNIC | `delegated-apnic-latest` | 4,377,590 | `2\|apnic\|20270102\|...` |
| ARIN | `delegated-arin-latest` (extended) | 13,020,142 | `2.3\|arin\|1798812021746\|...` |
| LACNIC | `delegated-lacnic-latest` | 2,349,976 | `2\|lacnic\|20261231\|...` |
| RIPE NCC | `delegated-ripe-latest` | 8,342,382 | `2\|ripencc\|1798757999\|...` |

Raw: 5 files / 28,588,640 bytes under `raw/deep-rir-delegated/`; per-file SHA-256 in `raw/deep-rir-delegated/provenance.jsonl`.

## Exact counts

- **524,813 delegation records** total:
  - by RIR: ARIN 206,994 · RIPE NCC 168,566 · APNIC 90,165 · LACNIC 48,998 · AFRINIC 10,090
  - by type: IPv4 268,135 · IPv6 151,414 · ASN 105,264
  - by status: allocated 348,994 · assigned 90,480 · reserved 57,548 · available 27,791
  - 242 distinct country codes
- **IPv4 (allocated + assigned):** 264,021 records, **3,687,679,584 addresses** = **85.8605%** of the 2^32 IPv4 space. All records (including reserved/available) sum to 3,692,447,328 addresses. 3,508 records are non-power-of-two blocks (their `prefix_len` is left blank).
- **IPv6 (allocated + assigned):** 71,436 prefixes, **41,727,760,550,948,985,952,882,776,296,390,656 addresses** (exact big-int total stored as a string in `summary.json`).
- **ASN (allocated + assigned):** 104,017 records → **123,845 unique ASNs** after expanding multi-ASN blocks.
- **New ASNs vs the existing pack `normalized/ipasn` union:** existing union has 79,396 unique non-zero ASNs; 78,905 overlap; **44,940 ASNs in the RIR snapshot are not in that union**.

## Files

- `normalized/deep-rir-delegated/rir_delegated_all.csv.gz` — all 524,813 records (rir, country, type, start, value, prefix_len, address_count, asn, range_size, date, status, opaque_id)
- `normalized/deep-rir-delegated/rir_ipv4_allocations.csv.gz` — 264,021 allocated/assigned IPv4 blocks with start/end uint32 and address count
- `normalized/deep-rir-delegated/rir_ipv6_allocations.csv.gz` — 71,436 allocated/assigned IPv6 prefixes with prefix length and address count
- `normalized/deep-rir-delegated/rir_asn_allocations.csv.gz` — 123,845 allocated/assigned ASNs with RIR, country, date, status and source block
- `normalized/deep-rir-delegated/new_asns_vs_ipasn.txt.gz` — 44,940 ASNs not present in existing `normalized/ipasn`
- `normalized/deep-rir-delegated/new_asns_vs_ipasn.csv.gz` — same 44,940 ASNs with RIR/country/date/status metadata
- `normalized/deep-rir-delegated/summary.json`, `manifest.json`

## Caveats

- Delegated statistics describe registry allocations/assignments, not routed, announced, or live hosts. `available` and `reserved` records are retained only in `rir_delegated_all.csv.gz`, not in the allocation tables.
- IPv4 address totals are sums of registry block sizes; they are not a statement about global routing-table coverage.
- `new_asns_vs_ipasn` means “absent from the existing pack ipasn union” — not necessarily unannounced, unused, or unallocated elsewhere.
- No DNS/HTTP probing was performed for this lane.
