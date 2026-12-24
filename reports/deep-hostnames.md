# Phase-5 deep hostname expansion — Argon 2018 CT archive + Common Crawl host-level web graph + Trickest Inventory hostnames

**Generated (UTC):** 2026-12-23T16:17:16+00:00 · **lane:** `deep-hostnames` · **script:** `scripts/collect_deep_hostnames.py`

## Why this lane exists

Three further hostname corpora, all outside the Chaos + CT-tile + Trickest cloud-cert path:

- **Argon 2018 CT archive** — the deferred 7th archive from the CC0 `nyuuzyou/hostnames` set used in phase 3 (`argon2018.txt.zst`, 7,201,849,625 B, upstream 1,405,659,037 lines). It was too large for the phase-3 pass; completed here.
- **Common Crawl host-level web graph** — nodes of release `cc-main-2026-oct-nov-dec` (host vertices, 229,409,498 nodes; crawls CC-MAIN-2026-43/47/51), downloaded from `data.commoncrawl.org/projects/hyperlinkgraph/` under Common Crawl's Terms of Use.
- **Trickest Inventory hostnames** — 840 per-program `hostnames.txt` files (248,511,651 B) from the MIT-licensed `trickest/inventory` repo, pinned to commit `6bf2fd954cf7c859087dd68e1bc00b216fde4470` (2025-02-14) — asset-inventory hostnames of 800+ bug-bounty programs, a different snapshot from Chaos.

## Extraction

| Measure | Count |
|---|---:|
| Prior hostname union (phase 1 + phase 3 + phase 4) | 412,482,759 |
| Argon 2018 lines read | 1,405,659,037 |
| Argon 2018 unique hostnames | 251,815,422 |
| Argon 2018 new vs prior union | 185,577,731 |
| Common Crawl host-graph vertices read | 229,409,498 |
| Common Crawl valid unique hostnames | 229,409,497 |
| Common Crawl new vs prior union | 188,596,332 |
| Common Crawl new after Argon 2018 | 176,576,565 |
| Trickest Inventory files / lines read | 840 files / 7,693,007 lines |
| Trickest Inventory valid unique hostnames | 7,557,828 |
| Trickest Inventory new vs prior union | 6,439,517 |
| Trickest Inventory new after Argon 2018 + Common Crawl | 6,395,979 |
| **Phase-5 new hostnames (union, disjoint)** | **368,550,275** |
| Running total (prior union + phase-5 new) | 781,033,034 |

Normalized: `phase5_new_hostnames.txt.gz`, `argon2018_new_hostnames.txt.gz`, `cc_hostgraph_new_hostnames.txt.gz` (CC only counts names not already in Argon or the prior union), `trickest_inventory_new_hostnames.txt.gz` (Trickest Inventory only counts names not already in Argon, Common Crawl, or the prior union).

## Candidate tables over the phase-5 new hostnames

Scanned **368,550,275** phase-5 new hostnames in 167.9 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| **In-scope** — suffix/wildcard match against the 2026-12-21 scope snapshot | **5,589,044** | `in_scope_candidates.csv.gz` |
| Registry — registrable root in the registry-domain union | 15,906,211 | `registry_candidates.csv.gz` |
| High-signal first label (api, dev, staging, admin, …) | 6,050,853 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 5,572,077 | |
| high-signal ∩ registry | 163,331 | |
| high-signal ∩ in-scope | 20,936 | |

Note: the in-scope table includes 1,793 wildcard-shaped strings (`wildcard_shaped=1`; 5,587,251 non-wildcard); the registry table includes 18,113 wildcard-shaped (15,888,098 non-wildcard).

Top matched scope rules: `wordpress.com` 1,940,164, `tumblr.com` 620,764, `speakap.io` 261,153, `openai.com` 230,562, `sqills.com` 198,292, `seek.com` 183,903, `deribit.com` 161,620, `wpengine.com` 103,601, `cloudinary.com` 97,931, `slack.com` 94,343, `instacart.com` 94,226, `sbb.ch` 94,114, `alibaba.com` 84,802, `nutanix.com` 73,589, `paddypower.com` 70,259, `flexport.com` 64,045, `transmissionapp.com` 61,928, `1688.com` 59,052, `dpgmedia.be` 55,287, `viator.com` 54,066.

Top in-scope roots: `wordpress.com` 1,940,164, `tumblr.com` 620,770, `speakap.io` 261,153, `openai.com` 230,609, `sqills.com` 198,292, `seek.com` 183,904, `deribit.com` 161,622, `wpengine.com` 103,602, `cloudinary.com` 97,956, `slack.com` 94,343, `instacart.com` 94,226, `sbb.ch` 94,115, `alibaba.com` 84,802, `nutanix.com` 73,606, `paddypower.com` 70,259, `flexport.com` 64,045, `transmissionapp.com` 61,928, `1688.com` 59,052, `dpgmedia.be` 55,287, `viator.com` 54,071.

## Caveats

- Argon 2018 lines are historical CT-archive hostnames (2018-era certificates), not a live-host snapshot. Candidate matches are candidates, **not authorization to test**.
- Common Crawl host graph nodes are crawl hosts from Oct–Dec 2026 crawls; names are valid IANA-TLD hostnames; graph vertex lists were converted from reverse-domain notation (reverse labels, e.g. `com.example.www` → `www.example.com`).
- Common Crawl data is under its Terms of Use (limited, non-assignable, non-transferable licence), not an OSI open licence; the ToU snapshot is retained in `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- `phase5_new_hostnames` = exact string comparison (lowercased) against the prior union: 9,243,688 phase-1 hostnames + 399,215,281 phase-3 hostnames + 4,023,790 phase-4 hostnames.
- Trickest Inventory hostnames are a 2025-02-14 snapshot of the MIT-licensed repo's `hostnames.txt` files; 603 malformed non-wildcard lines were skipped and the 3 wildcard-shaped lines were kept as flagged strings. The repo commit message reads 'Delete the data' while the files remain served at the pinned commit; the snapshot was verified byte-for-byte against the GitHub tree sizes.

