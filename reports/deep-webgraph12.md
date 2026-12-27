# Phase-17 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T11:00:05+00:00 · **lane:** `deep-webgraph12` · **script:** `scripts/collect_deep_webgraph12.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2023-24-sep-nov-feb to the phase-1..16 hostname union (2,202,802,517 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..16 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2023-24-sep-nov-feb` | 348,360,632 | 348,360,632 | 1 | 348,360,631 | 69,457,208 |

- All releases unioned: **348,360,631** unique hostnames.
- **Phase-17 new hostnames vs phase-1..16 union: 69,457,208** → running total **2,272,259,725 unique hostnames**.

## Candidate tables over the phase-17 new hostnames

Scanned **69,457,208** new hostnames in 20.6 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **330,453** | `in_scope_candidates.csv.gz` |
| Registry | 749,747 | `registry_candidates.csv.gz` |
| High-signal first label | 172,100 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 329,240 | |
| high-signal ∩ registry | 2,327 | |
| high-signal ∩ in-scope | 156 | |

Top matched scope rules: `wordpress.com` 226,141, `tumblr.com` 47,951, `1688.com` 25,463, `wpengine.com` 7,773, `alibaba.com` 6,618, `booth.pm` 3,608, `etsy.com` 2,013, `taobao.com` 1,744, `shutterfly.com` 1,641, `c21.com` 712, `statuspage.io` 673, `slack.com` 663, `tmall.com` 635, `vodafone.it` 535, `vodafone.co.uk` 443, `nflxso.net` 316, `quora.com` 315, `fanbox.cc` 267, `yelp.com` 246, `artstation.com` 243.

Top in-scope roots: `wordpress.com` 226,141, `tumblr.com` 47,951, `1688.com` 25,463, `wpengine.com` 7,773, `alibaba.com` 6,618, `booth.pm` 3,608, `etsy.com` 2,013, `taobao.com` 1,744, `shutterfly.com` 1,641, `c21.com` 712, `statuspage.io` 673, `slack.com` 663, `tmall.com` 635, `vodafone.it` 535, `vodafone.co.uk` 443, `nflxso.net` 316, `quora.com` 315, `fanbox.cc` 267, `yelp.com` 246, `artstation.com` 243.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 17.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..16 union only and can overlap across releases; the phase-17 new union count is the global union after dedupe.
