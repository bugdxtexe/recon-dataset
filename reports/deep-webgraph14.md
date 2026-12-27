# Phase-19 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T11:01:59+00:00 · **lane:** `deep-webgraph14` · **script:** `scripts/collect_deep_webgraph14.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2022-may-jun-aug to the phase-1..18 hostname union (2,439,139,435 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..18 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2022-may-jun-aug` | 449,151,318 | 449,151,318 | 1 | 449,151,317 | 284,556,157 |

- All releases unioned: **449,151,317** unique hostnames.
- **Phase-19 new hostnames vs phase-1..18 union: 284,556,157** → running total **2,723,695,592 unique hostnames**.

## Candidate tables over the phase-19 new hostnames

Scanned **284,556,157** new hostnames in 75.4 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **900,465** | `in_scope_candidates.csv.gz` |
| Registry | 2,811,121 | `registry_candidates.csv.gz` |
| High-signal first label | 606,465 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 899,879 | |
| high-signal ∩ registry | 17,395 | |
| high-signal ∩ in-scope | 1,129 | |

Top matched scope rules: `wordpress.com` 548,764, `tumblr.com` 159,802, `alibaba.com` 35,717, `1688.com` 27,974, `aliexpress.com` 16,700, `wpengine.com` 16,627, `taobao.com` 6,667, `booth.pm` 6,202, `shutterfly.com` 5,446, `flickr.com` 5,306, `wordpress.org` 5,098, `etsy.com` 4,844, `tiktok.com` 4,269, `amazon.co.jp` 4,177, `twitter.com` 4,099, `mars.com` 2,910, `c21.com` 2,448, `spotify.com` 1,909, `nba.com` 1,843, `fanbox.cc` 1,691.

Top in-scope roots: `wordpress.com` 548,764, `tumblr.com` 159,803, `alibaba.com` 35,717, `1688.com` 27,974, `aliexpress.com` 16,700, `wpengine.com` 16,627, `taobao.com` 6,667, `booth.pm` 6,202, `shutterfly.com` 5,446, `flickr.com` 5,306, `wordpress.org` 5,098, `etsy.com` 4,844, `tiktok.com` 4,269, `amazon.co.jp` 4,177, `twitter.com` 4,099, `mars.com` 2,910, `c21.com` 2,448, `spotify.com` 1,909, `nba.com` 1,843, `fanbox.cc` 1,691.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 19.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..18 union only and can overlap across releases; the phase-19 new union count is the global union after dedupe.
