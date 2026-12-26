# Phase-14 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-feb-apr-may

**Generated (UTC):** 2026-12-26T22:50:22+00:00 · **lane:** `deep-webgraph9` · **script:** `scripts/collect_deep_webgraph9.py`

Adds host vertices from Common Crawl 2024 host-level web graph release cc-main-2024-feb-apr-may to the phase-1..13 hostname union (1,905,307,746 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..13 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2024-feb-apr-may` | 336,594,926 | 336,594,926 | 1 | 336,594,925 | 102,448,614 |

- All releases unioned: **336,594,925** unique hostnames.
- **Phase-14 new hostnames vs phase-1..13 union: 102,448,614** → running total **2,007,756,360 unique hostnames**.

## Candidate tables over the phase-14 new hostnames

Scanned **102,448,614** new hostnames in 26.1 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **340,398** | `in_scope_candidates.csv.gz` |
| Registry | 1,294,832 | `registry_candidates.csv.gz` |
| High-signal first label | 317,728 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 339,964 | |
| high-signal ∩ registry | 3,870 | |
| high-signal ∩ in-scope | 209 | |

Top matched scope rules: `wordpress.com` 175,265, `tumblr.com` 77,918, `1688.com` 31,454, `booth.pm` 14,257, `alibaba.com` 13,716, `wpengine.com` 9,382, `etsy.com` 3,327, `taobao.com` 2,653, `shutterfly.com` 1,925, `tmall.com` 1,925, `fanbox.cc` 708, `slack.com` 668, `nflxso.net` 574, `quora.com` 545, `aliexpress.com` 513, `artstation.com` 476, `c21.com` 406, `statuspage.io` 405, `hubspotpagebuilder.com` 288, `app.box.com` 286.

Top in-scope roots: `wordpress.com` 175,265, `tumblr.com` 77,918, `1688.com` 31,454, `booth.pm` 14,257, `alibaba.com` 13,716, `wpengine.com` 9,382, `etsy.com` 3,327, `taobao.com` 2,653, `shutterfly.com` 1,925, `tmall.com` 1,925, `fanbox.cc` 708, `slack.com` 668, `nflxso.net` 574, `quora.com` 545, `aliexpress.com` 513, `artstation.com` 476, `c21.com` 406, `statuspage.io` 405, `box.com` 363, `hubspotpagebuilder.com` 288.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 14.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..13 union only and can overlap across releases; the phase-14 new union count is the global union after dedupe.
