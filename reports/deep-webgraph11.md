# Phase-16 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T11:31:02+00:00 · **lane:** `deep-webgraph11` · **script:** `scripts/collect_deep_webgraph11.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2023-mar-may-oct to the phase-1..15 hostname union (2,055,199,410 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..15 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2023-mar-may-oct` | 378,733,557 | 378,733,557 | 1 | 378,733,556 | 147,603,107 |

- All releases unioned: **378,733,556** unique hostnames.
- **Phase-16 new hostnames vs phase-1..15 union: 147,603,107** → running total **2,202,802,517 unique hostnames**.

## Candidate tables over the phase-16 new hostnames

Scanned **147,603,107** new hostnames in 44.4 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **2,211,353** | `in_scope_candidates.csv.gz` |
| Registry | 3,306,879 | `registry_candidates.csv.gz` |
| High-signal first label | 782,476 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 2,210,908 | |
| high-signal ∩ registry | 4,783 | |
| high-signal ∩ in-scope | 371 | |

Top matched scope rules: `wordpress.com` 1,907,304, `tumblr.com` 157,064, `1688.com` 63,967, `alibaba.com` 16,473, `wpengine.com` 16,450, `statuspage.io` 11,545, `booth.pm` 7,789, `shutterfly.com` 4,759, `tmall.com` 4,446, `etsy.com` 4,344, `taobao.com` 4,003, `windstream.net` 1,333, `c21.com` 1,182, `slack.com` 1,152, `fanbox.cc` 722, `yelp.com` 651, `wordpress.org` 613, `artstation.com` 588, `quora.com` 503, `nflxso.net` 432.

Top in-scope roots: `wordpress.com` 1,907,304, `tumblr.com` 157,064, `1688.com` 63,967, `alibaba.com` 16,473, `wpengine.com` 16,450, `statuspage.io` 11,545, `booth.pm` 7,789, `shutterfly.com` 4,759, `tmall.com` 4,446, `etsy.com` 4,344, `taobao.com` 4,003, `windstream.net` 1,333, `c21.com` 1,182, `slack.com` 1,152, `fanbox.cc` 722, `yelp.com` 651, `wordpress.org` 613, `artstation.com` 588, `quora.com` 503, `nflxso.net` 432.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 16.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..15 union only and can overlap across releases; the phase-16 new union count is the global union after dedupe.
