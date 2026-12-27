# Phase-18 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T11:00:49+00:00 · **lane:** `deep-webgraph13` · **script:** `scripts/collect_deep_webgraph13.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2022-23-sep-nov-jan to the phase-1..17 hostname union (2,272,259,725 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..17 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2022-23-sep-nov-jan` | 324,703,686 | 324,703,686 | 2 | 324,703,684 | 166,879,710 |

- All releases unioned: **324,703,684** unique hostnames.
- **Phase-18 new hostnames vs phase-1..17 union: 166,879,710** → running total **2,439,139,435 unique hostnames**.

## Candidate tables over the phase-18 new hostnames

Scanned **166,879,710** new hostnames in 63.8 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **1,152,362** | `in_scope_candidates.csv.gz` |
| Registry | 2,662,996 | `registry_candidates.csv.gz` |
| High-signal first label | 582,918 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 1,151,769 | |
| high-signal ∩ registry | 8,429 | |
| high-signal ∩ in-scope | 543 | |

Top matched scope rules: `wordpress.com` 807,735, `tumblr.com` 173,538, `1688.com` 68,487, `alibaba.com` 22,761, `wpengine.com` 17,210, `booth.pm` 11,927, `taobao.com` 6,266, `shutterfly.com` 6,139, `etsy.com` 4,023, `tmall.com` 3,952, `c21.com` 2,929, `wordpress.org` 1,993, `amazon.co.jp` 1,940, `statuspage.io` 1,667, `tiktok.com` 1,424, `fanbox.cc` 1,375, `flickr.com` 1,344, `slack.com` 1,281, `twitter.com` 1,173, `aliexpress.com` 1,075.

Top in-scope roots: `wordpress.com` 807,735, `tumblr.com` 173,538, `1688.com` 68,487, `alibaba.com` 22,761, `wpengine.com` 17,210, `booth.pm` 11,927, `taobao.com` 6,266, `shutterfly.com` 6,139, `etsy.com` 4,023, `tmall.com` 3,952, `c21.com` 2,929, `wordpress.org` 1,993, `amazon.co.jp` 1,940, `statuspage.io` 1,667, `tiktok.com` 1,424, `fanbox.cc` 1,375, `flickr.com` 1,344, `slack.com` 1,281, `twitter.com` 1,173, `aliexpress.com` 1,075.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 18.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..17 union only and can overlap across releases; the phase-18 new union count is the global union after dedupe.
