# Phase-33 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-31T12:44:48+00:00 · **lane:** `deep-webgraph28` · **script:** `scripts/collect_deep_webgraph28.py`

Adds host vertices from Common Crawl 2020 host-level web graph release cc-main-2020-jul-aug-sep to the phase-1..32 hostname union (2,935,595,983 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..32 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2020-jul-aug-sep` | 538,570,861 | 538,570,861 | 2,208 | 538,568,653 | 398,635,395 |

- All releases unioned: **538,568,653** unique hostnames.
- **Phase-33 new hostnames vs phase-1..32 union: 398,635,395** → running total **3,334,231,378 unique hostnames**.

## Candidate tables over the phase-33 new hostnames

Scanned **398,635,395** new hostnames in 58.2 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **2,168,117** | `in_scope_candidates.csv.gz` |
| Registry | 4,432,573 | `registry_candidates.csv.gz` |
| High-signal first label | 2,556,419 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 2,167,318 | |
| high-signal ∩ registry | 12,054 | |
| high-signal ∩ in-scope | 462 | |

Top matched scope rules: `wordpress.com` 1,482,220, `tumblr.com` 397,311, `1688.com` 79,483, `alibaba.com` 66,706, `wpengine.com` 41,429, `taobao.com` 25,967, `booth.pm` 13,672, `shutterfly.com` 13,542, `tmall.com` 13,454, `etsy.com` 9,779, `c21.com` 6,050, `aliexpress.com` 4,332, `slack.com` 1,390, `artstation.com` 865, `quora.com` 749, `yelp.com` 706, `vhx.tv` 624, `app.box.com` 579, `personio.de` 553, `wordpress.org` 496.

Top in-scope roots: `wordpress.com` 1,482,220, `tumblr.com` 397,311, `1688.com` 79,483, `alibaba.com` 66,706, `wpengine.com` 41,429, `taobao.com` 25,967, `booth.pm` 13,672, `shutterfly.com` 13,542, `tmall.com` 13,454, `etsy.com` 9,779, `c21.com` 6,050, `aliexpress.com` 4,332, `slack.com` 1,390, `artstation.com` 865, `box.com` 864, `quora.com` 749, `yelp.com` 706, `vhx.tv` 624, `personio.de` 553, `wordpress.org` 496.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 33.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..32 union only and can overlap across releases; the phase-33 new union count is the global union after dedupe.
