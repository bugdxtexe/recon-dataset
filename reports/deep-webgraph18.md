# Phase-23 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:59+00:00 · **lane:** `deep-webgraph18` · **script:** `scripts/collect_deep_webgraph18.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2026-may-jun-jul to the phase-1..22 hostname union (2,758,098,610 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..22 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-may-jun-jul` | 240,380,987 | 240,380,987 | 1 | 240,380,986 | 13,974,316 |

- All releases unioned: **240,380,986** unique hostnames.
- **Phase-23 new hostnames vs phase-1..22 union: 13,974,316** → running total **2,772,072,926 unique hostnames**.

## Candidate tables over the phase-23 new hostnames

Scanned **13,974,316** new hostnames in 2.7 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **41,470** | `in_scope_candidates.csv.gz` |
| Registry | 224,544 | `registry_candidates.csv.gz` |
| High-signal first label | 64,973 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 41,361 | |
| high-signal ∩ registry | 589 | |
| high-signal ∩ in-scope | 51 | |

Top matched scope rules: `wordpress.com` 18,153, `tumblr.com` 14,148, `1688.com` 2,007, `booth.pm` 1,691, `etsy.com` 1,258, `alibaba.com` 831, `taobao.com` 715, `slack.com` 318, `wpengine.com` 296, `quora.com` 192, `shutterfly.com` 162, `fanbox.cc` 149, `artstation.com` 135, `aliexpress.com` 124, `spotify.com` 120, `tmall.com` 109, `lemonsqueezy.com` 64, `app.box.com` 62, `statuspage.io` 39, `cloveronline.com` 37.

Top in-scope roots: `wordpress.com` 18,153, `tumblr.com` 14,148, `1688.com` 2,007, `booth.pm` 1,691, `etsy.com` 1,258, `alibaba.com` 831, `taobao.com` 715, `slack.com` 318, `wpengine.com` 296, `quora.com` 192, `shutterfly.com` 162, `fanbox.cc` 149, `artstation.com` 135, `aliexpress.com` 124, `spotify.com` 120, `tmall.com` 109, `box.com` 69, `lemonsqueezy.com` 64, `statuspage.io` 39, `cloveronline.com` 37.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 23.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..22 union only and can overlap across releases; the phase-23 new union count is the global union after dedupe.
