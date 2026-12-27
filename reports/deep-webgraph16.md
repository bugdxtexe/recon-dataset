# Phase-21 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:58+00:00 · **lane:** `deep-webgraph16` · **script:** `scripts/collect_deep_webgraph16.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2026-jul-aug-sep to the phase-1..20 hostname union (2,736,185,440 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..20 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-jul-aug-sep` | 245,776,589 | 245,776,589 | 1 | 245,776,588 | 10,696,257 |

- All releases unioned: **245,776,588** unique hostnames.
- **Phase-21 new hostnames vs phase-1..20 union: 10,696,257** → running total **2,746,881,697 unique hostnames**.

## Candidate tables over the phase-21 new hostnames

Scanned **10,696,257** new hostnames in 2.4 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **52,551** | `in_scope_candidates.csv.gz` |
| Registry | 214,902 | `registry_candidates.csv.gz` |
| High-signal first label | 77,970 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 52,385 | |
| high-signal ∩ registry | 765 | |
| high-signal ∩ in-scope | 58 | |

Top matched scope rules: `wordpress.com` 20,818, `tumblr.com` 18,175, `etsy.com` 2,591, `booth.pm` 2,393, `1688.com` 1,947, `taobao.com` 1,152, `alibaba.com` 1,026, `fanbox.cc` 786, `quora.com` 441, `wpengine.com` 418, `tmall.com` 399, `slack.com` 329, `shutterfly.com` 209, `artstation.com` 174, `statuspage.io` 157, `lemonsqueezy.com` 114, `aliexpress.com` 76, `yelp.com` 75, `cloveronline.com` 59, `app.box.com` 58.

Top in-scope roots: `wordpress.com` 20,818, `tumblr.com` 18,175, `etsy.com` 2,591, `booth.pm` 2,393, `1688.com` 1,947, `taobao.com` 1,152, `alibaba.com` 1,026, `fanbox.cc` 786, `quora.com` 441, `wpengine.com` 418, `tmall.com` 399, `slack.com` 329, `shutterfly.com` 209, `artstation.com` 174, `statuspage.io` 157, `lemonsqueezy.com` 114, `aliexpress.com` 76, `yelp.com` 75, `box.com` 74, `cloveronline.com` 59.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 21.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..20 union only and can overlap across releases; the phase-21 new union count is the global union after dedupe.
