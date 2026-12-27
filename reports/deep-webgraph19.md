# Phase-24 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:59+00:00 · **lane:** `deep-webgraph19` · **script:** `scripts/collect_deep_webgraph19.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2026-apr-may-jun to the phase-1..23 hostname union (2,772,072,926 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..23 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-apr-may-jun` | 247,316,865 | 247,316,865 | 1 | 247,316,864 | 12,583,353 |

- All releases unioned: **247,316,864** unique hostnames.
- **Phase-24 new hostnames vs phase-1..23 union: 12,583,353** → running total **2,784,656,279 unique hostnames**.

## Candidate tables over the phase-24 new hostnames

Scanned **12,583,353** new hostnames in 2.6 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **44,234** | `in_scope_candidates.csv.gz` |
| Registry | 166,479 | `registry_candidates.csv.gz` |
| High-signal first label | 93,480 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 44,124 | |
| high-signal ∩ registry | 897 | |
| high-signal ∩ in-scope | 32 | |

Top matched scope rules: `wordpress.com` 18,731, `tumblr.com` 11,478, `1688.com` 6,435, `booth.pm` 2,064, `etsy.com` 1,353, `alibaba.com` 1,170, `taobao.com` 496, `wpengine.com` 271, `fanbox.cc` 226, `slack.com` 221, `quora.com` 191, `shutterfly.com` 183, `artstation.com` 159, `aliexpress.com` 157, `tmall.com` 80, `statuspage.io` 76, `lemonsqueezy.com` 62, `fareharborsites.com` 56, `cloudflare.com` 49, `app.box.com` 41.

Top in-scope roots: `wordpress.com` 18,731, `tumblr.com` 11,478, `1688.com` 6,435, `booth.pm` 2,064, `etsy.com` 1,353, `alibaba.com` 1,170, `taobao.com` 496, `wpengine.com` 271, `fanbox.cc` 226, `slack.com` 221, `quora.com` 191, `shutterfly.com` 183, `artstation.com` 159, `aliexpress.com` 157, `tmall.com` 80, `statuspage.io` 76, `lemonsqueezy.com` 62, `fareharborsites.com` 56, `cloudflare.com` 49, `box.com` 46.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 24.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..23 union only and can overlap across releases; the phase-24 new union count is the global union after dedupe.
