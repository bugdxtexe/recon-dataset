# Phase-20 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:59+00:00 · **lane:** `deep-webgraph15` · **script:** `scripts/collect_deep_webgraph15.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2026-aug-sep-oct to the phase-1..19 hostname union (2,723,695,592 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..19 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-aug-sep-oct` | 242,809,947 | 242,809,947 | 1 | 242,809,946 | 12,489,848 |

- All releases unioned: **242,809,946** unique hostnames.
- **Phase-20 new hostnames vs phase-1..19 union: 12,489,848** → running total **2,736,185,440 unique hostnames**.

## Candidate tables over the phase-20 new hostnames

Scanned **12,489,848** new hostnames in 2.6 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **57,955** | `in_scope_candidates.csv.gz` |
| Registry | 258,125 | `registry_candidates.csv.gz` |
| High-signal first label | 85,128 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 57,726 | |
| high-signal ∩ registry | 1,111 | |
| high-signal ∩ in-scope | 61 | |

Top matched scope rules: `wordpress.com` 25,414, `tumblr.com` 15,824, `etsy.com` 2,744, `taobao.com` 2,700, `1688.com` 2,630, `booth.pm` 2,467, `alibaba.com` 1,049, `tmall.com` 615, `wpengine.com` 462, `fanbox.cc` 426, `slack.com` 411, `shutterfly.com` 387, `statuspage.io` 334, `quora.com` 309, `unity.com` 248, `artstation.com` 214, `lemonsqueezy.com` 148, `cloveronline.com` 68, `app.box.com` 61, `aliexpress.com` 56.

Top in-scope roots: `wordpress.com` 25,414, `tumblr.com` 15,824, `etsy.com` 2,744, `taobao.com` 2,700, `1688.com` 2,630, `booth.pm` 2,467, `alibaba.com` 1,049, `tmall.com` 615, `wpengine.com` 462, `fanbox.cc` 426, `slack.com` 411, `shutterfly.com` 387, `statuspage.io` 334, `quora.com` 309, `unity.com` 248, `artstation.com` 214, `lemonsqueezy.com` 148, `box.com` 78, `cloveronline.com` 68, `aliexpress.com` 56.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 20.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..19 union only and can overlap across releases; the phase-20 new union count is the global union after dedupe.
