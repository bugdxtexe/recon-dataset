# Phase-11 deep web graphs — Common Crawl 2026 host-level web graph release cc-main-2026-sep-oct-nov

**Generated (UTC):** 2026-12-25T10:53:23+00:00 · **lane:** `deep-webgraph6` · **script:** `scripts/collect_deep_webgraph6.py`

Adds host vertices from Common Crawl 2026 host-level web graph release cc-main-2026-sep-oct-nov to the phase-1..10 hostname union (1,648,784,322 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..10 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-sep-oct-nov` | 250,557,392 | 250,557,393 | 1 | 250,557,392 | 25,450,644 |

- All releases unioned: **250,557,392** unique hostnames.
- **Phase-11 new hostnames vs phase-1..10 union: 25,450,644** → running total **1,674,234,966 unique hostnames**.

## Candidate tables over the phase-11 new hostnames

Scanned **25,450,644** new hostnames in 4.4 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **120,834** | `in_scope_candidates.csv.gz` |
| Registry | 493,294 | `registry_candidates.csv.gz` |
| High-signal first label | 93,937 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 120,321 | |
| high-signal ∩ registry | 1,633 | |
| high-signal ∩ in-scope | 163 | |

Top matched scope rules: `wordpress.com` 60,951, `tumblr.com` 34,439, `etsy.com` 4,583, `booth.pm` 4,288, `taobao.com` 3,366, `1688.com` 2,871, `alibaba.com` 1,915, `wpengine.com` 1,037, `tmall.com` 886, `slack.com` 711, `quora.com` 527, `shutterfly.com` 509, `fanbox.cc` 492, `artstation.com` 380, `lemonsqueezy.com` 318, `aliexpress.com` 309, `statuspage.io` 238, `app.box.com` 174, `wordpress.org` 167, `cloveronline.com` 139.

Top in-scope roots: `wordpress.com` 60,951, `tumblr.com` 34,439, `etsy.com` 4,583, `booth.pm` 4,288, `taobao.com` 3,366, `1688.com` 2,871, `alibaba.com` 1,915, `wpengine.com` 1,037, `tmall.com` 886, `slack.com` 711, `quora.com` 527, `shutterfly.com` 509, `fanbox.cc` 492, `artstation.com` 380, `lemonsqueezy.com` 318, `aliexpress.com` 309, `statuspage.io` 238, `box.com` 198, `wordpress.org` 167, `cloveronline.com` 139.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 11.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..10 union only and can overlap across releases; the phase-11 new union count is the global union after dedupe.
