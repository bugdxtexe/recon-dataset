# Phase-25 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:22:01+00:00 · **lane:** `deep-webgraph20` · **script:** `scripts/collect_deep_webgraph20.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2026-mar-apr-may to the phase-1..24 hostname union (2,784,656,279 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..24 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-mar-apr-may` | 262,351,908 | 262,351,908 | 1 | 262,351,907 | 25,609,216 |

- All releases unioned: **262,351,907** unique hostnames.
- **Phase-25 new hostnames vs phase-1..24 union: 25,609,216** → running total **2,810,265,495 unique hostnames**.

## Candidate tables over the phase-25 new hostnames

Scanned **25,609,216** new hostnames in 3.0 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **29,246** | `in_scope_candidates.csv.gz` |
| Registry | 153,599 | `registry_candidates.csv.gz` |
| High-signal first label | 62,502 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 29,142 | |
| high-signal ∩ registry | 443 | |
| high-signal ∩ in-scope | 43 | |

Top matched scope rules: `wordpress.com` 14,047, `tumblr.com` 7,810, `booth.pm` 1,877, `alibaba.com` 1,362, `etsy.com` 1,049, `taobao.com` 749, `1688.com` 398, `wpengine.com` 250, `quora.com` 234, `slack.com` 173, `shutterfly.com` 125, `artstation.com` 120, `fanbox.cc` 90, `tmall.com` 60, `lemonsqueezy.com` 57, `personio.de` 40, `statuspage.io` 36, `aliexpress.com` 33, `app.box.com` 31, `myklpages.com` 23.

Top in-scope roots: `wordpress.com` 14,047, `tumblr.com` 7,811, `booth.pm` 1,877, `alibaba.com` 1,362, `etsy.com` 1,049, `taobao.com` 749, `1688.com` 398, `wpengine.com` 250, `quora.com` 234, `slack.com` 173, `shutterfly.com` 125, `artstation.com` 120, `fanbox.cc` 90, `tmall.com` 60, `lemonsqueezy.com` 57, `personio.de` 40, `box.com` 36, `statuspage.io` 36, `aliexpress.com` 33, `myklpages.com` 23.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 25.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..24 union only and can overlap across releases; the phase-25 new union count is the global union after dedupe.
