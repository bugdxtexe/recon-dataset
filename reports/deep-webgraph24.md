# Phase-29 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:59+00:00 · **lane:** `deep-webgraph24` · **script:** `scripts/collect_deep_webgraph24.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2025-26-nov-dec-jan to the phase-1..28 hostname union (2,869,494,233 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..28 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-26-nov-dec-jan` | 279,356,058 | 279,356,058 | 1 | 279,356,057 | 12,940,560 |

- All releases unioned: **279,356,057** unique hostnames.
- **Phase-29 new hostnames vs phase-1..28 union: 12,940,560** → running total **2,882,434,793 unique hostnames**.

## Candidate tables over the phase-29 new hostnames

Scanned **12,940,560** new hostnames in 2.1 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **32,282** | `in_scope_candidates.csv.gz` |
| Registry | 88,533 | `registry_candidates.csv.gz` |
| High-signal first label | 76,851 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 32,244 | |
| high-signal ∩ registry | 1,876 | |
| high-signal ∩ in-scope | 949 | |

Top matched scope rules: `wordpress.com` 10,128, `1688.com` 7,487, `tumblr.com` 6,110, `klarna.net` 3,807, `booth.pm` 1,007, `taobao.com` 777, `etsy.com` 665, `alibaba.com` 573, `wpengine.com` 156, `shutterfly.com` 139, `quora.com` 137, `slack.com` 118, `fanbox.cc` 112, `aliexpress.com` 107, `artstation.com` 86, `tmall.com` 75, `statuspage.io` 67, `opera.com` 61, `emakina.at` 59, `kkr.cloud` 40.

Top in-scope roots: `wordpress.com` 10,128, `1688.com` 7,487, `tumblr.com` 6,110, `klarna.net` 3,807, `booth.pm` 1,007, `taobao.com` 777, `etsy.com` 666, `alibaba.com` 573, `wpengine.com` 156, `shutterfly.com` 139, `quora.com` 137, `slack.com` 118, `fanbox.cc` 112, `aliexpress.com` 107, `artstation.com` 86, `tmall.com` 75, `statuspage.io` 67, `opera.com` 62, `emakina.at` 59, `kkr.cloud` 40.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 29.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..28 union only and can overlap across releases; the phase-29 new union count is the global union after dedupe.
