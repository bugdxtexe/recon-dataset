# Phase-22 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:58+00:00 · **lane:** `deep-webgraph17` · **script:** `scripts/collect_deep_webgraph17.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2026-jun-jul-aug to the phase-1..21 hostname union (2,746,881,697 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..21 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-jun-jul-aug` | 235,013,701 | 235,013,701 | 1 | 235,013,700 | 11,216,913 |

- All releases unioned: **235,013,700** unique hostnames.
- **Phase-22 new hostnames vs phase-1..21 union: 11,216,913** → running total **2,758,098,610 unique hostnames**.

## Candidate tables over the phase-22 new hostnames

Scanned **11,216,913** new hostnames in 2.4 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **41,478** | `in_scope_candidates.csv.gz` |
| Registry | 191,748 | `registry_candidates.csv.gz` |
| High-signal first label | 80,221 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 41,366 | |
| high-signal ∩ registry | 686 | |
| high-signal ∩ in-scope | 96 | |

Top matched scope rules: `wordpress.com` 16,568, `tumblr.com` 10,530, `1688.com` 3,276, `internal.exoscale.ch` 2,590, `booth.pm` 2,308, `etsy.com` 1,389, `alibaba.com` 849, `taobao.com` 625, `wpengine.com` 341, `unity.com` 336, `fanbox.cc` 315, `quora.com` 308, `tmall.com` 271, `slack.com` 263, `shutterfly.com` 200, `artstation.com` 130, `aliexpress.com` 111, `lemonsqueezy.com` 69, `statuspage.io` 58, `app.box.com` 42.

Top in-scope roots: `wordpress.com` 16,568, `tumblr.com` 10,530, `1688.com` 3,276, `exoscale.ch` 2,590, `booth.pm` 2,308, `etsy.com` 1,389, `alibaba.com` 849, `taobao.com` 625, `wpengine.com` 341, `unity.com` 336, `fanbox.cc` 315, `quora.com` 308, `tmall.com` 271, `slack.com` 263, `shutterfly.com` 200, `artstation.com` 130, `aliexpress.com` 111, `lemonsqueezy.com` 69, `statuspage.io` 58, `box.com` 49.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 22.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..21 union only and can overlap across releases; the phase-22 new union count is the global union after dedupe.
