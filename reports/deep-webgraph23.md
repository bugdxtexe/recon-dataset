# Phase-28 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:22:02+00:00 · **lane:** `deep-webgraph23` · **script:** `scripts/collect_deep_webgraph23.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2025-26-dec-jan-feb to the phase-1..27 hostname union (2,836,666,490 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..27 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-26-dec-jan-feb` | 288,604,261 | 288,604,261 | 1 | 288,604,260 | 32,827,743 |

- All releases unioned: **288,604,260** unique hostnames.
- **Phase-28 new hostnames vs phase-1..27 union: 32,827,743** → running total **2,869,494,233 unique hostnames**.

## Candidate tables over the phase-28 new hostnames

Scanned **32,827,743** new hostnames in 4.6 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **30,539** | `in_scope_candidates.csv.gz` |
| Registry | 84,504 | `registry_candidates.csv.gz` |
| High-signal first label | 51,600 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 30,444 | |
| high-signal ∩ registry | 377 | |
| high-signal ∩ in-scope | 21 | |

Top matched scope rules: `wordpress.com` 10,823, `tumblr.com` 7,128, `1688.com` 6,839, `booth.pm` 1,171, `taobao.com` 906, `etsy.com` 681, `alibaba.com` 613, `fanbox.cc` 378, `cloudflare.com` 368, `wpengine.com` 185, `aliexpress.com` 161, `quora.com` 150, `slack.com` 139, `shutterfly.com` 127, `tmall.com` 112, `artstation.com` 83, `statuspage.io` 34, `lemonsqueezy.com` 31, `t.me` 28, `exlibrisgroup.com` 28.

Top in-scope roots: `wordpress.com` 10,823, `tumblr.com` 7,128, `1688.com` 6,839, `booth.pm` 1,171, `taobao.com` 906, `etsy.com` 681, `alibaba.com` 613, `fanbox.cc` 378, `cloudflare.com` 368, `wpengine.com` 185, `aliexpress.com` 161, `quora.com` 150, `slack.com` 139, `shutterfly.com` 127, `tmall.com` 112, `artstation.com` 83, `statuspage.io` 34, `lemonsqueezy.com` 31, `t.me` 28, `exlibrisgroup.com` 28.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 28.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..27 union only and can overlap across releases; the phase-28 new union count is the global union after dedupe.
