# Phase-26 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:59+00:00 · **lane:** `deep-webgraph21` · **script:** `scripts/collect_deep_webgraph21.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2026-feb-mar-apr to the phase-1..25 hostname union (2,810,265,495 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..25 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-feb-mar-apr` | 268,996,919 | 268,996,919 | 1 | 268,996,918 | 12,229,735 |

- All releases unioned: **268,996,918** unique hostnames.
- **Phase-26 new hostnames vs phase-1..25 union: 12,229,735** → running total **2,822,495,230 unique hostnames**.

## Candidate tables over the phase-26 new hostnames

Scanned **12,229,735** new hostnames in 2.3 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **39,205** | `in_scope_candidates.csv.gz` |
| Registry | 136,813 | `registry_candidates.csv.gz` |
| High-signal first label | 51,229 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 39,146 | |
| high-signal ∩ registry | 355 | |
| high-signal ∩ in-scope | 23 | |

Top matched scope rules: `wordpress.com` 13,087, `tumblr.com` 12,974, `1688.com` 6,977, `booth.pm` 1,664, `etsy.com` 984, `alibaba.com` 681, `taobao.com` 634, `fanbox.cc` 346, `wpengine.com` 231, `slack.com` 229, `quora.com` 169, `shutterfly.com` 161, `artstation.com` 121, `t.me` 119, `cloudflare.com` 74, `aliexpress.com` 72, `tmall.com` 53, `lemonsqueezy.com` 42, `app.box.com` 30, `larksuite.com` 26.

Top in-scope roots: `wordpress.com` 13,087, `tumblr.com` 12,974, `1688.com` 6,977, `booth.pm` 1,664, `etsy.com` 984, `alibaba.com` 681, `taobao.com` 634, `fanbox.cc` 346, `wpengine.com` 231, `slack.com` 229, `quora.com` 169, `shutterfly.com` 161, `artstation.com` 121, `t.me` 119, `cloudflare.com` 74, `aliexpress.com` 72, `tmall.com` 53, `lemonsqueezy.com` 42, `box.com` 33, `larksuite.com` 26.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 26.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..25 union only and can overlap across releases; the phase-26 new union count is the global union after dedupe.
