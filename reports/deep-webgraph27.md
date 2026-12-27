# Phase-32 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:22:01+00:00 · **lane:** `deep-webgraph27` · **script:** `scripts/collect_deep_webgraph27.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2025-jan-feb-mar to the phase-1..31 hostname union (2,909,480,616 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..31 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-jan-feb-mar` | 293,276,643 | 293,276,643 | 1 | 293,276,642 | 26,115,367 |

- All releases unioned: **293,276,642** unique hostnames.
- **Phase-32 new hostnames vs phase-1..31 union: 26,115,367** → running total **2,935,595,983 unique hostnames**.

## Candidate tables over the phase-32 new hostnames

Scanned **26,115,367** new hostnames in 3.5 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **36,021** | `in_scope_candidates.csv.gz` |
| Registry | 124,981 | `registry_candidates.csv.gz` |
| High-signal first label | 456,913 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 35,879 | |
| high-signal ∩ registry | 540 | |
| high-signal ∩ in-scope | 44 | |

Top matched scope rules: `tumblr.com` 13,479, `wordpress.com` 10,024, `1688.com` 6,849, `taobao.com` 1,116, `etsy.com` 923, `booth.pm` 914, `aliexpress.com` 445, `alibaba.com` 411, `fanbox.cc` 234, `shutterfly.com` 204, `wpengine.com` 197, `quora.com` 196, `slack.com` 139, `tmall.com` 88, `artstation.com` 85, `radins.com` 74, `hubspotpagebuilder.com` 40, `statuspage.io` 34, `github.com` 26, `app.box.com` 23.

Top in-scope roots: `tumblr.com` 13,479, `wordpress.com` 10,024, `1688.com` 6,849, `taobao.com` 1,116, `etsy.com` 923, `booth.pm` 914, `aliexpress.com` 445, `alibaba.com` 411, `fanbox.cc` 234, `shutterfly.com` 204, `wpengine.com` 197, `quora.com` 196, `slack.com` 139, `tmall.com` 88, `artstation.com` 85, `radins.com` 74, `hubspotpagebuilder.com` 40, `statuspage.io` 34, `box.com` 32, `github.com` 26.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 32.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..31 union only and can overlap across releases; the phase-32 new union count is the global union after dedupe.
