# Phase-6 deep web graphs — earlier Common Crawl host-level web graph releases

**Generated (UTC):** 2026-12-24T10:51:51+00:00 · **lane:** `deep-webgraph` · **script:** `scripts/collect_deep_webgraph.py`

Adds host vertices from earlier Common Crawl host-level web graph releases to the phase-1..5 hostname union (781,033,034 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..5 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-jun-jul-aug` | 691,059,743 | 691,059,743 | 1 | 691,059,742 | 563,595,777 |

- All releases unioned: **691,059,742** unique hostnames.
- **Phase-6 new hostnames vs phase-1..5 union: 563,595,777** → running total **1,344,628,811 unique hostnames**.

## Candidate tables over the phase-6 new hostnames

Scanned **563,595,777** new hostnames in 183.8 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **1,896,535** | `in_scope_candidates.csv.gz` |
| Registry | 4,296,206 | `registry_candidates.csv.gz` |
| High-signal first label | 1,208,727 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 1,893,644 | |
| high-signal ∩ registry | 22,461 | |
| high-signal ∩ in-scope | 1,069 | |

Top matched scope rules: `wordpress.com` 836,145, `1688.com` 420,543, `tumblr.com` 385,552, `alibaba.com` 60,507, `wpengine.com` 43,867, `taobao.com` 25,425, `statuspage.io` 17,956, `etsy.com` 13,832, `booth.pm` 12,630, `shutterfly.com` 11,073, `aliexpress.com` 9,748, `quora.com` 7,793, `fanbox.cc` 7,245, `ownit.se` 7,156, `tmall.com` 6,808, `slack.com` 1,589, `hubspotpagebuilder.com` 1,491, `lemonsqueezy.com` 1,473, `app.box.com` 1,299, `cloudflare.com` 1,239.

Top in-scope roots: `wordpress.com` 836,145, `1688.com` 420,543, `tumblr.com` 385,552, `alibaba.com` 60,507, `wpengine.com` 43,867, `taobao.com` 25,425, `statuspage.io` 17,956, `etsy.com` 13,833, `booth.pm` 12,630, `shutterfly.com` 11,073, `aliexpress.com` 9,748, `quora.com` 7,793, `fanbox.cc` 7,245, `ownit.se` 7,156, `tmall.com` 6,808, `box.com` 1,629, `slack.com` 1,589, `hubspotpagebuilder.com` 1,491, `lemonsqueezy.com` 1,473, `cloudflare.com` 1,239.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 6.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..5 union only and can overlap across releases; the phase-6 new union count is the global union after dedupe.
