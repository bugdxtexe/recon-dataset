# Phase-12 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-may-jun-jul

**Generated (UTC):** 2026-12-25T17:34:39+00:00 · **lane:** `deep-webgraph7` · **script:** `scripts/collect_deep_webgraph7.py`

Adds host vertices from Common Crawl 2024 host-level web graph release cc-main-2024-may-jun-jul to the phase-1..11 hostname union (1,674,234,966 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..11 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2024-may-jun-jul` | 362,168,422 | 362,168,422 | 1 | 362,168,421 | 163,273,772 |

- All releases unioned: **362,168,421** unique hostnames.
- **Phase-12 new hostnames vs phase-1..11 union: 163,273,772** → running total **1,837,508,738 unique hostnames**.

## Candidate tables over the phase-12 new hostnames

Scanned **163,273,772** new hostnames in 30.8 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **715,160** | `in_scope_candidates.csv.gz` |
| Registry | 1,685,279 | `registry_candidates.csv.gz` |
| High-signal first label | 599,944 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 714,136 | |
| high-signal ∩ registry | 8,142 | |
| high-signal ∩ in-scope | 332 | |

Top matched scope rules: `wordpress.com` 382,036, `tumblr.com` 118,347, `alibaba.com` 87,015, `1688.com` 74,255, `wpengine.com` 17,549, `etsy.com` 6,167, `taobao.com` 5,263, `aliexpress.com` 3,593, `shutterfly.com` 3,132, `booth.pm` 2,721, `tmall.com` 1,953, `fanbox.cc` 1,104, `quora.com` 905, `slack.com` 787, `vhx.tv` 650, `statuspage.io` 644, `artstation.com` 529, `c21.com` 526, `hubspotpagebuilder.com` 491, `app.box.com` 452.

Top in-scope roots: `wordpress.com` 382,036, `tumblr.com` 118,347, `alibaba.com` 87,015, `1688.com` 74,255, `wpengine.com` 17,549, `etsy.com` 6,167, `taobao.com` 5,263, `aliexpress.com` 3,593, `shutterfly.com` 3,132, `booth.pm` 2,721, `tmall.com` 1,953, `fanbox.cc` 1,104, `quora.com` 905, `slack.com` 787, `vhx.tv` 650, `statuspage.io` 644, `box.com` 553, `artstation.com` 529, `c21.com` 526, `hubspotpagebuilder.com` 491.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 12.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..11 union only and can overlap across releases; the phase-12 new union count is the global union after dedupe.
