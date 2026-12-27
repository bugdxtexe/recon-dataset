# Phase-31 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:22:01+00:00 · **lane:** `deep-webgraph26` · **script:** `scripts/collect_deep_webgraph26.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2025-feb-mar-apr to the phase-1..30 hostname union (2,883,272,940 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..30 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-feb-mar-apr` | 309,173,088 | 309,173,088 | 1 | 309,173,087 | 26,207,676 |

- All releases unioned: **309,173,087** unique hostnames.
- **Phase-31 new hostnames vs phase-1..30 union: 26,207,676** → running total **2,909,480,616 unique hostnames**.

## Candidate tables over the phase-31 new hostnames

Scanned **26,207,676** new hostnames in 3.2 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **33,148** | `in_scope_candidates.csv.gz` |
| Registry | 103,289 | `registry_candidates.csv.gz` |
| High-signal first label | 228,951 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 33,065 | |
| high-signal ∩ registry | 871 | |
| high-signal ∩ in-scope | 158 | |

Top matched scope rules: `tumblr.com` 9,159, `1688.com` 8,796, `wordpress.com` 8,347, `deutschepost.de` 1,153, `booth.pm` 1,094, `etsy.com` 983, `taobao.com` 791, `alibaba.com` 549, `aliexpress.com` 455, `wpengine.com` 205, `quora.com` 201, `cloudflare.com` 149, `shutterfly.com` 131, `fanbox.cc` 103, `slack.com` 97, `vidaxl.org` 90, `artstation.com` 75, `statuspage.io` 70, `tmall.com` 61, `hubspotpagebuilder.com` 50.

Top in-scope roots: `tumblr.com` 9,159, `1688.com` 8,796, `wordpress.com` 8,347, `deutschepost.de` 1,153, `booth.pm` 1,094, `etsy.com` 983, `taobao.com` 791, `alibaba.com` 549, `aliexpress.com` 455, `wpengine.com` 205, `quora.com` 201, `cloudflare.com` 149, `shutterfly.com` 131, `fanbox.cc` 103, `slack.com` 97, `vidaxl.org` 90, `artstation.com` 75, `statuspage.io` 70, `tmall.com` 61, `hubspotpagebuilder.com` 50.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 31.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..30 union only and can overlap across releases; the phase-31 new union count is the global union after dedupe.
