# Phase-30 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:56+00:00 · **lane:** `deep-webgraph25` · **script:** `scripts/collect_deep_webgraph25.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2025-oct-nov-dec to the phase-1..29 hostname union (2,882,434,793 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..29 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-oct-nov-dec` | 250,753,325 | 250,753,325 | 0 | 250,753,325 | 838,147 |

- All releases unioned: **250,753,325** unique hostnames.
- **Phase-30 new hostnames vs phase-1..29 union: 838,147** → running total **2,883,272,940 unique hostnames**.

## Candidate tables over the phase-30 new hostnames

Scanned **838,147** new hostnames in 0.4 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **1,356** | `in_scope_candidates.csv.gz` |
| Registry | 5,303 | `registry_candidates.csv.gz` |
| High-signal first label | 2,389 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 1,351 | |
| high-signal ∩ registry | 31 | |
| high-signal ∩ in-scope | 6 | |

Top matched scope rules: `wordpress.com` 588, `etsy.com` 339, `tumblr.com` 261, `spotify.com` 58, `alibaba.com` 23, `wpengine.com` 8, `1688.com` 6, `wordpress.org` 5, `aliyun.com` 4, `shutterfly.com` 3, `hilton.com` 3, `slack.com` 3, `ford.com` 3, `shopify.com` 3, `hotels.com` 3, `state.gov` 3, `klarna.net` 3, `henkel-adhesives.com` 2, `twitter.com` 2, `nmfn.com` 2.

Top in-scope roots: `wordpress.com` 588, `etsy.com` 339, `tumblr.com` 261, `spotify.com` 58, `alibaba.com` 23, `wpengine.com` 8, `1688.com` 6, `wordpress.org` 5, `aliyun.com` 4, `shutterfly.com` 3, `hilton.com` 3, `slack.com` 3, `ford.com` 3, `shopify.com` 3, `hotels.com` 3, `state.gov` 3, `klarna.net` 3, `henkel-adhesives.com` 2, `twitter.com` 2, `nmfn.com` 2.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 30.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..29 union only and can overlap across releases; the phase-30 new union count is the global union after dedupe.
