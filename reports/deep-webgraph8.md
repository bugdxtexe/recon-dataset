# Phase-13 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-aug-sep-oct

**Generated (UTC):** 2026-12-25T17:55:15+00:00 · **lane:** `deep-webgraph8` · **script:** `scripts/collect_deep_webgraph8.py`

Adds host vertices from Common Crawl 2024 host-level web graph release cc-main-2024-aug-sep-oct to the phase-1..12 hostname union (1,837,508,738 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..12 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2024-aug-sep-oct` | 299,918,956 | 299,918,956 | 0 | 299,918,956 | 67,799,008 |

- All releases unioned: **299,918,956** unique hostnames.
- **Phase-13 new hostnames vs phase-1..12 union: 67,799,008** → running total **1,905,307,746 unique hostnames**.

## Candidate tables over the phase-13 new hostnames

Scanned **67,799,008** new hostnames in 9.0 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **190,886** | `in_scope_candidates.csv.gz` |
| Registry | 468,484 | `registry_candidates.csv.gz` |
| High-signal first label | 230,383 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 190,712 | |
| high-signal ∩ registry | 3,253 | |
| high-signal ∩ in-scope | 184 | |

Top matched scope rules: `wordpress.com` 99,317, `tumblr.com` 46,571, `1688.com` 30,223, `alibaba.com` 2,490, `aliexpress.com` 1,903, `wpengine.com` 1,594, `taobao.com` 1,370, `shutterfly.com` 1,143, `apnic.net` 1,064, `etsy.com` 727, `mufg.jp` 616, `tmall.com` 581, `quora.com` 463, `fanbox.cc` 418, `statuspage.io` 284, `c21.com` 249, `app.box.com` 124, `github.com` 98, `hubspotpagebuilder.com` 90, `edpnet.net` 90.

Top in-scope roots: `wordpress.com` 99,317, `tumblr.com` 46,571, `1688.com` 30,223, `alibaba.com` 2,490, `aliexpress.com` 1,903, `wpengine.com` 1,594, `taobao.com` 1,370, `shutterfly.com` 1,143, `apnic.net` 1,064, `etsy.com` 727, `mufg.jp` 616, `tmall.com` 581, `quora.com` 463, `fanbox.cc` 418, `statuspage.io` 284, `c21.com` 249, `box.com` 163, `github.com` 99, `hubspotpagebuilder.com` 90, `edpnet.net` 90.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 13.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..12 union only and can overlap across releases; the phase-13 new union count is the global union after dedupe.
