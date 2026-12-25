# Phase-10 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-oct-nov-dec

**Generated (UTC):** 2026-12-25T10:35:31+00:00 · **lane:** `deep-webgraph5` · **script:** `scripts/collect_deep_webgraph5.py`

Adds host vertices from Common Crawl 2024 host-level web graph release cc-main-2024-oct-nov-dec to the phase-1..9 hostname union (1,524,689,860 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..9 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2024-oct-nov-dec` | 283,704,061 | 283,704,061 | 1 | 283,704,060 | 124,094,462 |

- All releases unioned: **283,704,060** unique hostnames.
- **Phase-10 new hostnames vs phase-1..9 union: 124,094,462** → running total **1,648,784,322 unique hostnames**.

## Candidate tables over the phase-10 new hostnames

Scanned **124,094,462** new hostnames in 16.1 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **537,164** | `in_scope_candidates.csv.gz` |
| Registry | 1,377,525 | `registry_candidates.csv.gz` |
| High-signal first label | 614,219 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 536,548 | |
| high-signal ∩ registry | 7,005 | |
| high-signal ∩ in-scope | 309 | |

Top matched scope rules: `wordpress.com` 240,233, `tumblr.com` 137,225, `1688.com` 99,911, `wpengine.com` 16,102, `alibaba.com` 13,501, `taobao.com` 7,880, `aliexpress.com` 4,085, `shutterfly.com` 3,113, `etsy.com` 2,190, `tmall.com` 1,606, `quora.com` 1,291, `fanbox.cc` 1,256, `statuspage.io` 942, `vhx.tv` 492, `c21.com` 478, `hubspotpagebuilder.com` 439, `app.box.com` 423, `cardpointe.com` 353, `vrt.be` 333, `personio.de` 261.

Top in-scope roots: `wordpress.com` 240,233, `tumblr.com` 137,225, `1688.com` 99,911, `wpengine.com` 16,102, `alibaba.com` 13,501, `taobao.com` 7,880, `aliexpress.com` 4,085, `shutterfly.com` 3,113, `etsy.com` 2,190, `tmall.com` 1,606, `quora.com` 1,291, `fanbox.cc` 1,256, `statuspage.io` 942, `box.com` 511, `vhx.tv` 492, `c21.com` 478, `hubspotpagebuilder.com` 439, `cardpointe.com` 353, `vrt.be` 333, `personio.de` 261.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 10.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..9 union only and can overlap across releases; the phase-10 new union count is the global union after dedupe.
