# Phase-8 deep web graphs — additional Common Crawl 2025 host-level web graph releases

**Generated (UTC):** 2026-12-25T09:01:39+00:00 · **lane:** `deep-webgraph3` · **script:** `scripts/collect_deep_webgraph3.py`

Adds host vertices from additional Common Crawl 2025 host-level web graph releases to the phase-1..7 hostname union (1,449,369,596 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..7 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-apr-may-jun` | 371,605,733 | 371,605,733 | 0 | 371,605,733 | 36,662,975 |

- All releases unioned: **371,605,733** unique hostnames.
- **Phase-8 new hostnames vs phase-1..7 union: 36,662,975** → running total **1,486,032,571 unique hostnames**.

## Candidate tables over the phase-8 new hostnames

Scanned **36,662,975** new hostnames in 6.6 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **226,793** | `in_scope_candidates.csv.gz` |
| Registry | 593,970 | `registry_candidates.csv.gz` |
| High-signal first label | 149,838 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 226,550 | |
| high-signal ∩ registry | 4,028 | |
| high-signal ∩ in-scope | 172 | |

Top matched scope rules: `wordpress.com` 113,638, `tumblr.com` 57,486, `1688.com` 29,739, `taobao.com` 4,189, `wpengine.com` 3,724, `booth.pm` 3,117, `etsy.com` 2,061, `aliexpress.com` 1,959, `shutterfly.com` 1,468, `kkr.cloud` 1,322, `tmall.com` 990, `fanbox.cc` 968, `quora.com` 964, `alibaba.com` 740, `slack.com` 400, `statuspage.io` 310, `artstation.com` 257, `sbb.ch` 244, `hubspotpagebuilder.com` 212, `app.box.com` 195.

Top in-scope roots: `wordpress.com` 113,638, `tumblr.com` 57,486, `1688.com` 29,739, `taobao.com` 4,189, `wpengine.com` 3,724, `booth.pm` 3,117, `etsy.com` 2,061, `aliexpress.com` 1,959, `shutterfly.com` 1,468, `kkr.cloud` 1,322, `tmall.com` 990, `fanbox.cc` 968, `quora.com` 964, `alibaba.com` 740, `slack.com` 400, `statuspage.io` 310, `box.com` 281, `artstation.com` 257, `sbb.ch` 244, `hubspotpagebuilder.com` 212.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 8.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..7 union only and can overlap across releases; the phase-8 new union count is the global union after dedupe.
