# Phase-7 deep web graphs — additional Common Crawl 2025 host-level web graph releases

**Generated (UTC):** 2026-12-25T07:52:58+00:00 · **lane:** `deep-webgraph2` · **script:** `scripts/collect_deep_webgraph2.py`

Adds host vertices from additional Common Crawl 2025 host-level web graph releases to the phase-1..6 hostname union (1,344,628,811 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..6 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-jul-aug-sep` | 628,657,326 | 628,657,326 | 1 | 628,657,325 | 37,726,424 |
| `cc-main-2025-aug-sep-oct` | 468,402,348 | 468,402,348 | 1 | 468,402,347 | 60,634,667 |
| `cc-main-2025-may-jun-jul` | 481,648,822 | 481,648,822 | 1 | 481,648,821 | 47,983,552 |

- All releases unioned: **807,368,645** unique hostnames.
- **Phase-7 new hostnames vs phase-1..6 union: 104,740,785** → running total **1,449,369,596 unique hostnames**.

## Candidate tables over the phase-7 new hostnames

Scanned **104,740,785** new hostnames in 28.7 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **779,970** | `in_scope_candidates.csv.gz` |
| Registry | 1,911,540 | `registry_candidates.csv.gz` |
| High-signal first label | 571,511 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 778,425 | |
| high-signal ∩ registry | 11,613 | |
| high-signal ∩ in-scope | 601 | |

Top matched scope rules: `wordpress.com` 372,430, `tumblr.com` 187,777, `1688.com` 120,223, `alibaba.com` 28,798, `taobao.com` 11,220, `wpengine.com` 9,538, `booth.pm` 9,141, `etsy.com` 5,882, `shutterfly.com` 5,466, `aliexpress.com` 4,768, `fanbox.cc` 2,608, `tmall.com` 2,555, `statuspage.io` 2,469, `ripe.net` 2,439, `quora.com` 2,367, `slack.com` 1,004, `artstation.com` 812, `app.box.com` 601, `hubspotpagebuilder.com` 533, `lemonsqueezy.com` 404.

Top in-scope roots: `wordpress.com` 372,430, `tumblr.com` 187,778, `1688.com` 120,223, `alibaba.com` 28,798, `taobao.com` 11,220, `wpengine.com` 9,538, `booth.pm` 9,141, `etsy.com` 5,882, `shutterfly.com` 5,466, `aliexpress.com` 4,768, `fanbox.cc` 2,608, `tmall.com` 2,555, `statuspage.io` 2,469, `ripe.net` 2,439, `quora.com` 2,367, `slack.com` 1,004, `artstation.com` 812, `box.com` 762, `hubspotpagebuilder.com` 533, `lemonsqueezy.com` 404.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 7.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..6 union only and can overlap across releases; the phase-7 new union count is the global union after dedupe.
