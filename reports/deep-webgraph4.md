# Phase-9 deep web graphs — additional Common Crawl 2025 host-level web graph releases

**Generated (UTC):** 2026-12-25T09:18:42+00:00 · **lane:** `deep-webgraph4` · **script:** `scripts/collect_deep_webgraph4.py`

Adds host vertices from additional Common Crawl 2025 host-level web graph releases to the phase-1..8 hostname union (1,486,032,571 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..8 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2025-mar-apr-may` | 326,803,320 | 326,803,320 | 1 | 326,803,319 | 38,657,289 |

- All releases unioned: **326,803,319** unique hostnames.
- **Phase-9 new hostnames vs phase-1..8 union: 38,657,289** → running total **1,524,689,860 unique hostnames**.

## Candidate tables over the phase-9 new hostnames

Scanned **38,657,289** new hostnames in 6.6 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **209,342** | `in_scope_candidates.csv.gz` |
| Registry | 525,498 | `registry_candidates.csv.gz` |
| High-signal first label | 286,216 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 208,990 | |
| high-signal ∩ registry | 2,552 | |
| high-signal ∩ in-scope | 90 | |

Top matched scope rules: `wordpress.com` 97,973, `tumblr.com` 52,503, `1688.com` 32,974, `wpengine.com` 3,653, `alibaba.com` 3,193, `taobao.com` 3,135, `booth.pm` 3,015, `etsy.com` 1,846, `aliexpress.com` 1,833, `shutterfly.com` 1,328, `statuspage.io` 1,254, `cloudflare.com` 1,088, `quora.com` 615, `tmall.com` 615, `fanbox.cc` 562, `c21.com` 359, `slack.com` 294, `hubspotpagebuilder.com` 223, `artstation.com` 186, `app.box.com` 176.

Top in-scope roots: `wordpress.com` 97,973, `tumblr.com` 52,503, `1688.com` 32,974, `wpengine.com` 3,653, `alibaba.com` 3,193, `taobao.com` 3,135, `booth.pm` 3,015, `etsy.com` 1,846, `aliexpress.com` 1,833, `shutterfly.com` 1,328, `statuspage.io` 1,254, `cloudflare.com` 1,088, `quora.com` 615, `tmall.com` 615, `fanbox.cc` 562, `c21.com` 359, `slack.com` 294, `box.com` 225, `hubspotpagebuilder.com` 223, `artstation.com` 186.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 9.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..8 union only and can overlap across releases; the phase-9 new union count is the global union after dedupe.
