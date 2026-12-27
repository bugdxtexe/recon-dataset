# Phase-27 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-27T23:21:59+00:00 · **lane:** `deep-webgraph22` · **script:** `scripts/collect_deep_webgraph22.py`

Adds host vertices from Common Crawl host-level web graph release cc-main-2026-jan-feb-mar to the phase-1..26 hostname union (2,822,495,230 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..26 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2026-jan-feb-mar` | 270,241,065 | 270,241,065 | 1 | 270,241,064 | 14,171,260 |

- All releases unioned: **270,241,064** unique hostnames.
- **Phase-27 new hostnames vs phase-1..26 union: 14,171,260** → running total **2,836,666,490 unique hostnames**.

## Candidate tables over the phase-27 new hostnames

Scanned **14,171,260** new hostnames in 2.5 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **47,560** | `in_scope_candidates.csv.gz` |
| Registry | 107,991 | `registry_candidates.csv.gz` |
| High-signal first label | 43,090 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 47,525 | |
| high-signal ∩ registry | 320 | |
| high-signal ∩ in-scope | 21 | |

Top matched scope rules: `tumblr.com` 21,873, `wordpress.com` 11,738, `1688.com` 7,804, `booth.pm` 1,602, `etsy.com` 842, `taobao.com` 746, `alibaba.com` 726, `fanbox.cc` 578, `aliexpress.com` 209, `wpengine.com` 187, `quora.com` 177, `slack.com` 154, `artstation.com` 106, `shutterfly.com` 89, `tmall.com` 69, `statuspage.io` 60, `personio.de` 31, `lemonsqueezy.com` 30, `app.box.com` 22, `t.me` 20.

Top in-scope roots: `tumblr.com` 21,873, `wordpress.com` 11,738, `1688.com` 7,804, `booth.pm` 1,602, `etsy.com` 842, `taobao.com` 746, `alibaba.com` 726, `fanbox.cc` 578, `aliexpress.com` 209, `wpengine.com` 187, `quora.com` 177, `slack.com` 154, `artstation.com` 106, `shutterfly.com` 89, `tmall.com` 69, `statuspage.io` 60, `personio.de` 31, `lemonsqueezy.com` 30, `box.com` 23, `t.me` 20.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 27.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..26 union only and can overlap across releases; the phase-27 new union count is the global union after dedupe.
