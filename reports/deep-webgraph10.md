# Phase-15 deep web graphs — Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr

**Generated (UTC):** 2026-12-26T23:32:25+00:00 · **lane:** `deep-webgraph10` · **script:** `scripts/collect_deep_webgraph10.py`

Adds host vertices from Common Crawl 2024 host-level web graph release cc-main-2024-nov-feb-apr to the phase-1..14 hostname union (2,007,756,360 unique hostnames). Hostnames are in reverse-domain notation in the source and are converted (`com.example.www` → `www.example.com`); only vertex files were downloaded, not edges or graph files.

| Release | Nodes (declared) | Vertex lines | Invalid/skipped | Unique valid hostnames | New vs phase-1..14 union |
|---|---:|---:|---:|---:|---:|
| `cc-main-2024-nov-feb-apr` | 335,267,082 | 335,267,082 | 1 | 335,267,081 | 47,443,050 |

- All releases unioned: **335,267,081** unique hostnames.
- **Phase-15 new hostnames vs phase-1..14 union: 47,443,050** → running total **2,055,199,410 unique hostnames**.

## Candidate tables over the phase-15 new hostnames

Scanned **47,443,050** new hostnames in 9.0 s.

| Candidate class | Unique hostnames | File |
|---|---:|---|
| In-scope (2026-12-21 scope snapshot) | **406,057** | `in_scope_candidates.csv.gz` |
| Registry | 830,587 | `registry_candidates.csv.gz` |
| High-signal first label | 231,482 | `high_signal_candidates.csv.gz` |
| in-scope ∩ registry | 405,757 | |
| high-signal ∩ registry | 1,811 | |
| high-signal ∩ in-scope | 141 | |

Top matched scope rules: `wordpress.com` 291,905, `tumblr.com` 49,697, `1688.com` 28,347, `wpengine.com` 8,231, `alibaba.com` 6,970, `booth.pm` 4,988, `tmall.com` 4,247, `etsy.com` 2,309, `taobao.com` 2,017, `shutterfly.com` 1,369, `c21.com` 938, `slack.com` 442, `statuspage.io` 415, `nflxso.net` 336, `quora.com` 311, `fanbox.cc` 298, `artstation.com` 270, `cardpointe.com` 187, `hubspotpagebuilder.com` 159, `app.box.com` 149.

Top in-scope roots: `wordpress.com` 291,905, `tumblr.com` 49,697, `1688.com` 28,347, `wpengine.com` 8,231, `alibaba.com` 6,970, `booth.pm` 4,988, `tmall.com` 4,247, `etsy.com` 2,309, `taobao.com` 2,017, `shutterfly.com` 1,369, `c21.com` 938, `slack.com` 442, `statuspage.io` 415, `nflxso.net` 336, `quora.com` 311, `fanbox.cc` 298, `artstation.com` 270, `box.com` 192, `cardpointe.com` 187, `hubspotpagebuilder.com` 159.

## Caveats

- Common Crawl host graph vertices are hosts observed in older crawls, not a live-host claim; scope matches are candidates, not authorization to test. No DNS/HTTP live pass was run for phase 15.
- Common Crawl data is under the Common Crawl Terms of Use (limited, non-transferable licence); snapshot retained at `raw/deep-hostnames/cc-webgraph/terms-of-use.html`.
- Per-release `new_vs_prior` counts compare each release with the phase-1..14 union only and can overlap across releases; the phase-15 new union count is the global union after dedupe.
