# Bug-bounty subdomains — consolidated in-scope, registry and high-signal tiers

**Generated (UTC):** 2026-12-24T12:08:39+00:00 · **lane:** `bugbounty` · **script:** `scripts/build_bugbounty_subdomains.py`

Derived from every processed hostname phase (1, 3, 4, 5, 6) by matching the full hostname union against the 2026-12-21 bug-bounty scope snapshot and the bug-bounty programme registry union. Phase-7 raw downloads are not extracted and are not included.

## Tier 1 — In-scope bug-bounty hostnames

| Metric | Count |
|---|---:|
| Unique in-scope hostname strings | **10,446,603** |
| Valid, non-wildcard hostnames | **10,423,097** |
| Subdomains (valid, non-wildcard, strictly below registrable root) | **10,415,401** |
| High-signal in-scope shortlist (interesting first label) | **87,828** |
| DNS resolved/cname (where DNS was run) | 62,107 |
| Distinct in-scope registrable roots | 9,714 |

By phase: phase 1 2,793,398, phase 3 149,731, phase 4 17,895, phase 5 5,589,044, phase 6 1,896,535.

Top in-scope roots:

| Root domain | In-scope hostnames | Valid non-wildcard | Subdomains | High-signal |
|---|---:|---:|---:|---:|
| `wordpress.com` | 2,776,310 | 2,776,308 | 2,776,307 | 90 |
| `tumblr.com` | 1,006,346 | 1,006,340 | 1,006,339 | 45 |
| `1688.com` | 581,659 | 581,592 | 581,591 | 464 |
| `alibaba.com` | 393,966 | 393,803 | 393,802 | 187 |
| `nflxvideo.net` | 263,258 | 262,973 | 262,972 | 5 |
| `speakap.io` | 261,174 | 261,169 | 261,168 | 526 |
| `openai.com` | 230,681 | 230,680 | 230,679 | 321 |
| `etsy.com` | 228,277 | 228,274 | 228,273 | 145 |
| `slack.com` | 213,465 | 213,435 | 213,434 | 1,722 |
| `taobao.com` | 210,110 | 209,776 | 209,775 | 823 |
| `sqills.com` | 198,485 | 198,356 | 198,355 | 695 |
| `seek.com` | 184,679 | 184,667 | 184,666 | 614 |
| `booth.pm` | 174,299 | 174,298 | 174,297 | 94 |
| `mtn.cm` | 165,397 | 165,392 | 165,391 | 39 |
| `deribit.com` | 161,846 | 161,844 | 161,843 | 217 |
| `wpengine.com` | 147,522 | 147,515 | 147,514 | 624 |
| `intuit.com` | 103,722 | 102,321 | 102,320 | 3,866 |
| `statuspage.io` | 103,526 | 103,525 | 103,524 | 487 |
| `cloudinary.com` | 101,995 | 101,982 | 101,981 | 1,052 |
| `sbb.ch` | 100,793 | 100,770 | 100,769 | 378 |
| `instacart.com` | 95,328 | 95,243 | 95,242 | 227 |
| `hubspot.net` | 92,479 | 92,404 | 92,403 | 777 |
| `tmall.com` | 82,653 | 82,506 | 82,505 | 379 |
| `aliexpress.com` | 78,088 | 78,020 | 78,019 | 275 |
| `nutanix.com` | 77,783 | 77,673 | 77,672 | 454 |
| `quora.com` | 73,122 | 72,297 | 72,296 | 113 |
| `ford.com` | 71,378 | 71,129 | 71,128 | 4,464 |
| `paddypower.com` | 70,868 | 70,859 | 70,858 | 225 |
| `amazon.com` | 70,707 | 70,543 | 70,542 | 1,104 |
| `aliyun.com` | 65,138 | 64,977 | 64,976 | 173 |

DNS status distribution (phase 3 + phase 4 in-scope hosts only): nxdomain 70,587, resolved 61,569, noanswer 8,833, timeout 2,635, rcode_2 1,809, cname_only 538, rcode_5 30.

## Tier 2 — Registry-matched bug-bounty hostnames

Hostnames whose registrable root is in the bug-bounty programme registry union (all programmes known to the registry, not only the current scope snapshot).

| Metric | Count |
|---|---:|
| Registry rows scanned | 44,394,248 |
| Unique registry hostname strings | **44,394,248** |
| Valid, non-wildcard | 29,760,339 |
| High-signal registry shortlist | **531,909** |
| Distinct registry roots | 111,790 |

By phase: phase 1 8,971,539, phase 3 14,165,691, phase 4 1,054,601, phase 5 15,906,211, phase 6 4,296,206.

Top registry roots:

| Root domain | Registry hostnames | Valid non-wildcard | High-signal |
|---|---:|---:|---:|
| `amazonaws.com` | 6,902,033 | 3,107,803 | 2,579 |
| `wordpress.com` | 2,776,310 | 2,776,308 | 90 |
| `ondemand.com` | 1,376,918 | 64,168 | 1,034 |
| `zendesk.com` | 1,235,959 | 1,235,906 | 124 |
| `bandcamp.com` | 1,012,666 | 163,102 | 7 |
| `tumblr.com` | 1,006,346 | 1,006,340 | 45 |
| `aws.dev` | 929,233 | 910,269 | 13,332 |
| `dynamics.com` | 823,280 | 822,302 | 408 |
| `algolia.net` | 689,635 | 675,573 | 1,908 |
| `list-manage.com` | 598,957 | 598,936 | 656 |
| `1688.com` | 581,659 | 479,596 | 1 |
| `ibm.com` | 574,689 | 1,661 | 180 |
| `softonic.com` | 475,454 | 475,426 | 257 |
| `jimdo.com` | 410,264 | 64,127 | 1 |
| `alibaba.com` | 393,966 | 145,311 | 17 |
| `fc2.com` | 369,141 | 369,074 | 63 |
| `livejournal.com` | 356,250 | 356,246 | 34 |
| `att.com` | 328,423 | 2,450 | 25 |
| `eventbrite.com` | 327,301 | 135,856 | 9 |
| `stanford.edu` | 325,149 | 1,929 | 11 |
| `substack.com` | 324,251 | 324,250 | 44 |
| `cisco.com` | 278,553 | 278,324 | 929 |
| `vmwarevmc.com` | 265,016 | 265,004 | 66,139 |
| `nflxvideo.net` | 263,258 | 7,013 | 0 |
| `speakap.io` | 261,174 | 261,169 | 526 |
| `sharepoint.com` | 256,644 | 134,817 | 36 |
| `compute.internal` | 243,286 | 243,286 | 0 |
| `aliyuncs.com` | 238,570 | 17,606 | 3 |
| `openai.com` | 230,681 | 230,680 | 321 |
| `etsy.com` | 228,277 | 58,529 | 20 |

## Files

| File | Rows | Description |
|---|---:|---|
| `in_scope_candidates.csv.gz` | 10,446,603 | all in-scope hostnames with rule, root, label class, phase, DNS/cert fields |
| `in_scope_hostnames.txt.gz` | 10,446,603 | sorted unique in-scope hostname strings |
| `in_scope_valid_nonwildcard_hostnames.txt.gz` | 10,423,097 | clean list: valid, non-wildcard |
| `in_scope_subdomains_nonwildcard.txt.gz` | 10,415,401 | clean subdomain list (strictly below registrable root) |
| `high_signal_in_scope.csv.gz` | 87,828 | high-signal shortlist with metadata |
| `high_signal_in_scope_hostnames.txt.gz` | 87,828 | high-signal shortlist hostnames |
| `registry_hostnames.txt.gz` | 44,394,248 | sorted unique registry-matched hostnames |
| `high_signal_registry_hostnames.txt.gz` | 531,909 | high-signal registry shortlist |
| `by_root.csv.gz` / `registry_by_root.csv.gz` | 9,714 / 111,790 | per-root counts |

## Caveats

- In-scope matches are exact string candidates against the 2026-12-21 scope snapshot; they are **not authorization to test** and do not imply a host is live or owned by the programme. Always verify current programme scope before testing.
- The registry tier is broader than the current scope snapshot (registry union of bug-bounty programme lists); treat it as research candidates.
- Hostnames from phases 5 and 6 and phase 1 have no DNS/HTTP liveness check in this pack; DNS status is only present for phase-3 and phase-4 hosts that were checked.
- High-signal = first label in the INTERESTING_LABELS list (admin, api, dev, staging, internal, ...); it is a prioritisation heuristic, not a vulnerability indicator.
