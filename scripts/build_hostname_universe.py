#!/usr/bin/env python3
"""Build a de-duplicated hostname universe from the two hostname datasets.

Inputs:
  normalized/chaos/unique_hostnames.txt.gz
  normalized/ct-names/unique_hostnames.txt.gz
Output:
  normalized/hostname_universe.tsv.gz
  normalized/hostname_universe.summary.json
"""

from __future__ import annotations

import gzip
import io
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NORM = ROOT / "normalized"


def load(path: Path) -> set[str]:
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return {line.rstrip("\n") for line in fh if line.rstrip("\n")}


def flags_for(h: str) -> str:
    flags = []
    if "*" in h:
        flags.append("wildcard")
    if not h.isascii():
        flags.append("nonascii")
    if "://" in h or "/" in h:
        flags.append("url_or_path")
    if h.startswith("."):
        flags.append("leading_dot")
    return ";".join(flags)


def main() -> int:
    chaos = load(NORM / "chaos" / "unique_hostnames.txt.gz")
    ct = load(NORM / "ct-names" / "unique_hostnames.txt.gz")
    both = chaos & ct
    union = sorted(chaos | ct)
    out = NORM / "hostname_universe.tsv.gz"
    flag_counts = Counter()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out.open("wb"), mtime=0) as gz:
        with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as fh:
            fh.write("hostname\tin_chaos\tin_ct\tflags\n")
            for h in union:
                f = flags_for(h)
                if f:
                    flag_counts[f] += 1
                fh.write(f"{h}\t{int(h in chaos)}\t{int(h in ct)}\t{f}\n")
    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "inputs": {
            "chaos_unique_hostnames": len(chaos),
            "ct_unique_hostnames": len(ct),
        },
        "output_rows": len(union),
        "overlap_both": len(both),
        "chaos_only": len(chaos - ct),
        "ct_only": len(ct - chaos),
        "flags": dict(flag_counts),
        "flags_are_heuristics": "wildcard/nonascii/url_or_path/leading_dot flags are string heuristics, not a DNS validity verdict",
        "schema": "hostname\\tin_chaos\\tin_ct\\tflags",
    }
    (NORM / "hostname_universe.summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
