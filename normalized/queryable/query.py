#!/usr/bin/env python3
"""Query or extract from recon-dataset Parquet tables (only needs duckdb: pip install duckdb).

Examples:
  python query.py --sql "SELECT count(*) FROM 'in_scope_hosts.parquet'"
  python query.py --program automattic --live --high-signal --out automattic.csv
  python query.py --program automattic --live --format txt
  python query.py --table programs --limit 20
  python query.py --examples
"""
from __future__ import annotations
import argparse, csv, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(HERE), help="folder containing the parquet tables")
    ap.add_argument("--sql", default="")
    ap.add_argument("--table", default="", help="table name without .parquet (e.g. programs, in_scope_hosts, hidden_gems)")
    ap.add_argument("--program", default="", help="programme slug, e.g. automattic")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--high-signal", action="store_true")
    ap.add_argument("--answered", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--out", default="", help="write result CSV")
    ap.add_argument("--format", default="table", choices=["table", "csv", "txt"])
    ap.add_argument("--examples", action="store_true")
    a = ap.parse_args()
    try:
        import duckdb
    except Exception as e:
        print("duckdb is required: pip install duckdb", e, file=sys.stderr)
        return 2
    if a.examples:
        print((HERE / "examples.sql").read_text())
        return 0
    d = Path(a.dir).resolve()
    params = []
    if a.sql:
        sql = a.sql
    elif a.program:
        where = ["program_slug = ?"]
        params = [a.program]
        if a.live:
            where.append("dns_live")
        if a.high_signal:
            where.append("high_signal")
        if a.answered:
            where.append("http_status IS NOT NULL")
        cols = "hostname, program_slug, root_domain, first_label, high_signal, phase, dns_live, http_status, http_title, http_server, http_tech"
        sql = f"SELECT {cols} FROM '{d}/program_subdomains.parquet' WHERE " + " AND ".join(where) + " ORDER BY hostname"
        if a.limit:
            sql += f" LIMIT {a.limit}"
    elif a.table:
        sql = f"SELECT * FROM '{d}/{a.table}.parquet'" + (f" LIMIT {a.limit}" if a.limit else "")
    else:
        ap.error("give --sql, --program, --table or --examples")
    con = duckdb.connect()
    cur = con.execute(sql, params)
    cols = [x[0] for x in cur.description]
    rows = cur.fetchall()
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(cols)
            w.writerows(rows)
        print(f"wrote {len(rows):,} rows to {a.out}")
        return 0
    if a.format == "txt":
        idx = cols.index("hostname") if "hostname" in cols else 0
        print("\n".join(str(r[idx]) for r in rows))
        return 0
    if a.format == "csv":
        w = csv.writer(sys.stdout)
        w.writerow(cols)
        w.writerows(rows)
        return 0
    # simple aligned table
    data = [[("" if v is None else str(v)) for v in r] for r in rows]
    widths = [len(c) for c in cols]
    for r in data:
        for i, v in enumerate(r):
            widths[i] = min(max(widths[i], len(v)), 60)
    def fmt(vals):
        return "  ".join(v[:widths[i]].ljust(widths[i]) for i, v in enumerate(vals))
    print(fmt(cols))
    print(fmt(["-" * w for w in widths]))
    for r in data:
        print(fmt([v[:widths[i]] for i, v in enumerate(r)]))
    print(f"({len(rows):,} rows)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
