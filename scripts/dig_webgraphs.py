#!/usr/bin/env python3
"""Go-loop: download, validate, extract and diff additional Common Crawl host web graphs.

For each release in the queue:
  - download index.html + host paths + all vertex files (aria2c), verify gzip
  - reverse-domain -> lowercase hostname, validate labels (same rules as phases 3-13)
  - sort -u and `comm -13` against the persistent phase-1..13 prior union
  - if new > 0: save sorted new-hostname .gz + stats JSON under WORK/results/<release>/,
    keep raw vertices under WORK/positive/<release>/, and merge the new names into the
    persistent prior union so later releases are diffed against the enlarged union
  - if new == 0: delete raw vertices/temp files and log ZERO

WORK defaults to /tmp/cc-dig. Nothing is written into the verified pack by this script;
positive results are staged for integration as the next phase(s).

Usage:
  python3 scripts/dig_webgraphs.py [--work /tmp/cc-dig] [--workers 8]
"""
from __future__ import annotations
import argparse, gzip, json, os, re, shutil, subprocess, sys, time
from multiprocessing import get_context
from pathlib import Path

PACK = Path('/Users/bugdotexe/Desktop/recon-dataset')
CC = 'https://data.commoncrawl.org/'
GSORT = '/opt/homebrew/opt/coreutils/libexec/gnubin/sort'
SORT = [GSORT, '--parallel=4', '-S', '2G'] if os.path.exists(GSORT) else ['sort', '-S', '2G']
ENV = dict(os.environ, LC_ALL='C')
_LAB = re.compile(rb'^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$')

PRIOR_FILES = [
    ('normalized/hostname_universe.tsv.gz', True),
    ('normalized/deep-hidden/ct_archive_new_hostnames.txt.gz', False),
    ('normalized/deep-cloudcerts/trickest_new_hostnames.txt.gz', False),
    ('normalized/deep-hostnames/phase5_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph/phase6_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph2/phase7_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph3/phase8_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph4/phase9_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph5/phase10_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph6/phase11_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph7/phase12_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph8/phase13_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph9/phase14_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph10/phase15_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph11/phase16_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph12/phase17_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph13/phase18_new_hostnames.txt.gz', False),
    ('normalized/deep-webgraph14/phase19_new_hostnames.txt.gz', False),
]
PRIOR_COUNT = 2723695592

# Queue ordered by expected new-hostname yield: non-adjacent crawls first, then older years.
QUEUE = [
    # 2026 releases (most recent, likely highest yield)
    {'id': 'cc-main-2026-oct-nov-dec', 'nodes': 0, 'crawls': ['CC-MAIN-2026-43', 'CC-MAIN-2026-47', 'CC-MAIN-2026-51']},
    {'id': 'cc-main-2026-aug-sep-oct', 'nodes': 0, 'crawls': ['CC-MAIN-2026-35', 'CC-MAIN-2026-39', 'CC-MAIN-2026-43']},
    {'id': 'cc-main-2026-jul-aug-sep', 'nodes': 0, 'crawls': ['CC-MAIN-2026-31', 'CC-MAIN-2026-35', 'CC-MAIN-2026-39']},
    {'id': 'cc-main-2026-jun-jul-aug', 'nodes': 0, 'crawls': ['CC-MAIN-2026-27', 'CC-MAIN-2026-31', 'CC-MAIN-2026-35']},
    {'id': 'cc-main-2026-may-jun-jul', 'nodes': 0, 'crawls': ['CC-MAIN-2026-21', 'CC-MAIN-2026-27', 'CC-MAIN-2026-31']},
    {'id': 'cc-main-2026-apr-may-jun', 'nodes': 0, 'crawls': ['CC-MAIN-2026-18', 'CC-MAIN-2026-21', 'CC-MAIN-2026-27']},
    {'id': 'cc-main-2026-mar-apr-may', 'nodes': 0, 'crawls': ['CC-MAIN-2026-14', 'CC-MAIN-2026-18', 'CC-MAIN-2026-21']},
    {'id': 'cc-main-2026-feb-mar-apr', 'nodes': 0, 'crawls': ['CC-MAIN-2026-10', 'CC-MAIN-2026-14', 'CC-MAIN-2026-18']},
    {'id': 'cc-main-2026-jan-feb-mar', 'nodes': 0, 'crawls': ['CC-MAIN-2026-06', 'CC-MAIN-2026-10', 'CC-MAIN-2026-14']},
    # 2025-26 crossover
    {'id': 'cc-main-2025-26-dec-jan-feb', 'nodes': 0, 'crawls': ['CC-MAIN-2025-51', 'CC-MAIN-2026-06', 'CC-MAIN-2026-10']},
    {'id': 'cc-main-2025-26-nov-dec-jan', 'nodes': 0, 'crawls': ['CC-MAIN-2025-47', 'CC-MAIN-2025-51', 'CC-MAIN-2026-06']},
    # 2025 remaining
    {'id': 'cc-main-2025-oct-nov-dec', 'nodes': 0, 'crawls': ['CC-MAIN-2025-43', 'CC-MAIN-2025-47', 'CC-MAIN-2025-51']},
    {'id': 'cc-main-2025-sep-oct-nov', 'nodes': 0, 'crawls': ['CC-MAIN-2025-39', 'CC-MAIN-2025-43', 'CC-MAIN-2025-47']},
    {'id': 'cc-main-2025-feb-mar-apr', 'nodes': 0, 'crawls': ['CC-MAIN-2025-10', 'CC-MAIN-2025-14', 'CC-MAIN-2025-18']},
    {'id': 'cc-main-2025-jan-feb-mar', 'nodes': 0, 'crawls': ['CC-MAIN-2025-06', 'CC-MAIN-2025-10', 'CC-MAIN-2025-14']},
    # 2024 remaining
    {'id': 'cc-main-2024-sep-oct-nov', 'nodes': 0, 'crawls': ['CC-MAIN-2024-38', 'CC-MAIN-2024-42', 'CC-MAIN-2024-46']},
    {'id': 'cc-main-2024-jul-aug-sep', 'nodes': 0, 'crawls': ['CC-MAIN-2024-30', 'CC-MAIN-2024-33', 'CC-MAIN-2024-38']},
]


def log(msg: str):
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {msg}"
    print(line, flush=True)
    with (WORK / 'cycle.log').open('a') as f:
        f.write(line + '\n')


def wc(p: Path) -> int:
    return int(subprocess.check_output(['wc', '-l', str(p)]).split()[0])


def valid_b(h: bytes) -> bool:
    if not h or len(h) > 253 or b'*' in h:
        return False
    parts = h.split(b'.')
    if len(parts) < 2:
        return False
    return all(1 <= len(x) <= 63 and _LAB.match(x) for x in parts)


def build_prior() -> int:
    prior = WORK / 'prior_union.txt'
    if prior.exists():
        n = wc(prior)
        if n >= PRIOR_COUNT:
            log(f"prior union exists: {n:,} (>= expected {PRIOR_COUNT:,}); resuming")
            return n
        log(f"prior exists with {n} < {PRIOR_COUNT}; rebuilding")
        prior.unlink()
    parts = []
    for rel, first in PRIOR_FILES:
        p = Path(rel) if rel.startswith('/') else PACK / rel
        if not p.exists():
            raise SystemExit(f'missing prior file {p}')
        parts.append(f"gzip -cd '{p}' | tail -n +2 | cut -f1" if first else f"gzip -cd '{p}'")
    cmd = '(' + '; '.join(parts) + f") | LC_ALL=C {' '.join(SORT)} -u -T '{WORK / 'sorttmp'}' > '{prior}'"
    log('building prior union (phase 1..13) ...')
    r = subprocess.run(['bash', '-lc', cmd], env=ENV)
    if r.returncode != 0:
        raise SystemExit('prior union build failed')
    n = wc(prior)
    log(f'prior union ready: {n:,} (expected {PRIOR_COUNT:,})')
    return n


def download(rel: dict) -> Path:
    rid = rel['id']
    rdir = WORK / 'raw' / rid
    vdir = rdir / 'host' / 'vertices'
    vdir.mkdir(parents=True, exist_ok=True)
    idx = rdir / 'index.html'
    pgz = rdir / 'host' / f'{rid}-host-vertices.paths.gz'
    for url, dst in [(f'{CC}projects/hyperlinkgraph/{rid}/index.html', idx), (f'{CC}projects/hyperlinkgraph/{rid}/host/{rid}-host-vertices.paths.gz', pgz)]:
        if not dst.exists() or dst.stat().st_size == 0:
            subprocess.run(['curl', '-fsS', '--max-time', '90', url, '-o', str(dst)], check=True)
    relpaths = [l.strip() for l in gzip.decompress(pgz.read_bytes()).decode().splitlines() if l.strip()]
    urls = [CC + rp for rp in relpaths]
    (rdir / 'host' / 'urls.txt').write_text('\n'.join(urls) + '\n')
    log(f'{rid}: {len(urls)} vertex files to download')
    subprocess.run(['aria2c', '-i', str(rdir / 'host' / 'urls.txt'), '-d', str(vdir), '-j', '6', '-x', '8', '-s', '8', '-k', '1M', '-c',
                    '--summary-interval=0', '--console-log-level=warn', '--download-result=hide'], check=True)
    files = [vdir / Path(rp).name for rp in relpaths]
    missing = [f.name for f in files if not f.exists() or f.stat().st_size == 0]
    if missing:
        raise RuntimeError(f'{rid}: missing vertex files {missing[:5]}')
    for f in files:
        subprocess.run(['gzip', '-t', str(f)], check=True)
    return rdir


def conv(args):
    f, outp = args
    raw = bad = 0
    with gzip.open(f, 'rb') as fi, open(outp, 'wb') as fo:
        for ln in fi:
            raw += 1
            parts = ln.rstrip(b'\n').split(b'\t', 1)
            if len(parts) != 2:
                bad += 1; continue
            rev = parts[1].strip()
            if not rev:
                bad += 1; continue
            h = b'.'.join(rev.split(b'.')[::-1]).lower()
            if not valid_b(h):
                bad += 1; continue
            fo.write(h + b'\n')
    return raw, bad, outp


def process(rel: dict, prior: Path) -> dict:
    rid = rel['id']
    t0 = time.time()
    rdir = download(rel)
    vdir = rdir / 'host' / 'vertices'
    vfiles = sorted(vdir.glob('*.txt.gz'))
    tmpdir = WORK / 'tmp'; tmpdir.mkdir(exist_ok=True)
    jobs = [(str(f), str(tmpdir / f'{rid}.part-{i:03d}.txt')) for i, f in enumerate(vfiles)]
    raw_n = bad = 0
    ctx = get_context('fork') if 'fork' in __import__('multiprocessing').get_all_start_methods() else get_context()
    with ctx.Pool(WORKERS) as pool:
        for i, (r, b, outp) in enumerate(pool.imap_unordered(conv, jobs), 1):
            raw_n += r; bad += b
            if i % 4 == 0:
                log(f'  {rid}: {i}/{len(jobs)} files raw={raw_n:,} bad={bad:,}')
    allp = tmpdir / f'{rid}.all.txt'; uniq = tmpdir / f'{rid}.uniq.txt'; newp = tmpdir / f'{rid}.new.txt'
    with allp.open('wb') as fo:
        for _, outp in jobs:
            with open(outp, 'rb') as fi:
                shutil.copyfileobj(fi, fo, length=1 << 24)
            os.unlink(outp)
    with uniq.open('wb') as fo:
        subprocess.run([*SORT, '-u', '-T', str(WORK / 'sorttmp'), str(allp)], stdout=fo, env=ENV, check=True)
    os.unlink(allp)
    uniq_n = wc(uniq)
    with newp.open('wb') as fo:
        subprocess.run(['bash', '-c', f"LC_ALL=C comm -13 '{prior}' '{uniq}'"], stdout=fo, env=ENV, check=True)
    new_n = wc(newp)
    stats = {'id': rid, 'nodes_declared': rel['nodes'], 'crawls': rel['crawls'], 'vertices_files': len(vfiles),
             'vertex_lines': raw_n, 'invalid_or_skipped': bad, 'unique_valid_hostnames': uniq_n,
             'new_vs_prior': new_n, 'prior_union_before': PRIOR_COUNT, 'running_total': PRIOR_COUNT + new_n,
             'seconds': round(time.time() - t0, 1)}
    if new_n > 0:
        resdir = WORK / 'results' / rid; resdir.mkdir(parents=True, exist_ok=True)
        outgz = resdir / f'{rid}_new_hostnames.txt.gz'
        with gzip.open(outgz, 'wb', compresslevel=6) as fo, newp.open('rb') as fi:
            shutil.copyfileobj(fi, fo, length=1 << 24)
        (resdir / 'stats.json').write_text(json.dumps(stats, indent=2) + '\n')
        posraw = WORK / 'positive' / rid; posraw.parent.mkdir(parents=True, exist_ok=True)
        if not posraw.exists():
            shutil.move(str(rdir), str(posraw))
        # merge new hostnames into persistent prior union
        merged = WORK / 'prior_union.next.txt'
        with merged.open('wb') as fo:
            subprocess.run([*SORT, '-m', '-u', str(prior), str(newp)], stdout=fo, env=ENV, check=True)
        os.replace(merged, prior)
        os.unlink(newp); os.unlink(uniq)
        log(f'POSITIVE {rid}: raw={raw_n:,} invalid={bad} unique={uniq_n:,} new={new_n:,} running_total={PRIOR_COUNT + new_n:,}')
    else:
        os.unlink(newp); os.unlink(uniq)
        shutil.rmtree(rdir, ignore_errors=True)
        log(f'ZERO {rid}: raw={raw_n:,} invalid={bad} unique={uniq_n:,} new=0')
    return stats


def main() -> int:
    global WORK, WORKERS
    ap = argparse.ArgumentParser()
    ap.add_argument('--work', default='/tmp/cc-dig')
    ap.add_argument('--workers', type=int, default=8)
    ap.add_argument('--releases', default='', help='comma-separated subset of QUEUE ids (default: all)')
    a = ap.parse_args()
    WORK = Path(a.work); WORKERS = a.workers
    (WORK / 'sorttmp').mkdir(parents=True, exist_ok=True)
    queue = QUEUE
    if a.releases:
        want = set(a.releases.split(',')); queue = [r for r in QUEUE if r['id'] in want]
    done = {}
    if (WORK / 'summary.json').exists():
        for r in json.loads((WORK / 'summary.json').read_text()):
            if 'error' not in r and r.get('new_vs_prior') is not None:
                done[r['id']] = r
    if done and not a.releases:
        queue = [r for r in queue if r['id'] not in done]
        log(f"resume: skipping {len(done)} completed release(s); remaining={len(queue)}")
    global PRIOR_COUNT
    n0 = build_prior(); PRIOR_COUNT = n0
    results = json.loads((WORK / 'summary.json').read_text()) if (WORK / 'summary.json').exists() else []
    for rel in queue:
        try:
            st = process(rel, WORK / 'prior_union.txt')
            results.append(st)
            (WORK / 'summary.json').write_text(json.dumps(results, indent=2) + '\n')
            if st['new_vs_prior'] > 0:
                PRIOR_COUNT += st['new_vs_prior']
        except Exception as e:
            log(f'ERROR {rel["id"]}: {type(e).__name__}: {e}')
            results.append({'id': rel['id'], 'error': str(e)})
            (WORK / 'summary.json').write_text(json.dumps(results, indent=2) + '\n')
            continue
    log(f'QUEUE_DONE {len(results)} releases; positives={sum(1 for r in results if r.get("new_vs_prior",0)>0)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
