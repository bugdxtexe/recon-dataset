#!/usr/bin/env python3
"""Download recon-dataset files from Hugging Face (or a CDN base URL).

Examples:
  python fetch.py --repo-id user/recon-dataset --program automattic --out ./downloads
  python fetch.py --repo-id user/recon-dataset --file normalized/hidden-gems/hidden_gems_ranked.csv.gz --out ./downloads
  python fetch.py --base-url https://cdn.example.com/recon-dataset --program automattic --out ./downloads
  python fetch.py --repo-id user/recon-dataset --all-programs --out ./downloads
"""
from __future__ import annotations
import argparse, json, sys, urllib.request, zipfile
from pathlib import Path

def get_json(repo_id: str, base_url: str) -> dict:
    if base_url:
        url = base_url.rstrip("/") + "/normalized/chaos-like/index.json"
        with urllib.request.urlopen(url, timeout=60) as r:
            return json.load(r)
    from huggingface_hub import hf_hub_download
    p = hf_hub_download(repo_id=repo_id, filename="normalized/chaos-like/index.json", repo_type="dataset")
    return json.loads(Path(p).read_text())

def download(repo_id: str, base_url: str, path: str, out_dir: Path) -> Path:
    dest = out_dir / path
    dest.parent.mkdir(parents=True, exist_ok=True)
    if base_url:
        url = base_url.rstrip("/") + "/" + path
        with urllib.request.urlopen(url, timeout=600) as r, open(dest, "wb") as f:
            while True:
                chunk = r.read(1 << 20)
                if not chunk: break
                f.write(chunk)
        return dest
    from huggingface_hub import hf_hub_download
    got = hf_hub_download(repo_id=repo_id, filename=path, repo_type="dataset", local_dir=str(out_dir))
    return Path(got)

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-id", default="")
    ap.add_argument("--base-url", default="", help="optional R2/B2/S3 base URL; skips huggingface_hub")
    ap.add_argument("--program", default="", help="programme slug or exact name")
    ap.add_argument("--all-programs", action="store_true")
    ap.add_argument("--file", default="", help="path inside dataset repo")
    ap.add_argument("--out", default="./downloads")
    ap.add_argument("--unzip", action="store_true")
    a = ap.parse_args()
    if not a.repo_id and not a.base_url:
        ap.error("give --repo-id or --base-url")
    out = Path(a.out)
    idx = get_json(a.repo_id, a.base_url)
    progs = idx["programs"]
    todo = []
    if a.all_programs:
        todo = [p["zip_path"] for p in progs if p.get("subdomains", 0) > 0]
    elif a.program:
        match = [p for p in progs if p["slug"] == a.program or p["name"].lower() == a.program.lower()]
        if not match:
            print("programme not found; try a slug from index.json", file=sys.stderr); return 2
        todo = [match[0]["zip_path"]]
    elif a.file:
        todo = [a.file]
    else:
        ap.error("choose --program, --all-programs or --file")
    for i, path in enumerate(todo, 1):
        dest = download(a.repo_id, a.base_url, path, out)
        print(f"[{i}/{len(todo)}] {dest}")
        if a.unzip and dest.suffix == ".zip":
            with zipfile.ZipFile(dest) as z:
                z.extractall(dest.with_suffix(""))
            print("  unzipped to", dest.with_suffix(""))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
