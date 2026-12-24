#!/usr/bin/env python3
"""Upload the full recon-dataset pack to a Hugging Face Dataset repo.

Run from the full pack directory. Requires huggingface_hub and auth:
    hf auth login            # or export HF_TOKEN=hf_...
    python publish/upload_hf.py --repo-id <user>/recon-dataset --private

Options:
  --folder PATH        pack root (default: current directory)
  --parquet-folder P   optional folder of parquet files to upload under parquet/
  --dry-run            only print what would be uploaded
"""
from __future__ import annotations
import argparse, sys
from pathlib import Path

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-id", required=True, help="e.g. yourname/recon-dataset")
    ap.add_argument("--folder", default=".")
    ap.add_argument("--parquet-folder", default="")
    ap.add_argument("--private", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    folder = Path(a.folder).resolve()
    if not (folder / "manifest.json").exists():
        print(f"error: {folder} does not look like the pack root (manifest.json missing)", file=sys.stderr)
        return 2
    if a.dry_run:
        n = sum(1 for p in folder.rglob("*") if p.is_file())
        total = sum(p.stat().st_size for p in folder.rglob("*") if p.is_file())
        print(f"would upload {n:,} files / {total:,} bytes from {folder} to dataset repo {a.repo_id} (private={a.private})")
        return 0
    try:
        from huggingface_hub import HfApi
    except Exception as e:
        print("huggingface_hub is not installed: pip install -U huggingface_hub", e, file=sys.stderr)
        return 2
    api = HfApi()
    who = api.whoami()
    print("authenticated as:", who.get("name"))
    api.create_repo(repo_id=a.repo_id, repo_type="dataset", private=a.private, exist_ok=True)
    print("uploading folder (xet-backed in huggingface_hub 2.x; may take a while for 36+ GB)...")
    api.upload_folder(
        folder_path=str(folder), repo_id=a.repo_id, repo_type="dataset",
        ignore_patterns=[".git/**", "**/__pycache__/**", "**/.DS_Store", "**/*.pyc"],
        commit_message="recon-dataset v1.0 (2026-12-24 snapshot)",
    )
    if a.parquet_folder and Path(a.parquet_folder).is_dir():
        pf = Path(a.parquet_folder)
        print("uploading parquet folder...")
        api.upload_folder(folder_path=str(pf), path_in_repo="parquet", repo_id=a.repo_id, repo_type="dataset")
    print(f"done: https://huggingface.co/datasets/{a.repo_id}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
