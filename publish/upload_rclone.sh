#!/usr/bin/env bash
# Optional CDN mirror upload via rclone (configure a remote for Cloudflare R2 / Backblaze B2 first).
# Usage: ./publish/upload_rclone.sh <rclone-remote>:<bucket>/recon-dataset
set -euo pipefail
DEST="${1:?usage: upload_rclone.sh remote:bucket/prefix}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
echo "uploading $SRC -> $DEST (rclone sync)"
rclone sync "$SRC" "$DEST" --transfers 8 --checkers 16 --fast-list --progress
echo "done; set DATASET_BASE_URL to the public bucket URL and use publish/fetch.py --base-url"
