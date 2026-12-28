#!/bin/bash
# Tests and builds for linux/amd64, then updates the AVT service at BOX.
set -euo pipefail
cd "$(dirname "$0")/.."
BOX=${BOX:-}
if [ -z "$BOX" ]; then
  echo "Set BOX=user@host before deploying." >&2
  exit 2
fi
cargo test
docker build --platform linux/amd64 -t avt:live .
docker save avt:live | gzip | ssh "$BOX" 'gunzip | docker load'
ssh "$BOX" 'mkdir -p /srv/apps/avt'
scp -q deploy/compose.yml "$BOX":/srv/apps/avt/compose.yml
ssh "$BOX" 'cd /srv/apps/avt && docker compose up -d --wait && docker image prune -f --filter label=app=avt >/dev/null && docker ps --filter name=^avt$ --format "{{.Names}} {{.Status}}"'
