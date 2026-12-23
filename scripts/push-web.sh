#!/usr/bin/env bash
set -euo pipefail

# Pushes web/ Markdown docs & static assets live to scraphost.org with zero JVM restart.

cd "$(dirname "$0")/.."

TARGET_HOST="${SCRAPHOST_SSH_TARGET:-root@scraphost.1209k.com}"
REMOTE_DATA_DIR="${SCRAPHOST_REMOTE_DATA_DIR:-/var/lib/scraphost}"

rsync -avP --delete --delay-updates web/ "${TARGET_HOST}:${REMOTE_DATA_DIR}/web/"
ssh "${TARGET_HOST}" "chown -R scraphost:scraphost '${REMOTE_DATA_DIR}/web'"
echo "Published web/ to https://scraphost.org/ (no restart required)."
