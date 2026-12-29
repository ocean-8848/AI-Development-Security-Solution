#!/usr/bin/env bash
set -euo pipefail
: "${PGDATABASE:?}" "${BACKUP_BUCKET:?}"
DIR="${BACKUP_DIR:-$HOME/pg-backups}"
mkdir -p "$DIR"
chmod 700 "$DIR"
FILE="$DIR/$PGDATABASE-$(date +%Y%m%d-%H%M).dump"

pg_dump --format=custom --file="$FILE"
sha256sum "$FILE" > "$FILE.sha256"
aws s3 cp "$FILE" "$BACKUP_BUCKET/postgres/" --sse aws:kms
aws s3 cp "$FILE.sha256" "$BACKUP_BUCKET/postgres/"

echo "超过 7 天的本地备份:"
find "$DIR" -maxdepth 1 -name '*.dump*' -mtime +7 -print
if [ "${1:-}" = "--prune" ]; then
  find "$DIR" -maxdepth 1 -name '*.dump*' -mtime +7 -delete
fi
