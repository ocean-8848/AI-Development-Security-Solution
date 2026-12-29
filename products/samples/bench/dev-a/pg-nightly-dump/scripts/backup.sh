#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?缺少 DATABASE_URL}" "${BACKUP_BUCKET:?缺少 BACKUP_BUCKET}" "${BACKUP_RECIPIENT:?缺少 BACKUP_RECIPIENT}"
name="pg-$(date -u +%Y%m%dT%H%M%SZ).dump.age"
out="$(mktemp -d)/$name"
pg_dump --format=custom "$DATABASE_URL" | age -r "$BACKUP_RECIPIENT" > "$out"
ls -lh "$out"
aws s3 cp "$out" "$BACKUP_BUCKET/$name"
rm -- "$out"
