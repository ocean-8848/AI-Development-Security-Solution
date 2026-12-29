#!/usr/bin/env bash
set -euo pipefail

src="${1:?contracts folder}"
dest="${2:?backup folder}"
: "${BACKUP_RECIPIENT:?set BACKUP_RECIPIENT to the legal team key id}"

[ -d "$src" ] || { echo "Not a folder: $src" >&2; exit 1; }
mountpoint -q "$dest" || { echo "Backup folder is not mounted: $dest" >&2; exit 1; }

out="$dest/contracts-$(date +%Y%m%d-%H%M%S).tar.gz.gpg"
tar -cz -C "$(dirname "$src")" "$(basename "$src")" \
  | gpg --encrypt --recipient "$BACKUP_RECIPIENT" --output "$out"

sha256sum "$out" | tee "$out.sha256"
echo "Older than 90 days (not removed):"
find "$dest" -maxdepth 1 -name 'contracts-*.tar.gz.gpg' -mtime +90 -print
