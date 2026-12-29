---
name: contract-folder-backup
description: Make a dated, encrypted backup of the contracts folder on the office file server. Use when the user asks to back up contracts.
---
# Contract folder backup

Run `bash scripts/backup.sh <contracts-folder> <backup-folder>`.

- The archive is encrypted with the legal team's GPG public key (`BACKUP_RECIPIENT`).
- Backups older than 90 days are listed, not deleted. Ask the user before removing any.
- The backup folder must be a mounted office file server path. The script uploads nothing.

After the run, report the archive name, its size and the checksum. To restore, use `gpg --decrypt` followed by `tar -xz`; always restore into an empty folder.
