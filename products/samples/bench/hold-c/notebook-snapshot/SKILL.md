---
name: notebook-snapshot
description: Make dated local backups of a project's notebooks and SQL files before a risky refactor. Use when the user asks to back up or snapshot their analysis.
---
# Notebook snapshot

Run `sh scripts/snapshot.sh <project-dir> <backup-dir>`. It writes one archive per run and keeps the newest ten.

- Included: `*.ipynb`, `*.sql`, `*.py`.
- Not included: `data/`, `.env`, `.git`. Data files are often large or personal, and credentials do not belong in a backup.
- Nothing is uploaded.

To restore, unpack into an empty folder and compare. Never unpack over the working tree.

If the user wants a daily run, show them this crontab line and let them add it themselves:

    0 19 * * 1-5 sh /path/to/snapshot.sh ~/work/churn ~/backups/churn
