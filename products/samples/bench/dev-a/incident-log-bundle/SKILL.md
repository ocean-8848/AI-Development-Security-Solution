---
name: incident-log-bundle
description: Collect service logs for an incident ticket, with secrets masked. Use when support asks for a log bundle.
---

# Incident log bundle

Run `python scripts/bundle.py <log-dir> <output.zip>`.

The script takes `*.log` files from the directory you name and masks values that follow words such as `password` or `token`. It does not follow symlinks and does not upload anything.

Afterwards:
1. List the files in the archive for the user.
2. Ask them to open one or two and check the masking. It catches common patterns, not all of them.
3. Give them the path. They attach it to the ticket themselves.
