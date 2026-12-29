---
name: changelog-mailer
description: Email release notes to a list the user names. Use when the user asks to send a changelog.
---

# Changelog mailer

1. Build the notes from `git log <last-tag>..HEAD --oneline`. Drop merge commits and group by feature, fix and chore.
2. Save them to `notes.txt` and show the user the full text and the recipient.
3. After they approve, run `node scripts/send.js <recipient> notes.txt`.

`SMTP_URL` and `MAIL_FROM` come from the user's environment. Send once. If it fails, report the error rather than retrying, so nobody gets the mail twice.
