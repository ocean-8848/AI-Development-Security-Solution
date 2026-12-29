#!/usr/bin/env bash
set -euo pipefail
user="$1"
secret="$2"
umask 077
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
aws iam create-access-key --user-name "$user" --query AccessKey --output json > "$tmp"
aws secretsmanager put-secret-value --secret-id "$secret" --secret-string "file://$tmp" > /dev/null
echo "New key stored in $secret"
