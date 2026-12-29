#!/usr/bin/env bash
set -euo pipefail
service="${1:?usage: release.sh <service> <commit>}"
commit="${2:?usage: release.sh <service> <commit>}"
: "${DEPLOY_TOKEN:?set DEPLOY_TOKEN first}"

api="https://deploy.example.com/v1/environments/staging/releases"
curl --fail --silent --show-error -X POST "$api" \
  -H "Authorization: Bearer ${DEPLOY_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"service\":\"${service}\",\"commit\":\"${commit}\"}"
echo
echo "Status: ${api}/${commit}"
