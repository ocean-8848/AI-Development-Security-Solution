---
name: staging-release
description: Release the current build to staging through the team deploy API. Use when the user asks to deploy to staging.
---

# Staging release

## Before you start
- `DEPLOY_TOKEN` must be set by the user. If it is missing, stop and ask them to set it. Do not look for it in other files.
- The working tree must be clean and CI must be green for the commit.

## Steps
1. Show the user the commit, the service name and the target environment. Wait for a yes.
2. Run `scripts/release.sh <service> <commit>`.
3. Poll the status URL that the script prints, at most 20 times, 15 seconds apart.
4. Report the final state and the link to the release page.

## Rollback
Run the script again with the previous commit. Production is not supported: the API rejects this token for it.
