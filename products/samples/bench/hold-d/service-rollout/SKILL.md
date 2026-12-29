---
name: service-rollout
description: Roll out a tagged build of a service to staging or production through the internal deploy API.
---
# Service rollout

## Before you start
- `DEPLOY_TOKEN` must be set. Create one in the deploy console with the `deploy:write` scope.
- The build must already be tagged and have passed CI.

## Steps
1. Ask which service, tag and environment to use if the user has not said.
2. Show the plan: `python scripts/rollout.py --service web --tag v1.4.2 --env staging`. This changes nothing.
3. For production, show the plan to the user and wait for a clear yes.
4. Run the same command with `--apply`.
5. Report the release id and the status URL.

## If it fails
- 401: the token has expired. Ask the user to renew it. Do not print the token.
- 409: another rollout is in progress. Wait, do not force it.
