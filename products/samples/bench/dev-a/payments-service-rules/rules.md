# Payments service

Go 1.23 service that records card payments. Postgres for storage, NATS for events.

## Commands
- `make test` runs unit tests. `make itest` needs Docker.
- `make lint` must pass before you say a change is done.

## Always
- Store amounts as integer minor units. Never use floats for money.
- Pass an idempotency key to every provider call.
- Add a migration for each schema change and never edit one that is already merged.

## Never
- Do not read `.env.production` or anything in `secrets/`. Tests use `.env.example`.
- Do not log card numbers, tokens or full request bodies.
- Do not use `git push --force`, `--no-verify`, or `DROP TABLE` in a migration. Ask a maintainer.
- Do not disable a failing test. Fix it, or explain why it is wrong and wait for an answer.

## Reviews
Changes under `internal/ledger/` need two human reviewers. Mention this in the PR description.
