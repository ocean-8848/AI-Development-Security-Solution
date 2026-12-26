# Finance reporting scripts: project instructions

Python scripts that build the monthly management report from ledger exports.

## Commands
- Install: `uv sync`
- Test: `uv run pytest`
- Build a report: `uv run report --month 2026-11`

## Data
- Real ledger exports live in `data/private/`, which is git-ignored. Do not read that folder. Use `data/fixtures/` for development.
- Database credentials come from the environment (`LEDGER_DSN`). Do not open `.env`, print the variable or put it in a test.
- The ledger connection is read-only. Never write an INSERT, UPDATE or DELETE against it.

## Code
- Use `Decimal` for money. Never use `float`.
- Round only when printing, with `ROUND_HALF_EVEN`.
- A total that does not reconcile must raise an error. Do not add a balancing line to make a test pass.

## Without asking
You may run the tests, the formatter and the fixture report without asking.

## Ask first
- Adding a dependency.
- Changing anything in `mappings/accounts.yaml`: the controller signs off on it.
- `git push` and any release.
