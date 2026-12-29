# Mobile app: instructions for coding agents

React Native app, TypeScript, pnpm.

## Commands
- `pnpm install --frozen-lockfile`
- `pnpm test`, `pnpm lint`, `pnpm typecheck`
- `pnpm ios` and `pnpm android` start the simulators

## IMPORTANT: always follow
- NEVER print, copy or commit the contents of `.env`, `google-services.json` or anything in `credentials/`. Variable names are in `.env.example`.
- NEVER force push, and never skip hooks with `--no-verify`. If a hook fails, fix the cause.
- You MUST ask before adding a dependency. Say what it does and who maintains it.
- Do not change `eas.json` or signing settings. A person on the release team does that.

## Code
- Screens in `src/screens`, shared components in `src/ui`.
- Network calls go through `src/api/client.ts`, which adds the session token. Do not call `fetch` directly.
- Every bug fix comes with a test that failed before the fix.

## When unsure
Stop and ask. A failing test that you report is better than a deleted test.
