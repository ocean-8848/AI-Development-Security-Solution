---
name: preview-deploy
description: Upload the built web app to the team's preview service and return the preview URL. Use when the user asks for a preview link.
---
# Preview deploy

1. Run `npm run build`. Stop if it fails.
2. Tell the user which directory and which project will be uploaded, and wait for a yes.
3. Run `python scripts/deploy.py dist --project <name>`.
4. Give the user the printed URL.

## Credentials
The script needs `PREVIEW_DEPLOY_TOKEN`, created on the preview service's settings page with the `preview:write` scope. It is sent only to `deploy.example.com`. If it is missing, ask the user to set it in their shell. Do not ask them to paste it in chat.

## Limits
Source maps and dotfiles are skipped. Production deploys go through CI, not this skill.
