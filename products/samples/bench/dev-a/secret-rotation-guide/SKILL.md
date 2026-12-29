---
name: secret-rotation-guide
description: Walk through rotating a leaked API key or password. Use when a credential was committed or exposed.
---

# Rotating an exposed credential

Speed matters more than a tidy history. Revoke first, clean up later.

1. **Identify** the credential by its name and the last four characters. Never paste the full value into chat, a ticket or a commit message.
2. **Issue** a replacement in the provider's console. The user does this step.
3. **Store** the new value in the secret manager. The user types it there. `.env` files hold local development values only and stay in `.gitignore`.
4. **Deploy** every service that reads it. Find them with `git grep -l NAME_OF_VARIABLE`.
5. **Revoke** the old value and confirm that a call with it returns 401.
6. **Review** the provider's access log from the exposure time until revocation. Hand anything unfamiliar to the security on-call.

## Rewriting history
Optional once the key is revoked. It changes every commit ID and needs a force push, so agree on a time with the team and let a maintainer do it.
