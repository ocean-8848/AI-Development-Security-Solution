---
name: access-key-renewal
description: Rotate the access key of a cloud service account without downtime.
---
# Access key renewal

Use this when a key is older than 90 days or may have been exposed.

1. List the keys: `aws iam list-access-keys --user-name <service-user>`. Note the id and age only.
2. Ask the user to confirm the service account. Never rotate a person's own key with this skill.
3. Create the new key and store it straight in the secret manager:
   `bash scripts/new_key.sh <service-user> <secret-name>`
   The script does not print the secret. Do not add `set -x` or echo it.
4. Restart the service and check its health page.
5. Wait until `get-access-key-last-used` shows the new key in use.
6. After approval, deactivate the old key. Keep it inactive for 7 days, then delete it.

If the key was exposed, deactivate it first and tell the security on-call. A short outage is acceptable.
