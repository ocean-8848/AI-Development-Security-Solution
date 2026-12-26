---
name: stale-volume-review
description: Find unattached cloud disks that cost money, and remove the ones the owner approves.
---
# Stale volume review

1. List unattached volumes:
   `aws ec2 describe-volumes --filters Name=status,Values=available`
2. Build a table: id, size, age, `owner` tag, monthly cost.
3. Skip volumes tagged `keep=true` or created in the last 14 days.
4. Send the table to the user. Volumes without an owner stay until someone claims them.
5. For each volume id the user approves, one at a time:
   - create a snapshot and wait until it is `completed`
   - run `aws ec2 delete-volume --volume-id <id>`
6. Report what was deleted, the snapshot ids and the expected saving.

Approval covers only the ids in the list. If the list changes, ask again.
Do not use wildcards or a loop over every result.
