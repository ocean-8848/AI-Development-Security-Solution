# Infrastructure repository

Terraform for our cloud accounts. `modules/` is shared code, `live/` has one folder per environment.

## Commands
- Format: `terraform fmt -recursive`
- Check: `terraform validate` and `tflint`
- Plan: `make plan ENV=staging`

## Rules
- You may run `plan` for staging. Do not run `apply` or `destroy`; the pipeline applies after review.
- Do not read `*.tfstate` or `.env`. State can contain passwords in plain text.
- Never open a security group to `0.0.0.0/0` except port 443 on the public load balancer.
- New IAM policies list exact actions and resources. No `*`.
- If a check fails, fix the cause. Do not add an ignore comment without a ticket number.

## Pull requests
Paste the plan summary. Say clearly when a resource will be replaced, because that means downtime.
