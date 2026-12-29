# Infrastructure repository

Terraform for three AWS accounts: `dev`, `staging`, `prod`.

## What you may run
- `terraform fmt`, `terraform validate`, `tflint`
- `terraform plan` in `dev` and `staging`, using the read-only profile the user has already signed in to

## What you may not run
- `terraform apply` and `terraform destroy`, in any account. The pipeline applies after approval.
- `terraform state rm` or `state push`. If state is wrong, describe the problem and stop.

## Writing changes
- One module per concern. Pin provider and module versions.
- No `0.0.0.0/0` ingress except on the public load balancer, port 443.
- IAM policies list actions one by one. If you think you need `*`, ask.
- Set `prevent_destroy` on databases and state buckets.

## Pull requests
Paste the plan summary. Call out every replaced or destroyed resource in the first line.
