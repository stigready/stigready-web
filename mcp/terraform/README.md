<!-- SPDX-FileCopyrightText: 2026 StigReady -->
<!-- SPDX-License-Identifier: LicenseRef-StigReady-Proprietary -->
# mcp/terraform: the catalog MCP server on AWS Lambda

Phase 1: one Lambda function behind a public **function URL** (`https://<id>.lambda-url.us-east-1.on.aws/mcp`) in the
commercial seller account. Phase 2 (not here): CloudFront, `mcp.stigready.com`, ACM, Route 53, and any registry or
directory listing. Each of those needs the owner's OK.

| Resource | What it does |
|---|---|
| `aws_lambda_function.fn` | `stigready-catalog-mcp`, Node.js 22 (`nodejs22.x`), arm64, 256 MB, 15 s timeout, **reserved concurrency 5** (the hard cap on a public URL). No VPC, no environment variables, no secrets |
| `aws_lambda_function_url.fn` | `authorization_type = "NONE"`, `BUFFERED`, CORS `*` for GET/POST with the MCP headers |
| `aws_lambda_permission.url`, `.url_invoke` | the two public permissions a NONE function URL needs (InvokeFunctionUrl; InvokeFunction only via the function URL) |
| `aws_iam_role.fn` + `aws_iam_role_policy.logs` | trusted by `lambda.amazonaws.com` for this account only. It can only call `logs:CreateLogStream` and `logs:PutLogEvents` on its own log group |
| `aws_cloudwatch_log_group.fn` | `/aws/lambda/stigready-catalog-mcp`, **14-day retention**. Logs hold coarse metrics only |

Cost: at low traffic this fits in the Lambda free tier (requests and GB-seconds) and CloudWatch Logs' free ingest.
Reserved concurrency 5 caps the worst case. Logs are a few KB per thousand calls.

State uses the same pattern as the other StigReady roots: bucket `stigready-tfstate-<seller account id>`, `us-east-1`,
S3 native locking (`use_lockfile`), key `stigready-catalog-mcp/terraform.tfstate`, SSO profile `stigready`. This
repository is public, so the bucket name and the account ID are passed at init/plan time and are not committed.

## Variables

| Variable | Default | Notes |
|---|---|---|
| `seller_account_id` | none (required) | the seller account's 12-digit ID; `allowed_account_ids` refuses any other account |
| `aws_profile` | `stigready` | the owner's SSO profile for the seller account |
| `region` | `us-east-1` | |
| `function_name` | `stigready-catalog-mcp` | also names the role and log group |
| `package_path` | `../build/function.zip` | built by `../scripts/package.sh` |
| `runtime` / `architecture` | `nodejs22.x` / `arm64` | |
| `memory_mb` / `timeout_seconds` | `256` / `15` | |
| `reserved_concurrency` | `5` | 1 to 20 |
| `log_retention_days` | `14` | |

## Apply (owner)

From a checkout of `main` with Node 22+ and Terraform 1.10+ installed, signed in to the seller account
(`aws sso login --profile stigready`):

```bash
cd mcp
scripts/package.sh                       # npm ci from package-lock.json, writes build/function.zip (reproducible)
cd terraform
export SELLER_ACCOUNT_ID=<12-digit seller account id>
terraform init \
  -backend-config="bucket=stigready-tfstate-${SELLER_ACCOUNT_ID}" \
  -backend-config="key=stigready-catalog-mcp/terraform.tfstate" \
  -backend-config="region=us-east-1" \
  -backend-config="use_lockfile=true" \
  -backend-config="profile=stigready"
terraform plan -var="seller_account_id=${SELLER_ACCOUNT_ID}" -out=tfplan
terraform apply tfplan
terraform output -raw mcp_endpoint       # https://<id>.lambda-url.us-east-1.on.aws/mcp
```

The first plan should show 7 resources to add: the function, function URL, two permissions, role, role policy and log
group. Check it from any MCP client, or with the repo's e2e script:

```bash
cd .. && node scripts/e2e.mjs "$(terraform -chdir=terraform output -raw mcp_endpoint)"
```

To update the code later, rerun `scripts/package.sh`, then plan and apply. `source_code_hash` changes only when the zip does.
To remove everything, run `terraform destroy -var="seller_account_id=${SELLER_ACCOUNT_ID}"`.

Checks run on the box (no AWS): `terraform fmt -check`, `terraform init -backend=false`, `terraform validate`. CINC
`web-mcp-terraform` holds the invariants: public URL with no auth, a concurrency cap, short retention, a logs-only
role, an empty backend block, no account ID in the files, and no CloudFront, Route 53 or ACM.
