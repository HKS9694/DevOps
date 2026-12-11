# AWS (managed setup with Terraform)

The full managed setup already exists in [`infra/`](../../infra): VPC, WAF, load balancer, ECS Fargate services, RDS PostgreSQL, Redis,
S3, KMS, logging, alarms, scheduled jobs and an isolated container per cloud scan. This page is the shortest correct path through
it. The long version with every decision and limit is [`docs/deployment.md`](../../docs/deployment.md).

> **Never applied.** The Terraform passes `fmt`, `validate` and static checks, but it has never been planned or applied against a
> real AWS account. Do the first staging apply in a low-risk account with a budget alert on, and treat it as the real test.

## What you need
- An **AWS account** and a person who can create IAM roles, VPCs and databases for the first apply.
- **Terraform 1.6+**, the **AWS CLI**, and (for the manual path) **Docker**.
- A **domain** you control (any DNS provider), and an **ACM certificate** in the same region covering `app.<domain>`.
- An **OpenID Connect identity provider** ([`docs/keycloak.md`](../../docs/keycloak.md)).
- A **GitHub repository** for the automatic deploys (recommended), or use the manual path below.

## Minimum configuration (`infra/envs/<env>/<env>.tfvars`, copied from `example.tfvars`)
```hcl
region          = "ap-south-1"                      # Mumbai keeps data and logs in India; use a US region for a US environment
app_host        = "app.example.com"
certificate_arn = "arn:aws:acm:ap-south-1:111111111111:certificate/..."
oidc = {
  issuer    = "https://login.example.com/realms/helpdesk"
  audience  = "it-api"
  jwks_url  = "https://login.example.com/realms/helpdesk/protocol/openid-connect/certs"
  client_id = "it-web"
}
services_enabled  = false                           # leave false until the secrets are set and the first images are pushed
alert_emails      = ["oncall@example.com"]          # each address must confirm the subscription
github_repository = "your-org/your-repo"            # who may deploy through GitHub Actions; empty creates no deploy role
```
Everything else has a default (instance sizes, retention, multi-AZ for production). Secrets are never in this file.

## Steps (staging first)
1. **State storage, once, by hand:** a private, versioned, encrypted S3 bucket and a DynamoDB lock table. Copy `infra/envs/staging/backend.hcl.example` to `backend.hcl` and fill it in.
2. **Certificate:** request the ACM certificate and validate it in DNS.
3. **Settings:** `cp infra/envs/staging/example.tfvars infra/envs/staging/staging.tfvars` and edit it (above).
4. **Create the infrastructure** (a person, never CI):
   ```
   cd infra/envs/staging
   terraform init -backend-config=backend.hcl
   terraform plan -var-file=staging.tfvars        # read it
   terraform apply -var-file=staging.tfvars
   ```
   Note the outputs: `alb_dns_name`, `repository_urls`, `deploy_role_arn`, `image_pull_role_arn`.
5. **DNS:** point `app.<domain>` at `alb_dns_name` (CNAME or alias).
6. **Secrets** (the Secrets Manager entries exist but are empty). Generate with `deploy/scripts/gen-secrets.sh`, then for each:
   ```
   aws secretsmanager put-secret-value --secret-id it-helpdesk-staging/ADMIN_TOKEN --secret-string "<value>"
   ```
   Required: `ADMIN_TOKEN`, `ENCRYPTION_KEY` (**back it up**), `BOT_SERVICE_TOKEN` (legacy: still read at start-up, any random 32+ characters), `AUTH_SECRET`, `FREE_SCAN_PEPPER`. From other services: `OIDC_CLIENT_SECRET`, `HIBP_API_KEY`, `SMTP_PASSWORD` (a placeholder is fine if the feature is off). The database password and Redis token are created by Terraform; you do not set them.
7. **Images and the first release.** Pick one:
   - **GitHub Actions (recommended).** In the repository settings create the environments `staging` and `production` (add required reviewers to production) and these variables: `AWS_REGION`, `STAGING_NAME`, `PROD_NAME`, `STAGING_APP_HOST`, `PROD_APP_HOST`, `AWS_DEPLOY_ROLE_ARN_STAGING`, `AWS_DEPLOY_ROLE_ARN_PROD`, `AWS_IMAGE_PULL_ROLE_ARN_STAGING` (the role ARNs are Terraform outputs). Run the **Deploy** workflow: it builds, pushes, migrates and updates the services. After a push to `main` passes CI, staging deploys by itself and production waits for a reviewer.
   - **Manual.** Build and push the three images to the ECR repositories from `repository_urls`, write `images.json` (`api`, `web`, `watchdog-scanner` mapped to `registry/repo@sha256:...`), then
     `python infra/scripts/ecs_deploy.py --name it-helpdesk-staging --region ap-south-1 --images images.json --smoke-url https://app.<domain>/login`.
   While `services_enabled = false` the services have zero tasks, so this first run registers the task definitions and runs the migration.
8. **Start the services:** set `services_enabled = true` in your tfvars and `terraform apply -var-file=staging.tfvars` again.
9. **Connect the outside world:** identity provider redirect `https://app.<domain>/auth/callback`.
10. **Set up the owner and create the first company.** Add `OWNER_EMAILS` (your email) and `OWNER_CONSOLE_PATH` (from `deploy/scripts/gen-secrets.sh`; keep it private) to `app_env` in your tfvars and apply again, so the api and the dashboard get them. Create the role `platform-owner` for yourself in your identity provider, with MFA ([`docs/keycloak.md`](../../docs/keycloak.md)). Open `https://app.<domain>/<OWNER_CONSOLE_PATH>` and choose **Onboard a company** ([`docs/owner-console.md`](../../docs/owner-console.md)). Command-line fallback (the api is private: run this from inside the VPC, for example with an ECS Exec session into the api task, never from the internet):
    ```
    curl -s -X POST http://localhost:8000/admin/tenants -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" \
         -d '{"name":"Your Company","admin_email":"you@yourcompany.com","admin_name":"Your Name"}'
    curl -s -X PUT http://localhost:8000/admin/tenants/1/plan -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" -d '{"plan":"pro"}'
    ```
11. **Smoke test** by hand (sign in as a company admin, open Overview, Cloud and Alerts, start a scan and see it finish), confirm the alarm emails arrive, run the price refresh once (`aws ecs run-task` with command `python -m app.jobs refresh-prices`, or trigger the scheduler's `prices` rule; the task role already has `pricing:GetProducts`), and look at Cost Explorer after a day.
12. **Production** is the same folder `infra/envs/prod` with its own state, tfvars and secrets (multi-AZ, two NAT gateways, 35-day backups).

## AWS checks for your customers
Terraform already sets `WATCHDOG_AWS_ACCOUNT_ID` to the account it is applied in, so customers' read-only roles trust that account: give them [`docs/connect-aws.md`](../../docs/connect-aws.md). Each scan runs in its own Fargate container (Prowler only, no database access). Azure checks need nothing extra on your side ([`docs/connect-azure.md`](../../docs/connect-azure.md)); the Terraform change that lets the scanner read its one-time input object is already in `infra/modules/ecs`.

## What it costs (order of magnitude only, not measured)
Roughly USD 150 to 250 a month for staging and 450 to 800 for production before data transfer: NAT gateways, RDS, the ClamAV task and VPC endpoints are the big items. Set `monthly_budget_usd` so the first bill is not a surprise.

## Day to day
Merge to `main`; CI passes; staging deploys automatically; production waits for a reviewer and receives the same image digests. Infrastructure changes are Terraform plans that a person applies. Known limits (open egress, plain HTTP inside the VPC, single region, no queue-length alarm) are listed in [`docs/deployment.md`](../../docs/deployment.md).
