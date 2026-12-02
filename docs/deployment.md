# Deployment guide (AWS)

Running somewhere else, or want the shortest path with the minimum settings? See [`deploy/`](../deploy/README.md) (Docker Compose, Kubernetes, AWS summary, other platforms). This page is the long AWS version.

**Nothing in this repository has been applied to AWS.** The Terraform passes `fmt` and `validate` and has static
checks, but it has never been planned or applied, the Docker images have never been built in the environment that
wrote them (CI builds them), and Prowler, ClamAV, WAF and IAM behaviour are written from documentation. Treat the first
staging apply as the real test, in a throwaway or low-risk account, with a budget alert on.

## Shape of an environment
```
internet -> WAF -> ALB (HTTPS) --app.<domain>--> web (dashboard)  --private--> api --> RDS Postgres
                                |                                              |--> Redis (job queue) <-- worker
                                +--bots.<domain>/teams/* --> teams bot ---------+--> S3 evidence (KMS) <-- clamav (virus scan)
                                +--bots.<domain>/slack/* --> slack bot ---------+
EventBridge Scheduler -> one-off tasks: breach scan, cloud scans, purge, quality scoring
worker -> one Fargate task per cloud scan (Prowler only) -> assumes the customer's read-only role
```
- The API is **not** reachable from the internet. The dashboard and the bots call it through private service discovery.
- Everything runs in private subnets without public IPs. Only the load balancer and NAT sit in public subnets.
- One KMS key per environment encrypts the database, cache, evidence, logs, secrets and images.
- Logs (application, WAF, VPC flow, database) are kept **180 days**, encrypted. Load balancer access logs are kept 180 days (S3-managed encryption: the service cannot use a customer key).
- Terraform layout: `infra/modules/*` (network, security, data, edge, ecs, observability, scheduler, registry, cicd), `infra/stack` (one whole environment), `infra/envs/staging` and `infra/envs/prod` (settings that differ).
  Production is multi-AZ with two NAT gateways, a replica cache and 35-day backups; staging is single-AZ and cheaper.

## First deploy: in this order
1. **State backend (once, by hand).** An encrypted, versioned, private S3 bucket and a DynamoDB lock table. Copy `envs/<env>/backend.hcl.example` to `backend.hcl`.
   The Terraform state contains the generated Redis token: keep the bucket private and restrict who can read it.
2. **Certificate and names.** Issue an ACM certificate (same region) for `app.<domain>` and `bots.<domain>` and validate it in DNS. You provide the certificate ARN.
3. **Variables.** Copy `envs/<env>/example.tfvars` to `<env>.tfvars` (git-ignored). Leave `services_enabled = false`.
4. **Plan and apply** (a person, never CI): `terraform init -backend-config=backend.hcl`, `terraform plan -var-file=<env>.tfvars`, review, `terraform apply`.
   Note the outputs: `alb_dns_name` (point both host names at it: CNAME or alias), `repository_urls`, `deploy_role_arn`, `image_pull_role_arn`, `nat_public_ips`.
5. **Set the secrets** (Secrets Manager entries exist but are empty). Generate strong values; never put them in chat, tickets or git:
   | Secret | What it is |
   |---|---|
   | `ENCRYPTION_KEY` | Fernet key: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. **Losing or changing it makes stored customer integration credentials unreadable.** Back it up in your password vault |
   | `ADMIN_TOKEN`, `BOT_SERVICE_TOKEN`, `AUTH_SECRET`, `FREE_SCAN_PEPPER` | long random strings (32+ characters) |
   | `OIDC_CLIENT_SECRET` | from your identity provider |
   | `SLACK_SIGNING_SECRET` | from the Slack app |
   | `ANTHROPIC_API_KEY`, `HIBP_API_KEY`, `SMTP_PASSWORD` | from those providers (leave a placeholder if the feature is off) |
   `aws secretsmanager put-secret-value --secret-id it-helpdesk-<env>/ADMIN_TOKEN --secret-string "$(openssl rand -base64 48)"`.
   The database password and the Redis URL are created by AWS and Terraform; you do not set them.
6. **GitHub setup** (repository Settings): environments `staging` and `production` (add **required reviewers** to production); repository variables
   `AWS_REGION`, `STAGING_NAME`, `PROD_NAME`, `STAGING_APP_HOST`, `PROD_APP_HOST`, `AWS_DEPLOY_ROLE_ARN_STAGING`, `AWS_DEPLOY_ROLE_ARN_PROD`, `AWS_IMAGE_PULL_ROLE_ARN_STAGING`
   (the role ARNs come from the Terraform outputs; set `github_repository` in your tfvars first).
7. **First images.** Run the Deploy workflow for staging (it builds, pushes and migrates). While `services_enabled = false` the services have zero tasks, so the first
   deploy registers task definitions and runs the migration; then set `services_enabled = true` and `terraform apply` to start them.
8. **Connect the outside world.** Identity provider (redirect URL `https://app.<domain>/auth/callback`, audience and JWKS URL as in your tfvars), the Slack app request URL
   `https://bots.<domain>/slack/events`, and Teams bot messaging endpoints `https://bots.<domain>/teams/<bot_key>/messages`.
9. **Smoke test by hand** (sign in, raise a ticket, approve it), confirm alarms email you, and check the cost explorer after a day.

## Day to day
- **Deploy:** merge to `main`; CI passes; staging deploys automatically; production waits for a reviewer, then receives the same image digests.
- **What a deploy does:** snapshot (production), run migrations as a one-off task, update services, fail if a service rolled itself back, smoke test.
- **Migrations must be backward compatible** (expand, then contract in a later release); CI blocks destructive ones unless a reviewer marks them.
- **Changing infrastructure:** edit Terraform, review the `plan` output, a person applies.
- **Image refreshes:** ClamAV uses an upstream image (`clamav/clamav`); mirror it into your registry before production (Docker Hub rate limits) and keep Prowler's pinned version current.

## Rough monthly cost (estimates only, before data transfer and usage)
These are order-of-magnitude figures from public list prices that I could not check against your account or region. Staging: roughly USD 150 to 250 (one NAT gateway, small RDS and Redis, minimal tasks, VPC endpoints,
ClamAV's 4 GB task). Production: roughly USD 450 to 800 (two NATs, Multi-AZ RDS, replica cache, more tasks, WAF, logs). Biggest items: NAT gateways, RDS, the ClamAV task, VPC endpoints.
Set `monthly_budget_usd` so the first bill is not a surprise.

## Known limits and decisions (revisit before real customers)
- **Egress is open** (tasks can reach any internet host). Tightening to an allow-list (identity providers, Anthropic, HIBP, Slack, Microsoft, Google, package registries, customers' SMTP) is a follow-up; see the runbook.
- **Traffic inside the VPC is plain HTTP** (web to API, bots to API). It stays on private subnets with security groups; add TLS (service mesh or sidecar) if your risk assessment requires it.
- **One security group for all tasks**, with only ports 8000 and 3310 open between them. Per-service groups are a hardening step.
- **Single region.** `ap-south-1` keeps data and logs in India (CERT-In log location). A US environment is a copy of the stack with US-region variables; cross-region disaster recovery is not built.
- **`ENCRYPTION_KEY` rotation** is a two-step procedure with a re-encryption job (`docs/runbook.md`); backups taken before the rotation still hold values under the old key.
- **No alarm on the job queue length** (RQ keeps it in Redis, not CloudWatch). Watch the worker and scheduled-task logs.
- **Organisation-level audit logging** (CloudTrail with 180-day retention in India, GuardDuty, Config) is account setup outside this repository; do it before launch.
- **Trivy's policy scan was written without being run** (it could not be installed where this was authored). If the first CI run reports other findings, review each on its merits before adding to `.trivyignore`.
