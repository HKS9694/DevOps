# Deploying EsySecure Watch

Start here. This folder tells you, step by step, how to run EsySecure Watch on AWS, on Kubernetes, on a single server, or on any other container platform, with the **minimum configuration** that works,
and how to **upgrade** a deployment that still has the old two-product version (EsyIT Manage and the Slack/Teams bots now live in their own repository, HKS9694/Esy-IT, and are not deployed from here).

> **Honest status.** Nothing in this folder has been applied to a real environment (not applied, not tested end to end). What was checked in the session that wrote it: the backend and the dashboard were run locally with the settings below
> (marked **checked**), the whole test suites pass (they read every file and script in this folder), every Kubernetes manifest parses, and every Terraform module passes `fmt` and `validate`. What was **not** checked:
> building the Docker images, starting the compose or Kubernetes setups, and any `terraform plan` or `apply` against a real AWS account. Treat your first deploy as the real test, in a throwaway environment, before real customer data goes in.

## Pick your platform
| You have | Use | Guide |
|---|---|---|
| One server or VM (any provider), or a laptop to try it | Docker Compose | [`docker-compose/`](docker-compose/README.md) |
| A Kubernetes cluster (EKS, AKS, GKE, k3s, on-prem) | Kustomize manifests | [`kubernetes/`](kubernetes/README.md) |
| An AWS account and you want the full managed setup | Terraform (already in `infra/`) | [`aws/`](aws/README.md) |
| Azure Container Apps, Google Cloud Run, Render, Fly.io, Railway, a plain VM with systemd | The same containers, your platform's way | [`other-platforms/`](other-platforms/README.md) |

Every guide uses the same building blocks, the same settings ([`CONFIG.md`](CONFIG.md)) and the same first-run steps (below).

## What you are deploying
| Part | Image / command | Port | Health | Public? | Needed? |
|---|---|---|---|---|---|
| **PostgreSQL 16** | managed database or `postgres:16` | 5432 | n/a | **No** | **Yes** |
| **api** | `backend/Dockerfile`, default command (`uvicorn app.main:app`) | 8000 | `/healthz` (alive), `/readyz` (database answers) | **No, never** | **Yes** |
| **web** (dashboard and company website) | `web/Dockerfile` | 3000 | `/login` | **Yes**, HTTPS | **Yes** |
| **migrate** (runs once per release, before the api) | backend image, `alembic upgrade head` | n/a | exit code 0 | No | **Yes** |
| **worker** + **Redis** (background scans, schedules) | backend image, `python -m app.worker` | n/a | n/a | No | For scans from the dashboard, scan schedules and breach scans |
| **scheduler** (starts scheduled scans and daily jobs) | backend image, `python -m app.jobs <job>` | n/a | exit code | No | If you use schedules or leaked-password alerts |
| **Prowler** (AWS and Azure security checks) | **not in the backend image**: see below | n/a | n/a | No | Only for those security checks |
| ClamAV + an evidence store | `clamav/clamav`, S3 bucket | 3310 | n/a | No | Only for readiness evidence uploads |

Rules that hold on every platform:
1. **The api is never reachable from the internet.** Only the dashboard calls it, over a private network.
2. **Put HTTPS in front of the dashboard.** The dashboard's session cookie is `__Host-` prefixed and needs HTTPS (`APP_URL` starting with `https://`). Plain HTTP only works on `localhost` for trying things.
3. **Run `migrate` before starting a new api version.** Migrations are written to be backward compatible, so the old api keeps working during the change.
4. **Never put secrets in images, git, tickets or chat.** Use your platform's secret store (or the `.env` file on a single server, readable only by you).
5. **Prowler is not in the backend image.** Cost checks, the Microsoft 365 posture checks (when built) and everything else work without it. The AWS and Azure *security* checks need Prowler: either build [`docker/worker-with-prowler.Dockerfile`](docker/worker-with-prowler.Dockerfile) and use it for the worker, or on AWS use the isolated scanner task from `infra/`. Without it a scan reports `runner_unavailable` for the security part and still finishes the rest.

## Minimum configuration
Three levels. Everything else in [`CONFIG.md`](CONFIG.md) is optional.

**Level 1: the backend alone** (**checked**: ran `alembic upgrade head`, `/healthz` and `/readyz` returned 200, `/admin/*` returned 401 without the token and created a tenant with it)
```
DATABASE_URL     postgresql+psycopg2://USER:PASSWORD@HOST:5432/DBNAME      (or DB_HOST, DB_USER, DB_PASSWORD, DB_NAME, DB_SSLMODE)
ADMIN_TOKEN      long random string
ENCRYPTION_KEY   Fernet key   (generate with scripts/gen-secrets.sh)
```

**Level 2: backend and dashboard** (**checked**: the dashboard needs **all five** dashboard settings; with fewer, even the public home page returns an error)
```
Backend:   the three above, plus the OIDC settings below
Dashboard: BACKEND_URL     where the dashboard reaches the api, e.g. http://api:8000
           APP_URL         the public address, e.g. https://app.example.com
           AUTH_SECRET     32+ random characters
           OIDC_ISSUER     your identity provider, e.g. https://login.example.com/realms/helpdesk
           OIDC_CLIENT_ID  e.g. it-web      (OIDC_CLIENT_SECRET too, for a confidential client)
Backend OIDC: OIDC_ISSUER (same value), OIDC_AUDIENCE (e.g. it-api), OIDC_JWKS_URL (if not Keycloak's default path)
```
Signing in needs an **OpenID Connect identity provider** (Keycloak is documented in [`docs/keycloak.md`](../docs/keycloak.md)). The website pages render without a reachable provider; signing in does not.

**Level 3: add what you use**
| To turn on | Add |
|---|---|
| Scans from the dashboard and schedules | A worker and `REDIS_URL` (without Redis the api runs the scan inside the request, for local development only) |
| Emails (alerts, daily digest, free breach check, enquiries) | `SMTP_HOST`, `SMTP_FROM`, `SMTP_USER`, `SMTP_PASSWORD`, `PUBLIC_WEB_URL` |
| Leaked-password alerts | `HIBP_API_KEY` (check the provider's terms first) |
| Owner console (hidden page to onboard and manage companies) | `OWNER_EMAILS` on the api, `OWNER_CONSOLE_PATH` on the dashboard, the `platform-owner` role in your identity provider |
| Alerts to Slack, Teams, Jira, ServiceNow, Zoho Desk or a webhook | Nothing on the server: each company adds its own destinations on the **Alerts** page. Delivery runs inside the 5-minute schedule check and the scan jobs; `ALERT_MAX_ATTEMPTS` (5) is optional. The api and worker must be able to reach the internet over https |
| Cost estimate (Cloud page, Cost tab) | The worker and the jobs need AWS credentials that may call `pricing:GetProducts` (AWS's free public price list), and the monthly `refresh-prices` job must have run once. Without it a small bundled US East list is used and other regions say "price not in our list yet" |
| AWS checks | `WATCHDOG_AWS_ACCOUNT_ID` and AWS credentials for the **api and the worker** (the api runs "Check role", the worker runs scans); they may only `sts:AssumeRole` ([`docs/connect-aws.md`](../docs/connect-aws.md)) |
| Azure checks | Nothing extra on your side; the customer connects their own app ([`docs/connect-azure.md`](../docs/connect-azure.md)) |

Generate the random values with `scripts/gen-secrets.sh` and check a settings file with `scripts/preflight.sh` before you start.

## First run, on any platform (do these in order)
1. **Build the images** (`scripts/build-images.sh`) and push them to a registry your platform can pull from. Or let the compose guide build them on the server.
2. **Create the database** (PostgreSQL 16, TLS on if it is not on a private network) and a user that owns it.
3. **Create the settings** (`scripts/gen-secrets.sh` prints values; put them in your secret store). Run `scripts/preflight.sh` on the file if you use one. On one server, run `scripts/check-docker.sh` first: it catches Docker installed from snap (which cannot read `/opt` and `/root`), an old Compose and a stopped daemon. If the first start fails, the Docker Compose guide has an "If something goes wrong" table.
4. **Run `migrate`** once (`alembic upgrade head`). It must finish with exit code 0.
5. **Start the api**, then **web**. Check `/healthz` and `/readyz` on the api and `/login` on the dashboard.
6. **Put HTTPS and your domain in front of the dashboard** and set `APP_URL` to that address. In your identity provider add the redirect URL `https://<APP_URL host>/auth/callback`.
7. **Set up the owner (you).** The owner console is the page where you onboard and manage companies without seeing their data ([`docs/owner-console.md`](../docs/owner-console.md)):
   1. In your identity provider create the realm role `platform-owner`, give it **to yourself only**, and require a second factor (MFA) for your account ([`docs/keycloak.md`](../docs/keycloak.md)).
   2. Set `OWNER_EMAILS` (your own email) on the api, and `OWNER_CONSOLE_PATH` on the dashboard (`scripts/gen-secrets.sh` prints one). Restart both. Keep the path private like a password: never link it or put it anywhere public.
   3. Open `https://<APP_URL host>/<OWNER_CONSOLE_PATH>`, sign in, and choose **Onboard a company**. A wrong path or a different account shows an ordinary "not found" page.
   Without these two settings the console is off. Then skip to step 9, or use the command line (step 8).
8. **Or create the first company from the command line** (fallback; the api is private, so run it from inside the network or through a temporary tunnel; do not expose it). The script discards the company's api key on purpose:
   ```
   ADMIN_TOKEN=<value> scripts/onboard-company.sh http://API:8000 "Your Company" you@yourcompany.com pro
   ```
   The same thing by hand:
   ```
   curl -X POST http://API:8000/admin/tenants -H "X-Admin-Token: $ADMIN_TOKEN" -H "Content-Type: application/json" \
        -d '{"name":"Your Company","admin_email":"you@yourcompany.com","admin_name":"Your Name"}'
   ```
   The answer contains an `api_key` for that company: it is shown once, keep it in your password vault. The admin email must be a verified user in your identity provider.
   **Switch on the products:** in the console choose the plan on the company's page, or `PUT /admin/tenants/{id}/plan` with `{"plan":"pro"}` (same header). Plans: `free`, `starter`, `pro`, `msp`.
9. **Sign in** to the dashboard as that admin and look at Settings. (Employees of a company see a "company administrators only" page: EsySecure Watch is for administrators.)
10. **Start the worker and the scheduled jobs** (table below). Without the worker, scans started from the dashboard run inside the request (development only); without the `schedule-tick` job, no scheduled scan and no alert destination delivery happens.
11. **Run the price refresh once by hand** so the Cost estimate has prices for the regions your customers use: `python -m app.jobs refresh-prices` (one-off task on your platform). It prints a status per cloud; it needs outbound https and AWS credentials with `pricing:GetProducts`.
12. **Onboard the first customer's clouds.** AWS: give the customer the role stack link ([`docs/aws-saas-onboarding.md`](../docs/aws-saas-onboarding.md): set `WATCHDOG_AWS_ACCOUNT_ID` and, for the one-click button, `WATCHDOG_TEMPLATE_URL`); Azure: they connect their own app ([`docs/connect-azure.md`](../docs/connect-azure.md)).
13. **Optional: alert destinations.** In the dashboard, Alerts, add Slack/Teams/Jira/ServiceNow/Zoho Desk/webhook and press **Send test** ([`docs/alert-destinations.md`](../docs/alert-destinations.md)).
14. **Smoke test:** sign in as the company admin; open Overview, Cloud (Setup, then Findings and Cost after a scan), Alerts and Approvals. Start a scan from the Cloud page and see it finish.
15. **Set up backups** (below) and alarms on `/readyz`, on the worker not running and on the scheduled jobs failing.

## Scheduled jobs (every platform needs these)
All run the api image as `python -m app.jobs <name>`. Each is safe to run twice. Times are suggestions in UTC.
| Job | When | What it does | Needed for |
|---|---|---|---|
| `schedule-tick` | every 5 minutes | Starts the scans that are due, delivers queued alerts to the companies' destinations and retries failed ones | scan schedules, alert destinations |
| `leaks` | daily 02:30 | Breach lookups for verified company domains | leaked-password alerts (`HIBP_API_KEY`) |
| `keys` | daily 03:30 | API key inventory | API Key Watch |
| `backups` | daily 03:45 | Backup checks | Backup Restore Verifier |
| `purge` | daily 04:00 | Deletes expired data | always |
| `security-daily` | daily 05:30 | Daily digest email, risk score, delivery of queued emails | emails (`SMTP_*`) |
| `refresh-prices` | monthly (1st, 03:00) | Refreshes the public price lists for the Cost estimate | Cost tab |
| `deliver-alerts` | on demand | Sends queued alert-destination messages now (the 5-minute tick already does) | troubleshooting |
Where they live: AWS `infra/modules/scheduler` (EventBridge, already includes all of them), Kubernetes [`kubernetes/cronjobs.yaml`](kubernetes/cronjobs.yaml), Compose [`docker-compose/cron.example`](docker-compose/cron.example) plus the `scheduler` service, other platforms [`other-platforms/`](other-platforms/README.md) (cron/timer examples).

## Upgrading a deployment that still runs the combined (two-product) version
Do this once, in a staging copy first. The database change is additive.
1. **Back up the database** and `ENCRYPTION_KEY`.
2. **Deploy the new images** the normal way (build, `migrate`, roll api, web, worker). `migrate` applies 0028 to 0031 (alert destinations, price lists, cost estimates, approvals without tickets, an email outbox). Nothing is dropped: the old helpdesk tables (`tickets`, `notifications`, `slack_workspaces`, `teams_*`...) stay in the database, unused.
3. **Stop and delete the bots:** the Slack and Teams deployments/services (Kubernetes: `kubectl -n esyshapes delete -f optional/slack.yaml -f optional/teams.yaml -f optional/bots-ingress.yaml` using the *old* files; Compose: `docker compose --profile slack --profile teams down`; AWS: `terraform plan` will show the two ECS services, target groups, listener rules and ECR repositories being **destroyed**, and `bots_host` going away: read the plan, then apply), and remove `bots.<domain>` from DNS and the certificate.
4. **Pending helpdesk approvals** that were still waiting when you upgraded cannot be decided any more (the helpdesk is gone): ask the people to raise them again in EsyIT Manage (Esy-IT repository).
5. **Customers' AWS role stacks:** ask each connected customer to update their stack once with the new template (adds `ce:GetCostForecast`, `ec2:DescribeNatGateways`, `elasticloadbalancing:DescribeLoadBalancers`, `lambda:ListFunctions`). Until then the Cost tab shows no forecast; everything else keeps working.
6. **Worker credentials:** the worker (and the `refresh-prices` job) need `pricing:GetProducts`; Terraform adds it, other platforms: add it to the IAM user/role you use.
7. **Clean up later:** `BOT_SERVICE_TOKEN` and `SLACK_SIGNING_SECRET` are no longer used; delete them from your secret store when convenient. Dropping the unused helpdesk tables is a separate, deliberate step (it deletes ticket data for good).

Playbook for adding a customer after the platform runs: [`docs/onboarding-a-company.md`](../docs/onboarding-a-company.md).

## Back these up
1. **The database** (daily snapshot or `pg_dump`; test a restore).
2. **`ENCRYPTION_KEY`.** Losing or changing it makes every stored customer credential (Microsoft 365 and Google connections, Azure app secrets, alert-destination tokens and webhook addresses) unreadable. Keep a copy in your password vault. Rotation is a two-step procedure in [`docs/runbook.md`](../docs/runbook.md).
3. **Your other secrets** (`ADMIN_TOKEN`, `AUTH_SECRET`, `OWNER_CONSOLE_PATH`, identity-provider client secret): they can be regenerated, but write down where they live.

## Updating
Build new images, run `migrate`, roll the api, then the web and the worker. Roll back by deploying the previous image tags; because migrations are backward compatible the database does not need rolling back for one version.

## What this folder does not do
No Terraform for platforms other than AWS, no managed-database provisioning (create it yourself), no TLS certificates (use your platform's, a load balancer, or a reverse proxy such as Caddy or nginx with Let's Encrypt), and no autoscaling settings.
