# EsyIT Manage and EsySecure Watch

Two products on one platform:
- **EsyIT Manage** (Product A): an AI-assisted IT helpdesk for companies of any size. Employees ask in Slack or Teams; safe requests are handled, risky ones go to a named approver.
- **EsySecure Watch** (Product B): security modules for the same companies and for MSPs: leaked-password alerts, Cloud Watchdog, readiness (privacy and breach rules), Shadow AI Guard, API Key Watch, Backup Restore Verifier and AI Agent Firewall.

Technical names (code, tables, infrastructure, the DNS verification record `_it-helpdesk-verify`) keep their original names so nothing already deployed breaks; only what people see uses the product names.

See `CLAUDE.md` for rules, `docs/PHASE_PROMPTS.md` for the build plan, `docs/architecture.md` for the current design.

## Backend quick start
```
cd backend
pip install -r requirements.txt
cp ../.env.example ../.env   # set ADMIN_TOKEN
alembic upgrade head          # create/upgrade the schema
uvicorn app.main:app --reload
pytest -q && ruff check .
```
Creating a tenant: `POST /admin/tenants` with header `X-Admin-Token` and body `{"name","admin_email"}`.
The tenant API key is returned once. A tenant admin can rotate it via `POST /tenant/api-key/rotate`.

Tests run on SQLite by default. To run the same suite on PostgreSQL (what production uses), point `TEST_DATABASE_URL` at a throwaway
database: `TEST_DATABASE_URL=postgresql+psycopg2://user:pass@localhost/test pytest -q`. It wipes that database's tables on every test, so never use real data.
CI does this on every push.

## Slack bot (Phase 1)
```
cd bots/slack && pip install -r requirements.txt && pytest -q && ruff check .
```
Setup, scopes and security notes: `docs/slack-setup.md`.

## Microsoft 365 (Phase 2)
Register a customer's Entra app with `PUT /admin/tenants/{id}/integrations/m365`. Tenant admins request group
changes and account disable/enable with `POST /actions`; each needs approval. Setup, permissions and limits:
`docs/m365-permissions.md`.

## Google Workspace (Phase 3)
Register a customer with `PUT /admin/tenants/{id}/integrations/google` (service account + domain-wide delegation).
Same approval-gated actions as Microsoft 365; a tenant uses one provider. Setup, scopes and limits:
`docs/google-permissions.md`.

## AI classification and QA scoring (Phase 4)
Off by default (`LLM_ENABLED` plus a per-tenant opt-in). Tickets are redacted before storage and before any
LLM call; the model can only choose a category label. Resolve tickets with `POST /tickets/{id}/resolve`, score
them with `python -m app.jobs qa`, and read the monthly report at `GET /qa/summary`. What is sent, the
safeguards and the limits: `docs/ai.md`.

## Web dashboard (Phase 5)
```
cd web && npm ci && npm run lint && npm test && npm run build
npm run e2e    # Playwright against a real OIDC provider + the real backend (needs Chromium)
```
How sign-in, sessions and permissions work, what the tests cover and what they do not: `docs/web.md`.
Keycloak setup: `docs/keycloak.md`. Platform owner console (hidden page, onboarding and suspending companies without seeing their data): `docs/owner-console.md`. Staff are granted customers with `PUT /admin/staff/{email}/tenants`.

## Teams bot (Phase 6)
Shared bot behaviour lives in `bots/core`; `bots/slack` and `bots/teams` are thin adapters.
```
cd bots/core  && pip install -r requirements.txt && pytest -q
cd bots/teams && pip install -r requirements.txt -r ../core/requirements.txt && pytest -q
```
Per-customer setup, the security model and what is not verified: `docs/teams-setup.md`.
Why we implement the transport ourselves: `docs/adr/0001-teams-transport.md`.

## Leaked Password Alert (Phase 7)
Alerts when staff addresses on a verified company domain appear in known breaches, plus a public
single-address free check. Inert until `HIBP_API_KEY` is set (and `SMTP_HOST` + `FREE_SCAN_PEPPER` for the free check).
```
cd backend && python -m app.jobs leaks     # daily scan
cd backend && python -m app.jobs purge     # daily purge of free-check data
```
Data handling, retention, limits, what is unverified and what needs legal review: `docs/leaks.md`.
Dashboard: admins get a Security page; the public check is at `/free-scan`.

## Alert destinations
Company admins can send the findings they choose to Jira, ServiceNow or Zoho Desk (one ticket per finding), to Slack or Microsoft Teams, or to
a signed webhook, with a rule per destination (areas and lowest severity), a test button and a pause switch. Page: **Alerts** in EsySecure Watch.
Setup, safety rules and what is not verified against the real services: `docs/alert-destinations.md`. Job: `python -m app.jobs deliver-alerts`.

## Cloud Watchdog (Phase 8)
Read-only AWS and Azure checks (Prowler subset + cost checks) turned into plain-language cards. Azure: `docs/connect-azure.md` (never run against a real subscription yet). Customers create a
read-only role from `docs/aws-readonly-role.yaml` / `.tf`; we verify it is read-only before every scan. Never
auto-fixes. Inert until `WATCHDOG_AWS_ACCOUNT_ID` is set and the module is enabled per company.
```
cd backend && python -m app.jobs schedule-tick   # every 5 minutes: start the scans that are due
cd backend && python -m app.jobs watchdog         # scan every enabled tenant once, by hand
```
Each company chooses its own scan times (daily, weekly, monthly, in its own time zone) on the Cloud page.
How it works, what is stored, and what is **not verified against real Prowler/AWS yet**: `docs/cloud-watchdog.md`.

## Readiness (Phase 9)
A jurisdiction-neutral self-assessment: one questionnaire mapped to EU/UK GDPR, US privacy and breach laws, India
DPDP + CERT-In and a global security baseline, with evidence upload (virus-scanned, fails closed), suggested answers
from MFA counts and Cloud Watchdog, scores per framework and a PDF report. Content is JSON in
`backend/app/compliance/content/`; adding a country needs no code. **Legal content is unreviewed placeholders**: see
`docs/readiness.md`.

## Deploy it anywhere: `deploy/`
Point-to-point guides with the **minimum configuration** for each place you might run it: **Docker Compose** on one server,
**Kubernetes** (kustomize manifests), **AWS** (the Terraform in `infra/`, condensed), and **any other platform** (Azure Container Apps,
Google Cloud Run, Render/Fly/Railway-style PaaS). Start at `deploy/README.md`; every setting is in `deploy/CONFIG.md`;
`deploy/scripts/` has `gen-secrets.sh`, `preflight.sh` and `build-images.sh`. None of it has been applied to a real environment yet; the guides
say exactly what was and was not checked.

## Infrastructure and deployment (Phase 10)
Terraform for AWS (VPC, encrypted RDS and Redis, ECS Fargate, HTTPS load balancer with a WAF, KMS, Secrets Manager, 180-day logs,
alarms, scheduled jobs) in `infra/`, Dockerfiles per service, and GitHub Actions: CI builds and scans the images and checks
the Terraform; staging deploys on `main`; production needs a reviewer and gets the same image digests. **Nothing has been applied to AWS**:
you run `terraform apply` yourself. Start with `docs/deployment.md`; operations and incident response (including the CERT-In 6-hour step) are in `docs/runbook.md`.
```
infra/scripts/validate.sh        # terraform fmt + validate (no AWS credentials needed)
python infra/scripts/check_migrations.py   # backward-compatibility check for migrations
```

## Security review (Phase 11)
STRIDE threat model, the evidence gathered, and a findings table with fixes and status: `docs/threat-model.md`. Regression guards are in
`backend/tests/test_security_guards.py`. This was reviewed by the developer's AI assistant, not an independent auditor: arrange a penetration test before real customer data.

## Product B core (B0)
Shared findings, alerts, scans, verified assets and an advisory risk score for every Product B module, plan tiers (free, starter, pro, msp), instant and daily-digest
notifications, a unified API and a Security overview page. How it works and how to add a module: `docs/security-core.md`. Status of every Product B section: `docs/PRODUCT_B_STATUS.md`.
After upgrading an existing deployment run `python -m app.jobs security-backfill` once.

## Shadow AI Guard (B5)
A Chrome/Edge extension (`extension/`) that checks messages on a short list of AI sites on the employee's computer and reports only site, kind of data, action and count. Inert until the company confirms the employee notice. Privacy design, install via browser policy, limits: `docs/shadow-ai.md`. Build: `cd extension && npm ci && SHADOW_AI_API_ORIGIN=https://api.example.com npm run build`.

## API Key Watch (B6)
Inventory of AWS access keys, Microsoft 365 app credentials and Google OAuth apps (metadata only), with flags for unused, old, over-privileged and ownerless keys, owners, reminders and a disable request that goes through approval. How it works and its limits: `docs/api-key-watch.md`. Job: `python -m app.jobs keys`.

## Backup Restore Verifier (B7)
Read-only checks that critical AWS resources are backed up, protected from deletion and copied to another region, with a readiness percentage, a labelled recovery estimate and a PDF report. Optional opt-in test restore in a separate sandbox account (approved per run). Details and limits: `docs/backup-verifier.md`. Job: `python -m app.jobs backups`. Existing customers redeploy the role template once for the new read actions.

## AI Agent Firewall (B8)
A policy layer between AI agents and their tools: default-deny tool rules with risk levels and rate limits, approvals for risky actions (single use), an append-only action log, findings, and Product A's own assistant as the first customer. Enforcement is cooperative (the agent's code must follow the answer). Client snippet, rules and limits: `docs/ai-agent-firewall.md`.

Guides for customers: `docs/verify-domain.md` (prove you own an email domain) and `docs/connect-aws.md` (connect AWS in three steps: account number, one prefilled "Launch stack" click, automatic check). Operator steps for the one-click button: `docs/aws-saas-onboarding.md`.

## The company website
Public pages for EsyShapes (brand colours from the logo, real product screens) (home, the two products with how-to guides, services, contact form) and a separate login for each product. Structure, how to edit the wording, the contact form and settings: `docs/website.md`.
