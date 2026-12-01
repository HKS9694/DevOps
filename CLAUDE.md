# CLAUDE.md — AI Managed IT + AI-era Security Platform

Put this file in the repo root. Claude Code reads it at the start of every session.

## What we are building
One platform, two products:
- **Product A — AI Managed IT Service (product name: EsyIT Manage):** an AI L1 helpdesk for small/mid companies (10–200 employees, mainly US/UK, cloud-first: Microsoft 365 or Google Workspace). Employees raise IT requests in Slack/Teams; the AI classifies, resolves safe ones itself, and routes risky ones (password reset, access grants) through manager approval. Every ticket gets an AI quality score for a monthly client report.
- **Product B — AI-era Security Platform (product name: EsySecure Watch):** modules for the same tenants and for MSPs. Build order: (1) Leaked Password Alert, (2) Cloud Watchdog (read-only AWS checks), (3) DPDP Act + CERT-In readiness checklist for Indian SMBs. Later: Shadow AI Guard (browser extension), Backup Restore Verifier, AI Agent Firewall.

The starting skeleton already exists in `backend/` (FastAPI, multi-tenant, approval-based password reset, audit log, tests). Build on it; do not rewrite it from scratch.

## Hard rules (never break)
1. **No risky action without approval.** Password resets, access grants, deletions, bulk actions always go through an `ActionRequest` with a named approver, expiry, and no self-approval. If no approver exists, escalate to a human.
2. **Identity check before any reset.** Never trust "I am X" in chat. Approval must come from the requester's manager or a second channel.
3. **Never store or log secrets.** No passwords, tokens, API keys or breach-data plaintext in DB, logs, audit entries or error messages. Prefer sending users a provider-hosted reset link (e.g. M365 SSPR) over setting passwords.
4. **Tenant isolation everywhere.** Every query on business tables filters by `tenant_id`. Add a test for isolation on every new endpoint.
5. **Audit everything.** Every state change writes an `AuditLog` row in the same transaction. Audit log is append-only.
6. **Least privilege for integrations.** Cloud Watchdog uses read-only IAM roles only. Request the smallest OAuth scopes. Never write to customer systems outside the approval flow.
7. **Data sources must be legal.** Leaked-credential data only from licensed/public APIs. Never scrape criminal forums or buy dumps. Never bypass CAPTCHAs or rate limits.
8. **No employer material.** This is a personal project. Never use code, documents, workflows, client names or data from the developer's employer.
9. **No "100% secure" or compliance-guarantee claims** in UI text or docs. Use "readiness", "risk score", "advisory".

## Tech stack (do not change without asking)
- Backend: Python 3.12, FastAPI, SQLAlchemy 2.x, Pydantic v2, Alembic for migrations
- DB: PostgreSQL (SQLite allowed only in tests/local quick start), Redis + RQ for background jobs
- Frontend: Next.js (App Router) + TypeScript + Tailwind, in `web/`
- Bots: Slack Bolt for Python, Microsoft Bot Framework / Teams SDK
- Identity APIs: Microsoft Graph, Google Admin SDK (Directory API)
- AI: LLM via API with tool calling; rule-based classifier stays as fallback
- Workflows: n8n (self-hosted) for glue, not for core logic
- Infra: Docker, Terraform (AWS, Mumbai + US region), GitHub Actions CI
- Security tooling: Prowler (Cloud Watchdog), Trivy + Semgrep in CI

## Repo layout
```
backend/   FastAPI app, workers, tests
web/       Next.js dashboard
bots/      Slack and Teams bot services
infra/     Terraform + deployment
docs/      Architecture notes, ADRs, runbooks
```

## How to work
- Before coding a phase, write a short plan (files to touch, data model changes, tests) and wait for approval.
- Small commits, one concern each. Run `pytest -q` (and `npm test`/`npm run lint` in `web/`) before every commit; never commit failing tests.
- Every new feature ships with tests, including: happy path, permission failure, tenant isolation, and a failure in the external API.
- External APIs are wrapped behind an interface (like `IdentityProvider`) with a fake implementation for tests. Tests never call real external services.
- Config only via environment variables; update `.env.example` when adding one.
- Database changes only via Alembic migrations.
- If a requirement is unclear or a rule above would be bent, stop and ask.
- Keep `README.md` and `docs/` updated at the end of each phase.

## Definition of done (every phase)
Tests pass · lint passes · migration included if schema changed · audit events added · tenant-isolation test added · `.env.example` and README updated · short summary of what changed and what's next.
