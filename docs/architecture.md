# Architecture (Phase 0)

1. FastAPI app in `backend/app`; SQLAlchemy 2.x models; schema managed only by Alembic (`backend/migrations`).
2. Multi-tenant: every business row carries `tenant_id`; every query filters on it.
3. A tenant authenticates with `X-API-Key` (stored as SHA-256 hash, shown once); the acting user is `X-User-Email` (placeholder until bots map users, Phase 1).
4. `/admin/*` is protected by `ADMIN_TOKEN` (constant-time compare; 503 if unset). It creates tenants plus the first `is_admin` user.
5. A tenant admin can rotate the tenant API key; the old key dies immediately; `apikey.rotated` is audited.
6. Tickets are classified by a rule-based classifier (`classifier.py`).
7. A `password_reset` ticket creates an `ActionRequest` naming the requester's manager as approver (24h expiry). No manager -> ticket escalates to a human.
8. `POST /actions/{id}/decision`: only the named approver; requester/target can never approve; expired -> 410 and escalate.
9. On approval the `IdentityProvider` sends a provider-hosted reset link (never a password). Provider error -> action `failed`, ticket `escalated`.
10. Every state change writes an `AuditLog` row in the same transaction; the table is append-only (ORM blocks update/delete). Logs are JSON with a request ID and secrets are redacted.

## Phase 1-2 additions
11. `app/services.py` holds all business rules; REST routes and the `/bot/*` API are thin wrappers.
12. Chat bots authenticate with `BOT_SERVICE_TOKEN`; the tenant comes from the `slack_workspaces` mapping, never from the request. Bot messages are delivered from the `notifications` outbox (written in the same transaction as the state change).
13. Identity providers sit behind `IdentityProvider`. The provider for an approval is built per tenant from its encrypted `identity_integrations` row (`provider_factory.py`); there is no fake fallback, so an unconfigured tenant fails closed.
14. `M365Provider` (`m365.py`) and `GoogleProvider` (`google.py`) share HTTP plumbing (`provider_http.py`: bounded retries, 401 refresh, safe error codes). Password resets point the user to the provider's self-service page; no password is ever set. A tenant has exactly one identity provider; Google tokens are requested per scope set so reads never carry write scopes.
15. Risky actions: password reset (from a ticket) and group add/remove, account disable/enable (from `POST /actions`, tenant admin only) all create an `ActionRequest` with a named approver (target's manager or a tenant admin; never the requester or target), a 24h expiry and an audit trail.

## Phase 4 additions
16. `app/redaction.py` masks secrets before ticket text is stored; `redact_for_llm` also masks emails/phones before any LLM call. Employees see only their own tickets; tenant admins see their whole tenant.
17. `app/ai.py` (`TicketAI`): consent (global switch + per-tenant opt-in), monthly token cap, circuit breaker, strict output validation, rules fallback. The model only chooses a category label; targets/approvers/actions never come from it. `app/llm.py` is the interface and the Anthropic adapter (structured outputs, no tools, no SDK retries).
18. `app/qa.py` scores resolved tickets in a batch job (deterministic response score + LLM correctness/tone when a note exists); `GET /qa/summary` reports per tenant; `llm_usage` records every call. Details: `docs/ai.md`.

## Phase 5 additions
19. Two auth schemes, never mixed in one request: API key + `X-User-Email` for server-side integrations, and OIDC bearer tokens for browsers (`app/oidc.py`, `app/auth.py`). Bearer tokens are verified RS256-only; the first login links `(issuer, subject)` to one user by verified email; staff are an IdP role plus `staff_assignments` and may only use an explicit allowlist of read/resolve endpoints.
20. `web/` is a Next.js backend-for-frontend: sealed httpOnly session cookie with a short-lived access token, API calls made server-side, CSP nonce, no refresh token. Details, test coverage and limits: `docs/web.md`; IdP setup: `docs/keycloak.md`.

## Phase 6 additions
21. `bots/core` holds all bot behaviour (ticket flow, approval clicks, notification delivery, redaction, a platform-neutral message model). Slack and Teams adapters implement `ChatGateway` (render + send + identity) and a backend client; a structural contract test keeps them aligned.
22. Teams: one customer-owned bot registration per tenant (`teams_bots`, secret encrypted, opaque `bot_key` in the messaging URL), stored 1:1 conversation references (`teams_conversations`, service URL allowlisted), `/bot/teams/*` endpoints, and one chat platform per tenant. Inbound verification follows the Bot Framework rules (RS256, issuer, audience, expiry, `serviceurl` claim). See `docs/teams-setup.md` and `docs/adr/0001-teams-transport.md`.

## Phase 7 additions (Product B: Leaked Password Alert)
- `domains.py` DNS-proof domain ownership; `breach.py` `BreachSource` interface (+ HIBP adapter, fake in tests);
  `exposures.py` minimised storage + severity; `leaks.py` scan job (budgeted, paced, fail-safe) and alerts;
  `freescan.py` + `public_api.py` public single-address check; `emailer.py` `EmailSender` (SMTP adapter, fake);
  `queue.py` job-queue interface.
- Alerts are tickets (`security_alert`); any resulting password reset (and optional session revocation) goes
  through the normal `ActionRequest` approval flow. See `docs/leaks.md`.

## Phase 8 additions (Product B: Cloud Watchdog)
- `app/watchdog/`: `aws.py` (`AwsConnector`/`AwsSession` interfaces, boto3 implementation, fakes), `roles.py`
  (read-only role checks), `scanner.py` (`ScanRunner`, Prowler subprocess runner and parser), `cost.py`,
  `catalogue.py` (plain-language cards), `service.py` (scan, reconcile, alerts). API in `watchdog_api.py`.
- Findings reuse the Phase 7 alert path (`security_alert` tickets + admin notifications). Scans run through the job
  queue interface. See `docs/cloud-watchdog.md`.

## Phase 9 additions (Product B: readiness)
- `app/compliance/`: `questionnaire.py` (validated content pack, hashes, carry-over), `scoring.py`, `evidence.py`
  (type detection, ClamAV client, S3/file stores), `auto.py` (suggestions), `report.py` (PDF). API in `compliance_api.py`.
- Providers gained a read-only `mfa_summary()`. Evidence upload is raw-body (no multipart dependency). See `docs/readiness.md`.

## Phase 10 additions (deployment)
- `infra/`: Terraform modules (network, security, data, edge, ecs, observability, scheduler, registry, cicd), a whole-environment `stack`, and `envs/staging|prod`.
- Containers: `backend/Dockerfile` (api, worker and jobs share it), `bots/*/Dockerfile`, `web/Dockerfile`, `infra/docker/scanner/Dockerfile` (one Fargate task per cloud scan).
- Runtime: the API is private; `/healthz` and `/readyz` for the platform; `python -m app.worker` for the queue; EventBridge runs the daily jobs.
- Deploy: `.github/workflows/deploy.yml` (OIDC, no stored keys), `infra/scripts/ecs_deploy.py` (migrate first, detect rollbacks), `infra/scripts/check_migrations.py`.
