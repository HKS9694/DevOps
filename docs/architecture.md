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
