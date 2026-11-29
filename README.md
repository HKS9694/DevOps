# AI Managed IT + AI-era Security Platform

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
