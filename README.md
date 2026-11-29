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
