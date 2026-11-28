# AI Managed IT + AI-era Security Platform

See `CLAUDE.md` for rules and `docs/PHASE_PROMPTS.md` for the build plan.

## Backend quick start
```
cd backend && pip install -r requirements.txt && pytest -q && ruff check .
```
The skeleton covers: multi-tenant API keys, rule-based ticket classifier, manager-approved
password reset (no self-approval, expiry, provider-hosted reset link), and an append-only audit log.
