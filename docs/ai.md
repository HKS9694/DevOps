# AI features: classification and QA scoring

Readiness note: this document describes advisory features and their safeguards. It is not a
compliance statement or legal advice. Sending ticket text to a third-party LLM provider is a data
processing decision: review it with the customer (and your lawyer, e.g. for DPDP/GDPR) first.

## What it does
1. **Ticket classification.** An LLM picks one category (`password_reset`, `access_request`,
   `hardware`, `software`, `other`), a confidence, a one-sentence summary and a draft reply. The
   rule-based classifier remains the fallback and the default.
2. **QA scoring** of resolved tickets: response time (deterministic) plus LLM-assessed correctness
   and tone of the human resolution note, rolled into a monthly per-tenant summary.

## Consent and switches (off by default)
- Global: `LLM_ENABLED=true` **and** `ANTHROPIC_API_KEY` must be set, otherwise the app runs rules-only.
- Per tenant: `PUT /admin/tenants/{id}/ai {"enabled": true}` (internal admin token only; a tenant
  admin cannot flip it). Every change is audited (`tenant.ai_enabled` / `tenant.ai_disabled`).
- A tenant that has not opted in never has any text sent to the LLM.

## Exactly what leaves our systems
Only this, per call: a fixed system prompt, and the ticket text (and for QA the resolution note),
after redaction and truncation to 2,000 characters each:
- passwords, tokens, API keys, private keys, card numbers, URL credentials are masked
  (`app/redaction.py`), and emails and phone numbers are masked too;
- no names, emails, user ids, tenant name or any other identity is included;
- angle brackets are neutralised so text cannot close the data wrapper.
Ticket and note text is also redacted **before it is stored**, so secrets pasted into a ticket do not
reach the database (an audit event `ticket.secret_redacted` records that something was masked, never
what).

**Limits of redaction.** It is best effort: it recognises labelled secrets ("password is X"), known
token shapes, long high-entropy strings and card numbers. A secret written in free prose without a
label ("my old one was hunter2") cannot be recognised reliably. Tell users never to share
credentials in chat; the bot says so.

## How the model is kept from doing harm (prompt injection)
Ticket text is untrusted. The defences are structural, not just prompt wording:
- **The model only picks a label.** Target user, approver and action never come from model output.
  They come from the authenticated requester and the approval flow. Even a fully manipulated model
  can only cause an approval request for the *requester's own* account, which their manager must
  approve (so "reset the CEO's password" cannot target the CEO).
- **Strict output validation.** JSON schema (structured outputs) plus Pydantic with `extra=forbid`
  and strict types: unknown fields (`target_user`, `approver`...), wrong categories, out-of-range
  numbers or oversized text make the result invalid and trigger the rule-based fallback.
- **Confidence threshold** (`LLM_CONFIDENCE_THRESHOLD`, default 0.7) before the model's label is used.
- **AI text is advisory.** Summary and suggested reply are stripped of URLs, markup, mentions and
  secrets, length-capped, stored on the ticket and meant for staff only. They are never returned to
  the requester, never sent by the bots, and must be escaped when a dashboard renders them.
- **QA scoring is bounded.** The response part (50%) is deterministic, so a manipulated note cannot
  lift a late ticket above 50; invalid assessments fall back to a rules-only score.

## Reliability and cost controls
- `LLM_TIMEOUT_SECONDS` (default 2) keeps Slack's 3-second `/it` limit; the SDK's own retries are
  disabled. Timeout or any error means the rule-based classifier is used and the ticket is still
  created.
- A circuit breaker stops calling the LLM for 60 seconds after 3 consecutive failures.
- `LLM_MONTHLY_TOKEN_CAP` (default 2,000,000 input+output tokens) per tenant per UTC month; above it
  the tenant falls back to rules.
- Every call attempt, including failures, is recorded in `llm_usage` (tenant, ticket, purpose, model,
  tokens, outcome). Cost is only *estimated* if `LLM_PRICE_INPUT_PER_MTOK` and
  `LLM_PRICE_OUTPUT_PER_MTOK` (USD per million tokens) are configured; check current prices yourself.
- Internal report: `GET /admin/llm-usage?month=YYYY-MM` (admin token), grouped per tenant.

## QA scoring
- Resolve tickets with `POST /tickets/{id}/resolve` (tenant admin; optional note, redacted before
  storage). Approval-flow resets are resolved automatically.
- Score = 50% response + 35% correctness + 15% tone.
  - Response: 100 within `QA_SLA_MINUTES` (default 240), falling linearly to 0 at four times the SLA.
    This is *time to resolution* (we do not track first response).
  - Correctness (LLM, from the note): correct 100 / unclear 50 / incorrect 0. Tone: 1-5 mapped to 0-100.
  - Without an LLM assessment (no note, tenant not opted in, token cap, repeated failures) the score
    is the response score alone, `method="rules"`, `correctness="not_assessed"`.
- Scoring runs as a batch job, never in a request: `python -m app.jobs qa [limit]` or
  `POST /admin/qa/run` (admin token). Transient LLM failures leave a ticket unscored for the next run;
  after 3 failed attempts it gets a rules-only score. Schedule it (cron, or RQ in Phase 10).
- `GET /qa/summary?month=YYYY-MM` (tenant admin, own tenant): tickets resolved/scored/unscored,
  average score, average and p90 time to resolution, % within SLA, correctness counts, average tone,
  method breakdown and a per-category breakdown. These are advisory indicators for reporting.

## Configuration
See `.env.example`: `LLM_ENABLED`, `ANTHROPIC_API_KEY`, `LLM_MODEL` (default `claude-haiku-5-5`),
`LLM_TIMEOUT_SECONDS`, `LLM_CONFIDENCE_THRESHOLD`, `LLM_MONTHLY_TOKEN_CAP`, optional prices,
`QA_SLA_MINUTES`.

## Known limits / next steps
- Bot messages still use fixed wording; AI replies are for the Phase 5 staff dashboard.
- The circuit breaker is per process; with several workers each keeps its own state.
- No first-response metric yet; QA uses time to resolution.
- Verify the model ID and structured-output behaviour for your chosen `LLM_MODEL` in a staging account
  before enabling it for a customer (tests use a fake LLM and a mocked HTTP transport only).
