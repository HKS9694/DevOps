# EsySecure Watch (Product B): status against `docs/PRODUCT_B_PLAN.md`

Audit date 2026-12-01; B0 updated the same day after it was built (rows marked *built after audit*). The first audit was read-only.
Status key: **DONE** = code and tests exist and pass; **PARTIAL** = built, but checklist items or acceptance tests are missing; **MISSING** = not started.

## Test and lint results
- Backend: 1184 passed, 4 skipped (Postgres-only tests; they pass on PostgreSQL 16, and the whole suite runs on PostgreSQL in CI), `ruff` clean. Bots: 56 + 32 + 206 passed, `ruff` clean.
- Web: `eslint` + `tsc` clean, 102 unit tests, 87 browser tests passed.
- Terraform `fmt` + `validate` pass; migration-safety check passes.
- Nothing has run against real AWS, real Prowler, real HIBP, real Slack/Teams or a real SMTP server (all fakes/stubs).

## Summary
| Section | Status | In one line |
|---|---|---|
| B0 Security core | **DONE** (built after audit) | Shared Finding/Alert/Scan/VerifiedAsset/RiskScore layer, adapters for leaks and cloud, instant + digest notifications, unified API and Security overview page, plan tiers. See `docs/security-core.md` |
| B1 Asset verification | **DONE** | Domain TXT (token expires after 7 days, renewable) and AWS external-ID role verification block scans; guides `docs/verify-domain.md`, `docs/connect-aws.md`. AWS onboarding is three steps: one stable external ID per company, role ARN worked out from the account number, a prefilled launch link (needs `WATCHDOG_TEMPLATE_URL`, `docs/aws-saas-onboarding.md`), standard schedules on the first success. Not yet tried against a real AWS console |
| B2 Leaked Password Alert | **DONE** (1 noted deviation) | Built and tested with fakes; severity uses data type and recency; free scan covers one verified mailbox, not "that domain" (deliberate) |
| B3 Cloud Watchdog | **DONE** (fixtures only) | Built and tested with fixtures, including the root-usage check |
| B4 DPDP + CERT-In readiness | **DONE** | Global multi-framework engine with per-area readiness %, and auto-evidence for MFA, log retention, encryption and the incident plan document |
| B5 Shadow AI Guard | **DONE** (built after audit; not run on the real AI sites) | MV3 extension, policy + notice gate, hashed tokens, aggregate findings and usage, dashboard page. See `docs/shadow-ai.md` |
| B6 API Key Watch | **DONE** (built after audit; fixtures only, GitHub deferred) | AWS IAM, Microsoft 365 apps, Google OAuth apps; flags, owners, reminders, disable via approval (no cloud write). See `docs/api-key-watch.md` |
| B7 Backup Restore Verifier | **DONE** (built after audit; fakes only) | Read-only discovery and checks, readiness %, labelled recovery estimate, PDF; opt-in sandbox test restore (RDS, approved per run, verified cleanup). See `docs/backup-verifier.md` |
| B8 AI Agent Firewall | **DONE** (built after audit; cooperative enforcement) | Agent tokens, default-deny tool rules, risk and rate limits, approvals (single use), append-only log, findings, Product A's assistant wired in. See `docs/ai-agent-firewall.md` |

## Detail
| Section | Item | Status | Evidence | What's missing |
|---|---|---|---|---|
| B0 | Models + migration: Finding, Alert, Scan, VerifiedAsset, RiskScore | **DONE** (built after audit) | `models.py`, migrations 0016 and 0017, `app/security_core/`; migration tested on PostgreSQL 16 | n/a |
| B0 | Finding dedupe | **DONE** | `security_core/findings.upsert_finding`, `tests/test_security_core.py` (dedupe, reopen, acknowledged/ignored stay) | n/a |
| B0 | Risk score + history | **DONE** | `security_core/scoring.py` (documented formula), `risk_scores` history, `tests/test_security_core.py` | n/a |
| B0 | Notification service: email + Slack, digest vs instant | **DONE** | `security_core/notify.py`, `daily.py`, `tests/test_security_notify.py` | Email needs `SMTP_HOST`; tested with a fake sender only |
| B0 | Scheduler + RQ workers + per-tenant isolation | **DONE** | `jobs security-daily`, EventBridge entry, `app/worker.py`; a failing tenant does not block others (tests) | n/a |
| B0 | Endpoints: findings list/filter, status change (audited), risk + history, scans | **DONE** | `security_core/api.py`, `tests/test_security_api.py` (isolation and permissions on every endpoint) | n/a |
| B0 | "Fix" button → Product A `ActionRequest` | **DONE** | `POST /security/findings/{id}/fix`, Overview page button, `tests/test_security_api.py`, `e2e/overview.spec.ts` | Only leaked-credential resets have an automatic fix so far; later modules add their own |
| B0 | Feature flags per plan | **DONE** | `security_core/plans.py`, `PUT /admin/tenants/{id}/plan`, `tests/test_plans.py` | Prices/billing not built; per-module switches kept as overrides |
| B1 | Domain TXT verification (expires, re-check, revoke) | DONE | `app/domains.py`, `tests/test_domains.py` (re-checked each scan; DNS gone → unverified, audited; token expires after 7 days, renewable) | n/a |
| B1 | AWS external ID + read-only role + write check by simulation | DONE | `watchdog/roles.py`, `docs/aws-readonly-role.yaml/.tf`, `tests/test_watchdog_roles.py`, `test_watchdog_connect.py` | n/a |
| B1 | Docs `connect-aws.md`, `verify-domain.md` | DONE | `docs/connect-aws.md`, `docs/verify-domain.md` | n/a |
| B1 | Acceptance: unverified asset refused; write role rejected | DONE | `test_leaks_scan.py` (unverified/lost domains), `test_watchdog_connect.py` | n/a |
| B2 | `BreachSource` + fake + one real adapter | DONE | `app/breach.py` (HIBP), `tests/fake_breach.py` | Adapter never run against the live API |
| B2 | Daily scan per verified domain; severity by recency + data type | DONE | `app/leaks.py`, `exposures.severity_for` (recent breaches one step higher; old takeover-helper data one step lower; a leaked password is never downgraded), `tests/test_exposures.py` | n/a |
| B2 | Store only allowed fields + test that fails if a password-like field is saved | DONE | `breach.clean_breach` whitelist; `tests/test_security_guards.py::test_no_column_can_hold_a_secret_in_the_clear` fails for any new secret-like column that is not hashed or encrypted | n/a |
| B2 | Fix flow: reset + revoke sessions via ActionRequest | DONE | `leaks.raise_alert`, `services._execute`, `tests/test_leaks_scan.py` | Opt-in per tenant (by design) |
| B2 | Public free scan: link, count + severity, rate limits, consent | DONE (deviation) | `freescan.py`, `public_api.py`, `tests/test_freescan.py`, `/free-scan` | Plan says "for that domain"; we check only the single mailbox-verified address (an unverified domain must never be scanned) |
| B2 | Dashboard page | DONE | `web/src/app/(app)/security`, `e2e/leaks.spec.ts` | n/a |
| B3 | Assume read-only role, short-lived credentials | DONE | `watchdog/aws.py`, tests with botocore stubs | n/a |
| B3 | Prowler in an isolated container, parse to findings | DONE (unverified) | `scanner.py` (`EcsScanRunner`, `ProwlerRunner`), `infra/docker/scanner` | Never run against a real Prowler: flags, output shape and check ids are from documentation |
| B3 | Priority checks | DONE | `watchdog/catalogue.py` (public S3, MFA, old keys, open SGs, CloudTrail, encryption, root usage) | The check id is from Prowler's documentation, not a live run |
| B3 | Cost checks with estimated savings | DONE | `watchdog/cost.py`, `tests/test_watchdog_cost.py` | n/a |
| B3 | Plain-language cards, no auto-fix | DONE | `catalogue.py`, Cloud page | n/a |
| B3 | Dashboard page; fixtures-only tests; timeout/partial failure | DONE | `web/.../cloud`, `e2e/cloud.spec.ts`, `test_watchdog_scan.py` | Fixtures are hand-built, not recorded from a real account |
| B4 | Versioned questionnaire engine, lawyer-review flags | DONE | `app/compliance/questionnaire.py`, `content/*.json` | Content is unreviewed placeholder text |
| B4 | Control areas (consent, rights, safeguards, breach, 6-hour, 180-day logs, NTP, contact) | DONE | `content/30-india.json` plus EU/UK, US and baseline packs (global, wider than the plan) | n/a |
| B4 | Evidence upload (encrypted, limits, virus scan, tenant-only) | DONE | `compliance/evidence.py`, `tests/test_compliance_evidence.py` | n/a |
| B4 | Auto-evidence: MFA, log retention + encryption, runbook present | DONE | `compliance/auto.py` (MFA, log retention, encryption from Watchdog findings, incident plan = a document attached as evidence); never better than "partly" except MFA | Suggestions only; an admin accepts or overrides |
| B4 | Readiness % per area + overall, gap list, PDF with disclaimer | DONE | Scores per framework, per area and overall; gaps; `compliance/report.py` | n/a |
| B4 | Dashboard page; version-change, isolation and disclaimer tests | DONE | `web/.../compliance`, `test_compliance_engine.py`, `test_compliance_api.py` | n/a |
| B5 | Extension, detectors, policy, notice gate, tokens, findings, usage page | **DONE** (built after audit) | `extension/`, `backend/app/shadow_ai/`, `web/.../shadow-ai`, `tests/test_shadow_ai_*.py`, `e2e/shadow-ai.spec.ts` | Never run on the real AI sites; notice text is a placeholder pending legal review; Web Store publishing is manual |
| B6 | Inventory, flags, owners, reminders, disable via approval | **DONE** (built after audit) | `app/keys/`, `tests/test_keys_*.py`, `web/.../keys`, `e2e/keys.spec.ts` | GitHub source (deferred by decision); never run against real accounts; approval records the decision, the admin applies it by hand |
| B7 | Discovery, checks, readiness, report, opt-in test restore with cleanup | **DONE** (built after audit) | `app/backups/`, `tests/test_backups_*.py`, `web/.../backups`, `e2e/backups.spec.ts` | Never run against real AWS; restore supports RDS only; existing customers must redeploy the role template for the new read actions |
| B8 | Policy layer, approvals, action log, injection tests, Product A wiring | **DONE** (built after audit) | `app/agents/`, `tests/test_agents_*.py`, `web/.../agents`, `e2e/agents.spec.ts` | Cooperative, not a proxy: agent code must obey the answer; Product A's assistant has no tools yet; PostgreSQL trigger not run locally |

## Rule violations (the 8 Product B hard rules)
| Rule | Result | Notes |
|---|---|---|
| 1 Verify before you scan | Pass | Leak scans touch only verified domains; Watchdog scans refuse an unverified or too-permissive role (tests) |
| 2 Never store secrets from leaks | Pass | Whitelist copy only, plus the schema-level guard test |
| 3 Licensed, legal sources only | Pass | HIBP through an interface; no scraping |
| 4 Read-only in customer clouds | Pass | Policy-text check + simulation + fail closed; re-checked before every scan |
| 5 Fixes through approval | Pass | Password reset / session revoke only via `ActionRequest` |
| 6 Employee privacy (extension) | Pass (by design and tests) | Runs only on listed sites; sends site/rule/action/count only; inert until the notice is confirmed; see `docs/shadow-ai.md` |
| 7 Honest wording | Pass | No "100% secure / guaranteed / certified" claims found in UI or app text; content tests ban them |
| 8 Tenant isolation + audit on every new table | Pass with 2 documented exceptions | `free_scans` and `rate_limit_events` are not tied to a tenant and write no audit rows (public, privacy-minimised, purged after 30 / 2 days; see `docs/leaks.md`) |

## Recommended next 3 tasks (build order)
1. ~~B0: shared security core~~ **done** (adapters in front of the existing tables, no data migration).
2. ~~Small gaps in B1 to B4~~ **done**.
3. ~~B5 Shadow AI Guard~~ **done**. ~~B6 API Key Watch~~ **done**. ~~B7 Backup Restore Verifier~~ **done**. ~~B8 AI Agent Firewall~~ **done**. All of B0 to B8 are built and the audit gaps are closed; remaining work is real-world verification (nothing has run against real AWS, Microsoft, Google, HIBP, Slack/Teams or SMTP), legal review of the placeholder texts, the external penetration test and first CI runs.

## Upcoming (decided, not started; the website lists these as "Planned, not available yet")
Owner decision, December 2026: these are skipped for now and wait for a "go" each.
- **Google Cloud** (security and cost checks, with the BigQuery billing-export guide): design in `docs/SECURE_WATCH_V2_PLAN.md`.
- **Microsoft 365 and Google Workspace posture checks** (read-only, no cost checks).
- **Kubernetes** (read-only RBAC).
- **On-prem agent** for servers in a customer's own network (outbound-only connection; its own design).
- **EsyIT Manage v2:** ticketing-tool integration, starting with Jira Service Management, on hold.
Built since B8: Cloud Watchdog on Azure and per-company scan schedules (`docs/connect-azure.md`, `docs/cloud-watchdog.md`).
