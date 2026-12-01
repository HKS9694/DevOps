# Product B: status against `docs/PRODUCT_B_PLAN.md`

Audit date 2026-12-01 (commit after `959dc76`). Read-only audit: no product code was changed for it.
Status key: **DONE** = code and tests exist and pass; **PARTIAL** = built, but checklist items or acceptance tests are missing; **MISSING** = not started.

## Test and lint results
- Backend: 1093 passed, 4 skipped (Postgres-only tests; they pass on PostgreSQL 16), `ruff` clean. Bots: 56 + 32 + 206 passed, `ruff` clean.
- Web: `eslint` + `tsc` clean, 99 unit tests, 82 browser tests passed.
- Terraform `fmt` + `validate` pass; migration-safety check passes.
- Nothing has run against real AWS, real Prowler, real HIBP, real Slack/Teams or a real SMTP server (all fakes/stubs).

## Summary
| Section | Status | In one line |
|---|---|---|
| B0 Security core | **PARTIAL** | Per-module building blocks exist; the shared Finding/Alert/Scan/VerifiedAsset/RiskScore layer, email/digest notifications, unified endpoints and plan flags do not |
| B1 Asset verification | **PARTIAL** | Domain TXT and AWS external-ID role verification work and block scans; token expiry and the two named docs are missing |
| B2 Leaked Password Alert | **DONE** (2 noted deviations) | Built and tested with fakes; free scan covers one verified mailbox, not "that domain" (deliberate); recency is not part of severity |
| B3 Cloud Watchdog | **PARTIAL** | Built and tested with fixtures; the "root usage" check is missing |
| B4 DPDP + CERT-In readiness | **PARTIAL** | Built as a global multi-framework engine; per-area readiness %, and auto-evidence for the incident runbook and encryption, are missing |
| B5 Shadow AI Guard | **MISSING** | No `extension/`, no backend side |
| B6 API Key Watch | **MISSING** | |
| B7 Backup Restore Verifier | **MISSING** | |
| B8 AI Agent Firewall | **MISSING** | |

## Detail
| Section | Item | Status | Evidence | What's missing |
|---|---|---|---|---|
| B0 | Models + migration: Finding, Alert, Scan, VerifiedAsset, RiskScore | **MISSING** | Module-specific tables instead: `Exposure`, `WatchdogFinding`, `WatchdogScan`, `VerifiedDomain`, `AwsConnection`, `Assessment` (`models.py`, migrations 0007 to 0014) | The shared tables (no `Alert`, no `RiskScore`, no `VerifiedAsset`) |
| B0 | Finding dedupe | PARTIAL | `UNIQUE(tenant, email, breach)` for exposures; `UNIQUE(tenant, check, resource, region)` + reconcile for Watchdog (`watchdog/service.py`) | A common dedupe key across modules |
| B0 | Risk score + history | PARTIAL | `GET /security/aws/summary` advisory score (count-based, Watchdog only) | Weighted by severity and module, documented formula, stored history |
| B0 | Notification service: email + Slack, digest vs instant | PARTIAL | Alerts become tickets + Slack/Teams notifications through Product A (`leaks.raise_alert`, `watchdog.alert_new_findings`); `EmailSender` exists for the free scan | Email for alerts, daily digest mode, severity-based routing |
| B0 | Scheduler + RQ workers + per-tenant isolation | DONE | EventBridge schedules (`infra/modules/scheduler`), `app/worker.py`, `app/queue.py`; one tenant's failure does not stop others (`scan_all`, tests) | n/a |
| B0 | Endpoints: findings list/filter, status change (audited), risk score + history, scans list | PARTIAL | `/security/exposures`, `/security/aws/findings`, `/security/aws/scans`; acknowledge is audited | One unified findings API; statuses fixed/ignored; score history |
| B0 | "Fix" button → Product A `ActionRequest` | PARTIAL | Leak alert → optional password reset (+ session revoke) via `ActionRequest` | No "Fix" button in the UI; no other module has an automated fix yet |
| B0 | Feature flags per plan | MISSING | Per-module switches only (`leak_alerts_enabled`, `watchdog_enabled`, `compliance_enabled`, set with the admin token) | Plan tiers (Free/Starter/Pro/MSP) mapping to modules |
| B1 | Domain TXT verification (expires, re-check, revoke) | PARTIAL | `app/domains.py`, `tests/test_domains.py` (re-checked each scan; DNS gone → unverified, audited) | The token does not expire |
| B1 | AWS external ID + read-only role + write check by simulation | DONE | `watchdog/roles.py`, `docs/aws-readonly-role.yaml/.tf`, `tests/test_watchdog_roles.py`, `test_watchdog_connect.py` | n/a |
| B1 | Docs `connect-aws.md`, `verify-domain.md` | PARTIAL | Content exists in `docs/cloud-watchdog.md` and `docs/leaks.md` | The two named stand-alone docs |
| B1 | Acceptance: unverified asset refused; write role rejected | DONE | `test_leaks_scan.py` (unverified/lost domains), `test_watchdog_connect.py` | n/a |
| B2 | `BreachSource` + fake + one real adapter | DONE | `app/breach.py` (HIBP), `tests/fake_breach.py` | Adapter never run against the live API |
| B2 | Daily scan per verified domain; severity by recency + data type | PARTIAL | `app/leaks.py`, `exposures.severity_for` | Recency is not used in severity |
| B2 | Store only allowed fields + test that fails if a password-like field is saved | PARTIAL | `breach.clean_breach` whitelist (test with fake secrets in `test_breach_source.py`); no column can hold a secret | A schema-level guard test over the `Exposure` model |
| B2 | Fix flow: reset + revoke sessions via ActionRequest | DONE | `leaks.raise_alert`, `services._execute`, `tests/test_leaks_scan.py` | Opt-in per tenant (by design) |
| B2 | Public free scan: link, count + severity, rate limits, consent | DONE (deviation) | `freescan.py`, `public_api.py`, `tests/test_freescan.py`, `/free-scan` | Plan says "for that domain"; we check only the single mailbox-verified address (an unverified domain must never be scanned) |
| B2 | Dashboard page | DONE | `web/src/app/(app)/security`, `e2e/leaks.spec.ts` | n/a |
| B3 | Assume read-only role, short-lived credentials | DONE | `watchdog/aws.py`, tests with botocore stubs | n/a |
| B3 | Prowler in an isolated container, parse to findings | DONE (unverified) | `scanner.py` (`EcsScanRunner`, `ProwlerRunner`), `infra/docker/scanner` | Never run against a real Prowler: flags, output shape and check ids are from documentation |
| B3 | Priority checks | PARTIAL | `watchdog/catalogue.py` (public S3, MFA, old keys, open SGs, CloudTrail, encryption) | "Root usage" check (`iam_avoid_root_usage`) |
| B3 | Cost checks with estimated savings | DONE | `watchdog/cost.py`, `tests/test_watchdog_cost.py` | n/a |
| B3 | Plain-language cards, no auto-fix | DONE | `catalogue.py`, Cloud page | n/a |
| B3 | Dashboard page; fixtures-only tests; timeout/partial failure | DONE | `web/.../cloud`, `e2e/cloud.spec.ts`, `test_watchdog_scan.py` | Fixtures are hand-built, not recorded from a real account |
| B4 | Versioned questionnaire engine, lawyer-review flags | DONE | `app/compliance/questionnaire.py`, `content/*.json` | Content is unreviewed placeholder text |
| B4 | Control areas (consent, rights, safeguards, breach, 6-hour, 180-day logs, NTP, contact) | DONE | `content/30-india.json` plus EU/UK, US and baseline packs (global, wider than the plan) | n/a |
| B4 | Evidence upload (encrypted, limits, virus scan, tenant-only) | DONE | `compliance/evidence.py`, `tests/test_compliance_evidence.py` | n/a |
| B4 | Auto-evidence: MFA, log retention + encryption, runbook present | PARTIAL | `compliance/auto.py` (MFA, log retention) | Encryption and "incident runbook present" sources |
| B4 | Readiness % per area + overall, gap list, PDF with disclaimer | PARTIAL | Scores per framework and overall; gaps; `compliance/report.py` | Percent per control area (domain) |
| B4 | Dashboard page; version-change, isolation and disclaimer tests | DONE | `web/.../compliance`, `test_compliance_engine.py`, `test_compliance_api.py` | n/a |
| B5 | Everything (extension, detector, policies, usage dashboard, employee notice) | **MISSING** | No `extension/` directory, no `security/shadow_ai` code | All of it |
| B6 | Everything (key inventory, flags, owners, disable via approval) | **MISSING** | | All of it |
| B7 | Everything (backup discovery, checks, optional test-restore, report) | **MISSING** | | All of it |
| B8 | Everything (policy layer for agents, approvals, action log, injection tests) | **MISSING** | | All of it |

## Rule violations (the 8 Product B hard rules)
| Rule | Result | Notes |
|---|---|---|
| 1 Verify before you scan | Pass | Leak scans touch only verified domains; Watchdog scans refuse an unverified or too-permissive role (tests) |
| 2 Never store secrets from leaks | Pass (see B2 gap) | Whitelist copy only; add the schema-level guard test |
| 3 Licensed, legal sources only | Pass | HIBP through an interface; no scraping |
| 4 Read-only in customer clouds | Pass | Policy-text check + simulation + fail closed; re-checked before every scan |
| 5 Fixes through approval | Pass | Password reset / session revoke only via `ActionRequest` |
| 6 Employee privacy (extension) | Not applicable yet | Extension not built; design must follow this rule |
| 7 Honest wording | Pass | No "100% secure / guaranteed / certified" claims found in UI or app text; content tests ban them |
| 8 Tenant isolation + audit on every new table | Pass with 2 documented exceptions | `free_scans` and `rate_limit_events` are not tied to a tenant and write no audit rows (public, privacy-minimised, purged after 30 / 2 days; see `docs/leaks.md`) |

## Recommended next 3 tasks (build order)
1. **B0: shared security core.** Build the common `Finding`, `Alert`, `Scan`, `VerifiedAsset` and `RiskScore` layer with email + digest notifications, one findings API and plan-tier flags. Decide first whether to migrate the existing Exposure/Watchdog tables onto it or put adapters in front of them (migrating touches shipped code and data).
2. **Small gaps in B1 to B4:** domain-token expiry, the two named docs, "root usage" check, per-area readiness %, runbook/encryption auto-evidence, schema-level secret guard test.
3. **B5 Shadow AI Guard** (then B6, B7, B8 in order). B5 needs decisions on block vs warn vs report, privacy, browsers and employee notice before a plan is written.
