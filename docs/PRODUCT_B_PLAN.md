# Product B — AI-era Security Platform: full build plan for Claude Code

How to use this file:
1. Put it in the repo at `docs/PRODUCT_B_PLAN.md` (next to `CLAUDE.md` in the root).
2. In Claude Code, paste **Step 0 (Audit)** first. It checks what already exists and writes a status report.
3. Then paste **Step 1 (Build what's missing)**. Repeat Step 1 until every module is DONE.
4. One module per session is fine. Always: plan → approve → build → tests pass → commit.

---

## Step 0 — Audit prompt (paste first)

```
Read CLAUDE.md and docs/PRODUCT_B_PLAN.md fully. Do NOT write or change any code in this step.

Audit the repo against Product B in the plan:
1. For each section B0–B8 in the plan, and each checklist item inside it, decide: DONE (code + tests exist and pass), PARTIAL (some code, missing items or tests), or MISSING.
2. Run the full test suite and lint. Report failures.
3. Check every Product B "hard rule" in the plan against the code. List any violations with file and line.
4. Write the result to docs/PRODUCT_B_STATUS.md as a table:
   Section | Item | Status | Evidence (file/test) | What's missing
   plus a "Rule violations" table and a "Recommended next 3 tasks" list in build order.
5. Show me a short summary. Wait for my go-ahead before building anything.
```

## Step 1 — Build-what's-missing prompt (repeat)

```
Read CLAUDE.md, docs/PRODUCT_B_PLAN.md and docs/PRODUCT_B_STATUS.md.
Pick the FIRST section in build order (B0 → B8) that is not fully DONE.
1. Fix any rule violations in that area first.
2. Show me a plan: files to add/change, data model + migration, endpoints, jobs, tests.
3. After I approve, build only what is PARTIAL or MISSING in that section. Don't rewrite working code.
4. Meet every acceptance criterion of the section. Run all tests and lint.
5. Update docs/PRODUCT_B_STATUS.md, the README, and .env.example. Commit with a clear message.
6. Tell me what changed and what the next section is.
```

---

## Product B in one paragraph

A low-cost security platform for small and mid-size companies (India first, then global via MSPs). It finds new-age risks: leaked employee passwords, cloud misconfigurations and waste, sensitive data pasted into AI tools, unmanaged API keys, untested backups, risky AI-agent actions, and gaps against India's DPDP Act and CERT-In rules. It plugs into Product A: when a risk needs a fix (e.g. a password reset), it goes through Product A's approval flow. Same backend, same tenants, same audit log.

## Hard rules for Product B (in addition to CLAUDE.md)

1. **Verify before you scan.** No domain, cloud account or tenant is scanned until ownership is verified (DNS TXT for domains, external-ID IAM role for AWS).
2. **Never store secrets from leaks.** Store only email, breach/source name, date, exposed data types. Never leaked passwords, hashes, cookies or tokens.
3. **Licensed, legal data sources only.** Breach data through a licensed provider behind an interface. No scraping of criminal forums, no buying dumps, no CAPTCHA/rate-limit bypass.
4. **Read-only in customer clouds.** Reject any connected role that has write permissions. Findings suggest fixes; nothing is auto-fixed.
5. **Fixes go through approval.** Any action that changes a customer system (reset, revoke session, disable key) creates an `ActionRequest` in Product A's flow.
6. **Employee privacy.** The browser extension runs only on listed AI sites, collects the minimum (site, policy hit type, time — never full prompt text by default), and tenants must show employees a notice before enabling.
7. **Honest wording.** UI and reports say "risk score", "readiness", "advisory". Never "100% secure", "guaranteed compliant" or "certified".
8. **Tenant isolation + audit** on every new table, endpoint and job (tests required).

## Shared architecture

```
backend/app/
  security/                 # Product B lives here
    core/                   # findings, alerts, risk score, scheduler, notifications
    leaks/                  # B2
    cloud_watchdog/         # B3
    compliance_in/          # B4
    shadow_ai/              # B5 (backend side)
    keys/                   # B6
    backups/                # B7
    agent_firewall/         # B8
extension/                  # B5 browser extension (TypeScript, Manifest V3)
web/                        # dashboard pages for Product B
```

Common data model (B0):
- `Finding` — tenant_id, module, severity (low/medium/high/critical), title, plain-language `why`, `fix`, status (open/acknowledged/fixed/ignored), first_seen, last_seen, dedupe key.
- `Alert` — a notification sent for a finding (channel, sent_at, to).
- `Scan` — module, started/finished, status, counts, error.
- `VerifiedAsset` — tenant_id, type (domain/aws_account/...), value, verification method, verified_at.
- `RiskScore` — tenant_id, score 0–100, breakdown by module, computed_at (history kept).

Background jobs: Redis + RQ, a scheduler for daily/weekly scans, retries with backoff, one failing tenant never blocks others.

---

## B0 — Security core (foundation)

Checklist:
- [ ] Models + Alembic migration: Finding, Alert, Scan, VerifiedAsset, RiskScore
- [ ] Finding dedupe (same issue updates `last_seen`, doesn't create duplicates)
- [ ] Risk score calculation (weighted by severity and module, documented formula) + history
- [ ] Notification service: email + Slack (reuse Product A bot), digest mode (daily) vs instant for high/critical
- [ ] Scheduler + RQ workers + per-tenant job isolation
- [ ] Endpoints: list/filter findings, change status (with audit), risk score + history, scans list
- [ ] "Fix" button → creates Product A `ActionRequest` where an automated fix exists

Acceptance:
- Tests: dedupe, score calculation, status change audited, tenant isolation, worker failure doesn't affect other tenants.

## B1 — Asset verification

Checklist:
- [ ] Domain verification via DNS TXT token (expires, re-check periodically, revoke when removed)
- [ ] AWS account connection: we generate an external ID; customer deploys a provided CloudFormation/Terraform read-only role; we validate it can't write (policy simulation)
- [ ] Docs: `docs/connect-aws.md`, `docs/verify-domain.md`

Acceptance:
- Scans for unverified assets are refused (test). Role with write permissions is rejected (test with fixtures).

## B2 — Leaked Password Alert (first sellable module)

Checklist:
- [ ] `BreachSource` interface + fake implementation + one real provider adapter (licensed API, key from env)
- [ ] Daily scan per verified domain; new exposures → Finding (severity by recency + data type, e.g. infostealer/plaintext password = high)
- [ ] Store only allowed fields (rule 2) — add a test that fails if a password-like field is saved
- [ ] Fix flow: "Reset password + revoke sessions" → Product A ActionRequest (M365/Google adapters)
- [ ] Public free-scan flow: work email → verification link → show only count + severity for that domain; rate-limited per IP and per domain; consent text; no details shown
- [ ] Dashboard page (matches canvas screen 3, left panel)

Acceptance:
- Unverified domain blocked, rate limit works, no secrets stored, alert → approval → reset path tested with fakes.

## B3 — Cloud Watchdog (AWS)

Checklist:
- [ ] Assume read-only role with external ID (boto3 STS); short-lived credentials only, never stored
- [ ] Run Prowler (or chosen checks) in an isolated worker container; parse to Findings
- [ ] Priority checks first: public S3, root usage, missing MFA, old access keys, open security groups (0.0.0.0/0 on admin ports), CloudTrail off, unencrypted storage
- [ ] Cost checks (read-only Cost Explorer/CloudWatch): idle EC2, unattached EBS, unused Elastic IPs, month-over-month bill jump; show estimated saving
- [ ] Plain-language cards: what, why, how to fix (no auto-fix)
- [ ] Dashboard page (canvas screen 3, right panel)

Acceptance:
- All tests use recorded fixtures (no real AWS). Scan timeout + partial failure handled.

## B4 — DPDP Act + CERT-In readiness (India)

Checklist:
- [ ] Questionnaire engine: controls stored as versioned YAML/JSON (id, law, requirement, how to evidence, auto-evidence source); content marked for lawyer review
- [ ] Control areas: consent & notice, data principal rights, security safeguards, breach notification, CERT-In 6-hour incident reporting, 180-day log retention in India, NTP time sync, point of contact
- [ ] Evidence upload: encrypted S3, size/type limits, virus scan, access only by tenant
- [ ] Auto-evidence: MFA status (M365/Google), log retention + encryption (Cloud Watchdog), incident runbook present
- [ ] Readiness % per area + overall, gap list, PDF report export with disclaimer
- [ ] Dashboard page (canvas screen 4)

Acceptance:
- Question version changes don't break old answers (test). Evidence isolation tested. Disclaimer present on page and PDF.

## B5 — Shadow AI Guard

Checklist:
- [ ] `extension/` Chrome extension (Manifest V3, TypeScript), enrolled with a tenant token
- [ ] Runs only on a configurable list of AI sites
- [ ] Local detection before send: PAN, Aadhaar, card numbers, API keys/secrets, emails in bulk, custom keywords; actions per policy: allow / warn / mask / block
- [ ] Sends to backend only: site, rule hit type, action, time, user id (no prompt text by default; optional, off by default, tenant-level setting with notice)
- [ ] Backend: policy management, usage dashboard (which AI tools, how often, rule hits)
- [ ] Employee notice template + tenant must confirm before enabling

Acceptance:
- Detector unit tests (true/false positives), no prompt text sent by default (test), policy changes audited.

## B6 — API Key Watch

Checklist:
- [ ] Inventory from AWS IAM (access keys, roles), M365/Google service principals/apps, GitHub (optional, OAuth)
- [ ] Flags: unused 90+ days, older than policy age, over-privileged (admin/wildcard), no owner
- [ ] Owner assignment + rotation reminders; "disable key" fix via approval flow

Acceptance:
- Fixture-based tests per source; disable action goes through ActionRequest.

## B7 — Backup Restore Verifier

Checklist:
- [ ] Discover AWS Backup plans / RDS snapshots / EBS snapshots (read-only)
- [ ] Checks: backup exists for critical resources, last success age, immutability (Vault Lock / object lock), cross-region copy
- [ ] Optional test-restore job in a customer-approved sandbox account (separate, explicit opt-in role), then auto-cleanup
- [ ] "Ransomware readiness" report (estimated recovery time, gaps)

Acceptance:
- Test-restore never runs without opt-in (test); cleanup verified; fixtures only.

## B8 — AI Agent Firewall

Checklist:
- [ ] Policy layer between AI agents and tools: allow-list of tools, risk level per action, rate limits
- [ ] High-risk actions (delete, payment, bulk email, permission change) → ActionRequest approval
- [ ] Full action log; prompt-injection test cases
- [ ] First customer: Product A's own AI agent (wire it in)

Acceptance:
- Blocked actions logged; approval required for high-risk; injection test passes.

---

## Packaging and pricing (for UI and billing later)

| Plan | Modules | Price (estimate) |
| --- | --- | --- |
| Free | One-time leak scan (count only) | ₹0 |
| Starter | B2 Leaked Password + B4 DPDP/CERT-In | ₹150–250 / user / month |
| Pro | All modules | ₹300–400 / user / month |
| Global / MSP | White-label, multi-tenant dashboard | $3–8 / user / month, 30–40% MSP margin |

Build feature flags per plan in B0 so modules can be switched on per tenant.

## Definition of done for every section
Tests pass · lint passes · migration included · audit events · tenant-isolation test · rules above checked · status doc, README, `.env.example` updated · short summary + next section.
