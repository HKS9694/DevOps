# Threat model and security review (Phase 11)

Method: STRIDE per component, then a review of the whole repository against the rules in `CLAUDE.md`. Review date 2026-12-01. Findings were fixed the same day; statuses below.
This is a pre-launch review by the developer's AI assistant, not an independent audit or penetration test. It found no critical issue, but "no findings in
code that was reviewed by its own author" is weak evidence: get an independent review and a penetration test before storing real customer data.

## 1. What we protect
| Asset | Why it matters |
|---|---|
| Customers' identity-provider access (M365 / Google credentials, AWS role + external ID) | could reset passwords, disable accounts, read cloud configuration |
| The approval flow (who may approve what) | the control that stops a chat message becoming an account takeover |
| Tenant data (tickets, users, exposures, findings, assessments, evidence files) | confidentiality between companies |
| Secrets (`ENCRYPTION_KEY`, tokens, API keys) | decrypt stored credentials; act as the platform |
| Breach-check results | personal data of employees; the free check handles members of the public |
| The audit log | evidence after an incident |

## 2. Trust boundaries
```
Internet --WAF/ALB--> web (dashboard BFF) --private HTTP--> API --> Postgres / Redis / S3 / KMS
Internet --WAF/ALB--> slack bot / teams bot ------------------^   (API is never routed from the internet)
API/worker --> Microsoft Graph, Google Admin SDK, AWS STS (customer roles), HIBP, SMTP, Anthropic
Employee <-> chat (Slack/Teams) <-> bot <-> API        Admin/IT staff <-> browser <-> web <-> API
GitHub Actions --OIDC--> AWS (deploy role only)
```
Three credential families never mix: API key + `X-User-Email` (server integrations), OIDC bearer (browsers), service tokens (`BOT_SERVICE_TOKEN`, `ADMIN_TOKEN`).

## 3. STRIDE
### 3.1 Approval flow (password reset, group changes, disable account, leak-alert resets)
| | Threat | Mitigation (where) | Residual |
|---|---|---|---|
| S | Someone claims to be an employee or the manager in chat | Identity comes from the signed chat payload (Slack signature, Teams JWT), mapped to a user by workspace and verified email; approvals need the named approver; no self-approval (`services.py`, tests in `test_services.py`, `test_flow.py`) | A compromised chat account of the manager can approve: reduce with approval expiry and per-action wording |
| T | Replay or forging a decision | Decision endpoints re-check approver, status and expiry server-side; web replay test (`e2e/security.spec.ts`) | none known |
| R | "I never approved that" | Every state change writes an append-only audit row in the same transaction | Append-only is enforced by the ORM and, on PostgreSQL, by a database trigger (F9, fixed) |
| I | Approver sees more than needed | Approval cards carry the minimum (names, ticket excerpt); no passwords ever (SSPR link only) | ticket text visible to the approver by design |
| D | Flooding approvers with requests | Per-ticket flow; admin can see volume | no per-user request throttle: accepted for now |
| E | A user escalates to admin or crosses tenants | `is_admin` set only by us; every query filters by tenant; 395-request unauthenticated probe in this review found no unprotected endpoint (see 4) | none known |

### 3.2 Bots (Slack, Teams)
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Forged webhook | Slack: signature + timestamp (Bolt). Teams: RS256 JWT, issuer, audience, `serviceurl` claim, own verifier (ADR 0001) | Teams verifier is our code: covered by 206 tests; an independent review is advisable |
| T | Tampered button payload | Only exact `action_id`/decision shapes are accepted; the backend re-checks authority | none known |
| I | Cross-tenant message delivery | Notifications are addressed by tenant-scoped user; per-customer bot credentials stored encrypted, opaque `bot_key` | none known |
| D | Webhook flood | WAF rate limits; verification is cheap and happens first | none known |
| E | Open redirect / SSRF via service URL | Teams `service_url` validated against an allowlist (`teams_urls.py`) | none known |

### 3.3 Integrations (M365, Google, AWS Cloud Watchdog)
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Another customer points our service at your AWS account | Per-tenant external ID in the role trust policy | none known |
| T | Customer widens the read-only role later | Role is re-verified before every scan; fails closed | simulation does not model SCPs: stated in docs |
| I | Credentials leak through logs/errors | Reason codes only; secrets encrypted with `ENCRYPTION_KEY`; short-lived AWS credentials in memory; tests assert no credential strings in DB/audit/logs | `ENCRYPTION_KEY` rotates without downtime (F4, fixed) |
| D | Provider throttling | Bounded retries, backoff, per-run budgets | none known |
| E | We write to a customer system outside approval | Cloud Watchdog is read-only by construction; identity actions only through approved `ActionRequest` | none known |
| E | SSRF through tenant-supplied URLs | M365 paging links must stay on `graph.microsoft.com`; AWS/Google endpoints fixed; DNS lookups only for validated public domains | reset-link URLs are validated strictly (F3, fixed) |

### 3.4 Free-scan page (public, unauthenticated)
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Checking someone else's address | Result only goes to whoever receives the single-use emailed link (30 min); the token is in the URL fragment and stored hashed | link in a shared mailbox: inherent |
| T | Token guessing | 256-bit random token, hashed, single use, expiry | none known |
| R | Disputes about consent | Consent text version and time recorded | wording is a placeholder pending legal review |
| I | Learning whether an address is breached or exists | Identical response either way; only count + severity kept; address encrypted until used, then cleared | per-address limits are silent (F5, fixed) |
| D | Email bombing; burning the breach-data budget | Limits per IP, per address, per domain, global daily lookup budget; WAF rate rules | JSON-only endpoints (F2, fixed) |
| E | Scanning unverified domains | Free check looks up only the mailbox-verified address | none known |

### 3.5 Other
- **AI classifier / QA:** ticket text is untrusted input to an LLM. Mitigations: redaction before sending, strict output schema (`extra=forbid`), rule-based fallback, no tool with side effects, risky actions only through approval. Prompt injection can at worst mislabel a ticket or its score.
- **Evidence uploads:** content-based type check, zip-bomb guard, fail-closed virus scan, random object keys, encrypted storage, admin-only access.
- **Supply chain / pipeline:** deploy via OIDC with one role per environment, production behind a human approval, images deployed by digest, Trivy and Semgrep in CI. Dependencies are hash-pinned and actions SHA-pinned (F6, F7, fixed).
- **Job queue:** RQ transports jobs through Redis (TLS + token, private subnets) using JSON, never pickle (F1, fixed).

## 4. Evidence gathered in this review
- **Endpoints:** all 66 documented paths were called with no credentials and with wrong API key, bearer, admin and bot tokens (395 requests). The only non-error response was the intentionally public `GET /public/free-scan/consent`. `/healthz`, `/readyz` are public and return nothing sensitive; the Teams endpoint verifies a JWT first.
- **Tenant isolation:** an AST scan found 25 places that read a tenant table by id or without `tenant_id` in the statement; each was read by hand. 22 follow a foreign key from an already tenant-scoped parent or apply a filter list built earlier; 3 are deliberate global lookups (Slack team id, Teams bot key, identity subject), each unique by design. No gap found. Per-endpoint isolation tests exist for every module.
- **Secrets:** none in the working tree or in git history (test fixtures such as `AKIAABCDEFGHIJKLMNOP` are fake and live under `tests/`); no `.env`, key or state files are committed.
- **Unsafe code:** no `eval`/`exec`/`shell=True`/`yaml.load`; the only subprocess calls take validated arguments. The one deserialization risk is RQ's default pickle (**F1**).
- **Errors:** error messages are reason codes; unhandled errors return a generic 500; no tracebacks or provider text reach clients.
- **Dependencies:** `pip-audit` on the hash-pinned locks of the backend and both bots: no known vulnerabilities. `npm audit` (including dev dependencies): 0 vulnerabilities. Container and Terraform policy scans run in CI (Trivy could not be run where this was written).

## 5. Findings and their status
| ID | Issue | Risk | Fix | Status |
|---|---|---|---|---|
| F1 | RQ carried job arguments with pickle: anyone able to write to Redis could run code in the worker | Medium | Queue and worker use RQ's JSON serializer; a pickled payload is refused (`tests/test_worker.py`) | **Fixed** |
| F2 | Free-scan endpoints parsed JSON whatever the content type, so a cross-site form could trigger confirmation emails | Low | Both route handlers require `application/json` (415 otherwise); unit and browser tests | **Fixed** |
| F3 | Reset-link URLs only had to start with `https://` | Low | Shared validator: https, public DNS host, no credentials, no whitespace/control characters, no IP/localhost/internal names (`app/urls.py`, `tests/test_urls.py`) | **Fixed** |
| F4 | `ENCRYPTION_KEY` could not be rotated | Medium | Key list (newest first, any key decrypts) in the backend and bots, `python -m app.jobs reencrypt` (idempotent, audits counts only), runbook procedure (`tests/test_key_rotation.py`) | **Fixed** |
| F5 | Per-address and per-domain limits answered 429, revealing recent requests | Low | Same 202 answer, nothing sent; the per-IP limit still counts every attempt | **Fixed** |
| F6 | Unpinned Python dependencies | Medium | Hash-pinned `requirements.lock` for the backend and both bots, installed with `--require-hashes` (verified in a clean Python 3.12 environment); Dependabot for pip, npm, Actions, Docker and Terraform; `infra/scripts/lock.sh` regenerates | **Fixed** |
| F7 | Actions pinned by tag | Low to Medium | Every action pinned to a commit SHA (a test enforces it). This also fixed `trivy-action@0.28.0`, a tag that does not exist (`v0.28.0` does) | **Fixed** |
| F8 | No alert on authentication failures at the API | Low | Log metric filter and alarm on 401/403 (`tests/test_infra_terraform.py` also checks the real log line carries the fields it matches) | **Fixed** |
| F9 | Audit log append-only only in the ORM | Medium | PostgreSQL trigger rejecting UPDATE, DELETE and TRUNCATE; deliberate deletion only inside a transaction with `SET LOCAL app.audit_purge = 'on'` (never UPDATE or TRUNCATE). **Tested on a real PostgreSQL 16**, including the downgrade | **Fixed** |
| F10 | No regression guard for endpoint authentication or tenant filters | Low | `tests/test_security_guards.py`: probes every documented endpoint with missing and wrong credentials; an AST scan fails the build on any unreviewed read of a tenant table (each existing site is listed with its reason) | **Fixed** |
| F11 | Plain HTTP inside the VPC, one security group, open egress | Accepted | Documented in `docs/deployment.md` | Accepted |
| F12 | ClamAV image pulled by tag from Docker Hub | Low | Documented: mirror and pin by digest before production | Documented |
| F13 | Trivy and Semgrep results unknown until the first CI run | Unknown | Review the first run | Open (needs CI) |

Found while fixing, beyond the original table:
- **Bots could not have decrypted stored tokens in production:** the Slack and Teams task definitions lacked `ENCRYPTION_KEY`. Fixed in Terraform, with a test.
- **The migrations had never run on PostgreSQL.** They now do (all 15 apply, `alembic check` shows no drift), and the whole backend suite (1093 tests) passes on PostgreSQL 16. CI now runs it on a Postgres service on every push (`backend-postgres`), so this stays true.

Not findings, but worth knowing: the legal content of the readiness module and the consent text of the free check are unreviewed placeholders; there has been no external penetration test; the AWS and Prowler integrations have not run against real accounts; Terraform has been validated but never planned or applied.
