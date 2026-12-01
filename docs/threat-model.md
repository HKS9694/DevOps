# Threat model and security review (Phase 11)

Method: STRIDE per component, then a review of the whole repository against the rules in `CLAUDE.md`. Review date 2026-12-01, commit `417773b` and later.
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
| R | "I never approved that" | Every state change writes an append-only audit row in the same transaction | Append-only is enforced by the ORM only: **F9** |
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
| I | Credentials leak through logs/errors | Reason codes only; secrets encrypted with `ENCRYPTION_KEY`; short-lived AWS credentials in memory; tests assert no credential strings in DB/audit/logs | **F4** (no `ENCRYPTION_KEY` rotation) |
| D | Provider throttling | Bounded retries, backoff, per-run budgets | none known |
| E | We write to a customer system outside approval | Cloud Watchdog is read-only by construction; identity actions only through approved `ActionRequest` | none known |
| E | SSRF through tenant-supplied URLs | M365 paging links must stay on `graph.microsoft.com`; AWS/Google endpoints fixed; DNS lookups only for validated public domains | reset-link URLs are weakly validated: **F3** |

### 3.4 Free-scan page (public, unauthenticated)
| | Threat | Mitigation | Residual |
|---|---|---|---|
| S | Checking someone else's address | Result only goes to whoever receives the single-use emailed link (30 min); the token is in the URL fragment and stored hashed | link in a shared mailbox: inherent |
| T | Token guessing | 256-bit random token, hashed, single use, expiry | none known |
| R | Disputes about consent | Consent text version and time recorded | wording is a placeholder pending legal review |
| I | Learning whether an address is breached or exists | Identical response either way; only count + severity kept; address encrypted until used, then cleared | rate-limit responses reveal that an address was recently requested: **F5** |
| D | Email bombing; burning the breach-data budget | Limits per IP, per address, per domain, global daily lookup budget; WAF rate rules | cross-site form posts accepted: **F2** |
| E | Scanning unverified domains | Free check looks up only the mailbox-verified address | none known |

### 3.5 Other
- **AI classifier / QA:** ticket text is untrusted input to an LLM. Mitigations: redaction before sending, strict output schema (`extra=forbid`), rule-based fallback, no tool with side effects, risky actions only through approval. Prompt injection can at worst mislabel a ticket or its score.
- **Evidence uploads:** content-based type check, zip-bomb guard, fail-closed virus scan, random object keys, encrypted storage, admin-only access.
- **Supply chain / pipeline:** deploy via OIDC with one role per environment, production behind a human approval, images deployed by digest, Trivy and Semgrep in CI. Gaps: **F6, F7**.
- **Job queue:** RQ transports jobs through Redis (TLS + token, private subnets). **F1.**

## 4. Evidence gathered in this review
- **Endpoints:** all 66 documented paths were called with no credentials and with wrong API key, bearer, admin and bot tokens (395 requests). The only non-error response was the intentionally public `GET /public/free-scan/consent`. `/healthz`, `/readyz` are public and return nothing sensitive; the Teams endpoint verifies a JWT first.
- **Tenant isolation:** an AST scan found 25 places that read a tenant table by id or without `tenant_id` in the statement; each was read by hand. 22 follow a foreign key from an already tenant-scoped parent or apply a filter list built earlier; 3 are deliberate global lookups (Slack team id, Teams bot key, identity subject), each unique by design. No gap found. Per-endpoint isolation tests exist for every module.
- **Secrets:** none in the working tree or in git history (test fixtures such as `AKIAABCDEFGHIJKLMNOP` are fake and live under `tests/`); no `.env`, key or state files are committed.
- **Unsafe code:** no `eval`/`exec`/`shell=True`/`yaml.load`; the only subprocess calls take validated arguments. The one deserialization risk is RQ's default pickle (**F1**).
- **Errors:** error messages are reason codes; unhandled errors return a generic 500; no tracebacks or provider text reach clients.
- **Dependencies:** `pip-audit` on `backend/requirements.txt`: no known vulnerabilities. `npm audit` (including dev dependencies): 0 vulnerabilities. Container and Terraform policy scans run in CI (Trivy could not be run where this was written).

## 5. Findings
| ID | Issue | Risk | Proposed fix | Status |
|---|---|---|---|---|
| F1 | RQ uses pickle to carry job arguments: anyone who can write to Redis gets code execution in the worker | Medium (Redis is private, TLS + token, security-group limited; impact is high) | Use RQ's JSON serializer for queue and worker; job arguments are plain integers | Proposed |
| F2 | Free-scan endpoints parse JSON whatever the content type, so a cross-site HTML form can trigger confirmation emails | Low (limits and WAF bound it) | Require `application/json` in both route handlers (forces a CORS preflight) | Proposed |
| F3 | Password-reset link URLs (`sspr_url`, `recovery_url`) only need to start with `https://`: they may contain credentials, spaces or control characters, or point at an IP or localhost. They are set by us (admin token) and shown to employees | Low | One shared URL validator: https, valid DNS host (no IP/localhost), no userinfo, no whitespace or control characters, length cap | Proposed |
| F4 | `ENCRYPTION_KEY` cannot be rotated (single Fernet key, no re-encryption job) | Medium (an incident involving the key forces every customer to re-enter credentials) | Support a key list (MultiFernet): encrypt with the first, decrypt with any; add a re-encryption job and runbook step | Proposed |
| F5 | Free-scan per-address and per-domain limits answer 429, revealing that an address was requested recently | Low | Answer 202 and silently skip sending for address/domain limits (keep 429 for per-IP and global limits) | Proposed |
| F6 | Python requirements use `>=` ranges and no lockfile; images are not reproducible and a poisoned release would be picked up on the next build | Medium (supply chain) | Generate a hash-pinned `requirements.lock`, install it with `--require-hashes` in the Dockerfile, check it is current in CI; add Dependabot for pip, npm, Actions, Docker and Terraform | Proposed |
| F7 | GitHub Actions are pinned by tag, not by commit SHA | Low to Medium | Pin each action to a commit SHA (with the tag in a comment); Dependabot keeps them current | Proposed |
| F8 | No alert on authentication failures (401/403 spikes) against the API | Low (API is private) | CloudWatch metric filter and alarm on 401/403 in the API log group | Proposed |
| F9 | "Audit log is append-only" is enforced by the ORM only; a database user, a bug in raw SQL or a restored-by-hand change could alter rows | Medium (rule 5) | Alembic migration (PostgreSQL only) adding a trigger that rejects UPDATE and DELETE on `audit_log`; document the retention/erasure path | Proposed; **cannot be tested against PostgreSQL in this environment** |
| F10 | No automatic regression guard for "every endpoint needs credentials" and "tenant tables are read with a tenant filter" | Low | Add the unauthenticated probe and the reviewed AST scan (with an explicit allowlist) as tests | Proposed |
| F11 | Traffic inside the VPC is plain HTTP; one security group for all tasks; open egress | Accepted | Documented in `docs/deployment.md`; revisit with the first real customer | Accepted |
| F12 | ClamAV image is pulled from Docker Hub by tag | Low | Mirror into the private registry and pin by digest | Documented (deployment guide) |
| F13 | Trivy and Semgrep results are unknown until the first CI run | Unknown | Review the first run; fix or justify each finding | Open (needs CI) |

Not findings but worth knowing: the legal content of the readiness module and the consent text of the free check are unreviewed placeholders; there has been no external penetration test; the AWS and Prowler integrations have not run against real accounts.
