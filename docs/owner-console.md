# Owner console (platform owner)

You operate the platform; companies are your customers. The owner console API lets you onboard companies and manage both products
for them **without seeing their data**. This page covers the backend that exists today. The hidden web page on top of it is the next step
and is not built yet; until then, `deploy/scripts/onboard-company.sh` and the `/admin/*` calls with `ADMIN_TOKEN` still work.

## Who is the owner
Both must be true, or the call is refused (403, no fallback to a normal user):
1. The sign-in token carries the realm role `platform-owner` (`OIDC_OWNER_ROLE`).
2. The token's **verified** email is in `OWNER_EMAILS` (comma separated). An empty list means nobody is an owner.

Changes (onboard, plan, modules, suspend, resume, enquiry handled) also need a sign-in within `OWNER_REAUTH_SECONDS` (default one hour):
otherwise `401 reauth_required`. Reading does not. An owner token is refused by every company endpoint, and the `ADMIN_TOKEN`, an API key,
a company admin or an `it-staff` login cannot call `/owner/*`. In Keycloak: create the role, give it to yourself only, and require MFA for it.

## What it returns (and never returns)
Only counts, statuses, plan, modules, health and reason codes: company name, first admin's name and email (the contact), created date, users and
admins count, chat platform (slack or teams), identity provider type, cloud connection status with a reason code, last scan status and time,
open findings by severity, pending approvals, tickets in 30 days, failed notifications, schedules on.
**Never** ticket text, finding titles or resources, account ids, employees' emails, secrets or API keys. A test fails if any of these appears.
Website enquiries (from prospects, not company data) are shown in full except the IP hash.

## Endpoints
| Call | Does |
|---|---|
| `GET /owner/overview` | company counts by status and plan, new enquiries |
| `GET /owner/companies?q=&status=&plan=&limit=&offset=` | search and filter |
| `GET /owner/companies/{id}` | one company's summary |
| `POST /owner/companies` | create company and first admin. **No API key is returned**: the company's admin signs in and makes their own |
| `PUT /owner/companies/{id}/plan`, `PUT .../modules` | plan; pilot override for `leaks`, `cloud`, `compliance` |
| `POST /owner/companies/{id}/suspend`, `.../resume` | reason required (3+ characters). Suspended: no sign-in, API key, bot, extension or agent works and scheduled jobs are skipped; nothing is deleted. Resume restores it |
| `GET /owner/enquiries`, `POST /owner/enquiries/{id}/handled` | website enquiries |
| `GET /owner/audit` | only your own actions (actor `owner:<email>`) |

Every change writes an audit row for that company in the same transaction.

## The rule this bends, and the controls
Hard rule 4 says every query filters by `tenant_id`. The owner console reads across companies on purpose. Controls: a separate router and role, the
explicit whitelist above, no secrets, fresh sign-in for changes, audit on every change, and tests for each.

## Not done yet
The hidden website console (Phase 2), the company's own Users and Connections pages (Phase 3), and consent-based support access (Phase 4, only if wanted).
