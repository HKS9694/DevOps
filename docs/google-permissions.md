# Google Workspace integration: setup and permissions

Readiness note: this is an advisory setup guide, not a guarantee of security or compliance.

## What the integration does (and does not do)
| Capability | How | Approval needed |
|---|---|---|
| Password reset | Checks the user exists and is not suspended, then sends the user to Google's account-recovery page. **No password is set, read or stored.** | Yes (user's manager) |
| List a user's groups | Read-only lookup, tenant admins only | No (read-only) |
| Add / remove group member | Directory API write | Yes |
| Suspend / unsuspend account | Directory API write | Yes |

Users who cannot complete recovery themselves (no recovery email/phone, or recovery disabled by policy)
contact IT and a human resets them in the Admin console. A temporary-password flow is intentionally not
built, because it would pass a secret through our systems.

## How access works (read this: the key is highly sensitive)
We use a **service account with domain-wide delegation (DWD)**. The service account impersonates one
**delegated admin** user you choose, and acts with that admin's privileges (limited to the OAuth scopes you
authorize). Whoever holds the service-account private key can act as that admin across your domain, so:
- We store only `client_email` and `private_key`, **encrypted**; the key is never returned, logged or audited.
- Use a **dedicated delegated admin with a least-privilege custom admin role**, not a super admin. The role
  needs only: Users (read, update/suspend) and Groups (read, manage membership). Super admins cannot be
  suspended through this integration anyway; we also refuse to suspend any user Google reports as an admin.
- Rotate the service-account key periodically and delete old keys. Re-register with the PUT call below.
- We contact only `oauth2.googleapis.com` and `admin.googleapis.com`. The token URL is a constant, never read
  from the key file or from tenant input.

## Setup (per customer)
1. In a Google Cloud project: enable the **Admin SDK API**, create a **service account**, create a JSON key.
2. Create the delegated admin user and custom role described above.
3. Admin console -> Security -> Access and data control -> API controls -> **Domain-wide delegation** ->
   Add new: Client ID = the service account's client ID, scopes = the five scopes below.
   Changes can take some time to propagate.
4. Register with us (admin token required). From the JSON key, send only the two fields we need:
   ```
   PUT /admin/tenants/{tenant_id}/integrations/google
   {"client_email": "<service account email>", "private_key": "<PEM from the JSON key>",
    "admin_email": "<delegated admin>", "recovery_url": "https://accounts.google.com/signin/recovery"}
   ```
   `recovery_url` is optional (https only). The key must be an RSA key of at least 2048 bits. PUT again to
   rotate the key; `DELETE /admin/tenants/{id}/integrations/google` removes it. A tenant can have only one
   identity provider (delete the other first when switching).

## Scopes (authorize all five; each call uses only what it needs)
| Scope | Used for | Requested when |
|---|---|---|
| `admin.directory.user.readonly` | Look up a user, check `suspended`/admin flags | Every read |
| `admin.directory.group.readonly` | Read a group's name and id, list a user's groups | Every read |
| `admin.directory.group.member.readonly` | Read group membership | Every read |
| `admin.directory.group.member` | Add / remove group members | Only for those writes |
| `admin.directory.user` | Suspend / unsuspend (`suspended` field) | Only for those writes |

Tokens are requested per scope set: reads never carry a write scope, and each write requests only the one
scope it needs. All scope URLs are `https://www.googleapis.com/auth/<name>`.

**Verify before relying on this.** These scopes and the recovery URL were chosen from Google's
documentation but could not be tested against a live Workspace when this was written. Before the first
customer, confirm in a test domain that each operation works with exactly these scopes, that the recovery
page is right for your users, and update this document.

## Known limits (these end as a failed action and an escalated ticket)
- Google admins and delegated admins cannot be suspended through this integration (`target_is_admin`).
- The user's email in our system must match their primary email or an alias in Google; otherwise `user_not_found`.
- A group can be referenced by its email or Google's group id; we store the canonical group id.
- Throttling: we honour `Retry-After` up to 20 seconds (and Google's `rateLimitExceeded` 403s), retry at most
  twice, then fail with `throttled`.

## Readiness evidence (2-step verification counts)
The readiness module can suggest an answer for "MFA for everyone" by counting active users with
`isEnrolledIn2Sv` from the Directory API. It uses the existing read-only user scope: no new scope is needed.
Only the two booleans (`isEnrolledIn2Sv`, `suspended`) are requested and only counts are kept.
**Not verified against a live tenant.**

## Failure reason codes (appear in the audit log; never include secrets or response bodies)
`no_integration`, `integration_unreadable`, `integration_conflict`, `unsupported_provider`,
`auth_failed[:invalid_grant|unauthorized_client|invalid_scope|access_denied|invalid_request|invalid_client]`,
`auth_timeout`, `auth_unreachable`, `timeout`, `unreachable`, `throttled`, `user_not_found`,
`account_disabled`, `group_not_found`, `target_is_admin`, `invalid_*` (input rejected before any call),
`google_<status>[:<reason>]`.
Typical setup problems: `auth_failed:unauthorized_client` means domain-wide delegation or a scope is not
authorized; `auth_failed:invalid_grant` usually means the delegated admin is wrong or the key was revoked.
