# Microsoft 365 integration: setup and permissions

Readiness note: this is an advisory setup guide, not a guarantee of security or compliance.

## What the integration does (and does not do)
| Capability | How | Approval needed |
|---|---|---|
| Password reset | Checks the user exists and is enabled, then sends the user to the tenant's self-service reset page (SSPR). **No password is set, read or stored.** | Yes (user's manager) |
| List a user's groups | Read-only lookup, tenant admins only | No (read-only) |
| Add / remove group member | Graph write | Yes |
| Disable / enable account | Graph write | Yes |

Users who have not registered for SSPR cannot complete a reset themselves; they contact IT and a human
resets them in the Entra admin center. A temporary-password flow is intentionally not built, because it
would pass a secret through our systems.

## Entra app registration (per customer tenant)
1. Entra admin center -> App registrations -> New registration (single tenant).
2. Certificates & secrets -> New client secret. Note the expiry date and set a reminder.
3. API permissions -> Microsoft Graph -> **Application permissions**, add the minimum set below, then **Grant admin consent**.
4. Register it with us (admin token required), which encrypts the secret before storing it:
   ```
   PUT /admin/tenants/{tenant_id}/integrations/m365
   {"directory_id": "<tenant GUID or domain>", "client_id": "<app GUID>",
    "client_secret": "<secret>", "sspr_url": "https://aka.ms/sspr"}
   ```
   `sspr_url` is optional and must be https. Calling PUT again replaces the stored config (use it to rotate
   the secret; `DELETE /admin/tenants/{id}/integrations/m365` removes it, and a tenant can use only one
   identity provider). The secret is never returned and never written to logs or the audit log.

## Minimum application permissions (proposed)
| Permission | Used for |
|---|---|
| `User.Read.All` | Find a user by email (`GET /users?$filter=...`), read `accountEnabled` |
| `Group.Read.All` | Read a group's display name; list a user's groups (`memberOf`) |
| `GroupMember.ReadWrite.All` | Add/remove group members (`/groups/{id}/members/$ref`) |
| `User.EnableDisableAccount.All` | Disable/enable an account (`PATCH /users/{id}` with `accountEnabled`) |

**Verify before relying on this.** The permission names above were chosen from Microsoft's documentation
but could not be tested against a live tenant when this was written. Before the first customer, confirm in
a test tenant that each call works with exactly these permissions and nothing broader (for example whether
`memberOf` needs `Directory.Read.All` in your tenant), and update this table. Do not grant
`User.ReadWrite.All`, `Directory.ReadWrite.All` or `Mail.Send` for this integration.

## Optional read permission for readiness evidence (MFA counts)
The readiness module can suggest an answer for "MFA for everyone" from the number of accounts registered for
MFA. This is optional and read-only: it needs the application permission `AuditLog.Read.All` (admin consent)
to read the authentication-methods registration report (`/reports/authenticationMethods/userRegistrationDetails`),
which Microsoft documents as requiring an Entra ID P1/P2 licence. We select only the `isMfaRegistered` flag and
store nothing but the resulting counts in an answer. **Not verified against a live tenant:** confirm the exact
permission name and licence requirement in Microsoft's current documentation before relying on it. Without it
the suggestion is simply unavailable (`graph_403`) and the question can be answered manually.

## Known limits (these end as a failed action and an escalated ticket)
- Privileged/admin-role accounts cannot be modified by this app (403). We also block disabling tenant admins.
- Role-assignable and dynamic-membership groups cannot be edited this way (400/403).
- The user's email in our system must match their `userPrincipalName` or `mail` in Entra; otherwise
  `user_not_found`.
- Throttling: we honour `Retry-After` up to 20 seconds, retry at most twice, then fail with `throttled`.

## Failure reason codes (appear in the audit log; never include secrets or response bodies)
`no_integration`, `integration_unreadable`, `auth_failed`, `auth_timeout`, `auth_unreachable`, `timeout`,
`unreachable`, `throttled`, `user_not_found`, `user_ambiguous`, `account_disabled`, `group_not_found`,
`invalid_*` (input rejected before any call), `graph_<status>[:<GraphErrorCode>]`.

## Safety properties
- Only `graph.microsoft.com` and `login.microsoftonline.com` are contacted. No URL comes from tenant input;
  paging links that leave the Graph host are refused.
- Group/user IDs must be GUIDs, emails are validated before they enter a filter.
- A tenant without a working integration fails closed: the action becomes `failed`, the ticket escalates,
  and nothing is reported as done.
