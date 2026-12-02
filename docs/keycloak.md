# Keycloak setup for the dashboard (unverified against a real Keycloak)

The browser tests use a stand-in OIDC provider. These settings follow Keycloak's documented model
but have **not** been tested against a live Keycloak; verify them in a staging realm first.

## Realm
- Tokens: Access Token Lifespan 5-15 minutes (the dashboard has no refresh token; users re-sign in
  silently while their SSO session lives). SSO Session Idle/Max as your policy requires.
- Users: **Email verified must be true** for anyone who should get in (the backend refuses logins
  with an unverified email). Emails must be unique across all customer tenants.

## Client `it-web` (the dashboard)
- Client authentication **On** (confidential); standard flow **only** (no implicit, no direct grants).
- Valid redirect URIs: `https://<dashboard host>/auth/callback` (exact). Valid post-logout redirect
  URIs: `https://<dashboard host>/login?signedout=1`. Web origins: none needed.
- Advanced: Proof Key for Code Exchange Code Challenge Method = `S256`.
- Put the client secret in `OIDC_CLIENT_SECRET` (dashboard server only).

## Audience and claims for the API
The backend requires `aud` = `OIDC_AUDIENCE` (e.g. `it-api`) and `iss` = `OIDC_ISSUER`.
- Add an **Audience** protocol mapper to the client scopes (or a dedicated scope) that adds
  `it-api` to the **access token**.
- Include `email`, `email_verified` and `name` in the access token (the standard `email` and
  `profile` scopes with "Add to access token" on).
- Roles: realm role `it-staff` for our own staff. Keycloak puts realm roles in
  `realm_access.roles` (the default `OIDC_ROLES_CLAIM`). Staff are **not** client users: they are
  limited to the tenants assigned with `PUT /admin/staff/{email}/tenants`.
- `auth_time` should be present in the access token (needed for API-key rotation's "recent sign-in"
  check, and for every change in the owner console). If it is missing, those always ask for a fresh sign-in.

### The platform owner (you)
The owner console ([`owner-console.md`](owner-console.md)) needs **both** of these, or the api refuses with 403:
1. A realm role `platform-owner` (`OIDC_OWNER_ROLE`), assigned **to your own account only**. Do not put it in a composite role or a default role.
2. Your email, verified, listed in `OWNER_EMAILS` on the api.
Require a second factor for that account: in Keycloak, set the required action "Configure OTP" on your user, or a conditional OTP step in the browser flow for users with this role.
The role is never used for company users or for `it-staff`; an owner token is refused by every company endpoint.

## Backend environment
```
OIDC_ISSUER=https://<keycloak>/realms/<realm>
OIDC_AUDIENCE=it-api
OIDC_JWKS_URL=https://<keycloak>/realms/<realm>/protocol/openid-connect/certs   # the default
```
The JWKS URL comes only from configuration. Keys rotate automatically (an unknown key id triggers
one rate-limited refetch).

## Accounts
- Client users: create them in Keycloak with the same email as in the helpdesk. On first login the
  backend links the Keycloak account to that user (only if the email matches exactly one user and
  that user has no other linked account).
- A second Keycloak account claiming an already-linked email is refused and audited.
