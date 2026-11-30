# Web dashboard (`web/`)

Readiness note: this describes advisory safeguards for an internal helpdesk dashboard. It is not a
security or accessibility certification; see "Limits" at the end.

## What it is
Next.js (App Router, TypeScript, Tailwind). Pages: sign in; tickets (filters, paging, detail with
audit trail); approvals; monthly quality report; settings (connected services, API-key rotation).

Who sees what (the **backend enforces all of it**; the UI only hides what would fail):

| | Employee | Tenant admin | IT staff (assigned tenants only) |
|---|---|---|---|
| Tickets | their own | the whole company | the selected customer |
| Ticket detail: audit trail, AI text, quality score, notes | no | yes | yes (viewing is audited) |
| Resolve tickets | no | yes | yes |
| Approvals | yes, if named as approver | only if named | never (staff cannot approve) |
| Quality report, settings | no | yes | read-only |
| Rotate API key | no | yes (fresh sign-in required) | no |

## How sign-in and the session work
1. `/auth/login` starts OIDC **authorization code + PKCE (S256) + state + nonce** (`openid-client`).
   The redirect URI is built from `APP_URL`, never from the `Host` header. The one-time login
   transaction lives in a sealed cookie scoped to `/auth` and is deleted after the callback.
2. `/auth/callback` exchanges the code (client secret stays on the server) and stores the **access
   token** in a sealed (AES-256-GCM JWE) `httpOnly`, `SameSite=Lax`, `Secure` (over https) cookie
   (`__Host-` prefix over https). Page scripts cannot read it. There is no refresh token: when the
   short-lived token expires the user is sent through sign-in again (seamless while their IdP
   session lives).
3. Every API call is made **on the server** (server components and server actions) with
   `Authorization: Bearer`. Browser cookies are never forwarded; the tenant header (`X-Tenant-Id`) is
   only sent for staff, from a choice validated against the tenants the backend lists for them. Backend
   paths accept only plain segments (`/tickets/12`), so a crafted id cannot reach another endpoint.
4. The backend verifies the token on every call (RS256 only, issuer, audience, expiry), links the
   IdP account to one of our users on first login by verified email, and decides what the caller may do.
5. Sign-out is a `POST` with an `Origin` check, clears the cookie and ends the IdP session.

Other protections: per-request CSP nonce (no inline scripts; `frame-ancestors 'none'`), `no-store`
on every page, `nosniff`, `Referrer-Policy`, HSTS over https; server actions get Next.js's Origin
check; `returnTo` accepts only same-site paths (`//host`, `/\host` and auth paths are refused).

The one deliberate exception to "no secrets in the browser": after a successful key rotation the new
API key is shown **once**, held only in component memory (not in the URL, storage or cookies), marked
`no-store`, and gone after a reload.

## Configuration (server-side only; see `.env.example`)
`APP_URL`, `AUTH_SECRET` (32+ random characters), `BACKEND_URL`, `OIDC_ISSUER`, `OIDC_CLIENT_ID`,
`OIDC_CLIENT_SECRET` (optional: public client + PKCE), `OIDC_SCOPE`, `OIDC_INSECURE_HTTP` (dev only).
The backend needs `OIDC_ISSUER`, `OIDC_AUDIENCE`, `OIDC_JWKS_URL`, `OIDC_ROLES_CLAIM`,
`OIDC_STAFF_ROLE`. IdP setup: `docs/keycloak.md`. Staff access to customers is granted with
`PUT /admin/staff/{email}/tenants` (admin token).

## Running it
```
cd web && npm ci
npm run lint && npm test          # ESLint + tsc, then unit tests (Vitest)
npm run build
npm run e2e                       # Playwright, see below
```
`npm run e2e` starts everything it needs: a real OIDC provider (`node-oidc-provider`), the real
backend (with a **fake identity provider**, so approvals complete without Microsoft/Google) on a
throwaway SQLite database, and the production build of the app. It runs on desktop Chrome and an
emulated Pixel 7. Servers and database start fresh each run (`E2E_REUSE=1` to reuse running ones).
In sandboxes that ship their own Chromium set `PW_CHROMIUM_PATH` to it.

## What the tests cover
- **Unit (Vitest):** cookie sealing (tampering, purpose binding, expiry, size), redirect safety,
  CSP, backend path safety, roles, filters and labels, the backend client (no cookie forwarding,
  error mapping), approvals and rotation logic.
- **Browser (Playwright):** sign-in and sign-out; cookie flags and encryption; CSP/headers; crafted
  `returnTo`; forged callback; CSRF on sign-out and server actions; an approval replayed from the
  wrong account and from IT staff; forged tenant and session cookies; employee/admin/staff scope;
  filters and paging; resolve; HTML in tickets; approve/reject/stale/lock-out confirmation; the
  quality report; key rotation; an end-to-end journey (chat request, approval, audit trail, report).
- **Accessibility:** axe-core (WCAG 2.0/2.1 A and AA plus best practices) on every page and state,
  titles, one `h1`, `lang`, skip link, focus rings, keyboard-only filtering, 320px reflow with
  long unbroken text, and a phone viewport (cards instead of a table, 44px touch targets).

## Limits (read these)
- Automated accessibility checks find only part of the real problems. A manual review with a screen
  reader, keyboard-only use, zoom and real devices is still needed before calling it accessible.
- Tests use a test IdP, not Keycloak: client settings, the audience mapper and the roles/`auth_time`
  claims in `docs/keycloak.md` are unverified against a real Keycloak.
- Key rotation needs `auth_time` in the access token; if your IdP omits it, rotation always asks for a
  fresh sign-in.
- Only Chromium is tested (desktop and Pixel 7 emulation).
- The session cookie holds an access token (encrypted). If tokens grow beyond ~3.8 KB the app refuses
  to sign in rather than emit a broken cookie; trim token claims or move to a server-side session store.
