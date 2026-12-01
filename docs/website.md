# The Esy Shapes website

The company website lives inside the web app (`web/`), as public pages next to the signed-in dashboards. Esy Shapes is the company; **EsyIT Manage** and **EsySecure Watch** are two separate products, each with its own pages, its own login and its own menu.

## Pages
| Route | What it is |
|---|---|
| `/` | Who we are, what we do, the two products, services, "Request a demo" |
| `/products/esyit-manage` and `/products/esyit-manage/how-to-use` | The IT helpdesk product and a step-by-step guide |
| `/products/esysecure-watch` and `/products/esysecure-watch/how-to-use` | The seven security modules and a guide for each |
| `/services` | Support and projects |
| `/contact` | Enquiry form (demo, support, project, general) |
| `/privacy`, `/terms` | **Placeholders pending legal review** |
| `/login` | Chooser; `/login/esyit-manage` and `/login/esysecure-watch` are each product's own sign-in |
| `/free-scan` | The free one-time work-email breach check (EsySecure Watch) |
`/robots.txt` and `/sitemap.xml` are generated. The website may be indexed; the signed-in dashboard (`/tickets`, `/overview`, ...), `/login` and `/auth/*` are `noindex` and disallowed.

## Keeping the products separate
- Each product has its own login button. A login always lands in that product: EsyIT Manage at `/tickets`, EsySecure Watch at `/overview` (a deep link such as `/approvals` is kept if it belongs to the product being signed in to). It is one company account and one identity provider; there is no second sign-in system.
- After login the header shows only the current product's menu (`web/src/components/app-nav.tsx`, deciding from the page path with `web/src/lib/product.ts`). A link "Open EsySecure Watch" / "Open EsyIT Manage" switches product; the security link is shown only to people who may see any security page.
- Which security modules a company can actually use is still decided by its plan on the server; the menu only hides what would fail.

## Editing the wording
All visitor-facing text is in **`web/src/content/site.ts`** (company intro, product summaries, features, the how-to steps, the seven modules, services). Edit it there; the pages render from it. A test (`site.test.ts`) fails if the text promises security, a guarantee, a certification or compliance (project rule 9): such words may appear only to deny a promise ("not a guarantee").
The text is a **draft written from what is actually built**, including each product's stated limits. Before publishing, the owner should read it and confirm the facts, the services listed, and the contact details.

## The contact form
`/contact` posts to the same-origin route `web/src/app/api/enquiry/route.ts` (JSON only), which calls the backend `POST /public/enquiry`. The backend validates every field, removes secrets and control characters from the message, applies rate limits (per visitor and hour, per address and day, and a daily total: `ENQUIRY_PER_IP_HOUR`, `ENQUIRY_PER_EMAIL_DAY`, `ENQUIRY_DAILY_BUDGET`), ignores submissions that fill the hidden trap field, and **stores the enquiry first**; the email to our team (`ENQUIRY_NOTIFY_EMAIL`, needs `SMTP_*`) is a courtesy, so an email outage never loses a message.
Our team reads enquiries with the admin token: `GET /admin/enquiries` (and `POST /admin/enquiries/{id}/handled`). There is no dashboard screen for them yet. Enquiries are deleted after 365 days by `python -m app.jobs purge`. The table is not tied to a company (the sender is not a customer user yet), a documented exception like the free breach check. The edge firewall rate-limits `/api/enquiry`.

## Settings (environment variables)
| Variable | Where | Purpose |
|---|---|---|
| `SITE_CONTACT_EMAIL` | web | Shown in the footer and on the contact page. Empty = not shown |
| `ENQUIRY_NOTIFY_EMAIL` | backend | Where each new enquiry is emailed. Empty = stored only |
| `ENQUIRY_PER_IP_HOUR`, `ENQUIRY_PER_EMAIL_DAY`, `ENQUIRY_DAILY_BUDGET` | backend | Form limits (defaults 5, 3, 100) |
| `FREE_SCAN_PEPPER` | backend | Also hashes visitors' addresses for the form's limits (already required for the free check) |

## Technical limits
- No inline styles, third-party fonts, scripts or images: the dashboard's strict Content-Security-Policy applies to the website too. The logo is an inline SVG placeholder (three shapes); swap in the real logo in `web/src/components/logo.tsx`.
- Pages are not cached by a CDN: every response carries a per-request security nonce and `Cache-Control: no-store`.
- English only.

## What the owner still needs to provide
Real logo and brand colours · the exact services (and any rates, which are deliberately not shown) · contact email and phone · the domain · legal text for privacy, terms and the enquiry consent (the consent text in `backend/app/enquiry.py` is a placeholder).

## Verification done
Backend (`tests/test_enquiry.py`): validation, honeypot, rate limits, secrets and header-injection attempts, email failure, admin-only list, retention. Web: `product.test.ts`, `site.test.ts`; browser tests `e2e/site.spec.ts` (every public page, axe accessibility, no Content-Security-Policy violations, the form end to end, separate logins and menus) and `e2e/mobile.spec.ts` (no sideways scroll on a phone).
Not done: a real email delivery of the enquiry notification, and a review of the copy by the owner.
