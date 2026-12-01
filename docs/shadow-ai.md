# Shadow AI Guard (B5)

A browser extension (Chrome and Edge, Manifest V3) that checks, **on the employee's computer**, the message about to be sent to a short list of AI websites.
It can warn, mask or block sensitive data and reports only aggregate facts to the company's dashboard. It is an advisory control that reduces risk.
It is not a guarantee and it does not make anyone compliant with anything.

## Privacy design (hard rule 6)
| Question | Answer |
|---|---|
| Where does it run? | Only on the listed AI sites (`backend/app/shadow_ai/catalog.py`, compiled into `extension/src/catalog.ts`; a test keeps them identical). Nowhere else. The manifest asks for no `tabs`, `history`, `cookies`, `webRequest`, `scripting` or `<all_urls>` permission (tested) |
| What does it read? | The text in the message box, in memory, when the person presses send. It is never stored, logged or sent |
| What leaves the browser? | `{site, rule, action, count}` per event plus the employee's email. The sender copies exactly those four fields; the API refuses any other field (`extra=forbid`) and any value outside fixed lists; the table has no column that could hold text (tested at both ends) |
| What does the company see? | Totals per site and per kind of data, how many people, how many were stopped. No names on the page. Findings are per site and rule, never per person |
| Who can be identified? | The event row links to a user id (resolved from the email, which is not stored as text). Nothing in the dashboard or findings shows it |
| Before it does anything | The company admin must confirm that employees were given the notice (`NOTICE_VERSION`). Until then the policy endpoint returns `enabled:false` and the extension does nothing and collects nothing. A new notice version makes it inert again until re-confirmed |
| How long is data kept? | Events 90 days (`python -m app.jobs purge`) |
| Employee transparency | The toolbar popup says what it does, what the company sees and that it only runs on the listed sites |

## What it detects
Indian PAN (with holder-type letter), Aadhaar (12 digits with Verhoeff check), payment cards (Luhn), common API keys and private-key headers, many email addresses
(threshold set by the company, 2 to 100), and up to 50 company keywords. Per kind the company chooses: allow, warn (person decides), mask (sensitive parts replaced
by `[REDACTED rule]`, person sends again) or block. Detection is pattern based: it will miss things and it will sometimes flag harmless text.

## Components
- `backend/app/shadow_ai/`: policy, notice confirmation, hashed enrolment tokens, event intake, findings, usage. Admin routes `/security/shadow-ai/*` (plan with the module, admin), extension routes `/extension/*` (header `X-Extension-Token`, never mixed with the admin login).
- `extension/`: TypeScript source, `npm run build` writes `dist/` (the unpacked extension). `SHADOW_AI_API_ORIGIN=https://api.your-domain npm run build` fixes the only non-AI host it may contact.
- `web/src/app/(app)/shadow-ai`: notice and confirmation, policy, one-time token display with the policy snippet, aggregate usage.

## Rolling it out
1. In the dashboard open **Shadow AI**, give employees the notice, tick the confirmation, choose the policy and turn it on.
2. Create an enrolment token (shown once, stored only as a hash; up to 20 active; revoke any time).
3. Install through browser management, not by hand: push the extension and give it the token with the managed-storage policy shown on the page
   (Microsoft Intune for Edge/Chrome, Google Admin console, or a policy file). Optional managed field `user_email` lets counts be per person; leave it out for anonymous counts.
4. The extension polls the policy every 15 minutes. Revoking the token or switching the guard off makes it inert on the next poll.

**Publishing to the Chrome Web Store / Edge Add-ons is a manual step** (developer account, listing, review). The build produces the files; nothing in this repo publishes them.
The notice text in the catalogue is a **placeholder pending legal review**; replace it with wording approved by your own lawyer before using this with real employees.

## Limits (be honest with customers)
- A person can bypass it: another browser, a phone, a personal laptop, typing the data differently, disabling the extension (managed installs make this harder, not impossible).
- Sites change their pages. The guard watches Enter and send buttons generically; a site redesign can stop it seeing a send action until the selector list is updated.
- It looks at what is typed or pasted into the box, not at file uploads or what an AI service already knows.
- It cannot see data in the mobile apps or the APIs of those services.
- Treat the usage numbers as an indication, not a count of every use.

## Verification done
Backend: policy, notice, tokens, intake validation, rate limit, retention, isolation (`tests/test_shadow_ai_*.py`). Extension: detectors, engine, reporter ("no text leaves"), guard behaviour in jsdom, manifest permissions.
Browser: the dashboard flow is covered by Playwright (`e2e/shadow-ai.spec.ts`). The built extension was loaded unpacked in Chromium and its service worker started.
**Not done here:** running the content script on the real AI websites (they are not reachable from the test environment, and their pages change), and any real Intune/Google Admin deployment.
