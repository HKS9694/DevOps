# Readiness module (Product B, module 3): global compliance readiness

Readiness guidance, not legal advice and not a certification. Scores are advisory figures from a
self-assessment. Nothing in the product, the docs or the report says a company "is compliant".

## What it does
A company admin picks which rules may apply (EU GDPR, UK GDPR, US privacy and breach laws, India DPDP +
CERT-In, plus a global security baseline), answers one plain-language questionnaire, attaches evidence, accepts
suggested answers from systems we can already read, and exports a PDF report with a score per framework and a
prioritised gap list.

One question can belong to several frameworks (for example "breach reporting process" maps to GDPR, UK GDPR and the
baseline), so the admin answers it once and it counts everywhere it applies. Deselecting a framework never changes
another framework's score.

## Content is data, not code
`backend/app/compliance/content/` holds `manifest.json` (pack id, version, frameworks, domains, parameters, disclaimer)
and one JSON file per area (`00-baseline`, `10-eu-uk-gdpr`, `20-us`, `30-india`). It is validated when loaded
(strict schema, unique ids, known frameworks and domains, the disclaimer must say "not legal advice"), so a bad
file fails fast instead of producing a wrong report. Country-specific facts (breach-report window, log retention,
log location) are parameters in the content, not code.

**Add or change a country:** add a framework to `manifest.json` (set `review_needed` and `refs_unverified` true),
add controls in a new file listed under `files` (each maps to the new framework id and may also map to existing
ones), bump the pack `version`. Old answers carry over only for questions whose text and weight are unchanged
(`control_hash`); changed questions show "needs review" and stop counting until re-answered. No code change is needed
for a new framework. Content is English; translations can be added later as content.

**Wording:** controls are written in our own words, aligned to common security themes. We do not copy any
standard's text (for example ISO 27001 or NIST), because it may be copyrighted.

## Scoring
Yes = 1, partly = 0.5, no = 0, not applicable excluded (a reason is required); unanswered counts as 0 and is
reported separately, so an unfinished assessment cannot look good. Controls are weighted 1 to 3. The overall score counts
each control once. Gaps are ordered by weight, then by how bad the state is.

## Evidence
- Types (decided from the file's content, never its name or the client's content type): PDF, PNG, JPEG, DOCX, XLSX,
  plain text. 10 MB per file (`COMPLIANCE_MAX_UPLOAD_MB`), 10 files per question, 500 MB per company. Office files are
  checked for zip-bombs.
- Stored only after a clean ClamAV scan; **fails closed**: with no scanner configured or the scanner down, the upload
  is refused and nothing is stored. Infected files are rejected and audited (reason only).
- Storage: S3 with SSE-KMS (`COMPLIANCE_S3_BUCKET`, `COMPLIANCE_KMS_KEY_ID`) or, for local development, an
  encrypted directory (`COMPLIANCE_EVIDENCE_DIR`, Fernet with `ENCRYPTION_KEY`). Object keys are random; the file
  name is a sanitised label. Downloads go through the API (tenant check) as attachments with `nosniff`.
- Only company admins can upload, list, download or delete. IT staff have no access.
- Local ClamAV: `docker run -p 3310:3310 clamav/clamav` and set `CLAMD_HOST=localhost`.

## Suggested answers (read-only)
- **MFA:** counts of accounts with multi-factor sign-in from Microsoft 365 (needs the optional `AuditLog.Read.All`
  permission, see `docs/m365-permissions.md`) or Google Workspace (existing read scope). Counts only; no names.
- **Log retention:** derived from Cloud Watchdog's logging checks. It can at best suggest "partly": the checks cannot
  see how long logs are kept overall or where they are stored.
- Nothing is saved until the admin accepts; the backend recomputes the value on accept (the client sends only the control
  id); accepted answers are marked "suggested automatically" with what was checked and when, and can be overridden.

## Report
`GET /compliance/assessments/{id}/report` builds a PDF on request (not stored): scores per framework, priority gaps,
every answered control with notes, evidence file names (never contents), auto-answer provenance, the content version,
the disclaimer, and a prominent flag for content that has not been legally reviewed. User text is escaped. The
built-in PDF fonts cover Latin-1 only; other scripts print as "?" until a Unicode font is bundled.

## What we store
Assessments, answers (answer, notes with secrets redacted, source), evidence metadata (random key, label, size,
SHA-256, detected type), audit rows (`compliance.*`: who changed which control from what to what; never notes or file
contents). Admin-token switch per company: `PUT /admin/tenants/{id}/compliance`.

## Not verified / needs a human before customers see it
- **Legal content.** Every framework except the baseline is marked `review_needed`, and every legal reference
  (article and section numbers, deadlines such as 72 hours, 6 hours, 180 days, 45 days) is an **unverified placeholder
  from general knowledge**. I could not check the current official texts, and rules change (for example the DPDP Rules
  and state privacy laws). Have a lawyer in each country review the content before launch. The UI and the report say so.
- **Not covered yet:** other jurisdictions (Singapore, Australia, Brazil, UAE, Canada, ...), translations, sector rules beyond
  a pointer (HIPAA, GLBA, PCI), and sector-specific CERT-In/RBI/SEBI rules.
- **Integrations not tested live:** the Microsoft Graph MFA report permission and licence requirement, Google's
  `isEnrolledIn2Sv` field, ClamAV's wire protocol (tested against a stand-in server), and S3 SSE-KMS (botocore stubs only).
- **Operations (Phase 10):** the ClamAV service, the S3 bucket and KMS key, virus-signature updates and retention
  policy for evidence.
