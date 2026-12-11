# Keys and backups update (parked discussion, not approved to build)

Status: discussion notes only. Nothing here is built. Each item needs its own short plan and approval. Competitor and AWS statements are from memory and must be verified.

## API Key Watch
1. **Expiry Watch** (agreed to add): one list of things that expire (HTTPS certificates, API keys and tokens, app secrets, domains, licences), with an expiry date, an owner and reminders before it (for example 60, 30, 14, 7 and 1 day).
   - Manual entries: a name, a type, a date, an owner, renewal notes. **Never the secret itself** (rule 3).
   - Automatic where it is read-only and legal: the certificate a public domain actually serves (a plain TLS connection, public hosts only, same safety as `SafeHttp`), ACM certificate dates through the existing AWS role, Microsoft app secret dates (already read), Azure Key Vault expiry dates if the role allows.
   - Alerts through the existing alert destinations and owner email.
2. Key behaviour once Cloud update Level 0 events exist: a key used from a new country or IP.
3. Later: public-repository leaked-key check (legal sources only, rule 7), GitHub as a source, opt-in one-click disable with its own write role and review.

## Backup Restore Verifier
4. A validation query after a test restore (a customer-supplied simple check), so "restored" means "data is there".
5. Backup evidence feeding the readiness checklists (date, measured recovery time, validation result).
6. RPO and RTO targets compared with the measured time; quarterly test-restore reminder.
7. Restore tests for more than RDS snapshots; an easier sandbox-account setup template; Azure backups.

## Positioning
Do not claim "nobody else does this". Say: keys, expiry, backup restore proof, readiness evidence and alerts in one bundle at a small-company price.
