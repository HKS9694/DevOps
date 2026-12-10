"""Emails from EsySecure Watch to one person: the approver who must decide something, the person whose request was decided, the employee whose
work email showed up in a breach, a key owner. An outbox like the alerts in notify.py: queued in the same transaction as the change that caused
them, sent by the delivery job, and a failed send never loses the change itself.

Subjects and bodies are built here from short non-secret text. The only link that can appear is the identity provider's own password-reset page.
Nothing here uses tickets or the EsyIT chat bots: EsySecure Watch does not depend on EsyIT Manage."""
import os

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.emailer import EmailError, EmailSender

SIGN = "\n\nThis is advisory information from automated checks, not a guarantee.\n- EsySecure Watch\n"


def _base() -> str:
    return os.environ.get("PUBLIC_WEB_URL", "").rstrip("/")


def _link(path: str) -> str:
    b = _base()
    return f"\nOpen it here: {b}{path}" if b else ""


def compose(event: str, detail: str, action: m.ActionRequest | None) -> tuple[str, str]:
    what = (action.summary if action and action.summary else "an IT change")
    d = (detail or "").strip()
    if event == "approval_requested":
        by = action.expires_at.strftime("%d %b %Y, %H:%M UTC") if action else "soon"
        return (f"[EsySecure Watch] Approval needed: {what}"[:200],
                f"{what}.\n\nYou are named as the approver. Nothing happens until you decide; please decide by {by}." + _link("/approvals") + SIGN)
    if event == "resolved":
        extra = ""
        if d.startswith("https://") and action and action.action_type == "password_reset":
            extra = f"\n\nComplete the password reset yourself on your company's own page: {d}\nNo password is ever sent by email."
        elif d:
            extra = "\n\n" + d
        return (f"[EsySecure Watch] Approved: {what}"[:200], f"{what} was approved." + extra + SIGN)
    if event == "escalated":
        return (f"[EsySecure Watch] Not completed: {what}"[:200],
                f"{what} was rejected, expired or could not be completed. Please talk to your IT team if you still need it." + SIGN)
    if event == "restore_result":
        return ("[EsySecure Watch] Test restore finished", (d or "The test restore finished.") + _link("/backups") + SIGN)
    if event == "key_reminder":
        return ("[EsySecure Watch] A key you own needs attention", (d or "A key you own needs attention.") + _link("/keys") + SIGN)
    if event == "exposure_alert_user":
        return ("[EsySecure Watch] Your work email appeared in a known data breach",
                f"{d}\n\nPlease change that password wherever you reuse it; your IT team will follow up. No password is ever requested by email." + SIGN)
    if event == "exposure_alert":
        return ("[EsySecure Watch] Leaked-password alert", (d or "An exposure was found.") + _link("/security") + SIGN)
    if event == "watchdog_alert":
        return ("[EsySecure Watch] New cloud issues found", (d or "New issues were found in your cloud account.") + "\nNothing was changed automatically." + _link("/cloud") + SIGN)
    if event == "security_alert":
        return ("[EsySecure Watch] New high-severity findings", (d or "New high-severity findings.") + _link("/overview") + SIGN)
    return ("[EsySecure Watch] Notice", (d or "There is something for you to look at.") + SIGN)


def queue(db: Session, tenant_id: int, user_id: int, event: str, detail: str = "", action: m.ActionRequest | None = None) -> m.OutboundMessage:
    """Queue one email to a person of this company (the caller commits)."""
    subject, body = compose(event, detail, action)
    row = m.OutboundMessage(tenant_id=tenant_id, user_id=user_id, event=event, action_id=action.id if action else None, subject=subject, body=body)
    db.add(row)
    return row


def deliver(db: Session, sender: EmailSender | None, limit: int = 200) -> dict:
    out = {"sent": 0, "failed": 0, "waiting": 0}
    rows = list(db.scalars(select(m.OutboundMessage).where(m.OutboundMessage.status == "queued").order_by(m.OutboundMessage.id).limit(limit)))
    if sender is None:
        out["waiting"] = len(rows)
        return out
    for r in rows:
        user = db.scalar(select(m.User).where(m.User.id == r.user_id, m.User.tenant_id == r.tenant_id))
        if user is None:
            r.status, r.reason = "failed", "no_recipient"
            out["failed"] += 1
            continue
        try:
            sender.send(user.email, r.subject, r.body)
            r.status, r.sent_at = "sent", m.now()
            out["sent"] += 1
        except EmailError as e:
            r.status, r.reason = "failed", e.reason[:80]
            out["failed"] += 1
        db.commit()
    db.commit()
    return out
