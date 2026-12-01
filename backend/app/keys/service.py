"""API Key Watch: sync the inventory (read-only), raise findings, owners, reminders and the approved-disable request.

Nothing here changes anything in a customer's cloud or directory. "Disable" is a request for a named approver; when
approved, the key is marked and the customer's admin gets the exact steps to do it themselves (decision recorded in the
approval flow; the next scan confirms the result)."""
import json
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.integrations import ProviderError
from app.keys import flags as FL
from app.keys.records import KeyRecord
from app.security import hash_key
from app.security_core import findings as F
from app.security_core import notify as security_notify
from app.security_core.adapters import record_scan
from app.services import audit, notify
from app.watchdog.aws import AwsConnector, AwsError
from app.watchdog.service import check_connection

APPROVAL_TTL = timedelta(hours=24)
SOURCES = ("aws_iam", "m365_apps", "google_apps")


class KeyError_(Exception):
    """kind: not_found | no_owner | no_approver | pending | not_active | bad_owner | invalid"""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


def settings_for(db: Session, tenant_id: int) -> m.KeySettings:
    s = db.scalar(select(m.KeySettings).where(m.KeySettings.tenant_id == tenant_id))
    if s is None:
        s = m.KeySettings(tenant_id=tenant_id)
        db.add(s)
        db.flush()
    return s


def update_settings(db: Session, tenant_id: int, actor: str, unused_days: int, rotate_days: int) -> m.KeySettings:
    lo, hi = FL.LIMITS
    if not (lo <= unused_days <= hi and lo <= rotate_days <= hi):
        raise KeyError_("invalid")
    s = settings_for(db, tenant_id)
    if (s.unused_days, s.rotate_days) != (unused_days, rotate_days):
        s.unused_days, s.rotate_days = unused_days, rotate_days
        audit(db, tenant_id, actor, "keys.settings_changed", "key_settings", s.id, f"unused={unused_days} rotate={rotate_days}")
    return s


# ---------------------------------------------------------------- reading the sources
def _fetch(db: Session, tenant_id: int, aws: AwsConnector | None, provider_for) -> dict[str, list[KeyRecord] | str]:
    """source -> records, or a reason code when that source could not be read. A missing source is simply absent."""
    out: dict[str, list[KeyRecord] | str] = {}
    conn = db.scalar(select(m.AwsConnection).where(m.AwsConnection.tenant_id == tenant_id))
    if conn is not None and aws is not None:
        session = check_connection(db, conn, aws, "system")      # also re-proves the role is still read-only
        if session is None:
            out["aws_iam"] = conn.reason[:40] if conn.reason else "role_check_failed"
        else:
            try:
                out["aws_iam"] = session.iam_keys()
            except AwsError as e:
                out["aws_iam"] = e.reason
    try:
        provider = provider_for(db, tenant_id)
    except ProviderError:
        provider = None
    for source, method in (("m365_apps", "list_app_credentials"), ("google_apps", "list_oauth_apps")):
        if provider is not None and hasattr(provider, method):
            try:
                out[source] = getattr(provider, method)()
            except ProviderError as e:
                out[source] = str(e)[:40]
    return out


def _upsert(db: Session, tenant_id: int, r: KeyRecord, now: datetime) -> m.ManagedKey:
    h = hash_key(f"{r.source}:{r.external_id}")
    k = db.scalar(select(m.ManagedKey).where(m.ManagedKey.tenant_id == tenant_id, m.ManagedKey.source == r.source, m.ManagedKey.external_hash == h))
    if k is None:
        k = m.ManagedKey(tenant_id=tenant_id, source=r.source, external_hash=h, label=r.label, kind=r.kind, first_seen_at=now)
        db.add(k)
    k.label, k.name, k.kind, k.created_src_at, k.last_used_at = r.label, r.name[:200], r.kind, r.created, r.last_used
    k.privilege, k.privilege_detail, k.last_seen_at = r.privilege, r.privilege_detail[:120], now
    if not r.active:
        k.status = "inactive"
    elif k.status in ("inactive", "gone"):
        k.status = "active"                      # seen active again (for example re-enabled)
    return k


def sync(db: Session, tenant_id: int, aws: AwsConnector | None, provider_for, now: datetime | None = None) -> dict:
    now = now or m.now()
    started = m.now()
    fetched = _fetch(db, tenant_id, aws, provider_for)
    failed = 0
    for source, result in fetched.items():
        ks = db.scalar(select(m.KeySource).where(m.KeySource.tenant_id == tenant_id, m.KeySource.type == source))
        if ks is None:
            ks = m.KeySource(tenant_id=tenant_id, type=source)
            db.add(ks)
        if isinstance(result, str):                                  # the source failed: keep what we knew, record why
            ks.status, ks.reason = "error", result
            failed += 1
            continue
        ks.status, ks.reason, ks.last_synced_at = "ok", None, now
        rows = [_upsert(db, tenant_id, r, now) for r in result]
        db.flush()
        seen = {k.id for k in rows}
        for k in db.scalars(select(m.ManagedKey).where(m.ManagedKey.tenant_id == tenant_id, m.ManagedKey.source == source,
                                                       m.ManagedKey.status != "gone")):
            if k.id not in seen:
                k.status = "gone"
    db.flush()
    new = raise_findings(db, tenant_id, now)
    security_notify.queue_instant(db, tenant_id, new)
    record_scan(db, tenant_id, "keys", "failed" if fetched and failed == len(fetched) else "done", started,
                "source_unavailable" if failed else None, len(new))
    return {"sources": len(fetched), "failed": failed, "new_findings": len(new)}


def key_flags(k: m.ManagedKey, s: m.KeySettings, now: datetime) -> list[FL.Flag]:
    return FL.evaluate(label=k.label, name=k.name, kind=k.kind, status=k.status, created=k.created_src_at, last_used=k.last_used_at,
                       privilege=k.privilege, privilege_detail=k.privilege_detail, has_owner=k.owner_user_id is not None,
                       unused_days=s.unused_days, rotate_days=s.rotate_days, now=now)


def raise_findings(db: Session, tenant_id: int, now: datetime) -> list[m.SecurityFinding]:
    s = settings_for(db, tenant_id)
    live: set[str] = set()
    new: list[m.SecurityFinding] = []
    for k in db.scalars(select(m.ManagedKey).where(m.ManagedKey.tenant_id == tenant_id)):
        for f in key_flags(k, s, now):
            key = f"key:{k.id}:{f.code}"
            live.add(key)
            row, is_new = F.upsert_finding(db, tenant_id, "keys", key, f.severity, f.title, f.why, f.fix, ("managed_keys", k.id), None, now=now)
            if is_new:
                new.append(row)
    for f in db.scalars(select(m.SecurityFinding).where(m.SecurityFinding.tenant_id == tenant_id, m.SecurityFinding.module == "keys",
                                                        m.SecurityFinding.status.in_(F.ACTIVE))):
        if f.dedupe_key not in live:
            F.mark_fixed(db, tenant_id, "keys", f.dedupe_key, now=now)
    return new


# ---------------------------------------------------------------- owners
def get_key(db: Session, tenant_id: int, key_id: int) -> m.ManagedKey:
    k = db.scalar(select(m.ManagedKey).where(m.ManagedKey.id == key_id, m.ManagedKey.tenant_id == tenant_id))
    if k is None:
        raise KeyError_("not_found")
    return k


def assign_owner(db: Session, tenant_id: int, key_id: int, owner_email: str | None, actor: str) -> m.ManagedKey:
    k = get_key(db, tenant_id, key_id)
    owner = None
    if owner_email:
        owner = db.scalar(select(m.User).where(m.User.tenant_id == tenant_id, m.User.email == owner_email.strip().lower()))
        if owner is None:
            raise KeyError_("bad_owner")
    if (owner.id if owner else None) != k.owner_user_id:
        k.owner_user_id = owner.id if owner else None
        audit(db, tenant_id, actor, "keys.owner_assigned" if owner else "keys.owner_removed", "managed_key", k.id)
        raise_findings(db, tenant_id, m.now())
    return k


# ---------------------------------------------------------------- reminders
def send_reminders(db: Session, tenant_id: int, now: datetime | None = None) -> int:
    """One chat/ticket reminder per owned, flagged (unused or old) key, at most once every 30 days."""
    now = now or m.now()
    s = settings_for(db, tenant_id)
    sent = 0
    for k in db.scalars(select(m.ManagedKey).where(m.ManagedKey.tenant_id == tenant_id, m.ManagedKey.owner_user_id.is_not(None))):
        codes = [f.code for f in key_flags(k, s, now)]
        if not FL.due_for_reminder(last_used_flag_codes=codes, last_reminded=k.last_reminded_at, now=now):
            continue
        text = f"Reminder: the key {k.label}" + (f" ({k.name})" if k.name else "") + " is " + (
            "not used any more" if "unused" in codes else "due for rotation") + ". Please rotate or remove it, or tell IT if it is still needed."
        t = m.Ticket(tenant_id=tenant_id, requester_id=k.owner_user_id, text=text, category="security_alert", status="escalated", classifier="rules")
        db.add(t)
        db.flush()
        notify(db, tenant_id, k.owner_user_id, t.id, "key_reminder", detail=text[:500])
        k.last_reminded_at = now
        audit(db, tenant_id, "system", "keys.reminder_sent", "managed_key", k.id)
        sent += 1
    return sent


# ---------------------------------------------------------------- disable through the approval flow
def request_disable(db: Session, admin: m.User, key_id: int) -> m.ActionRequest:
    k = get_key(db, admin.tenant_id, key_id)
    if k.status != "active":
        raise KeyError_("not_active")
    if k.owner_user_id is None:
        raise KeyError_("no_owner")
    owner = db.scalar(select(m.User).where(m.User.id == k.owner_user_id, m.User.tenant_id == admin.tenant_id))
    if owner is None:
        raise KeyError_("no_owner")
    mgr_id = owner.manager_id
    if not mgr_id or mgr_id == owner.id or mgr_id == admin.id:
        raise KeyError_("no_approver")                  # nobody else can approve: a human has to take it from here
    for pend in db.scalars(select(m.ActionRequest).where(m.ActionRequest.tenant_id == admin.tenant_id, m.ActionRequest.action_type == "disable_key",
                                                         m.ActionRequest.status == "pending")):
        if json.loads(pend.params or "{}").get("key_id") == k.id:
            raise KeyError_("pending")
    text = f"Disable key {k.label}" + (f" ({k.name})" if k.name else "") + f" owned by {owner.name}: approval requested."
    t = m.Ticket(tenant_id=admin.tenant_id, requester_id=admin.id, text=text, category="security_alert", status="waiting_approval", classifier="rules")
    db.add(t)
    db.flush()
    a = m.ActionRequest(tenant_id=admin.tenant_id, ticket_id=t.id, action_type="disable_key", target_user_id=owner.id,
                        requested_by_id=admin.id, approver_id=mgr_id, status="pending", expires_at=m.now() + APPROVAL_TTL,
                        params=json.dumps({"key_id": k.id, "key_label": k.label, "key_name": k.name[:100]}))
    db.add(a)
    db.flush()
    audit(db, admin.tenant_id, admin.email, "action.requested", "action", a.id, f"disable_key key_id={k.id} approver_id={mgr_id}")
    notify(db, admin.tenant_id, mgr_id, t.id, "approval_requested", a.id)
    return a


def steps_for(k: m.ManagedKey) -> str:
    tail = k.label[-4:]
    if k.source == "aws_iam":
        return f"In the AWS console open IAM > Users > {k.name} > Security credentials, find the access key ending {tail} and choose Make inactive."[:480]
    if k.source == "m365_apps":
        return f"In Entra ID open App registrations > {k.name} > Certificates & secrets and remove the credential ending {tail}."[:480]
    return f"In the Google Admin console open Security > API controls > App access control and restrict the app {k.name}."[:480]


def approve_disable(db: Session, a: m.ActionRequest) -> str:
    """Called from the approval flow once the named approver said yes. Records the decision on the key and returns the steps
    for the customer's admin. No call is made to the customer's cloud or directory."""
    params = json.loads(a.params or "{}")
    k = get_key(db, a.tenant_id, int(params.get("key_id", 0)))
    if k.status == "active":
        k.status = "disable_approved"
    audit(db, a.tenant_id, "system", "keys.disable_approved", "managed_key", k.id)
    return steps_for(k)


