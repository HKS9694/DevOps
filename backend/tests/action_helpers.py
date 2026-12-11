"""A pending password-reset approval created directly in the database (no helpdesk ticket: EsyIT Manage is a separate product now).
Used by the identity-provider tests, which check what happens when the named approver approves."""
from datetime import timedelta

from sqlalchemy import select

from app import models as m
from app.security import hash_key


def password_reset(Session, key, requester="emp@x.com", approver="boss@x.com") -> dict:
    with Session() as db:
        t = db.scalar(select(m.Tenant).where(m.Tenant.api_key_hash == hash_key(key)))
        who = {u.email: u.id for u in db.scalars(select(m.User).where(m.User.tenant_id == t.id))}
        a = m.ActionRequest(tenant_id=t.id, action_type="password_reset", summary="Password reset (test)", target_user_id=who[requester], requested_by_id=who[requester],
                            approver_id=who[approver], status="pending")
        a.expires_at = m.now() + timedelta(hours=24)
        db.add(a)
        db.commit()
        return {"approval_action_id": a.id, "id": a.id}
