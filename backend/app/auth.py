"""Authentication for REST callers.

Two schemes, never mixed in one request:
- API key + X-User-Email: server-side integrations that hold the tenant secret (bots, scripts).
- Bearer token (OIDC): browsers. The token is verified here; the user is found through the
  (issuer, subject) identity link, created on first login only when the verified email matches
  exactly one user and that user has no other identity from the same issuer.

Staff (our own people) are recognised by an IdP role. They are never client users: client-only
endpoints reject them, and the few read/resolve endpoints that accept them (`current_actor`) require
an explicit tenant assignment.
"""
from dataclasses import dataclass

from fastapi import Depends, Header
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import models as m
from app.deps import get_db, get_oidc
from app.oidc import AuthError, Claims, Verifier
from app.security import hash_key
from app.services import audit


@dataclass
class Authn:
    kind: str                         # "user" | "staff"
    user: m.User | None = None
    staff_email: str | None = None
    name: str = ""
    claims: Claims | None = None      # present for bearer logins


@dataclass
class Actor:
    """Who is acting, for endpoints open to both client users and assigned staff."""
    kind: str
    tenant_id: int
    email: str                        # audit label: "a@x.com" or "staff:a@x.com"
    is_admin: bool
    id: int | None = None             # user id; None for staff
    name: str = ""
    user: m.User | None = None


def _deny(db: Session, tenant_ids: list[int], email: str, why: str) -> None:
    for tid in tenant_ids:
        audit(db, tid, "system", "auth.link_denied", "user", None, why)
    db.commit()


def user_for_claims(db: Session, claims: Claims) -> m.User:
    ident = db.scalar(select(m.UserIdentity).where(m.UserIdentity.issuer == claims.issuer,
                                                   m.UserIdentity.subject == claims.subject))
    if ident:
        user = db.get(m.User, ident.user_id)
        if user:
            return user
        raise AuthError(403, "access_denied")
    if not claims.email_verified or not claims.email:
        raise AuthError(403, "access_denied")
    users = db.scalars(select(m.User).where(m.User.email == claims.email)).all()
    if len(users) > 1:
        _deny(db, [u.tenant_id for u in users], claims.email, "ambiguous_email")
        raise AuthError(403, "access_denied")
    if not users:
        raise AuthError(403, "access_denied")
    user = users[0]
    if db.scalar(select(m.UserIdentity).where(m.UserIdentity.user_id == user.id,
                                              m.UserIdentity.issuer == claims.issuer)):
        # a *different* IdP account claims an already-linked user's email: refuse
        _deny(db, [user.tenant_id], claims.email, "already_linked")
        raise AuthError(403, "access_denied")
    db.add(m.UserIdentity(issuer=claims.issuer, subject=claims.subject, user_id=user.id,
                          tenant_id=user.tenant_id))
    audit(db, user.tenant_id, user.email, "auth.identity_linked", "user", user.id)
    try:
        db.commit()
    except IntegrityError:        # concurrent first login: the other request won
        db.rollback()
        return user_for_claims(db, claims)
    return user


def get_authn(x_api_key: str | None = Header(default=None),
              x_user_email: str | None = Header(default=None),
              authorization: str | None = Header(default=None),
              db: Session = Depends(get_db),
              oidc: Verifier | None = Depends(get_oidc)) -> Authn:
    if authorization:
        if x_api_key:
            raise AuthError(400, "send either an API key or a bearer token, not both")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise AuthError(401, "invalid_token")
        if oidc is None:
            raise AuthError(401, "bearer authentication is not configured")
        claims = oidc.verify(token.strip())
        if oidc.is_staff(claims):
            if not claims.email_verified or not claims.email:
                raise AuthError(403, "access_denied")
            return Authn("staff", staff_email=claims.email, name=claims.name, claims=claims)
        return Authn("user", user=user_for_claims(db, claims), name=claims.name, claims=claims)

    if not x_api_key or not x_user_email:
        raise AuthError(401, "missing credentials")
    tenant = db.scalar(select(m.Tenant).where(m.Tenant.api_key_hash == hash_key(x_api_key)))
    if not tenant:
        raise AuthError(401, "invalid api key")
    user = db.scalar(select(m.User).where(m.User.tenant_id == tenant.id,
                                          m.User.email == x_user_email.lower()))
    if not user:
        raise AuthError(403, "unknown user")
    return Authn("user", user=user, name=user.name)


def current_user(authn: Authn = Depends(get_authn)) -> m.User:
    """Client users only (API key or bearer). Staff are refused here by design."""
    if authn.kind != "user":
        raise AuthError(403, "staff accounts cannot use this endpoint")
    return authn.user


def current_actor(authn: Authn = Depends(get_authn),
                  x_tenant_id: str | None = Header(default=None),
                  db: Session = Depends(get_db)) -> Actor:
    """For the few endpoints open to staff as well: an assigned tenant is mandatory for staff."""
    if authn.kind == "user":
        u = authn.user
        return Actor("user", u.tenant_id, u.email, u.is_admin, u.id, u.name, u)
    try:
        tenant_id = int(x_tenant_id or "")
    except ValueError:
        raise AuthError(400, "select a tenant (X-Tenant-Id)") from None
    assigned = db.scalar(select(m.StaffAssignment).where(
        m.StaffAssignment.email == authn.staff_email, m.StaffAssignment.tenant_id == tenant_id))
    if not assigned:
        if db.get(m.Tenant, tenant_id):
            audit(db, tenant_id, f"staff:{authn.staff_email}", "staff.access_denied", "tenant",
                  tenant_id)
            db.commit()
        raise AuthError(403, "access_denied")
    return Actor("staff", tenant_id, f"staff:{authn.staff_email}", True, None, authn.name)
