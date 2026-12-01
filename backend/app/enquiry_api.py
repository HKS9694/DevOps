"""Website enquiry endpoints. Public: the consent text and the form post. Admin token: our team's list."""
import os

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import enquiry as E
from app import models as m
from app.deps import get_db, get_email_sender, require_admin_token
from app.emailer import EmailSender
from app.public_api import client_ip

router = APIRouter(prefix="/public/enquiry")
admin_router = APIRouter(prefix="/admin/enquiries", dependencies=[Depends(require_admin_token)])
STATUS = {"invalid": 422, "consent": 422, "rate_limited": 429, "not_configured": 503}
MESSAGES = {"invalid": "please check the form", "consent": "consent is required", "rate_limited": "too many requests, try again later",
            "not_configured": "not available"}


class EnquiryIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: str = Field(max_length=10)
    product: str = Field(default="", max_length=20)
    name: str = Field(max_length=200)
    email: str = Field(max_length=254)
    company: str = Field(default="", max_length=240)
    message: str = Field(max_length=4000)
    consent: bool
    website: str = Field(default="", max_length=200)           # hidden field: people leave it empty, simple bots fill it


@router.get("/consent")
def consent():
    return {"version": E.CONSENT_VERSION, "text": E.CONSENT_TEXT}


@router.post("", status_code=202)
def submit(body: EnquiryIn, request: Request, db: Session = Depends(get_db), sender: EmailSender | None = Depends(get_email_sender)):
    try:
        E.submit(db, kind=body.kind, product=body.product, name=body.name, email=body.email, company=body.company, message=body.message,
                 consent=body.consent, website=body.website, ip=client_ip(request), sender=sender, notify_to=os.environ.get("ENQUIRY_NOTIFY_EMAIL", ""))
    except E.EnquiryError as e:
        raise HTTPException(STATUS[e.kind], MESSAGES[e.kind]) from None
    return {"status": "received"}                                # the same answer however it was handled, and nothing echoed back


def _out(e: m.Enquiry) -> dict:
    return {"id": e.id, "kind": e.kind, "product": e.product, "name": e.name, "email": e.email, "company": e.company, "message": e.message,
            "status": e.status, "notified": e.notified, "created_at": e.created_at.isoformat()}


@admin_router.get("")
def list_enquiries(status: str | None = None, limit: int = 50, offset: int = 0, db: Session = Depends(get_db)):
    if status not in (None, "new", "handled") or not (1 <= limit <= 200) or offset < 0:
        raise HTTPException(422, "invalid filter")
    q = select(m.Enquiry)
    if status:
        q = q.where(m.Enquiry.status == status)
    rows = db.scalars(q.order_by(m.Enquiry.id.desc()).limit(limit).offset(offset)).all()
    total = db.scalar(select(func.count()).select_from(m.Enquiry).where(*([m.Enquiry.status == status] if status else []))) or 0
    return {"total": total, "items": [_out(e) for e in rows]}


@admin_router.post("/{enquiry_id}/handled")
def mark_handled(enquiry_id: int, db: Session = Depends(get_db)):
    e = db.get(m.Enquiry, enquiry_id)
    if e is None:
        raise HTTPException(404, "not found")
    e.status = "handled"
    db.commit()
    return _out(e)
