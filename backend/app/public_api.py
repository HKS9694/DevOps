"""Public (unauthenticated) endpoints. Deliberately tiny; all logic is in freescan.py."""
import os

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app import freescan
from app.breach import BreachSource
from app.deps import get_breach_source, get_db, get_email_sender
from app.emailer import EmailSender

router = APIRouter(prefix="/public/free-scan")

STATUS = {"not_configured": 503, "invalid": 422, "consent": 422, "rate_limited": 429,
          "busy": 503, "not_found": 404, "unavailable": 503}
MESSAGES = {"not_configured": "not available", "invalid": "invalid request", "consent": "consent is required",
            "rate_limited": "too many requests, try again later", "busy": "busy, try again later",
            "not_found": "link invalid or expired", "unavailable": "temporarily unavailable"}


def _fail(e: freescan.FreeScanError):
    raise HTTPException(STATUS[e.kind], MESSAGES[e.kind])


def client_ip(request: Request) -> str:
    """The socket peer, or the right-most X-Forwarded-For entry when behind our own proxy
    (FREE_SCAN_TRUST_XFF=1). Never the left-most entry: clients control that."""
    if os.environ.get("FREE_SCAN_TRUST_XFF") == "1":
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


class StartIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=254)
    consent: bool


class VerifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=200)


@router.get("/consent")
def consent():
    return {"version": freescan.CONSENT_VERSION, "text": freescan.CONSENT_TEXT}


@router.post("", status_code=202)
def start(body: StartIn, request: Request, db: Session = Depends(get_db),
          sender: EmailSender | None = Depends(get_email_sender)):
    try:
        freescan.request_scan(db, body.email, body.consent, client_ip(request), sender,
                              os.environ.get("PUBLIC_WEB_URL", ""))
    except freescan.FreeScanError as e:
        _fail(e)
    return {"status": "check_your_email"}


@router.post("/verify")
def verify(body: VerifyIn, db: Session = Depends(get_db),
           source: BreachSource | None = Depends(get_breach_source)):
    try:
        return freescan.complete_scan(db, body.token, source)
    except freescan.FreeScanError as e:
        _fail(e)
