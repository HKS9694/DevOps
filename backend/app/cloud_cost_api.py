"""The expected monthly cost of what is running in a company's connected clouds. Company admin with Cloud Watchdog on; every query
filters by the caller's tenant. These are ESTIMATES from public list prices: the API says what they leave out."""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app import models as m
from app.cloud.provider import PROVIDER_LABEL
from app.deps import get_db
from app.watchdog import estimate_store
from app.watchdog.estimate import NOT_INCLUDED
from app.watchdog_api import watchdog_admin

router = APIRouter(prefix="/security/cloud/cost")

REASON_TEXT = {
    "inventory": "Some regions could not be read, so the estimate may be too low.",
    "forecast": "The cloud's own forecast could not be read.",
    "last_month": "The cloud's own bill for last month could not be read.",
}


def _reasons(code: str | None) -> list[dict]:
    out = []
    for part in (code or "").split(","):
        kind, _, detail = part.partition(":")
        if kind:
            out.append({"kind": kind, "detail": detail[:120], "text": REASON_TEXT.get(kind, "Part of the data could not be read.")})
    return out


@router.get("")
def get_cost(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    snaps = []
    for s, lines in estimate_store.latest(db, user.tenant_id):
        snaps.append({
            "provider": s.provider, "provider_label": PROVIDER_LABEL.get(s.provider, s.provider), "account": s.account_ref,
            "taken_at": s.taken_at.isoformat(), "currency": s.currency, "estimate_total": round(s.estimate_total, 2),
            "unknown_lines": s.unknown_lines, "last_month": s.last_month, "forecast": s.forecast, "price_date": s.price_date,
            "reasons": _reasons(s.reason),
            "lines": [{"service": ln.service, "region": ln.region, "count": ln.count, "monthly": ln.monthly_usd, "basis": ln.basis,
                       "items": [i for i in ln.items.split(",") if i]} for ln in lines]})
    return {"snapshots": snaps, "not_included": list(NOT_INCLUDED)}
