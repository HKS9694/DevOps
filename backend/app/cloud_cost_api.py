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
    "currency": "This account is billed in a currency other than US dollars, so the bill and forecast are not shown next to the estimate.",
}
CLOSE = 0.05                    # within 5 per cent counts as close


def _reasons(code: str | None) -> list[dict]:
    out = []
    for part in (code or "").split(","):
        kind, _, detail = part.partition(":")
        if kind:
            out.append({"kind": kind, "detail": detail[:120], "text": REASON_TEXT.get(kind, "Part of the data could not be read.")})
    return out


def gap_text(estimate: float, forecast: float | None, last_month: float | None) -> dict | None:
    """One plain sentence that sets our estimate beside AWS's own figure (the forecast if there is one, else last month's bill)."""
    ref, label = (forecast, "this month") if forecast is not None else (last_month, "last month") if last_month is not None else (None, "")
    if ref is None:
        return None
    diff = round(ref - estimate, 2)
    if abs(diff) <= max(1.0, CLOSE * max(ref, estimate)):
        text = f"AWS's figure for {label} is close to this estimate."
    elif diff > 0:
        text = (f"AWS's figure for {label} is about ${diff:,.2f} more than this estimate. The usual reasons are data transfer, support, "
                "services this estimate does not cover yet, and resources that ran earlier in the month.")
    else:
        text = (f"AWS's figure for {label} is about ${-diff:,.2f} less than this estimate. The usual reasons are discounts, credits, "
                "Savings Plans, or resources that ran for only part of the month.")
    return {"amount": diff, "against": "forecast" if forecast is not None else "last_month", "text": text}


@router.get("")
def get_cost(user: m.User = Depends(watchdog_admin), db: Session = Depends(get_db)):
    snaps = []
    for s, lines in estimate_store.latest(db, user.tenant_id):
        snaps.append({
            "provider": s.provider, "provider_label": PROVIDER_LABEL.get(s.provider, s.provider), "account": s.account_ref,
            "taken_at": s.taken_at.isoformat(), "currency": s.currency, "estimate_total": round(s.estimate_total, 2),
            "unknown_lines": s.unknown_lines, "last_month": s.last_month, "forecast": s.forecast, "price_date": s.price_date,
            "reasons": _reasons(s.reason), "gap": gap_text(s.estimate_total, s.forecast, s.last_month) if s.currency == "USD" else None,
            "lines": [{"service": ln.service, "region": ln.region, "count": ln.count, "monthly": ln.monthly_usd, "basis": ln.basis,
                       "items": [i for i in ln.items.split(",") if i]} for ln in lines]})
    return {"snapshots": snaps, "not_included": list(NOT_INCLUDED)}
