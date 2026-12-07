"""Saving and reading the cost estimate snapshots. Every query filters by tenant; saving is audited in the caller's transaction."""
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app import models as m
from app.services import audit
from app.watchdog.estimate import Estimate

KEEP = 12                       # snapshots kept per cloud account


def save(db: Session, tenant_id: int, provider: str, account_ref: str, scan_id: int | None, est: Estimate, actor: str = "system") -> m.CostSnapshot:
    snap = m.CostSnapshot(tenant_id=tenant_id, provider=provider, account_ref=account_ref[:80], scan_id=scan_id, currency=est.currency,
                          estimate_total=est.total, unknown_lines=est.unknown, last_month=est.last_month, forecast=est.forecast,
                          price_date=est.price_date, reason=est.reason[:200] if est.reason else None)
    db.add(snap)
    db.flush()
    for ln in est.lines:
        db.add(m.CostLine(tenant_id=tenant_id, snapshot_id=snap.id, service=ln.service, region=ln.region, count=ln.count, monthly_usd=ln.monthly_usd,
                          basis=ln.basis[:200], items=",".join(ln.items)[:400]))
    audit(db, tenant_id, actor, "watchdog.estimate_saved", "cost_snapshot", snap.id, f"{provider}: {len(est.lines)} line(s), {est.unknown} without a price")
    old = list(db.scalars(select(m.CostSnapshot.id).where(m.CostSnapshot.tenant_id == tenant_id, m.CostSnapshot.provider == provider,
                                                         m.CostSnapshot.account_ref == account_ref[:80]).order_by(m.CostSnapshot.id.desc()).offset(KEEP)))
    if old:
        db.execute(delete(m.CostLine).where(m.CostLine.tenant_id == tenant_id, m.CostLine.snapshot_id.in_(old)))
        db.execute(delete(m.CostSnapshot).where(m.CostSnapshot.tenant_id == tenant_id, m.CostSnapshot.id.in_(old)))
    return snap


def latest(db: Session, tenant_id: int) -> list[tuple[m.CostSnapshot, list[m.CostLine]]]:
    """The newest snapshot of each (cloud, account) for this company, with its lines."""
    seen: set[tuple[str, str]] = set()
    out = []
    for s in db.scalars(select(m.CostSnapshot).where(m.CostSnapshot.tenant_id == tenant_id).order_by(m.CostSnapshot.id.desc())):
        key = (s.provider, s.account_ref)
        if key in seen:
            continue
        seen.add(key)
        lines = list(db.scalars(select(m.CostLine).where(m.CostLine.tenant_id == tenant_id, m.CostLine.snapshot_id == s.id)
                                .order_by(m.CostLine.monthly_usd.desc().nullsfirst(), m.CostLine.id)))
        out.append((s, lines))
    return sorted(out, key=lambda t: (t[0].provider, t[0].account_ref))
