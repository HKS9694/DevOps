"""Per-tenant LLM usage accounting (tokens are the source of truth; cost is an estimate)."""
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import ai_config
from app import models as m


def month_bounds(year: int, month: int) -> tuple[datetime, datetime]:
    start = datetime(year, month, 1, tzinfo=timezone.utc)
    end = datetime(year + (month == 12), month % 12 + 1, 1, tzinfo=timezone.utc)
    return start, end


def record_usage(db: Session, tenant_id: int, purpose: str, model: str, input_tokens: int,
                 output_tokens: int, outcome: str, ticket_id: int | None = None) -> m.LLMUsage:
    prices = ai_config.price_per_mtok()
    cost = None
    if prices:  # $/1M tokens == micro-dollars per token
        cost = round(input_tokens * prices[0] + output_tokens * prices[1])
    row = m.LLMUsage(tenant_id=tenant_id, ticket_id=ticket_id, purpose=purpose, model=model[:80],
                     input_tokens=input_tokens, output_tokens=output_tokens,
                     cost_usd_micros=cost, outcome=outcome)
    db.add(row)
    return row


def tokens_used_this_month(db: Session, tenant_id: int) -> int:
    now = datetime.now(timezone.utc)
    start, end = month_bounds(now.year, now.month)
    db.flush()  # include usage recorded earlier in this transaction
    total = db.scalar(select(func.coalesce(
        func.sum(m.LLMUsage.input_tokens + m.LLMUsage.output_tokens), 0)).where(
        m.LLMUsage.tenant_id == tenant_id, m.LLMUsage.created_at >= start,
        m.LLMUsage.created_at < end))
    return int(total or 0)
