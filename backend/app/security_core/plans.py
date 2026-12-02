"""Plans decide which Product B modules a tenant has. Prices are not here (billing comes later).

A module is ON when the tenant's plan includes it OR we switched it on explicitly for that tenant (the
per-module switches set with the admin token, kept as overrides, for example for a pilot customer).
Switching an override off does not remove a module that the plan includes: change the plan for that.
"""
from sqlalchemy import and_, or_
from sqlalchemy.sql.elements import ColumnElement

from app import models as m

PLANS = ("free", "starter", "pro", "msp")
ALL = ("leaks", "cloud", "compliance", "shadow_ai", "keys", "backups", "agent_firewall")
PLAN_MODULES: dict[str, tuple[str, ...]] = {
    "free": (),                                  # the one-time free breach check is public and needs no plan
    "starter": ("leaks", "compliance"),
    "pro": ALL,
    "msp": ALL,                                  # white-label and multi-tenant dashboard are later work
}
# module -> the Tenant column that switches it on explicitly (modules without one are plan-only)
OVERRIDE_COLUMN = {"leaks": "leak_alerts_enabled", "cloud": "watchdog_enabled", "compliance": "compliance_enabled"}


def module_enabled(tenant: m.Tenant, module: str) -> bool:
    if module not in ALL:
        raise ValueError("unknown module")
    if tenant.status == "suspended":                     # a suspended company has no modules (defence in depth behind the auth checks)
        return False                                      # (a company object not saved yet has no status: that is not suspended)
    col = OVERRIDE_COLUMN.get(module)
    return bool((col and getattr(tenant, col)) or module in PLAN_MODULES.get(tenant.plan, ()))


def enabled_modules(tenant: m.Tenant) -> list[str]:
    return [mod for mod in ALL if module_enabled(tenant, mod)]


def enabled_clause(module: str) -> ColumnElement[bool]:
    """The same rule as `module_enabled`, as a SQL condition (used by the scheduled jobs)."""
    plans = [p for p, mods in PLAN_MODULES.items() if module in mods]
    parts = [m.Tenant.plan.in_(plans)] if plans else []
    col = OVERRIDE_COLUMN.get(module)
    if col:
        parts.append(getattr(m.Tenant, col).is_(True))
    return and_(m.Tenant.status == "active", or_(*parts) if parts else or_(False))
