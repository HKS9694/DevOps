"""Whether a company is allowed to use the service. One place, used by every path that turns a credential into a company.

A suspended company (see the owner console) is refused with the short reason `account_suspended`; nothing is deleted and
nothing about the company's data changes, so resuming restores access at once."""
from sqlalchemy.sql.elements import ColumnElement

from app import models as m

ACTIVE = "active"
SUSPENDED = "suspended"
STATUSES = (ACTIVE, SUSPENDED)
REFUSAL = "account_suspended"


def is_active(tenant: m.Tenant | None) -> bool:
    """False for an unknown company too: never allow access to something that cannot be found."""
    return tenant is not None and tenant.status == ACTIVE


def active_clause() -> ColumnElement[bool]:
    """The same rule as `is_active`, as a SQL condition (used by the scheduled jobs)."""
    return m.Tenant.status == ACTIVE
