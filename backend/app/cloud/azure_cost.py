"""Azure cost checks, read-only: disks not attached to anything, static public IPs not in use, virtual machines Azure
Advisor calls under-used, and big month-over-month bill jumps per service.

No price table: Azure prices depend on type, region and agreements, so we never invent a saving. A saving is shown only
where Azure itself gives one (Advisor's annual figure, divided by 12) and always with its currency. The bill-jump
threshold in WATCHDOG_BILL_JUMP_MIN_USD is a plain number read in the BILLING currency (it is not converted).

The cost query is a POST, but it only reads: the Cost Management 'query' API takes a question in the body and returns
numbers. Everything else is a GET. NOT verified against a live subscription: API versions, field names and the Advisor
fields below were written from Microsoft's documentation.
"""
import os
from dataclasses import dataclass, field
from datetime import date, timedelta
from typing import Protocol

from app.cloud.azure_catalogue import COST_CHECKS
from app.integrations import ProviderError
from app.watchdog.scanner import RawFinding

MAX_ITEMS_PER_CHECK = 200
VM_FIELD = "microsoft.compute/virtualmachines"


@dataclass(frozen=True)
class Disk:
    id: str
    location: str


@dataclass(frozen=True)
class PublicIp:
    id: str
    location: str


@dataclass(frozen=True)
class Advice:
    resource_id: str
    location: str = ""
    monthly_cents: int | None = None      # Advisor's own estimate, or None when it gave none
    currency: str = "USD"


@dataclass(frozen=True)
class VmInv:
    id: str
    location: str
    size: str                   # Standard_D2s_v3
    os: str                     # linux | windows
    running: bool               # a deallocated or stopped-and-deallocated VM pays for its disks only


@dataclass(frozen=True)
class DiskInv:
    id: str
    location: str
    sku: str                    # Premium_LRS | StandardSSD_LRS | Standard_LRS | ...
    size_gb: int
    attached: bool


@dataclass(frozen=True)
class IpInv:
    id: str
    location: str
    sku: str                    # Basic | Standard
    static: bool


class AzureCostData(Protocol):
    def all_vms(self, subscription_id: str) -> list[VmInv]: ...
    def all_disks(self, subscription_id: str) -> list[DiskInv]: ...
    def all_public_ips(self, subscription_id: str) -> list[IpInv]: ...
    def unattached_disks(self, subscription_id: str) -> list[Disk]: ...
    def unassociated_ips(self, subscription_id: str) -> list[PublicIp]: ...
    def underused_vms(self, subscription_id: str) -> list[Advice]: ...
    def monthly_cost(self, subscription_id: str, months: int) -> dict[str, dict[str, tuple[float, str]]]:
        """'YYYY-MM' -> {service: (amount, currency)} for the last `months` complete months."""


@dataclass
class FakeAzureCostData:
    disks: dict[str, list[Disk]] = field(default_factory=dict)
    ips: dict[str, list[PublicIp]] = field(default_factory=dict)
    vms: dict[str, list[Advice]] = field(default_factory=dict)
    bills: dict[str, dict[str, dict[str, tuple[float, str]]]] = field(default_factory=dict)
    inv_vms: dict[str, list[VmInv]] = field(default_factory=dict)
    inv_disks: dict[str, list[DiskInv]] = field(default_factory=dict)
    inv_ips: dict[str, list[IpInv]] = field(default_factory=dict)
    fail: str | None = None
    fail_on: dict[str, str] = field(default_factory=dict)
    calls: list[str] = field(default_factory=list)

    def all_vms(self, subscription_id):
        self._go("all_vms")
        return self.inv_vms.get(subscription_id, [])

    def all_disks(self, subscription_id):
        self._go("all_disks")
        return self.inv_disks.get(subscription_id, [])

    def all_public_ips(self, subscription_id):
        self._go("all_ips")
        return self.inv_ips.get(subscription_id, [])

    def _go(self, name: str) -> None:
        self.calls.append(name)
        if name in self.fail_on:
            raise ProviderError(self.fail_on[name])
        if self.fail:
            raise ProviderError(self.fail)

    def unattached_disks(self, subscription_id):
        self._go("disks")
        return self.disks.get(subscription_id, [])

    def unassociated_ips(self, subscription_id):
        self._go("ips")
        return self.ips.get(subscription_id, [])

    def underused_vms(self, subscription_id):
        self._go("advisor")
        return self.vms.get(subscription_id, [])

    def monthly_cost(self, subscription_id, months):
        self._go("cost")
        return self.bills.get(subscription_id, {})


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def months_window(today: date | None = None, months: int = 2) -> tuple[date, date]:
    """First day of the oldest of the last `months` complete months, and the last day of the previous month."""
    first_this = (today or date.today()).replace(day=1)
    start = first_this
    for _ in range(months):
        start = (start - timedelta(days=1)).replace(day=1)
    return start, first_this - timedelta(days=1)


def azure_cost_findings(data: AzureCostData, subscription_ids: tuple[str, ...]) -> tuple[list[RawFinding], set[str]]:
    """Returns the findings and the cost checks that completed. Any error aborts the whole pass: partial data is never
    reported as complete, so it can never mark an earlier finding resolved."""
    out: list[RawFinding] = []
    pct, minimum = _env_float("WATCHDOG_BILL_JUMP_PCT", 50), _env_float("WATCHDOG_BILL_JUMP_MIN_USD", 100)
    for sub in subscription_ids:
        for d in data.unattached_disks(sub)[:MAX_ITEMS_PER_CHECK]:
            out.append(RawFinding("azure_cost_unattached_disk", d.id[:300], d.location, "low", True, "cost", None, "USD", sub))
        for ip in data.unassociated_ips(sub)[:MAX_ITEMS_PER_CHECK]:
            out.append(RawFinding("azure_cost_unassociated_public_ip", ip.id[:300], ip.location, "low", True, "cost", None, "USD", sub))
        for a in data.underused_vms(sub)[:MAX_ITEMS_PER_CHECK]:
            out.append(RawFinding("azure_cost_underused_vm", a.resource_id[:300], a.location, "low", True, "cost",
                                  a.monthly_cents, a.currency, sub))
        bills = data.monthly_cost(sub, 2)
        months = sorted(bills)
        if len(months) >= 2:
            prev, cur = bills[months[-2]], bills[months[-1]]
            for service, (now, currency) in sorted(cur.items()):
                before, before_currency = prev.get(service, (0.0, currency))
                if before_currency != currency:
                    continue                                  # never compare amounts in different currencies
                jump = now - before
                if jump >= minimum and (before == 0 or jump / before * 100 >= pct):
                    out.append(RawFinding("azure_cost_bill_jump", service[:300], "", "medium", True, "cost", int(jump * 100), currency, sub))
    return out, set(COST_CHECKS)
