"""The expected monthly cost of what is running now: resources x list price, per service.

A pure calculation (no network, no database): inventory in, price book in, lines out. It is an ESTIMATE from public on-demand list
prices and says so. A resource whose price is not known is shown as such and is never counted as zero. What it leaves out is
listed in NOT_INCLUDED and shown to the customer next to the number.
"""
from dataclasses import dataclass, field

from app.watchdog.cost import AddressInv, InstanceInv, VolumeInv
from app.watchdog.prices import HOURS_PER_MONTH, PriceBook

MAX_ITEM_IDS = 5            # resource ids kept per line (they are not secrets; the findings already show ids)

NOT_INCLUDED = (
    "Data transfer, requests and snapshots",
    "Extra disk speed (IOPS and throughput above the free level)",
    "Support plans, taxes, credits and discounts (Savings Plans, Reserved Instances, Spot)",
    "Services this estimate does not cover yet (databases, load balancers, NAT gateways, storage buckets, functions and others)",
)


@dataclass(frozen=True)
class Line:
    service: str
    region: str
    count: int
    monthly_usd: float | None          # None = price not known
    basis: str
    items: tuple[str, ...] = ()


@dataclass
class Estimate:
    lines: list[Line] = field(default_factory=list)
    price_date: str = ""
    currency: str = "USD"
    last_month: float | None = None
    forecast: float | None = None
    reason: str | None = None          # codes for parts that could not be read (for example "forecast:denied")

    @property
    def total(self) -> float:
        return round(sum(line.monthly_usd or 0.0 for line in self.lines), 2)

    @property
    def unknown(self) -> int:
        return sum(1 for line in self.lines if line.monthly_usd is None)


def estimate_region(region: str, instances: list[InstanceInv], volumes: list[VolumeInv], addresses: list[AddressInv], book: PriceBook) -> list[Line]:
    out: list[Line] = []
    running: dict[str, list[str]] = {}
    for i in instances:
        if i.state == "running":                              # a stopped server pays only for its disks (counted below)
            running.setdefault(i.type or "unknown", []).append(i.id)
    for itype, ids in sorted(running.items()):
        hourly = book.usd(region, f"ec2:{itype}:linux")
        if hourly is None:
            out.append(Line("Amazon EC2 (running servers)", region, len(ids), None, f"{itype}: price not in our list yet", tuple(ids[:MAX_ITEM_IDS])))
        else:
            out.append(Line("Amazon EC2 (running servers)", region, len(ids), round(len(ids) * hourly * HOURS_PER_MONTH, 2),
                            f"{itype}: ${hourly:g} an hour x {HOURS_PER_MONTH} hours", tuple(ids[:MAX_ITEM_IDS])))
    by_type: dict[str, list[VolumeInv]] = {}
    for v in volumes:
        by_type.setdefault(v.type or "unknown", []).append(v)
    for vtype, vols in sorted(by_type.items()):
        gb = sum(v.size_gb for v in vols)
        per_gb = book.usd(region, f"ebs:{vtype}")
        idle = sum(1 for v in vols if not v.attached)
        note = f"{gb} GB" + (f", {idle} not attached" if idle else "")
        ids = tuple(v.id for v in sorted(vols, key=lambda v: -v.size_gb)[:MAX_ITEM_IDS])
        if per_gb is None:
            out.append(Line("Amazon EBS (disks)", region, len(vols), None, f"{vtype}: {note}, price not in our list yet", ids))
        else:
            out.append(Line("Amazon EBS (disks)", region, len(vols), round(gb * per_gb, 2), f"{vtype}: {note} x ${per_gb:g} per GB a month", ids))
    if addresses:
        hourly = book.usd(region, "eip:address")
        ids = tuple(a.id for a in addresses[:MAX_ITEM_IDS])
        if hourly is None:
            out.append(Line("Elastic IP addresses", region, len(addresses), None, "price not in our list yet", ids))
        else:
            out.append(Line("Elastic IP addresses", region, len(addresses), round(len(addresses) * hourly * HOURS_PER_MONTH, 2),
                            f"${hourly:g} an hour each, in use or not", ids))
    return out
