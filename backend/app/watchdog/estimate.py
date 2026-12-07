"""The expected monthly cost of what is running now: resources x list price, per service.

A pure calculation (no network, no database): inventory in, price book in, lines out. It is an ESTIMATE from public on-demand list
prices and says so. A resource whose price is not known is shown as such and is never counted as zero. What it leaves out is
listed in NOT_INCLUDED and shown to the customer next to the number.
"""
from dataclasses import dataclass, field

from app.watchdog.cost import (
    AddressInv,
    BucketInv,
    DbInv,
    FunctionInv,
    InstanceInv,
    LbInv,
    NatInv,
    VolumeInv,
)
from app.watchdog.prices import HOURS_PER_MONTH, PriceBook

MAX_ITEM_IDS = 5            # resource ids kept per line (they are not secrets; the findings already show ids)

NOT_INCLUDED = (
    "Data transfer, requests and snapshots",
    "Extra disk speed (IOPS and throughput above the free level)",
    "Support plans, taxes, credits and discounts (Savings Plans, Reserved Instances, Spot)",
    "Charges by use: load balancer capacity units, NAT gateway data processed, database backups and extra database speed",
    "Storage buckets: only Standard storage is counted (other storage classes, requests and transfer are not)",
    "Functions: Lambda is worked out from the last 30 days of use and ignores the free allowance",
    "Services this estimate does not cover yet (queues, caches, container and data services, and others)",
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
    return ec2_lines(region, instances, book) + ebs_lines(region, volumes, book) + eip_lines(region, addresses, book)


def ec2_lines(region: str, instances: list[InstanceInv], book: PriceBook) -> list[Line]:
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
    return out


def ebs_lines(region: str, volumes: list[VolumeInv], book: PriceBook) -> list[Line]:
    out: list[Line] = []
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
    return out


def eip_lines(region: str, addresses: list[AddressInv], book: PriceBook) -> list[Line]:
    out: list[Line] = []
    if addresses:
        hourly = book.usd(region, "eip:address")
        ids = tuple(a.id for a in addresses[:MAX_ITEM_IDS])
        if hourly is None:
            out.append(Line("Elastic IP addresses", region, len(addresses), None, "price not in our list yet", ids))
        else:
            out.append(Line("Elastic IP addresses", region, len(addresses), round(len(addresses) * hourly * HOURS_PER_MONTH, 2),
                            f"${hourly:g} an hour each, in use or not", ids))
    return out


def engine_family(engine: str) -> str:
    """The API's engine name (postgres, aurora-mysql, sqlserver-se, oracle-ee...) as the price list's engine key."""
    e = (engine or "").lower().replace(" ", "-")
    for prefix, fam in (("sql-server", "sqlserver"), ("aurora-postgresql", "aurorapostgresql"), ("aurora-mysql", "auroramysql"), ("aurora", "auroramysql"), ("postgres", "postgresql"),
                        ("mysql", "mysql"), ("mariadb", "mariadb"), ("oracle", "oracle"), ("sqlserver", "sqlserver")):
        if e.startswith(prefix):
            return fam
    return e or "unknown"


def storage_family(storage_type: str) -> str | None:
    return {"gp2": "gp", "gp3": "gp", "io1": "io", "io2": "io", "standard": "magnetic"}.get((storage_type or "").lower())


def rds_lines(region: str, dbs: list[DbInv], book: PriceBook) -> list[Line]:
    out: list[Line] = []
    groups: dict[tuple[str, str, bool], list[DbInv]] = {}
    for d in dbs:
        if d.status != "stopped":                              # a stopped database pays for storage only (RDS restarts it after seven days: not modelled)
            groups.setdefault((d.cls, engine_family(d.engine), d.multi_az), []).append(d)
    for (cls, fam, multi), items in sorted(groups.items()):
        az = "multi" if multi else "single"
        hourly = book.usd(region, f"rds:{cls}:{fam}:{az}")
        ids = tuple(i.id for i in items[:MAX_ITEM_IDS])
        what = f"{cls} {fam}, {'Multi-AZ' if multi else 'Single-AZ'}"
        if hourly is None:
            out.append(Line("Amazon RDS (databases)", region, len(items), None, f"{what}: price not in our list yet", ids))
        else:
            out.append(Line("Amazon RDS (databases)", region, len(items), round(len(items) * hourly * HOURS_PER_MONTH, 2),
                            f"{what}: ${hourly:g} an hour x {HOURS_PER_MONTH} hours", ids))
    stor: dict[tuple[str, str, bool], list[DbInv]] = {}
    for d in dbs:
        if d.storage_gb > 0 and not engine_family(d.engine).startswith("aurora"):     # Aurora storage is billed by use at cluster level: not modelled
            stor.setdefault((d.storage_type, storage_family(d.storage_type) or "", d.multi_az), []).append(d)
    for (stype, fam, multi), items in sorted(stor.items()):
        gb = sum(i.storage_gb for i in items)
        per_gb = book.usd(region, f"rds-storage:{fam}:{'multi' if multi else 'single'}") if fam else None
        ids = tuple(i.id for i in items[:MAX_ITEM_IDS])
        what = f"{stype}, {gb} GB, {'Multi-AZ' if multi else 'Single-AZ'}"
        if per_gb is None:
            out.append(Line("Amazon RDS (database storage)", region, len(items), None, f"{what}: price not in our list yet", ids))
        else:
            out.append(Line("Amazon RDS (database storage)", region, len(items), round(gb * per_gb, 2), f"{what} x ${per_gb:g} per GB a month", ids))
    return out


LB_LABEL = {"alb": "Application", "nlb": "Network", "gwlb": "Gateway", "classic": "Classic"}


def elb_lines(region: str, lbs: list[LbInv], book: PriceBook) -> list[Line]:
    out: list[Line] = []
    by: dict[str, list[LbInv]] = {}
    for b in lbs:
        by.setdefault(b.kind, []).append(b)
    for kind, items in sorted(by.items()):
        hourly = book.usd(region, f"elb:{kind}")
        ids = tuple(i.id for i in items[:MAX_ITEM_IDS])
        what = f"{LB_LABEL.get(kind, kind)} load balancer"
        if hourly is None:
            out.append(Line("Elastic Load Balancing", region, len(items), None, f"{what}: price not in our list yet", ids))
        else:
            out.append(Line("Elastic Load Balancing", region, len(items), round(len(items) * hourly * HOURS_PER_MONTH, 2),
                            f"{what}: ${hourly:g} an hour each (the fixed charge only; traffic is billed on top)", ids))
    return out


def nat_lines(region: str, nats: list[NatInv], book: PriceBook) -> list[Line]:
    if not nats:
        return []
    hourly = book.usd(region, "nat:gateway")
    ids = tuple(n.id for n in nats[:MAX_ITEM_IDS])
    if hourly is None:
        return [Line("NAT gateways", region, len(nats), None, "price not in our list yet", ids)]
    return [Line("NAT gateways", region, len(nats), round(len(nats) * hourly * HOURS_PER_MONTH, 2),
                 f"${hourly:g} an hour each (the fixed charge only; data processed is billed on top)", ids)]


GB = 1024 ** 3


def s3_lines(region: str, buckets: list[BucketInv], book: PriceBook) -> list[Line]:
    if not buckets:
        return []
    known = [b for b in buckets if b.standard_bytes is not None]
    gb = sum(b.standard_bytes or 0 for b in known) / GB
    per_gb = book.usd(region, "s3:standard")
    ids = tuple(b.name for b in sorted(known, key=lambda b: -(b.standard_bytes or 0))[:MAX_ITEM_IDS])
    unsized = len(buckets) - len(known)
    note = f"{gb:,.1f} GB in Standard storage" + (f"; {unsized} bucket(s) with no size reading yet" if unsized else "")
    if per_gb is None:
        return [Line("Amazon S3 (storage)", region, len(buckets), None, f"{note}: price not in our list yet", ids)]
    return [Line("Amazon S3 (storage)", region, len(buckets), round(gb * per_gb, 2), f"{note} x ${per_gb:g} per GB a month", ids)]


def lambda_lines(region: str, fns: list[FunctionInv], book: PriceBook) -> list[Line]:
    used = [f for f in fns if f.invocations > 0]
    if not used:
        return []
    per_req, per_gbs = book.usd(region, "lambda:request"), book.usd(region, "lambda:gbsecond")
    inv = sum(f.invocations for f in used)
    gbs = sum(f.invocations * (f.avg_ms / 1000.0) * (f.memory_mb / 1024.0) for f in used)
    ids = tuple(f.name for f in sorted(used, key=lambda f: -f.invocations)[:MAX_ITEM_IDS])
    note = f"{inv:,} calls and {gbs:,.0f} GB-seconds in the last 30 days"
    if per_req is None or per_gbs is None:
        return [Line("AWS Lambda (functions)", region, len(used), None, f"{note}: price not in our list yet", ids)]
    return [Line("AWS Lambda (functions)", region, len(used), round(inv * per_req + gbs * per_gbs, 2), f"{note}, before the free allowance", ids)]
