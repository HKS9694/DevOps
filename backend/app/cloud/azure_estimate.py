"""The expected monthly cost of what runs in an Azure subscription: virtual machines, managed disks and public IP addresses,
from public Azure retail list prices in US dollars. Same rules as the AWS estimate (watchdog/estimate.py): an unknown price is
unknown, never zero; discounts, reservations, Hybrid Benefit, Spot and traffic are not included."""
from app.cloud.azure_cost import DiskInv, IpInv, VmInv
from app.watchdog.estimate import MAX_ITEM_IDS, Line
from app.watchdog.prices import HOURS_PER_MONTH, PriceBook

# Managed disks are sold by size band, not by GB: the first band that holds the size.
TIER_BANDS = ((4, 1), (8, 2), (16, 3), (32, 4), (64, 6), (128, 10), (256, 15), (512, 20), (1024, 30), (2048, 40), (4096, 50), (8192, 60), (16384, 70), (32767, 80))
TIER_LETTER = {"premium_lrs": "P", "standardssd_lrs": "E", "standard_lrs": "S"}


def disk_tier(sku: str, size_gb: int) -> str | None:
    letter = TIER_LETTER.get((sku or "").lower())
    if letter is None or size_gb <= 0:
        return None
    return next((f"{letter}{n}" for cap, n in TIER_BANDS if size_gb <= cap), None)


def azure_lines(sub: str, vms: list[VmInv], disks: list[DiskInv], ips: list[IpInv], book: PriceBook) -> list[Line]:
    out: list[Line] = []
    groups: dict[tuple[str, str, str], list[VmInv]] = {}
    for v in vms:
        if v.running:
            groups.setdefault((v.location, v.size, v.os), []).append(v)
    for (loc, size, osn), items in sorted(groups.items()):
        hourly = book.usd(loc, f"vm:{size}:{osn}")
        ids = tuple(i.id.rsplit("/", 1)[-1] for i in items[:MAX_ITEM_IDS])
        what = f"{size} ({osn})"
        if hourly is None:
            out.append(Line("Azure virtual machines", loc, len(items), None, f"{what}: price not in our list yet", ids))
        else:
            out.append(Line("Azure virtual machines", loc, len(items), round(len(items) * hourly * HOURS_PER_MONTH, 2), f"{what}: ${hourly:g} an hour x {HOURS_PER_MONTH} hours", ids))
    dgroups: dict[tuple[str, str, str | None], list[DiskInv]] = {}
    for d in disks:
        dgroups.setdefault((d.location, d.sku, disk_tier(d.sku, d.size_gb)), []).append(d)
    for (loc, sku, tier), items in sorted(dgroups.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2] or "")):
        idle = sum(1 for i in items if not i.attached)
        ids = tuple(i.id.rsplit("/", 1)[-1] for i in items[:MAX_ITEM_IDS])
        what = f"{sku} {tier or 'unknown size'}" + (f", {idle} not attached" if idle else "")
        per_month = book.usd(loc, f"disk:{sku}:{tier}") if tier else None
        if per_month is None:
            out.append(Line("Azure managed disks", loc, len(items), None, f"{what}: price not in our list yet", ids))
        else:
            out.append(Line("Azure managed disks", loc, len(items), round(len(items) * per_month, 2), f"{what}: ${per_month:g} a month each", ids))
    igroups: dict[str, list[IpInv]] = {}
    for ip in ips:
        if ip.static or ip.sku.lower() == "standard":              # Standard addresses are always static and always billed
            igroups.setdefault(ip.location, []).append(ip)
    for loc, items in sorted(igroups.items()):
        hourly = book.usd(loc, "ip:static")
        ids = tuple(i.id.rsplit("/", 1)[-1] for i in items[:MAX_ITEM_IDS])
        if hourly is None:
            out.append(Line("Azure public IP addresses", loc, len(items), None, "price not in our list yet", ids))
        else:
            out.append(Line("Azure public IP addresses", loc, len(items), round(len(items) * hourly * HOURS_PER_MONTH, 2), f"${hourly:g} an hour each, in use or not", ids))
    return out
