"""The price list behind the cost estimate.

Prices are public data. A monthly job (`python -m app.jobs refresh-prices`) reads them from the AWS Pricing API (free) for the
regions customers use and stores them; scans only read the stored table and never call the Pricing API. Until the first refresh
(and for anything the refresh could not read) a small bundled list of US East prices is used. A price that is not known stays
unknown: the estimate says so and never shows a silent zero.

All figures are on-demand, Linux, shared-tenancy list prices in US dollars. They ignore discounts, Savings Plans and Reserved Instances.
"""
import json
import pathlib
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models as m
from app.watchdog.aws import AwsError, map_error

SEED_PATH = pathlib.Path(__file__).with_name("prices_seed.json")
HOURS_PER_MONTH = 730

# The Pricing API names regions by their display name, not by code.
REGION_NAMES = {
    "ap-south-1": "Asia Pacific (Mumbai)", "ap-south-2": "Asia Pacific (Hyderabad)", "ap-southeast-1": "Asia Pacific (Singapore)",
    "ap-southeast-2": "Asia Pacific (Sydney)", "ap-northeast-1": "Asia Pacific (Tokyo)", "ap-northeast-2": "Asia Pacific (Seoul)",
    "us-east-1": "US East (N. Virginia)", "us-east-2": "US East (Ohio)", "us-west-1": "US West (N. California)", "us-west-2": "US West (Oregon)",
    "ca-central-1": "Canada (Central)", "eu-west-1": "EU (Ireland)", "eu-west-2": "EU (London)", "eu-west-3": "EU (Paris)",
    "eu-central-1": "EU (Frankfurt)", "eu-north-1": "EU (Stockholm)", "me-south-1": "Middle East (Bahrain)",
    "sa-east-1": "South America (Sao Paulo)", "af-south-1": "Africa (Cape Town)",
}


@dataclass(frozen=True)
class Price:
    region: str
    sku: str                 # ec2:<type>:linux | ebs:<volume type> | eip:address
    unit: str                # Hrs | GB-Mo
    usd: float


class PriceSource(Protocol):
    def prices(self, region: str) -> list[Price]:
        """Every price we use for one region (instances, volumes, Elastic IPs). Raises AwsError on failure."""


class FakePriceSource:
    def __init__(self, by_region: dict[str, list[Price]] | None = None, fail: dict[str, str] | None = None):
        self.by_region, self.fail, self.calls = by_region or {}, fail or {}, []

    def prices(self, region):
        self.calls.append(region)
        if region in self.fail:
            raise AwsError(self.fail[region])
        return list(self.by_region.get(region, []))


# ---- reading the Pricing API's answers (each item of PriceList is a JSON text)
def _on_demand_usd(item: dict, unit: str) -> float | None:
    for term in (item.get("terms", {}).get("OnDemand") or {}).values():
        for dim in term.get("priceDimensions", {}).values():
            if dim.get("unit") == unit:
                try:
                    v = float(dim["pricePerUnit"]["USD"])
                except (KeyError, TypeError, ValueError):
                    continue
                if v > 0:
                    return v
    return None


def parse_ec2(items: list[str], region: str) -> list[Price]:
    best: dict[str, float] = {}
    for raw in items:
        try:
            it = json.loads(raw)
            a = it["product"]["attributes"]
        except (ValueError, KeyError, TypeError):
            continue
        if a.get("operatingSystem") != "Linux" or a.get("tenancy") != "Shared" or a.get("preInstalledSw", "NA") != "NA" or a.get("capacitystatus", "Used") != "Used":
            continue
        itype, usd = a.get("instanceType"), _on_demand_usd(it, "Hrs")
        if itype and usd is not None:
            best[itype] = min(usd, best.get(itype, usd))
    return [Price(region, f"ec2:{t}:linux", "Hrs", u) for t, u in sorted(best.items())]


def parse_ebs(items: list[str], region: str) -> list[Price]:
    best: dict[str, float] = {}
    for raw in items:
        try:
            it = json.loads(raw)
            a = it["product"]["attributes"]
        except (ValueError, KeyError, TypeError):
            continue
        vt, usd = a.get("volumeApiName"), _on_demand_usd(it, "GB-Mo")
        if vt and usd is not None:
            best[vt] = min(usd, best.get(vt, usd))
    return [Price(region, f"ebs:{t}", "GB-Mo", u) for t, u in sorted(best.items())]


def parse_eip(items: list[str], region: str) -> list[Price]:
    vals = []
    for raw in items:
        try:
            u = _on_demand_usd(json.loads(raw), "Hrs")
        except (ValueError, TypeError):
            continue
        if u is not None:
            vals.append(u)
    return [Price(region, "eip:address", "Hrs", min(vals))] if vals else []


def _attrs(raw: str):
    try:
        it = json.loads(raw)
        return it, it["product"]["attributes"]
    except (ValueError, KeyError, TypeError):
        return None, None


def parse_rds(items: list[str], region: str) -> list[Price]:
    """Database instances by class, engine family and Single/Multi-AZ; storage by kind and Single/Multi-AZ. The lowest of several
    licence variants is kept, so Oracle and SQL Server (licence included or your own) are approximate."""
    from app.watchdog.estimate import engine_family
    best: dict[str, tuple[float, str]] = {}
    for raw in items:
        it, a = _attrs(raw)
        if a is None:
            continue
        az = {"Single-AZ": "single", "Multi-AZ": "multi"}.get(a.get("deploymentOption", ""))
        if az is None:
            continue
        if a.get("instanceType") and a.get("databaseEngine"):
            usd = _on_demand_usd(it, "Hrs")
            fam = engine_family(a["databaseEngine"].replace(" ", "-").lower())          # "Aurora PostgreSQL" -> aurora-postgresql
            sku, unit = f"rds:{a['instanceType']}:{fam}:{az}", "Hrs"
        elif a.get("volumeType"):
            usd = _on_demand_usd(it, "GB-Mo")
            kind = {"General Purpose": "gp", "Provisioned IOPS": "io", "Magnetic": "magnetic"}.get(a["volumeType"])
            if kind is None:
                continue
            sku, unit = f"rds-storage:{kind}:{az}", "GB-Mo"
        else:
            continue
        if usd is not None and (sku not in best or usd < best[sku][0]):
            best[sku] = (usd, unit)
    return [Price(region, k, unit, usd) for k, (usd, unit) in sorted(best.items())]


def parse_elb(items: list[str], region: str) -> list[Price]:
    fam = {"Load Balancer-Application": "alb", "Load Balancer-Network": "nlb", "Load Balancer-Gateway": "gwlb", "Load Balancer": "classic"}
    best: dict[str, float] = {}
    for raw in items:
        it, a = _attrs(raw)
        if a is None or "LoadBalancerUsage" not in a.get("usagetype", ""):
            continue
        kind = fam.get(a.get("productFamily", ""))
        usd = _on_demand_usd(it, "Hrs")
        if kind and usd is not None:
            best[kind] = min(usd, best.get(kind, usd))
    return [Price(region, f"elb:{k}", "Hrs", u) for k, u in sorted(best.items())]


def _first_tier_usd(item: dict, unit: str) -> float | None:
    """Tiered prices (S3, Lambda) list several tiers; the first one (from 0) is the headline price."""
    best = None
    for term in (item.get("terms", {}).get("OnDemand") or {}).values():
        for dim in term.get("priceDimensions", {}).values():
            if dim.get("unit") != unit:
                continue
            try:
                begin, v = float(dim.get("beginRange", "0") or 0), float(dim["pricePerUnit"]["USD"])
            except (KeyError, TypeError, ValueError):
                continue
            if v > 0 and (best is None or begin < best[0]):
                best = (begin, v)
    return best[1] if best else None


def parse_s3(items: list[str], region: str) -> list[Price]:
    vals = []
    for raw in items:
        it, a = _attrs(raw)
        if a is None or a.get("volumeType") != "Standard":
            continue
        u = _first_tier_usd(it, "GB-Mo")
        if u is not None:
            vals.append(u)
    return [Price(region, "s3:standard", "GB-Mo", min(vals))] if vals else []


def parse_lambda(items: list[str], region: str) -> list[Price]:
    out: dict[str, Price] = {}
    for raw in items:
        it, a = _attrs(raw)
        if a is None:
            continue
        group = a.get("group", "")
        if group == "AWS-Lambda-Requests":
            u, sku, unit = _first_tier_usd(it, "Requests"), "lambda:request", "Requests"
        elif group == "AWS-Lambda-Duration":
            u, sku, unit = _first_tier_usd(it, "Lambda-GB-Second"), "lambda:gbsecond", "GB-Sec"
        else:
            continue
        if u is not None:
            out[sku] = Price(region, sku, unit, u)
    return [out[k] for k in sorted(out)]


def parse_nat(items: list[str], region: str) -> list[Price]:
    vals = []
    for raw in items:
        it, a = _attrs(raw)
        if a is None or "NatGateway-Hours" not in a.get("usagetype", ""):
            continue
        u = _on_demand_usd(it, "Hrs")
        if u is not None:
            vals.append(u)
    return [Price(region, "nat:gateway", "Hrs", min(vals))] if vals else []


class PricingApiSource:
    """The real source. `client` is a boto3 'pricing' client (the API lives in us-east-1 and ap-south-1); it uses OUR identity,
    never a customer's role. Only GetProducts is called."""

    def __init__(self, client):
        self._c = client

    def _items(self, service: str, filters: list[tuple[str, str]]) -> list[str]:
        flt = [{"Type": "TERM_MATCH", "Field": f, "Value": v} for f, v in filters]
        out, token = [], None
        for _ in range(60):                                         # a hard bound on pages
            kw = {"ServiceCode": service, "Filters": flt, "FormatVersion": "aws_v1", "MaxResults": 100}
            if token:
                kw["NextToken"] = token
            res = self._c.get_products(**kw)
            out += list(res.get("PriceList", []))
            token = res.get("NextToken")
            if not token:
                break
        return out

    def prices(self, region: str) -> list[Price]:
        loc = REGION_NAMES.get(region)
        if loc is None:
            raise AwsError("unknown_region")
        try:
            ec2 = self._items("AmazonEC2", [("location", loc), ("productFamily", "Compute Instance"), ("operatingSystem", "Linux"), ("tenancy", "Shared"),
                                             ("preInstalledSw", "NA"), ("capacitystatus", "Used")])
            ebs = self._items("AmazonEC2", [("location", loc), ("productFamily", "Storage")])
            eip = self._items("AmazonEC2", [("location", loc), ("productFamily", "IP Address")])
            rds = self._items("AmazonRDS", [("location", loc), ("productFamily", "Database Instance")]) + \
                self._items("AmazonRDS", [("location", loc), ("productFamily", "Database Storage")])
            elb = self._items("AWSELB", [("location", loc)])
            nat = self._items("AmazonEC2", [("location", loc), ("productFamily", "NAT Gateway")])
            s3 = self._items("AmazonS3", [("location", loc), ("productFamily", "Storage")])
            lam = self._items("AWSLambda", [("location", loc)])
        except AwsError:
            raise
        except Exception as e:  # noqa: BLE001
            raise map_error(e) from None
        return (parse_ec2(ec2, region) + parse_ebs(ebs, region) + parse_eip(eip, region) + parse_rds(rds, region) + parse_elb(elb, region)
                + parse_nat(nat, region) + parse_s3(s3, region) + parse_lambda(lam, region))


# ---- the stored list
@dataclass
class PriceBook:
    """What the estimator reads: the bundled seed, overridden by whatever the monthly refresh stored."""
    prices: dict[tuple[str, str], Price]
    dated: str

    def get(self, region: str, sku: str) -> Price | None:
        return self.prices.get((region, sku))

    def usd(self, region: str, sku: str) -> float | None:
        p = self.get(region, sku)
        return p.usd if p else None


def _seed(provider: str = "aws") -> tuple[dict[tuple[str, str], Price], str]:
    if provider != "aws":
        return {}, "no list yet"                                  # no bundled Azure list: its prices appear after the first refresh
    data = json.loads(SEED_PATH.read_text())
    return ({(p["region"], p["sku"]): Price(p["region"], p["sku"], p["unit"], float(p["usd"])) for p in data["prices"]}, data["date"])


def load_book(db: Session, provider: str = "aws") -> PriceBook:
    prices, dated = _seed(provider)
    newest: datetime | None = None
    for e in db.scalars(select(m.PriceEntry).where(m.PriceEntry.provider == provider)):
        prices[(e.region, e.sku)] = Price(e.region, e.sku, e.unit, e.usd)
        if newest is None or e.fetched_at > newest:
            newest = e.fetched_at
    return PriceBook(prices, newest.date().isoformat() if newest else dated)


def refresh(db: Session, source: PriceSource, regions: list[str], now: datetime | None = None, provider: str = "aws") -> dict:
    """Store fresh prices for each region. A region that fails keeps its old prices; nothing is ever emptied. One summary row is kept."""
    now = now or m.now()
    ok: list[str] = []
    failed: dict[str, str] = {}
    stored = 0
    for region in dict.fromkeys(regions):
        try:
            got = source.prices(region)
        except AwsError as e:
            failed[region] = e.reason[:40]
            continue
        if not got:
            failed[region] = "empty"                                 # an empty answer is not trusted: keep what we have
            continue
        have = {(e.region, e.sku): e for e in db.scalars(select(m.PriceEntry).where(m.PriceEntry.provider == provider, m.PriceEntry.region == region))}
        for p in got:
            row = have.get((p.region, p.sku))
            if row is None:
                db.add(m.PriceEntry(provider=provider, region=p.region, sku=p.sku, unit=p.unit, usd=p.usd,
                                    source="aws_pricing_api" if provider == "aws" else "azure_retail_prices", fetched_at=now))
            else:
                row.unit, row.usd, row.fetched_at = p.unit, p.usd, now
            stored += 1
        ok.append(region)
    status = "ok" if ok and not failed else "partial" if ok else "failed"
    db.add(m.PriceRefresh(provider=provider, status=status, regions_ok=",".join(ok), regions_failed=",".join(f"{r}:{c}" for r, c in failed.items())[:400],
                          prices_stored=stored, at=now))
    db.commit()
    return {"status": status, "stored": stored, "ok": ok, "failed": failed}


def azure_regions_in_use(db: Session, default: list[str]) -> list[str]:
    """Azure regions worth pricing: a starter list plus every region an earlier Azure estimate found resources in."""
    out = list(default)
    out += [r for (r,) in db.execute(select(m.CostLine.region).join(m.CostSnapshot, m.CostSnapshot.id == m.CostLine.snapshot_id)
                                      .where(m.CostSnapshot.provider == "azure").distinct()) if r]
    return [r for r in dict.fromkeys(out) if r.isalnum() and r.islower()][:40]


AZURE_DEFAULT_REGIONS = ["eastus", "westeurope", "uksouth", "centralindia", "southindia"]


def regions_in_use(db: Session, default: list[str]) -> list[str]:
    """Regions worth pricing: the defaults plus every region a company asked to check."""
    out = list(default)
    for (csv,) in db.execute(select(m.AwsConnection.regions)):
        out += [r.strip() for r in (csv or "").split(",") if r.strip()]
    return [r for r in dict.fromkeys(out) if r in REGION_NAMES]
