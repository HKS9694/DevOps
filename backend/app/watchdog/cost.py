"""Cost checks, read-only: unattached disks, idle Elastic IPs, idle servers, big month-over-month
bill jumps. Savings are rough estimates from US list prices, labelled as such in the UI; they ignore
discounts and regional price differences. Cost Explorer calls are billed by AWS, so one call per
scan. The actions used are Describe*/Get* (read-named), so the read-only role check still passes."""
import os
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import Protocol

from app.watchdog.aws import AwsError, map_error
from app.watchdog.scanner import RawFinding

CHECKS = ["cost_unattached_ebs_volume", "cost_unassociated_elastic_ip", "cost_idle_ec2_instance", "cost_bill_jump"]
EBS_PRICE_PER_GB_MONTH = {"gp3": 0.08, "gp2": 0.10, "io1": 0.125, "io2": 0.125, "st1": 0.045, "sc1": 0.015, "standard": 0.05}
EIP_MONTHLY_CENTS = 365                      # $0.005 per hour
IDLE_CPU_PERCENT = 5.0
IDLE_DAYS = 14
MIN_DATAPOINTS = 7
MAX_INSTANCES_PER_REGION = 200               # bounds the CloudWatch calls
MAX_ITEMS_PER_CHECK = 200


@dataclass(frozen=True)
class Volume:
    id: str
    size_gb: int
    type: str


@dataclass(frozen=True)
class Instance:
    id: str
    type: str


@dataclass(frozen=True)
class InstanceInv:
    id: str
    type: str
    state: str                  # pending | running | stopping | stopped


@dataclass(frozen=True)
class VolumeInv:
    id: str
    size_gb: int
    type: str
    attached: bool


@dataclass(frozen=True)
class AddressInv:
    id: str
    associated: bool


@dataclass(frozen=True)
class DbInv:
    id: str
    cls: str                    # db.m5.large
    engine: str                 # the API's engine name, e.g. postgres, aurora-mysql, sqlserver-se
    multi_az: bool
    storage_gb: int
    storage_type: str           # gp2 | gp3 | io1 | standard | aurora ...
    status: str


@dataclass(frozen=True)
class LbInv:
    id: str
    kind: str                   # alb | nlb | gwlb | classic


@dataclass(frozen=True)
class NatInv:
    id: str


@dataclass(frozen=True)
class BucketInv:
    name: str
    standard_bytes: int | None      # None = size not known (no metric yet)


@dataclass(frozen=True)
class FunctionInv:
    name: str
    memory_mb: int
    invocations: int                # over the last 30 days
    avg_ms: float


MAX_INVENTORY = 2000
MAX_BUCKETS = 200
MAX_FUNCTIONS = 100                 # bounds the CloudWatch calls (two per function)
USAGE_DAYS = 30            # per kind and region: bounds the answer we read


class CostData(Protocol):
    def all_instances(self, region: str) -> list[InstanceInv]: ...
    def all_volumes(self, region: str) -> list[VolumeInv]: ...
    def all_addresses(self, region: str) -> list[AddressInv]: ...
    def all_databases(self, region: str) -> list[DbInv]: ...
    def all_load_balancers(self, region: str) -> list[LbInv]: ...
    def all_nat_gateways(self, region: str) -> list[NatInv]: ...
    def all_buckets(self, region: str) -> list[BucketInv]: ...
    def all_functions(self, region: str) -> list[FunctionInv]: ...
    def unattached_volumes(self, region: str) -> list[Volume]: ...
    def unassociated_ips(self, region: str) -> list[str]: ...
    def running_instances(self, region: str) -> list[Instance]: ...
    def avg_cpu(self, region: str, instance_id: str, days: int) -> tuple[float, int] | None:
        """(average CPU %, number of daily datapoints) or None if there is no data."""
    def monthly_cost_by_service(self, months: int) -> dict[str, dict[str, float]]:
        """'YYYY-MM' -> {service: US dollars} for the last `months` complete months."""
    currency: str
    def month_to_date(self) -> float:
        """What AWS has billed so far this month (0 on the first day)."""
    def forecast_rest_of_month(self) -> float:
        """AWS's own forecast for the rest of this month (today to month end)."""


@dataclass
class FakeCostData:
    volumes: dict[str, list[Volume]] = field(default_factory=dict)
    ips: dict[str, list[str]] = field(default_factory=dict)
    instances: dict[str, list[Instance]] = field(default_factory=dict)
    cpu: dict[str, tuple[float, int]] = field(default_factory=dict)
    bills: dict[str, dict[str, float]] = field(default_factory=dict)
    mtd: float = 0.0
    forecast_rest: float = 0.0
    currency: str = "USD"
    inv_instances: dict[str, list[InstanceInv]] = field(default_factory=dict)
    inv_volumes: dict[str, list[VolumeInv]] = field(default_factory=dict)
    inv_addresses: dict[str, list[AddressInv]] = field(default_factory=dict)
    inv_dbs: dict[str, list[DbInv]] = field(default_factory=dict)
    inv_lbs: dict[str, list[LbInv]] = field(default_factory=dict)
    inv_nats: dict[str, list[NatInv]] = field(default_factory=dict)
    inv_buckets: dict[str, list[BucketInv]] = field(default_factory=dict)
    inv_functions: dict[str, list[FunctionInv]] = field(default_factory=dict)
    fail: str | None = None
    fail_on: dict[str, str] = field(default_factory=dict)       # call name -> reason code (only that call fails)
    calls: list[str] = field(default_factory=list)

    def all_instances(self, region):
        self._go("all_instances")
        return self.inv_instances.get(region, [])

    def all_volumes(self, region):
        self._go("all_volumes")
        return self.inv_volumes.get(region, [])

    def all_addresses(self, region):
        self._go("all_addresses")
        return self.inv_addresses.get(region, [])

    def all_databases(self, region):
        self._go("all_databases")
        return self.inv_dbs.get(region, [])

    def all_load_balancers(self, region):
        self._go("all_load_balancers")
        return self.inv_lbs.get(region, [])

    def all_nat_gateways(self, region):
        self._go("all_nat_gateways")
        return self.inv_nats.get(region, [])

    def all_buckets(self, region):
        self._go("all_buckets")
        return self.inv_buckets.get(region, [])

    def all_functions(self, region):
        self._go("all_functions")
        return self.inv_functions.get(region, [])

    def _go(self, name):
        self.calls.append(name)
        if name in self.fail_on:
            raise AwsError(self.fail_on[name])
        if self.fail:
            raise AwsError(self.fail)

    def unattached_volumes(self, region):
        self._go("volumes")
        return self.volumes.get(region, [])

    def unassociated_ips(self, region):
        self._go("ips")
        return self.ips.get(region, [])

    def running_instances(self, region):
        self._go("instances")
        return self.instances.get(region, [])

    def avg_cpu(self, region, instance_id, days):
        self._go("cpu")
        return self.cpu.get(instance_id)

    def monthly_cost_by_service(self, months):
        self._go("ce")
        return self.bills

    def month_to_date(self):
        self._go("ce_mtd")
        return self.mtd

    def forecast_rest_of_month(self):
        self._go("ce_forecast")
        return self.forecast_rest


class BotoCostData:
    """`make(service, region=None)` returns a boto3 client for the assumed role."""

    def __init__(self, make):
        self._make = make
        self._bucket_regions: dict[str, str] | None = None
        self._bills: dict[int, dict[str, dict[str, float]]] = {}        # a bill read once is reused: Cost Explorer charges per request
        self.currency = "USD"

    def _call(self, fn):
        try:
            return fn()
        except AwsError:
            raise
        except (KeyError, TypeError, ValueError):
            raise AwsError("invalid_response") from None
        except Exception as e:  # noqa: BLE001
            raise map_error(e) from None

    def all_instances(self, region):
        def go():
            ec2 = self._make("ec2", region)
            out = []
            flt = [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
            for page in ec2.get_paginator("describe_instances").paginate(Filters=flt):
                for r in page["Reservations"]:
                    out += [InstanceInv(i["InstanceId"], i.get("InstanceType", ""), i.get("State", {}).get("Name", "")) for i in r["Instances"]]
                if len(out) >= MAX_INVENTORY:
                    break
            return out[:MAX_INVENTORY]
        return self._call(go)

    def all_volumes(self, region):
        def go():
            ec2 = self._make("ec2", region)
            out = []
            for page in ec2.get_paginator("describe_volumes").paginate():
                out += [VolumeInv(v["VolumeId"], int(v["Size"]), v.get("VolumeType", "gp2"), v.get("State") == "in-use") for v in page["Volumes"]]
                if len(out) >= MAX_INVENTORY:
                    break
            return out[:MAX_INVENTORY]
        return self._call(go)

    def all_addresses(self, region):
        def go():
            addrs = self._make("ec2", region).describe_addresses()["Addresses"]
            return [AddressInv(a["AllocationId"], bool(a.get("AssociationId") or a.get("InstanceId") or a.get("NetworkInterfaceId")))
                    for a in addrs if "AllocationId" in a][:MAX_INVENTORY]
        return self._call(go)

    def all_databases(self, region):
        def go():
            out = []
            for page in self._make("rds", region).get_paginator("describe_db_instances").paginate():
                out += [DbInv(d["DBInstanceIdentifier"], d.get("DBInstanceClass", ""), d.get("Engine", ""), bool(d.get("MultiAZ")),
                              int(d.get("AllocatedStorage") or 0), d.get("StorageType", "gp2"), d.get("DBInstanceStatus", "")) for d in page["DBInstances"]]
                if len(out) >= MAX_INVENTORY:
                    break
            return out[:MAX_INVENTORY]
        return self._call(go)

    def all_load_balancers(self, region):
        def go():
            out = []
            kinds = {"application": "alb", "network": "nlb", "gateway": "gwlb"}
            for page in self._make("elbv2", region).get_paginator("describe_load_balancers").paginate():
                out += [LbInv(b["LoadBalancerName"], kinds.get(b.get("Type", "application"), "alb")) for b in page["LoadBalancers"]]
            for page in self._make("elb", region).get_paginator("describe_load_balancers").paginate():
                out += [LbInv(b["LoadBalancerName"], "classic") for b in page["LoadBalancerDescriptions"]]
            return out[:MAX_INVENTORY]
        return self._call(go)

    def all_nat_gateways(self, region):
        def go():
            out = []
            flt = [{"Name": "state", "Values": ["available", "pending"]}]
            for page in self._make("ec2", region).get_paginator("describe_nat_gateways").paginate(Filter=flt):
                out += [NatInv(n["NatGatewayId"]) for n in page["NatGateways"]]
            return out[:MAX_INVENTORY]
        return self._call(go)

    def _regions_of_buckets(self) -> dict[str, str]:
        """bucket name -> region, read once per scan (the bucket list is account-wide)."""
        if self._bucket_regions is None:
            s3 = self._make("s3", "us-east-1")
            out = {}
            for b in s3.list_buckets().get("Buckets", [])[:MAX_BUCKETS]:
                loc = s3.get_bucket_location(Bucket=b["Name"]).get("LocationConstraint") or "us-east-1"
                out[b["Name"]] = "eu-west-1" if loc == "EU" else loc
            self._bucket_regions = out
        return self._bucket_regions

    def all_buckets(self, region):
        def go():
            cw = self._make("cloudwatch", region)
            end = datetime.now(timezone.utc)
            out = []
            for name, reg in sorted(self._regions_of_buckets().items()):
                if reg != region:
                    continue
                pts = cw.get_metric_statistics(
                    Namespace="AWS/S3", MetricName="BucketSizeBytes", Dimensions=[{"Name": "BucketName", "Value": name}, {"Name": "StorageType", "Value": "StandardStorage"}],
                    StartTime=end - timedelta(days=3), EndTime=end, Period=86400, Statistics=["Average"])["Datapoints"]
                latest = max(pts, key=lambda p: p["Timestamp"]) if pts else None
                out.append(BucketInv(name, int(latest["Average"]) if latest else None))
            return out
        return self._call(go)

    def all_functions(self, region):
        def go():
            lam, cw = self._make("lambda", region), self._make("cloudwatch", region)
            end = datetime.now(timezone.utc)
            start = end - timedelta(days=USAGE_DAYS)
            fns = []
            for page in lam.get_paginator("list_functions").paginate():
                fns += [(f["FunctionName"], int(f.get("MemorySize") or 128)) for f in page["Functions"]]
            out = []
            for name, mem in fns[:MAX_FUNCTIONS]:
                dim = [{"Name": "FunctionName", "Value": name}]

                def stat(metric, stat_name):
                    pts = cw.get_metric_statistics(Namespace="AWS/Lambda", MetricName=metric, Dimensions=dim, StartTime=start, EndTime=end,
                                                   Period=USAGE_DAYS * 86400, Statistics=[stat_name])["Datapoints"]
                    return sum(float(p[stat_name]) for p in pts) / (1 if stat_name == "Sum" else max(len(pts), 1)) if pts else 0.0
                out.append(FunctionInv(name, mem, int(stat("Invocations", "Sum")), stat("Duration", "Average")))
            return out
        return self._call(go)

    def unattached_volumes(self, region):
        def go():
            ec2 = self._make("ec2", region)
            out = []
            for page in ec2.get_paginator("describe_volumes").paginate(Filters=[{"Name": "status", "Values": ["available"]}]):
                out += [Volume(v["VolumeId"], int(v["Size"]), v.get("VolumeType", "gp2")) for v in page["Volumes"]]
            return out
        return self._call(go)

    def unassociated_ips(self, region):
        def go():
            addrs = self._make("ec2", region).describe_addresses()["Addresses"]
            return [a["AllocationId"] for a in addrs if "AllocationId" in a and not (
                a.get("AssociationId") or a.get("InstanceId") or a.get("NetworkInterfaceId"))]
        return self._call(go)

    def running_instances(self, region):
        def go():
            ec2 = self._make("ec2", region)
            out = []
            for page in ec2.get_paginator("describe_instances").paginate(Filters=[{"Name": "instance-state-name", "Values": ["running"]}]):
                for r in page["Reservations"]:
                    out += [Instance(i["InstanceId"], i.get("InstanceType", "")) for i in r["Instances"]]
            return out
        return self._call(go)

    def avg_cpu(self, region, instance_id, days):
        def go():
            end = datetime.now(timezone.utc)
            pts = self._make("cloudwatch", region).get_metric_statistics(
                Namespace="AWS/EC2", MetricName="CPUUtilization", Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
                StartTime=end - timedelta(days=days), EndTime=end, Period=86400, Statistics=["Average"])["Datapoints"]
            if not pts:
                return None
            return sum(float(p["Average"]) for p in pts) / len(pts), len(pts)
        return self._call(go)

    def monthly_cost_by_service(self, months):
        if months in self._bills:
            return self._bills[months]

        def go():
            first_this = date.today().replace(day=1)
            start = first_this
            for _ in range(months):
                start = (start - timedelta(days=1)).replace(day=1)
            res = self._make("ce", "us-east-1").get_cost_and_usage(
                TimePeriod={"Start": start.isoformat(), "End": first_this.isoformat()}, Granularity="MONTHLY",
                Metrics=["UnblendedCost"], GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}])
            out: dict[str, dict[str, float]] = {}
            for period in res["ResultsByTime"]:
                key = period["TimePeriod"]["Start"][:7]
                out[key] = {g["Keys"][0]: float(g["Metrics"]["UnblendedCost"]["Amount"]) for g in period["Groups"]}
                for g in period["Groups"]:
                    self.currency = str(g["Metrics"]["UnblendedCost"].get("Unit") or self.currency)
            return out
        self._bills[months] = self._call(go)
        return self._bills[months]

    def month_to_date(self):
        def go():
            today = date.today()
            if today.day == 1:
                return 0.0
            res = self._make("ce", "us-east-1").get_cost_and_usage(
                TimePeriod={"Start": today.replace(day=1).isoformat(), "End": today.isoformat()}, Granularity="MONTHLY", Metrics=["UnblendedCost"])
            return sum(float(p["Total"]["UnblendedCost"]["Amount"]) for p in res["ResultsByTime"])
        return self._call(go)

    def forecast_rest_of_month(self):
        def go():
            today = date.today()
            nxt = (today.replace(day=28) + timedelta(days=4)).replace(day=1)
            if nxt <= today + timedelta(days=1):
                return 0.0                                              # the last day of the month: nothing left to forecast
            res = self._make("ce", "us-east-1").get_cost_forecast(
                TimePeriod={"Start": (today + timedelta(days=1)).isoformat(), "End": nxt.isoformat()}, Metric="UNBLENDED_COST", Granularity="MONTHLY")
            return float(res["Total"]["Amount"])
        return self._call(go)


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def cost_findings(data: CostData, regions: list[str]) -> tuple[list[RawFinding], set[str]]:
    """Returns the findings and the set of cost checks that completed (only those may resolve
    earlier findings). Any AwsError aborts the whole cost pass: partial data is not reported as complete."""
    out: list[RawFinding] = []
    for region in regions:
        for v in data.unattached_volumes(region)[:MAX_ITEMS_PER_CHECK]:
            cents = int(v.size_gb * EBS_PRICE_PER_GB_MONTH.get(v.type, 0.10) * 100)
            out.append(RawFinding("cost_unattached_ebs_volume", v.id, region, "low", True, "cost", cents))
        for ip in data.unassociated_ips(region)[:MAX_ITEMS_PER_CHECK]:
            out.append(RawFinding("cost_unassociated_elastic_ip", ip, region, "low", True, "cost", EIP_MONTHLY_CENTS))
        for inst in data.running_instances(region)[:MAX_INSTANCES_PER_REGION]:
            r = data.avg_cpu(region, inst.id, IDLE_DAYS)
            if r and r[1] >= MIN_DATAPOINTS and r[0] < IDLE_CPU_PERCENT:
                out.append(RawFinding("cost_idle_ec2_instance", inst.id, region, "low", True, "cost", None))
    bills = data.monthly_cost_by_service(2)
    months = sorted(bills)
    if len(months) >= 2:
        prev, cur = bills[months[-2]], bills[months[-1]]
        pct, min_dollars = _env_float("WATCHDOG_BILL_JUMP_PCT", 50), _env_float("WATCHDOG_BILL_JUMP_MIN_USD", 100)
        for service, now in sorted(cur.items()):
            before = prev.get(service, 0.0)
            jump = now - before
            if jump >= min_dollars and (before == 0 or jump / before * 100 >= pct):
                out.append(RawFinding("cost_bill_jump", service[:300], "", "medium", True, "cost", int(jump * 100)))
    return out, set(CHECKS)
