import httpx
import pytest
from sqlalchemy import select

from app import models as m
from app.cloud import azure_prices as AP
from app.cloud.azure import AzureConfig, HttpAzureArm
from app.cloud.azure_cost import DiskInv, FakeAzureCostData, IpInv, VmInv
from app.cloud.azure_estimate import azure_lines, disk_tier
from app.integrations import ProviderError
from app.watchdog import prices as P
from app.watchdog.aws import AwsError
from app.watchdog.prices import Price, PriceBook
from app.watchdog.service import run_scan
from tests.test_cloud_azure import APP, DIR, SECRET, SUB, Server
from tests.test_cloud_azure_scan import SUB1, SUB2, provider, tid  # noqa: F401


def book(**usd):
    return PriceBook({("westeurope", k): Price("westeurope", k, "x", v) for k, v in usd.items()}, "2026-12-01")


# ---- the maths
def test_disk_size_bands():
    assert [disk_tier("Premium_LRS", n) for n in (1, 4, 5, 128, 129, 1024, 1025, 32767)] == ["P1", "P1", "P2", "P10", "P15", "P30", "P40", "P80"]
    assert disk_tier("StandardSSD_LRS", 100) == "E10" and disk_tier("Standard_LRS", 500) == "S20"
    assert disk_tier("UltraSSD_LRS", 100) is None and disk_tier("Premium_LRS", 0) is None and disk_tier("Premium_LRS", 40000) is None


def test_virtual_machines_disks_and_ips_are_priced_and_deallocated_vms_cost_only_their_disks():
    b = book(**{"vm:Standard_D2s_v3:linux": 0.1, "vm:Standard_D2s_v3:windows": 0.2, "disk:Premium_LRS:P10": 20.0, "ip:static": 0.005})
    vms = [VmInv("/s/vm1", "westeurope", "Standard_D2s_v3", "linux", True), VmInv("/s/vm2", "westeurope", "Standard_D2s_v3", "linux", True),
           VmInv("/s/vm3", "westeurope", "Standard_D2s_v3", "windows", True), VmInv("/s/off", "westeurope", "Standard_D2s_v3", "linux", False),
           VmInv("/s/odd", "westeurope", "Standard_X99", "linux", True)]
    disks = [DiskInv("/d/a", "westeurope", "Premium_LRS", 128, True), DiskInv("/d/b", "westeurope", "Premium_LRS", 100, False), DiskInv("/d/c", "westeurope", "Ultra", 10, True)]
    ips = [IpInv("/ip/a", "westeurope", "Standard", True), IpInv("/ip/b", "westeurope", "Basic", False), IpInv("/ip/c", "westeurope", "Basic", True)]
    lines = azure_lines(SUB, vms, disks, ips, b)
    by = {(ln.service, ln.basis.split(":")[0]): ln for ln in lines}
    assert by[("Azure virtual machines", "Standard_D2s_v3 (linux)")].monthly_usd == round(2 * 0.1 * 730, 2) and by[("Azure virtual machines", "Standard_D2s_v3 (linux)")].items == ("vm1", "vm2")
    assert by[("Azure virtual machines", "Standard_D2s_v3 (windows)")].monthly_usd == round(0.2 * 730, 2)
    assert by[("Azure virtual machines", "Standard_X99 (linux)")].monthly_usd is None                  # unknown price: not zero
    p10 = [ln for ln in lines if ln.service == "Azure managed disks" and "P10" in ln.basis][0]
    assert p10.count == 2 and p10.monthly_usd == 40.0 and "1 not attached" in p10.basis
    assert [ln.monthly_usd for ln in lines if ln.service == "Azure managed disks" and "P10" not in ln.basis] == [None]
    ip = [ln for ln in lines if ln.service == "Azure public IP addresses"][0]
    assert ip.count == 2 and ip.monthly_usd == round(2 * 0.005 * 730, 2)                               # Standard and static; a dynamic Basic one is free until used
    assert azure_lines(SUB, [], [], [], b) == []


# ---- the retail price list
def vm_item(sku, usd, product="Virtual Machines DSv3 Series", name="D2s v3", unit="1 Hour", typ="Consumption"):
    return {"armSkuName": sku, "skuName": name, "productName": product, "retailPrice": usd, "unitOfMeasure": unit, "type": typ}


def test_vm_parse_skips_spot_low_priority_and_other_units_and_tells_windows_apart():
    items = [vm_item("Standard_D2s_v3", 0.096), vm_item("Standard_D2s_v3", 0.2, product="Virtual Machines DSv3 Series Windows"), vm_item("Standard_D2s_v3", 0.02, name="D2s v3 Spot"),
             vm_item("Standard_D2s_v3", 0.03, name="D2s v3 Low Priority"), vm_item("Standard_D2s_v3", 99, unit="1 Month"), vm_item("Standard_D2s_v3", 0.5, typ="Reservation"),
             vm_item("Standard_B1s", 0.0104, name="B1s"), {"skuName": "x"}, vm_item("Standard_B2s", "oops")]
    assert [(p.sku, p.usd) for p in AP.parse_vms(items, "westeurope")] == [("vm:Standard_B1s:linux", 0.0104), ("vm:Standard_D2s_v3:linux", 0.096), ("vm:Standard_D2s_v3:windows", 0.2)]


def test_disk_and_ip_parse():
    disks = [{"productName": "Premium SSD Managed Disks", "skuName": "P10 LRS", "meterName": "P10 Disks", "retailPrice": 19.71, "unitOfMeasure": "1/Month", "type": "Consumption"},
             {"productName": "Premium SSD Managed Disks", "skuName": "P10 ZRS", "meterName": "P10 Disks", "retailPrice": 24.0, "unitOfMeasure": "1/Month", "type": "Consumption"},
             {"productName": "Premium SSD Managed Disks", "skuName": "P10 LRS", "meterName": "P10 Disk Operations", "retailPrice": 0.0005, "unitOfMeasure": "10K", "type": "Consumption"},
             {"productName": "Standard SSD Managed Disks", "skuName": "E10 LRS", "meterName": "E10 Disks", "retailPrice": 9.6, "unitOfMeasure": "1/Month", "type": "Consumption"},
             {"productName": "Something Else", "skuName": "P10 LRS", "retailPrice": 1, "unitOfMeasure": "1/Month", "type": "Consumption"}]
    assert [(p.sku, p.usd) for p in AP.parse_disks(disks, "westeurope")] == [("disk:Premium_LRS:P10", 19.71), ("disk:StandardSSD_LRS:E10", 9.6)]
    ips = [{"productName": "Public IP Addresses", "meterName": "Standard Static IP", "retailPrice": 0.005, "unitOfMeasure": "1 Hour"},
           {"productName": "Public IP Addresses", "meterName": "Basic Dynamic IP", "retailPrice": 0.004, "unitOfMeasure": "1 Hour"}]
    assert [(p.sku, p.usd) for p in AP.parse_ips(ips, "westeurope")] == [("ip:static", 0.005)] and AP.parse_ips([], "x") == []


def source(handler):
    return AP.AzurePriceSource(httpx.Client(transport=httpx.MockTransport(handler)))


def test_the_price_source_pages_asks_for_dollars_and_stays_on_the_price_host():
    seen = []

    def handler(req):
        seen.append(req)
        if "Virtual Machines" in req.url.params.get("$filter", "") or req.url.params.get("page") == "2":
            if req.url.params.get("page") != "2":
                return httpx.Response(200, json={"Items": [vm_item("Standard_B1s", 0.0104)], "NextPageLink": "https://prices.azure.com/api/retail/prices?page=2"})
            return httpx.Response(200, json={"Items": [vm_item("Standard_B2s", 0.0416)]})
        return httpx.Response(200, json={"Items": []})
    got = source(handler).prices("westeurope")
    assert [p.sku for p in got] == ["vm:Standard_B1s:linux", "vm:Standard_B2s:linux"]
    first = seen[0]
    assert first.method == "GET" and first.url.host == "prices.azure.com" and first.url.params["currencyCode"] == "USD" and "armRegionName eq 'westeurope'" in first.url.params["$filter"]
    assert {r.url.host for r in seen} == {"prices.azure.com"}


@pytest.mark.parametrize("resp,reason", [(httpx.Response(429), "throttled"), (httpx.Response(500), "unavailable"), (httpx.Response(200, text="<html>"), "invalid_response"),
                                         (httpx.Response(200, json={"Items": [], "NextPageLink": "https://evil.example.com/x"}), "invalid_response")])
def test_price_source_errors_are_codes(resp, reason):
    with pytest.raises(AwsError) as e:
        source(lambda r: resp).prices("westeurope")
    assert e.value.reason == reason


def test_price_source_timeouts_and_bad_regions():
    def boom(r):
        raise httpx.ReadTimeout("slow")
    with pytest.raises(AwsError) as e:
        source(boom).prices("westeurope")
    assert e.value.reason == "timeout"
    for bad in ("West Europe", "x' or 1 eq 1", "WESTEUROPE", ""):
        with pytest.raises(AwsError):
            source(lambda r: httpx.Response(200, json={"Items": []})).prices(bad)


# ---- the stored list is kept per cloud
def test_azure_prices_are_stored_and_read_apart_from_aws(Session):
    with Session() as db:
        P.refresh(db, P.FakePriceSource({"westeurope": [Price("westeurope", "vm:Standard_B1s:linux", "Hrs", 0.0104)]}), ["westeurope"], provider="azure")
        assert P.load_book(db, "azure").usd("westeurope", "vm:Standard_B1s:linux") == 0.0104
        assert P.load_book(db, "aws").usd("westeurope", "vm:Standard_B1s:linux") is None
        assert P.load_book(db, "azure").usd("us-east-1", "ebs:gp3") is None                       # the AWS seed is not Azure's
        assert db.scalars(select(m.PriceEntry)).one().source == "azure_retail_prices"
        assert P.load_book(db, "azure").dated != "no list yet"
        assert P.load_book(db, "azure").get("eastus", "x") is None


def test_azure_regions_to_price_include_where_earlier_estimates_found_things(Session):
    with Session() as db:
        t = m.Tenant(name="A", api_key_hash="h")
        db.add(t)
        db.flush()
        s = m.CostSnapshot(tenant_id=t.id, provider="azure", account_ref="x")
        db.add(s)
        db.flush()
        db.add_all([m.CostLine(tenant_id=t.id, snapshot_id=s.id, service="s", region="japaneast"), m.CostLine(tenant_id=t.id, snapshot_id=s.id, service="s", region="Bad Region")])
        db.commit()
        got = P.azure_regions_in_use(db, ["eastus", "westeurope"])
        assert got == ["eastus", "westeurope", "japaneast"]


# ---- the Azure inventory over HTTP
def arm_for(handler):
    s = Server(fail_with=handler)
    return HttpAzureArm(AzureConfig(DIR, APP, SECRET, (SUB,)), client=httpx.Client(transport=httpx.MockTransport(s.handler)), sleep=s.slept.append), s


def test_vm_inventory_joins_the_list_with_power_state_and_reads_only():
    vms = [{"id": f"/subscriptions/{SUB}/rg/vm1", "location": "westeurope", "properties": {"hardwareProfile": {"vmSize": "Standard_D2s_v3"}, "storageProfile": {"osDisk": {"osType": "Linux"}}}},
           {"id": f"/subscriptions/{SUB}/rg/vm2", "location": "westeurope", "properties": {"hardwareProfile": {"vmSize": "Standard_B2s"}, "storageProfile": {"osDisk": {"osType": "Windows"}}}},
           {"id": f"/subscriptions/{SUB}/rg/vm3", "location": "uksouth", "properties": {"hardwareProfile": {"vmSize": "Standard_B1s"}}},
           {"id": "/x", "properties": {}}]
    state = [{"id": f"/subscriptions/{SUB}/rg/VM1", "properties": {"instanceView": {"statuses": [{"code": "ProvisioningState/succeeded"}, {"code": "PowerState/running"}]}}},
             {"id": f"/subscriptions/{SUB}/rg/vm2", "properties": {"instanceView": {"statuses": [{"code": "PowerState/deallocated"}]}}}]

    def handler(req):
        return httpx.Response(200, json={"value": state if req.url.params.get("statusOnly") else vms})
    arm, s = arm_for(handler)
    got = {v.id.rsplit("/", 1)[-1]: v for v in arm.all_vms(SUB)}
    assert set(got) == {"vm1", "vm2", "vm3"}
    assert (got["vm1"].size, got["vm1"].os, got["vm1"].running) == ("Standard_D2s_v3", "linux", True)
    assert (got["vm2"].os, got["vm2"].running) == ("windows", False) and got["vm3"].running is True              # no state known: counted, not hidden
    assert {r.method for r in s.requests if r.url.host == "management.azure.com"} == {"GET"}


def test_disk_and_public_ip_inventory():
    rows_d = [{"id": "/d/a", "location": "w", "sku": {"name": "Premium_LRS"}, "managedBy": "/vm", "properties": {"diskSizeGB": 128}}, {"id": "/d/b", "location": "w", "properties": {"diskSizeGB": "bad"}}]
    rows_i = [{"id": "/ip/a", "location": "w", "sku": {"name": "Standard"}, "properties": {"publicIPAllocationMethod": "Static"}}, {"id": "/ip/b", "location": "w", "properties": {"publicIPAllocationMethod": "Dynamic"}}]
    arm, _ = arm_for(lambda r: httpx.Response(200, json={"value": rows_d if "disks" in r.url.path else rows_i}))
    assert [(d.id, d.sku, d.size_gb, d.attached) for d in arm.all_disks(SUB)] == [("/d/a", "Premium_LRS", 128, True), ("/d/b", "", 0, False)]
    assert [(i.id, i.sku, i.static) for i in arm.all_public_ips(SUB)] == [("/ip/a", "Standard", True), ("/ip/b", "", False)]


# ---- through the scan service
def snaps(Session):
    with Session() as db:
        return [(s.account_ref, s.estimate_total, s.unknown_lines, s.last_month, s.forecast, s.reason, [(ln.service, ln.monthly_usd) for ln in db.scalars(select(m.CostLine).where(m.CostLine.snapshot_id == s.id))])
                for s in db.scalars(select(m.CostSnapshot).order_by(m.CostSnapshot.id))]


def test_each_subscription_gets_its_own_estimate_with_its_last_month_bill(Session, tid):  # noqa: F811
    with Session() as db:
        P.refresh(db, P.FakePriceSource({"westeurope": [Price("westeurope", "vm:Standard_B2s:linux", "Hrs", 0.05), Price("westeurope", "ip:static", "Hrs", 0.005)]}), ["westeurope"], provider="azure")
    cost = FakeAzureCostData(inv_vms={SUB1: [VmInv("/v/1", "westeurope", "Standard_B2s", "linux", True)]}, inv_ips={SUB2: [IpInv("/i/1", "westeurope", "Standard", True)]},
                             bills={SUB1: {"2026-10": {"Compute": (10.0, "USD")}, "2026-11": {"Compute": (30.0, "USD"), "Storage": (5.5, "USD")}}, SUB2: {"2026-11": {"Network": (7.0, "GBP")}}})
    prov, _, _ = provider(cost=cost)
    with Session() as db:
        run_scan(db, tid, None, None, providers={"azure": prov}, kinds=("cost",))
    one, two = snaps(Session)
    assert one[0] == SUB1 and one[1] == round(0.05 * 730, 2) and one[3] == 35.5 and one[4] is None and one[5] is None
    assert two[0] == SUB2 and two[1] == round(0.005 * 730, 2) and two[3] is None and two[5] == "currency:GBP"        # a GBP bill is not put beside dollars


def test_a_resource_kind_that_cannot_be_read_marks_the_estimate_incomplete(Session, tid):  # noqa: F811
    cost = FakeAzureCostData(inv_vms={SUB1: [VmInv("/v/1", "westeurope", "Standard_B2s", "linux", True)]}, fail_on={"all_disks": "azure_403"})
    prov, _, _ = provider(cost=cost)
    with Session() as db:
        run_scan(db, tid, None, None, providers={"azure": prov}, kinds=("cost",))
    one = snaps(Session)[0]
    assert one[5] == "inventory:disk:azure_403" and [ln[0] for ln in one[6]] == ["Azure virtual machines"] and one[2] == 1       # no Azure list yet: unknown, not zero


def test_no_azure_prices_yet_means_unknown_not_zero(Session, tid):  # noqa: F811
    cost = FakeAzureCostData(inv_vms={SUB1: [VmInv("/v/1", "westeurope", "Standard_B2s", "linux", True)]})
    prov, _, _ = provider(cost=cost)
    with Session() as db:
        run_scan(db, tid, None, None, providers={"azure": prov}, kinds=("cost",))
    assert snaps(Session)[0][1:3] == (0.0, 1)


def test_the_refresh_job_prices_azure_too(Session, monkeypatch):
    from app import deps, jobs
    monkeypatch.setattr(deps, "get_price_source", lambda: P.FakePriceSource({"us-east-1": [Price("us-east-1", "ebs:gp3", "GB-Mo", 0.08)], "ap-south-1": [Price("ap-south-1", "ebs:gp3", "GB-Mo", 0.09)]}))
    monkeypatch.setattr(deps, "get_azure_price_source", lambda: P.FakePriceSource({"eastus": [Price("eastus", "ip:static", "Hrs", 0.005)]}))
    monkeypatch.setattr(jobs, "SessionLocal", Session)
    assert jobs.main(["refresh-prices"]) == 0
    with Session() as db:
        assert P.load_book(db, "azure").usd("eastus", "ip:static") == 0.005


def test_a_provider_error_in_a_fake_is_a_code_not_a_crash():
    with pytest.raises(ProviderError):
        FakeAzureCostData(fail="azure_500").all_vms("x")
