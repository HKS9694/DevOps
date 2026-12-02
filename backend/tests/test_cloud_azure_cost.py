from datetime import date

import httpx
import pytest

from app.cloud.azure import AzureConfig, HttpAzureArm
from app.cloud.azure_catalogue import CATALOGUE, COST_CHECKS, GENERIC
from app.cloud.azure_cost import (
    Advice,
    Disk,
    FakeAzureCostData,
    PublicIp,
    azure_cost_findings,
    months_window,
)
from app.integrations import ProviderError
from app.watchdog.catalogue import CURATED_CHECKS, card
from app.watchdog.catalogue import GENERIC as AWS_GENERIC
from tests.test_cloud_azure import APP, DIR, SECRET, SUB, SUB2, Server, jwt  # noqa: F401

DISK = f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Compute/disks/old"


def by_check(findings):
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.check_id, []).append(f)
    return out


def test_every_check_is_reported_with_its_subscription_region_and_no_invented_price():
    d = FakeAzureCostData(
        disks={SUB: [Disk(DISK, "westeurope")]}, ips={SUB: [PublicIp("/ip/1", "uksouth")]},
        vms={SUB: [Advice("/vm/1", "", 4500, "GBP"), Advice("/vm/2", "", None, "GBP")]},
        bills={SUB: {"2026-04": {"Storage": (100.0, "EUR")}, "2026-05": {"Storage": (900.0, "EUR")}}})
    found, ran = azure_cost_findings(d, (SUB,))
    c = by_check(found)
    assert ran == set(COST_CHECKS)
    assert {f.account_ref for f in found} == {SUB} and all(f.category == "cost" for f in found)
    disk, ip = c["azure_cost_unattached_disk"][0], c["azure_cost_unassociated_public_ip"][0]
    assert (disk.resource, disk.region, disk.saving_cents) == (DISK, "westeurope", None)          # no price table: no estimate
    assert (ip.region, ip.saving_cents) == ("uksouth", None)
    vms = c["azure_cost_underused_vm"]
    assert [(v.saving_cents, v.currency) for v in vms] == [(4500, "GBP"), (None, "GBP")]           # Advisor's own figure only
    jump = c["azure_cost_bill_jump"][0]
    assert (jump.resource, jump.saving_cents, jump.currency, jump.severity) == ("Storage", 80000, "EUR", "medium")


def test_bill_jump_needs_both_the_percentage_and_the_minimum_and_never_mixes_currencies(monkeypatch):
    monkeypatch.setenv("WATCHDOG_BILL_JUMP_PCT", "50")
    monkeypatch.setenv("WATCHDOG_BILL_JUMP_MIN_USD", "100")
    bills = {"2026-04": {"Small": (10.0, "USD"), "Big": (1000.0, "USD"), "Steady": (500.0, "USD"), "New": (0.0, "USD"), "Moved": (100.0, "USD")},
             "2026-05": {"Small": (60.0, "USD"), "Big": (2000.0, "USD"), "Steady": (520.0, "USD"), "New": (400.0, "USD"), "Moved": (900.0, "EUR")}}
    found, _ = azure_cost_findings(FakeAzureCostData(bills={SUB: bills}), (SUB,))
    names = {f.resource: f.saving_cents for f in found if f.check_id == "azure_cost_bill_jump"}
    assert names == {"Big": 100000, "New": 40000}      # Small jumped 500% but only 50; Steady +4%; Moved changed currency: not comparable


def test_one_month_of_history_gives_no_bill_check_but_the_check_still_counts_as_run():
    found, ran = azure_cost_findings(FakeAzureCostData(bills={SUB: {"2026-05": {"A": (999.0, "USD")}}}), (SUB,))
    assert found == [] and "azure_cost_bill_jump" in ran


def test_several_subscriptions_keep_their_own_account_ref_and_each_is_queried():
    d = FakeAzureCostData(disks={SUB: [Disk("/d/1", "a")], SUB2: [Disk("/d/1", "a")]})
    found, _ = azure_cost_findings(d, (SUB, SUB2))
    assert sorted(f.account_ref for f in found) == sorted([SUB, SUB2])       # the same resource id in two subscriptions stays two findings
    assert d.calls.count("disks") == 2


@pytest.mark.parametrize("reason", ["azure_403:AuthorizationFailed", "throttled", "timeout", "invalid_response"])
def test_any_failure_aborts_the_whole_pass_so_nothing_is_reported_as_complete(reason):
    with pytest.raises(ProviderError, match=reason):
        azure_cost_findings(FakeAzureCostData(disks={SUB: [Disk("/d", "a")]}, fail=reason), (SUB,))


def test_each_check_is_capped():
    d = FakeAzureCostData(disks={SUB: [Disk(f"/d/{i}", "a") for i in range(500)]})
    found, _ = azure_cost_findings(d, (SUB,))
    assert len([f for f in found if f.check_id == "azure_cost_unattached_disk"]) == 200


def test_months_window_covers_the_last_two_complete_months():
    assert months_window(date(2026, 6, 15)) == (date(2026, 4, 1), date(2026, 5, 31))
    assert months_window(date(2026, 1, 1)) == (date(2025, 11, 1), date(2025, 12, 31))
    assert months_window(date(2026, 3, 31)) == (date(2026, 1, 1), date(2026, 2, 28))


# ---- the cards
def test_every_azure_cost_check_has_a_card_without_promises_and_azure_ids_stay_out_of_the_aws_scanner():
    for cid in COST_CHECKS:
        c = CATALOGUE[cid]
        assert c["title"] and c["why"] and c["fix"] and "guarantee" not in (c["why"] + c["fix"]).lower()
        assert "Azure" in c["fix"] and "AWS" not in c["fix"]
        assert cid not in CURATED_CHECKS
    assert card("azure_cost_bill_jump", "azure") is CATALOGUE["azure_cost_bill_jump"]
    assert card("whatever", "azure") is GENERIC and "Azure" in GENERIC["fix"]
    assert card("whatever") is AWS_GENERIC and card("whatever", "aws") is AWS_GENERIC       # never another cloud's wording
    assert card("azure_cost_bill_jump", "aws") is AWS_GENERIC


# ---- the HTTP client, against a fake Azure
def arm_for(handler):
    s = Server(fail_with=handler)
    return HttpAzureArm(AzureConfig(DIR, APP, SECRET, (SUB,)), client=httpx.Client(transport=httpx.MockTransport(s.handler)),
                        sleep=s.slept.append), s


def test_only_disks_that_are_unattached_and_unmanaged_are_listed():
    rows = [{"id": "/d/free", "location": "w", "properties": {"diskState": "Unattached"}},
            {"id": "/d/used", "location": "w", "managedBy": "/vm/1", "properties": {"diskState": "Attached"}},
            {"id": "/d/reserved", "location": "w", "properties": {"diskState": "Reserved"}},
            {"id": "/d/odd", "location": "w", "managedBy": "/vm/2", "properties": {"diskState": "Unattached"}}]
    arm, s = arm_for(lambda r: httpx.Response(200, json={"value": rows}))
    assert [d.id for d in arm.unattached_disks(SUB)] == ["/d/free"]
    req = [r for r in s.requests if r.url.host == "management.azure.com"][0]
    assert req.method == "GET" and req.url.path.endswith("/providers/Microsoft.Compute/disks")


def test_only_static_public_ips_that_nothing_uses_are_listed():
    rows = [{"id": "/ip/free", "location": "w", "properties": {"publicIPAllocationMethod": "Static"}},
            {"id": "/ip/dynamic", "location": "w", "properties": {"publicIPAllocationMethod": "Dynamic"}},
            {"id": "/ip/used", "location": "w", "properties": {"publicIPAllocationMethod": "Static", "ipConfiguration": {"id": "/nic"}}},
            {"id": "/ip/nat", "location": "w", "properties": {"publicIPAllocationMethod": "Static", "natGateway": {"id": "/nat"}}}]
    arm, _ = arm_for(lambda r: httpx.Response(200, json={"value": rows}))
    assert [i.id for i in arm.unassociated_ips(SUB)] == ["/ip/free"]


def test_advisor_cost_recommendations_for_virtual_machines_use_advisors_own_figure():
    def rec(field, value, ext, rid=None):
        p = {"category": "Cost", "impactedField": field, "impactedValue": value, "extendedProperties": ext}
        if rid:
            p["resourceMetadata"] = {"resourceId": rid}
        return {"properties": p}
    rows = [rec("Microsoft.Compute/virtualMachines", "vm1", {"annualSavingsAmount": "1200", "savingsCurrency": "GBP"}, "/vm/1"),
            rec("Microsoft.Compute/virtualMachines", "vm2", {}),
            rec("Microsoft.Sql/servers", "sql1", {"annualSavingsAmount": "999", "savingsCurrency": "USD"}, "/sql/1"),
            rec("Microsoft.Compute/virtualMachines", "vm3", {"annualSavingsAmount": "not a number", "savingsCurrency": "12"}, "/vm/3")]
    arm, s = arm_for(lambda r: httpx.Response(200, json={"value": rows}))
    out = arm.underused_vms(SUB)
    assert [(a.resource_id, a.monthly_cents, a.currency) for a in out] == [
        ("/vm/1", 10000, "GBP"), ("Microsoft.Compute/virtualMachines/vm2", None, "USD"), ("/vm/3", None, "USD")]
    req = [r for r in s.requests if r.url.host == "management.azure.com"][0]
    assert req.url.params["$filter"] == "Category eq 'Cost'"


COLS = [{"name": "Cost", "type": "Number"}, {"name": "ServiceName", "type": "String"}, {"name": "BillingMonth", "type": "Datetime"}, {"name": "Currency", "type": "String"}]


def test_the_cost_query_is_one_read_only_post_and_its_rows_are_parsed_per_month_and_currency():
    body = {"properties": {"columns": COLS, "rows": [[10.5, "Storage", "2026-04-01T00:00:00", "GBP"], [99.0, "Storage", "2026-05-01T00:00:00", "GBP"]]}}
    arm, s = arm_for(lambda r: httpx.Response(200, json=body))
    assert arm.monthly_cost(SUB, 2) == {"2026-04": {"Storage": (10.5, "GBP")}, "2026-05": {"Storage": (99.0, "GBP")}}
    posts = [r for r in s.requests if r.method == "POST" and r.url.host == "management.azure.com"]
    assert len(posts) == 1 and posts[0].url.path.endswith("/providers/Microsoft.CostManagement/query")
    assert b'"Dimension"' in posts[0].content and b"ServiceName" in posts[0].content and b"Monthly" in posts[0].content


@pytest.mark.parametrize("body", [
    {"properties": {"columns": [{"name": "Cost"}], "rows": []}},                                   # columns we need are missing
    {"properties": {"columns": COLS, "rows": [["x", "S", "2026-04-01", "USD"]]}},                  # cost is not a number
    {"properties": {"columns": COLS, "rows": [[1.0, "S"]]}},                                       # short row
    {"nothing": "here"},
])
def test_a_malformed_cost_answer_is_invalid_response_never_a_guess(body):
    arm, _ = arm_for(lambda r: httpx.Response(200, json=body))
    with pytest.raises(ProviderError, match="invalid_response"):
        arm.monthly_cost(SUB, 2)


def test_an_incomplete_cost_answer_is_refused():
    body = {"properties": {"columns": COLS, "rows": [], "nextLink": "https://management.azure.com/more"}}
    arm, _ = arm_for(lambda r: httpx.Response(200, json=body))
    with pytest.raises(ProviderError, match="too_many_pages"):
        arm.monthly_cost(SUB, 2)


def test_cost_calls_reject_a_hostile_subscription_id_and_surface_throttling():
    arm, _ = arm_for(lambda r: httpx.Response(200, json={"value": []}))
    for fn in (arm.unattached_disks, arm.unassociated_ips, arm.underused_vms):
        with pytest.raises(ProviderError, match="invalid_subscription"):
            fn("../x")
    with pytest.raises(ProviderError, match="invalid_subscription"):
        arm.monthly_cost("../x", 2)
    busy, s = arm_for(lambda r: httpx.Response(429, headers={"Retry-After": "1"}, json={}))
    with pytest.raises(ProviderError, match="throttled"):
        busy.unattached_disks(SUB)
    assert s.slept == [1.0, 1.0]
    assert busy.cost_data() is busy
