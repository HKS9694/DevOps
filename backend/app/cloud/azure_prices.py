"""Azure retail list prices (public, no sign-in): https://prices.azure.com. Same rules as the AWS price list (watchdog/prices.py):
stored monthly, never read during a scan. USD, pay-as-you-go, Linux and Windows virtual machines, managed disks by size band, public IPs.
NOT verified against the live API: the filter and field names below follow Microsoft's documentation for the Retail Prices API."""
import httpx

from app.watchdog.aws import AwsError
from app.watchdog.prices import Price

HOST = "https://prices.azure.com"
API = f"{HOST}/api/retail/prices"
MAX_PAGES = 60
DISK_PRODUCTS = {"Premium SSD Managed Disks": "Premium_LRS", "Standard SSD Managed Disks": "StandardSSD_LRS", "Standard HDD Managed Disks": "Standard_LRS"}


def parse_vms(items: list[dict], region: str) -> list[Price]:
    best: dict[str, float] = {}
    for it in items:
        name, sku = str(it.get("skuName", "")), it.get("armSkuName")
        if not sku or it.get("type") != "Consumption" or "Spot" in name or "Low Priority" in name or it.get("unitOfMeasure") != "1 Hour":
            continue
        osn = "windows" if "Windows" in str(it.get("productName", "")) else "linux"
        try:
            v = float(it["retailPrice"])
        except (KeyError, TypeError, ValueError):
            continue
        key = f"vm:{sku}:{osn}"
        if v > 0 and v < best.get(key, v + 1):
            best[key] = v
    return [Price(region, k, "Hrs", v) for k, v in sorted(best.items())]


def parse_disks(items: list[dict], region: str) -> list[Price]:
    best: dict[str, float] = {}
    for it in items:
        sku = DISK_PRODUCTS.get(str(it.get("productName", "")))
        name = str(it.get("skuName", "")).split()
        if sku is None or it.get("type") != "Consumption" or len(name) < 2 or name[-1] != "LRS" or it.get("unitOfMeasure") != "1/Month":
            continue
        if "Disk Mount" in str(it.get("meterName", "")) or "Operations" in str(it.get("meterName", "")):
            continue
        try:
            v = float(it["retailPrice"])
        except (KeyError, TypeError, ValueError):
            continue
        key = f"disk:{sku}:{name[0]}"
        if v > 0 and v < best.get(key, v + 1):
            best[key] = v
    return [Price(region, k, "Mo", v) for k, v in sorted(best.items())]


def parse_ips(items: list[dict], region: str) -> list[Price]:
    vals = []
    for it in items:
        if it.get("productName") != "Public IP Addresses" or it.get("unitOfMeasure") != "1 Hour" or "Standard" not in str(it.get("meterName", "")) or "Static" not in str(it.get("meterName", "")):
            continue
        try:
            v = float(it["retailPrice"])
        except (KeyError, TypeError, ValueError):
            continue
        if v > 0:
            vals.append(v)
    return [Price(region, "ip:static", "Hrs", min(vals))] if vals else []


class AzurePriceSource:
    def __init__(self, client: httpx.Client | None = None):
        self._c = client or httpx.Client(timeout=20.0)

    def _items(self, flt: str) -> list[dict]:
        out: list[dict] = []
        url: str | None = API
        params: dict | None = {"api-version": "2023-01-01-preview", "currencyCode": "USD", "$filter": flt}
        for _ in range(MAX_PAGES):
            try:
                r = self._c.get(url, params=params)
            except httpx.TimeoutException:
                raise AwsError("timeout") from None
            except httpx.HTTPError:
                raise AwsError("unavailable") from None
            if r.status_code == 429:
                raise AwsError("throttled")
            if r.status_code != 200:
                raise AwsError("unavailable")
            try:
                body = r.json()
            except ValueError:
                raise AwsError("invalid_response") from None
            out += [x for x in body.get("Items", []) if isinstance(x, dict)]
            url, params = body.get("NextPageLink"), None
            if not url:
                return out
            if not str(url).startswith(HOST + "/"):               # never follow a link off the price host
                raise AwsError("invalid_response")
        raise AwsError("invalid_response")

    def prices(self, region: str) -> list[Price]:
        if not region.isalnum() or not region.islower():
            raise AwsError("unknown_region")
        base = f"armRegionName eq '{region}' and priceType eq 'Consumption'"
        vms = self._items(f"serviceName eq 'Virtual Machines' and {base}")
        disks = self._items(f"serviceName eq 'Storage' and contains(productName, 'Managed Disks') and {base}")
        ips = self._items(f"serviceName eq 'Virtual Network' and productName eq 'Public IP Addresses' and {base}")
        return parse_vms(vms, region) + parse_disks(disks, region) + parse_ips(ips, region)
