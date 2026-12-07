"""Azure access for Cloud Watchdog. Read-only by construction and verified before every scan.

The customer creates their own Entra app registration and gives it Reader, Security Reader and (for cost data)
Cost Management Reader on their subscriptions. We keep the app's client secret encrypted and use it only to ask
Azure for a short-lived token; the token lives in memory. Before every scan we read the app's role assignments and
refuse the connection unless every role it holds can only read (fail closed: anything we cannot verify is rejected).

Safety properties, same spirit as app/m365.py:
- only login.microsoftonline.com and management.azure.com are contacted; nothing in a URL comes from tenant input
  except GUIDs, which are validated first;
- paging links that leave the management host are refused;
- errors carry short reason codes only: never a response body, token or secret;
- nothing here writes to a customer subscription: the only calls are token requests and GETs.

NOT verified against a live Azure subscription: the role-assignment filter syntax, the built-in role ids below and the
response field names were written from Microsoft's documentation. Confirm on a test subscription before relying on this.
"""
import base64
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

import httpx

from app.cloud.azure_cost import (
    VM_FIELD,
    Advice,
    Disk,
    DiskInv,
    IpInv,
    PublicIp,
    VmInv,
    months_window,
)
from app.integrations import ProviderError
from app.provider_http import HttpProvider, safe_code

LOGIN = "https://login.microsoftonline.com"
ARM = "https://management.azure.com"
SCOPE = f"{ARM}/.default"
MAX_SUBSCRIPTIONS = 5
MAX_PAGES = 10

_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")

# Built-in roles we accept as they are (by id, not by name). From Microsoft's list of built-in roles.
READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
SECURITY_READER = "39bc4728-0917-49c7-9d2c-d95423bc2eb4"
COST_MANAGEMENT_READER = "72fafb9e-0641-4937-9268-a91bfd8191a3"
KNOWN_READ_ONLY = {READER, SECURITY_READER, COST_MANAGEMENT_READER}
NEEDS_ONE_OF = {READER, SECURITY_READER}                 # without one of these there is nothing to scan


@dataclass(frozen=True)
class AzureConfig:
    directory_id: str                                    # Entra tenant id (GUID) or domain
    client_id: str
    client_secret: str = field(repr=False)
    subscription_ids: tuple[str, ...] = ()

    def validate(self) -> None:
        if not (_GUID.match(self.directory_id) or _DOMAIN.match(self.directory_id)):
            raise ProviderError("invalid_config:directory_id")
        if not _GUID.match(self.client_id):
            raise ProviderError("invalid_config:client_id")
        if not self.client_secret:
            raise ProviderError("invalid_config:client_secret")
        if not 1 <= len(self.subscription_ids) <= MAX_SUBSCRIPTIONS or not all(_GUID.match(s) for s in self.subscription_ids):
            raise ProviderError("invalid_config:subscription_ids")


@dataclass(frozen=True)
class Assignment:
    role_id: str                                         # the role definition's GUID
    scope: str = ""


@dataclass(frozen=True)
class RoleDef:
    name: str
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] = ()
    data_actions: tuple[str, ...] = ()
    not_data_actions: tuple[str, ...] = ()


class AzureArm(Protocol):
    """What the read-only check needs from Azure (the scans need more; see AzureSession in later steps)."""

    def principal_id(self) -> str: ...
    def cost_data(self): ...
    def role_assignments(self, subscription_id: str) -> list[Assignment]: ...
    def role_definition(self, subscription_id: str, role_id: str) -> RoleDef: ...


def _claim_oid(token: str) -> str:
    """The app's object id from its own access token. The token came straight from Microsoft over TLS, so it is not
    re-verified here; the id is only used to ask which roles that same app holds."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        oid = claims.get("oid", "")
    except (IndexError, ValueError, TypeError, AttributeError):
        raise ProviderError("auth_failed") from None
    if not isinstance(oid, str) or not _GUID.match(oid):
        raise ProviderError("auth_failed")
    return oid


def _prop(row: dict, name: str):
    props = row.get("properties")
    return props.get(name) if isinstance(props, dict) else None


class HttpAzureArm(HttpProvider):
    ERROR_PREFIX = "azure"

    def __init__(self, config: AzureConfig, client: httpx.Client | None = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic):
        config.validate()
        super().__init__(client, sleep, clock)
        self._cfg = config
        self._token: str | None = None
        self._expires = 0.0

    def _fetch_token(self) -> str:
        try:
            r = self._client.post(f"{LOGIN}/{self._cfg.directory_id}/oauth2/v2.0/token",
                                  data={"client_id": self._cfg.client_id, "client_secret": self._cfg.client_secret,
                                        "scope": SCOPE, "grant_type": "client_credentials"})
        except httpx.TimeoutException:
            raise ProviderError("auth_timeout") from None
        except httpx.HTTPError:
            raise ProviderError("auth_unreachable") from None
        if r.status_code != 200:
            raise ProviderError("auth_failed")
        try:
            body = r.json()
            self._token = body["access_token"]
            self._expires = self._clock() + max(60, int(body.get("expires_in", 3600))) - 60
        except (ValueError, KeyError, TypeError):
            raise ProviderError("auth_failed") from None
        return self._token

    def _bearer(self, scope: str | None = None) -> str:
        if self._token and self._clock() < self._expires:
            return self._token
        return self._fetch_token()

    def _drop_token(self, scope: str | None = None) -> None:
        self._token = None

    def _error_code(self, r: httpx.Response) -> str:
        try:
            return safe_code(r.json().get("error", {}).get("code", ""))
        except (ValueError, AttributeError):
            return ""

    # ---- AzureArm ---------------------------------------------------------------------------
    @staticmethod
    def _guid(value: str) -> str:
        if not _GUID.match(value):
            raise ProviderError("invalid_subscription")
        return value

    def cost_data(self):
        """This same authenticated client also answers the cost questions (see azure_cost.AzureCostData)."""
        return self

    def principal_id(self) -> str:
        return _claim_oid(self._bearer())

    def _pages(self, url: str, params: dict) -> list[dict]:
        out: list[dict] = []
        nxt: str | None = url
        for _ in range(MAX_PAGES):
            try:
                body = self._request("GET", nxt, params=params).json()
            except ValueError:
                raise ProviderError("invalid_response") from None
            if not isinstance(body, dict):
                raise ProviderError("invalid_response")
            out += [x for x in body.get("value", []) if isinstance(x, dict)]
            nxt, params = body.get("nextLink"), {}
            if not nxt:
                return out
            if not nxt.startswith(ARM + "/"):                 # never follow a link off the management host
                raise ProviderError("invalid_paging_link")
        raise ProviderError("too_many_pages")

    def role_assignments(self, subscription_id: str) -> list[Assignment]:
        if not _GUID.match(subscription_id):
            raise ProviderError("invalid_subscription")
        oid = self.principal_id()
        rows = self._pages(f"{ARM}/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleAssignments",
                           {"api-version": "2022-04-01", "$filter": f"assignedTo('{oid}')"})
        out = []
        for row in rows:
            props = row.get("properties") if isinstance(row.get("properties"), dict) else {}
            role_id = str(props.get("roleDefinitionId", "")).rsplit("/", 1)[-1].lower()
            if _GUID.match(role_id):
                out.append(Assignment(role_id, str(props.get("scope", ""))[:200]))
            else:
                raise ProviderError("invalid_response")      # an assignment we cannot read is not proof of anything
        return out

    def role_definition(self, subscription_id: str, role_id: str) -> RoleDef:
        if not (_GUID.match(subscription_id) and _GUID.match(role_id)):
            raise ProviderError("invalid_response")
        r = self._request("GET", f"{ARM}/subscriptions/{subscription_id}/providers/Microsoft.Authorization/roleDefinitions/{role_id}",
                          params={"api-version": "2022-04-01"})
        try:
            props = r.json()["properties"]
            blocks = props.get("permissions", [])
            if not isinstance(blocks, list):
                raise TypeError
            acts: list[str] = []
            nacts: list[str] = []
            dacts: list[str] = []
            ndacts: list[str] = []
            for b in blocks:
                acts += [str(x) for x in b.get("actions", [])]
                nacts += [str(x) for x in b.get("notActions", [])]
                dacts += [str(x) for x in b.get("dataActions", [])]
                ndacts += [str(x) for x in b.get("notDataActions", [])]
            return RoleDef(str(props.get("roleName", ""))[:80], tuple(acts), tuple(nacts), tuple(dacts), tuple(ndacts))
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ProviderError("invalid_response") from None


    # ---- cost questions (AzureCostData) ---------------------------------------------------------
    def unattached_disks(self, sub: str):
        self._guid(sub)
        rows = self._pages(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Compute/disks", {"api-version": "2023-04-02"})
        return [Disk(str(r.get("id", "")), str(r.get("location", ""))) for r in rows
                if r.get("id") and not r.get("managedBy") and _prop(r, "diskState") == "Unattached"]

    def unassociated_ips(self, sub: str):
        self._guid(sub)
        rows = self._pages(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Network/publicIPAddresses", {"api-version": "2023-09-01"})
        # only static addresses are billed while unused; a dynamic one costs nothing until it is attached
        return [PublicIp(str(r.get("id", "")), str(r.get("location", ""))) for r in rows
                if r.get("id") and not _prop(r, "ipConfiguration") and not _prop(r, "natGateway")
                and _prop(r, "publicIPAllocationMethod") == "Static"]

    def all_vms(self, sub: str):
        self._guid(sub)
        rows = self._pages(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines", {"api-version": "2023-09-01"})
        status = self._pages(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Compute/virtualMachines", {"api-version": "2023-09-01", "statusOnly": "true"})
        power: dict[str, str] = {}
        for r in status:
            iv = _prop(r, "instanceView")
            codes = [str(x.get("code", "")) for x in (iv.get("statuses", []) if isinstance(iv, dict) else []) if isinstance(x, dict)]
            power[str(r.get("id", "")).lower()] = next((c.split("/", 1)[1].lower() for c in codes if c.startswith("PowerState/")), "unknown")
        out = []
        for r in rows:
            rid = str(r.get("id", ""))
            hw = _prop(r, "hardwareProfile")
            size = str(hw.get("vmSize", "")) if isinstance(hw, dict) else ""
            sp = _prop(r, "storageProfile")
            od = sp.get("osDisk") if isinstance(sp, dict) else None
            osn = str(od.get("osType", "")).lower() if isinstance(od, dict) else ""
            if rid and size:
                # "starting" and "stopping" are counted as running; only deallocated or stopped VMs are left out of compute
                out.append(VmInv(rid, str(r.get("location", "")), size, "windows" if osn == "windows" else "linux",
                                 power.get(rid.lower(), "unknown") not in ("deallocated", "deallocating", "stopped")))
        return out

    def all_disks(self, sub: str):
        self._guid(sub)
        rows = self._pages(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Compute/disks", {"api-version": "2023-04-02"})
        out = []
        for r in rows:
            sku = r.get("sku") if isinstance(r.get("sku"), dict) else {}
            try:
                gb = int(_prop(r, "diskSizeGB") or 0)
            except (TypeError, ValueError):
                gb = 0
            if r.get("id"):
                out.append(DiskInv(str(r["id"]), str(r.get("location", "")), str(sku.get("name", "")), gb, bool(r.get("managedBy"))))
        return out

    def all_public_ips(self, sub: str):
        self._guid(sub)
        rows = self._pages(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Network/publicIPAddresses", {"api-version": "2023-09-01"})
        out = []
        for r in rows:
            sku = r.get("sku") if isinstance(r.get("sku"), dict) else {}
            if r.get("id"):
                out.append(IpInv(str(r["id"]), str(r.get("location", "")), str(sku.get("name", "")), _prop(r, "publicIPAllocationMethod") == "Static"))
        return out

    def underused_vms(self, sub: str):
        self._guid(sub)
        rows = self._pages(f"{ARM}/subscriptions/{sub}/providers/Microsoft.Advisor/recommendations",
                           {"api-version": "2023-01-01", "$filter": "Category eq 'Cost'"})
        out = []
        for r in rows:
            if str(_prop(r, "impactedField") or "").lower() != VM_FIELD:
                continue
            meta = _prop(r, "resourceMetadata") if isinstance(_prop(r, "resourceMetadata"), dict) else {}
            ext = _prop(r, "extendedProperties") if isinstance(_prop(r, "extendedProperties"), dict) else {}
            rid = str(meta.get("resourceId") or f"{_prop(r, 'impactedField')}/{_prop(r, 'impactedValue')}")
            cents = None
            try:
                if ext.get("annualSavingsAmount") not in (None, ""):
                    cents = int(float(ext["annualSavingsAmount"]) / 12 * 100)
            except (TypeError, ValueError):
                cents = None
            currency = str(ext.get("savingsCurrency") or "USD").upper()[:3]
            out.append(Advice(rid, "", cents, currency if currency.isalpha() else "USD"))
        return out

    def monthly_cost(self, sub: str, months: int):
        self._guid(sub)
        start, end = months_window(months=months)
        body = {"type": "ActualCost", "timeframe": "Custom", "timePeriod": {"from": f"{start.isoformat()}T00:00:00Z", "to": f"{end.isoformat()}T23:59:59Z"},
                "dataset": {"granularity": "Monthly", "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
                            "grouping": [{"type": "Dimension", "name": "ServiceName"}]}}
        try:
            res = self._request("POST", f"{ARM}/subscriptions/{sub}/providers/Microsoft.CostManagement/query",
                                params={"api-version": "2023-03-01"}, json=body).json()
            props = res["properties"]
            if props.get("nextLink"):
                raise ProviderError("too_many_pages")            # an incomplete answer is never reported as complete
            names = [str(c.get("name", "")).lower() for c in props["columns"]]
            i_cost = next(i for i, n in enumerate(names) if n in ("cost", "pretaxcost"))
            i_svc, i_month, i_cur = names.index("servicename"), names.index("billingmonth"), names.index("currency")
            out: dict[str, dict[str, tuple[float, str]]] = {}
            for row in props["rows"]:
                month = str(row[i_month])[:7]
                out.setdefault(month, {})[str(row[i_svc])[:300]] = (float(row[i_cost]), str(row[i_cur]).upper()[:3])
            return out
        except ProviderError:
            raise
        except (ValueError, KeyError, TypeError, IndexError, StopIteration, AttributeError):
            raise ProviderError("invalid_response") from None


# ---------------------------------------------------------------------------------------------- the check
@dataclass(frozen=True)
class RoleCheck:
    ok: bool
    violations: tuple[str, ...] = ()
    error: str | None = None


def violations_of(role: RoleDef) -> list[str]:
    """Why a role is more than read-only. Only positive grants count: a notActions list can only take things away,
    and we cannot evaluate it fully, so a role that needs it to look safe (for example "*" minus writes) is refused."""
    out = []
    if role.data_actions:                                    # data-plane access reads customer data (blobs, secrets, queues)
        out.append("data_access")
    for a in role.actions:
        if not a.strip().lower().endswith("/read"):          # "*", "Microsoft.Compute/*", ".../write", ".../action", ".../delete"
            out.append(f"allows:{a.strip()[:80]}")
    return out


def check_read_only(arm: AzureArm, subscription_ids: tuple[str, ...]) -> RoleCheck:
    """Both must hold for every subscription: the app holds at least Reader or Security Reader, and every role it holds
    is read-only. Anything we cannot read is an error, never a pass."""
    violations: list[str] = []
    try:
        for sub in subscription_ids:
            assigned = arm.role_assignments(sub)
            if not assigned:
                return RoleCheck(False, error="no_assignment")
            if len(assigned) > 200:
                return RoleCheck(False, error="too_many_assignments")
            ids = {a.role_id.lower() for a in assigned}
            if not ids & NEEDS_ONE_OF:
                return RoleCheck(False, error="missing_reader")
            for rid in sorted(ids - KNOWN_READ_ONLY):
                violations += violations_of(arm.role_definition(sub, rid))
    except ProviderError as e:
        return RoleCheck(False, error=re.sub(r"[^A-Za-z0-9_:]", "", str(e))[:60] or "azure_error")   # already a short code; keep the colon
    return RoleCheck(not violations, tuple(sorted(set(violations)))[:20])


@dataclass
class FakeAzureArm:
    """For tests: no network. assignments maps subscription id to role ids; roles maps role id to a RoleDef."""
    assignments: dict[str, list[str]] = field(default_factory=dict)
    roles: dict[str, RoleDef] = field(default_factory=dict)
    fail: str | None = None
    calls: list[str] = field(default_factory=list)
    cost: object = None                                  # a FakeAzureCostData

    def cost_data(self):
        return self.cost

    def principal_id(self) -> str:
        return "00000000-0000-0000-0000-000000000001"

    def role_assignments(self, subscription_id: str) -> list[Assignment]:
        self.calls.append(f"assignments:{subscription_id}")
        if self.fail:
            raise ProviderError(self.fail)
        return [Assignment(r) for r in self.assignments.get(subscription_id, [])]

    def role_definition(self, subscription_id: str, role_id: str) -> RoleDef:
        self.calls.append(f"role:{role_id}")
        if self.fail:
            raise ProviderError(self.fail)
        if role_id not in self.roles:
            raise ProviderError("azure_404:RoleDefinitionDoesNotExist")
        return self.roles[role_id]
