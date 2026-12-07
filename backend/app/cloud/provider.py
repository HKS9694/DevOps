"""The boundary between the scan service and one cloud. The service (reconcile, alerts, audit, schedules)
works on normalised findings and does not know which cloud they came from. Phase 1 has one real provider
(AWS, wrapping the existing connector, runner and cost code unchanged) and a fake for tests.
Every provider is read-only: it may look, it may never change a customer account."""
from typing import TYPE_CHECKING, Protocol

from sqlalchemy.orm import Session

from app import models as m
from app.watchdog.aws import AwsConnector, AwsError, AwsSession
from app.watchdog.catalogue import CURATED_CHECKS
from app.watchdog.cost import cost_findings
from app.watchdog.scanner import RawFinding, ScanError, ScanRunner, ScanTarget

if TYPE_CHECKING:
    from app.watchdog.estimate import Estimate


class ProviderError(Exception):
    """A scan part failed. reason is a short code: never a response body, ARN or secret."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


PROVIDER_LABEL = {"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud", "fake": "test cloud"}


class CloudProvider(Protocol):
    name: str

    def account_refs(self, conn: object) -> list[str]:
        """The accounts / subscriptions / projects this connection scans. Part of every finding's identity.
        With one, every finding belongs to it; with several, each finding must name its own (RawFinding.account_ref)."""

    def verify(self, db: Session, conn: object, actor: str) -> object | None:
        """Checks the access is still acceptable (read-only); updates and audits the connection status.
        Returns an opaque session only when it is acceptable."""

    def regions(self, conn: object) -> list[str]: ...

    def scan_security(self, session: object, conn: object, regions: list[str]) -> list[RawFinding]: ...

    def scan_cost(self, session: object, conn: object, regions: list[str]) -> tuple[list[RawFinding], set[str]]:
        """Returns the findings and the ids of the cost checks that actually ran."""


class AwsProvider:
    name = "aws"

    def __init__(self, aws: AwsConnector, runner: ScanRunner):
        self._aws, self._runner = aws, runner

    def account_refs(self, conn: m.AwsConnection) -> list[str]:
        return [conn.account_id]

    def verify(self, db: Session, conn: m.AwsConnection, actor: str) -> AwsSession | None:
        from app.watchdog.service import (
            check_connection,  # imported here: service imports this module
        )
        return check_connection(db, conn, self._aws, actor)

    def regions(self, conn: m.AwsConnection) -> list[str]:
        from app.watchdog.service import regions_for
        return regions_for(conn)

    def scan_security(self, session: AwsSession, conn: m.AwsConnection, regions: list[str]) -> list[RawFinding]:
        from app import crypto
        try:
            return self._runner.run(session.env(), regions, CURATED_CHECKS,
                                    target=ScanTarget(conn.role_arn, crypto.decrypt(conn.external_id_enc)))
        except ScanError as e:
            raise ProviderError(e.reason) from None

    def scan_cost(self, session: AwsSession, conn: m.AwsConnection, regions: list[str]) -> tuple[list[RawFinding], set[str]]:
        try:
            return cost_findings(session.cost_data(), regions)
        except AwsError as e:
            raise ProviderError(e.reason) from None


    def estimate_cost(self, session: AwsSession, conn: m.AwsConnection, regions: list[str], book) -> "Estimate":
        """The expected monthly cost of what runs now. A region that cannot be read makes the estimate incomplete (a reason code), never silently low."""
        from app.watchdog.estimate import (
            Estimate,
            ebs_lines,
            ec2_lines,
            eip_lines,
            elb_lines,
            lambda_lines,
            nat_lines,
            rds_lines,
            s3_lines,
        )
        data = session.cost_data()
        est = Estimate(price_date=book.dated)
        failed: list[str] = []
        # Each kind of resource is read on its own: one that cannot be read (for example a role that is not updated yet) marks the
        # estimate incomplete for that kind and does not cost us the others.
        parts = (("ec2", lambda r: ec2_lines(r, data.all_instances(r), book)), ("ebs", lambda r: ebs_lines(r, data.all_volumes(r), book)),
                 ("eip", lambda r: eip_lines(r, data.all_addresses(r), book)), ("rds", lambda r: rds_lines(r, data.all_databases(r), book)),
                 ("elb", lambda r: elb_lines(r, data.all_load_balancers(r), book)), ("nat", lambda r: nat_lines(r, data.all_nat_gateways(r), book)),
                 ("s3", lambda r: s3_lines(r, data.all_buckets(r), book)), ("lambda", lambda r: lambda_lines(r, data.all_functions(r), book)))
        for region in regions:
            for name, fn in parts:
                try:
                    est.lines += fn(region)
                except AwsError as e:
                    failed.append(f"{region}/{name}:{e.reason}")
        reasons = [("inventory:" + ";".join(failed))] if failed else []
        # AWS's own figures (Cost Explorer: three requests, about $0.03). Each part may fail alone without losing the estimate.
        cur = getattr(data, "currency", "USD")
        try:
            bills = data.monthly_cost_by_service(2)
            cur = getattr(data, "currency", "USD")
            if bills and cur == "USD":
                est.last_month = round(sum(bills[sorted(bills)[-1]].values()), 2)
            elif bills:
                reasons.append(f"currency:{cur}")
        except AwsError as e:
            reasons.append(f"last_month:{e.reason}")
        if cur == "USD":
            try:
                est.forecast = round(data.month_to_date() + data.forecast_rest_of_month(), 2)
            except AwsError as e:
                reasons.append(f"forecast:{e.reason}")
        est.reason = ",".join(reasons) or None
        return est


class FakeProvider:
    """For tests: no cloud, no network. `fail` maps "security" or "cost" to a reason code to raise."""
    name = "fake"

    def __init__(self, security: list[RawFinding] | None = None, cost: list[RawFinding] | None = None,
                 cost_ran: set[str] | None = None, ok: bool = True, fail: dict[str, str] | None = None):
        self.security, self.cost, self.cost_ran, self.ok, self.fail = security or [], cost or [], cost_ran or set(), ok, fail or {}
        self.calls: list[str] = []

    def account_refs(self, conn):
        return ["fake-1"]

    def verify(self, db, conn, actor):
        self.calls.append("verify")
        conn.status, conn.reason = ("connected", None) if self.ok else ("rejected", "fake")
        return object() if self.ok else None

    def regions(self, conn):
        return ["us-east-1"]

    def scan_security(self, session, conn, regions):
        self.calls.append("security")
        if "security" in self.fail:
            raise ProviderError(self.fail["security"])
        return list(self.security)

    def scan_cost(self, session, conn, regions):
        self.calls.append("cost")
        if "cost" in self.fail:
            raise ProviderError(self.fail["cost"])
        return list(self.cost), set(self.cost_ran)


def build_registry(aws: AwsConnector | None, runner: ScanRunner | None, azure_factory=None) -> dict[str, CloudProvider]:
    """The providers this deployment can scan. AWS needs our AWS identity (WATCHDOG_AWS_ACCOUNT_ID). Azure needs only the
    scan runner, because the customer's own app registration is what we sign in with."""
    reg: dict[str, CloudProvider] = {}
    if aws is not None:
        reg["aws"] = AwsProvider(aws, runner)  # type: ignore[arg-type]
    if azure_factory is not None and runner is not None and hasattr(runner, "run_azure"):
        from app.cloud.azure_provider import AzureProvider
        reg["azure"] = AzureProvider(azure_factory, runner)
    return reg
