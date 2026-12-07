"""Backend for the browser (Playwright) tests: the real app with FAKE external services (identity
provider, DNS, breach data, email), so flows can complete without Microsoft/Google/HIBP/SMTP.
Test code only: production never uses this."""
import os
import pathlib

import uvicorn
from sqlalchemy import select

from app import deps, main
from app import models as m
from app.alerts.model import SendError
from app.breach import Breach
from app.db import SessionLocal
from app.domains import RECORD_PREFIX, VALUE_PREFIX
from app.integrations import FakeIdentityProvider, MfaSummary
from app.watchdog.aws import FakeAwsConnector, FakeAwsSession, PolicyDoc
from app.watchdog.cost import FakeCostData, Volume
from app.watchdog.scanner import RawFinding
from tests.fake_breach import FakeBreachSource
from tests.fake_evidence import FakeScanner, MemoryStore
from tests.fake_scanner import FakeScanRunner

provider = FakeIdentityProvider(sspr_url="https://sspr.e2e.test/")
provider.groups["cccccccc-0000-0000-0000-000000000001"] = "Finance"
main.app.dependency_overrides[main.get_provider_factory] = lambda: (lambda db, tenant_id: provider)

MAIL_FILE = pathlib.Path(os.environ.get("E2E_MAIL_FILE", "e2e-last-mail.txt"))


class E2eDns:
    """Any domain whose name does not start with "nodns-" has its proof record published."""

    def txt(self, name: str) -> list[str]:
        domain = name.removeprefix(RECORD_PREFIX)
        if domain.startswith("nodns-"):
            return []
        with SessionLocal() as db:
            rows = db.scalars(select(m.VerifiedDomain).where(m.VerifiedDomain.domain == domain)).all()
        return [VALUE_PREFIX + r.token for r in rows]


class E2eMail:
    def send(self, to: str, subject: str, body: str) -> None:
        MAIL_FILE.write_text(f"{to}\n{body}")


breaches = FakeBreachSource()
breaches.by_email["jane@leaky-e2e.com"] = [Breach("Adobe", "2013-10-04", ("Email addresses", "Passwords"))]
breaches.by_email["sam@overview-e2e.com"] = [Breach("Adobe", "2013-10-04", ("Email addresses", "Passwords"))]
breaches.by_email["pwned@free.test"] = [Breach("Adobe", "2013-10-04", ("Email addresses", "Passwords"))]
main.app.dependency_overrides[deps.get_dns] = lambda: E2eDns()
main.app.dependency_overrides[deps.get_breach_source] = lambda: breaches
main.app.dependency_overrides[deps.get_email_sender] = lambda: E2eMail()

# Cloud Watchdog: a read-only role, one that can write, and no other role can be assumed.
OK_ARN = "arn:aws:iam::123456789012:role/e2e-ok"
BAD_ARN = "arn:aws:iam::123456789012:role/e2e-admin"
_ro = [PolicyDoc("ro", {"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "iam:Get*"], "Resource": "*"}]})]
_rw = [PolicyDoc("rw", {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})]
from app.watchdog.cost import AddressInv, InstanceInv, VolumeInv  # noqa: E402


def _cost():
    return FakeCostData(volumes={"us-east-1": [Volume("vol-e2e", 100, "gp3")]},
                        inv_instances={"us-east-1": [InstanceInv("i-e2e-web", "m5.large", "running"), InstanceInv("i-e2e-old", "t3.micro", "stopped"),
                                                     InstanceInv("i-e2e-odd", "x9.mega", "running")]},
                        inv_volumes={"us-east-1": [VolumeInv("vol-e2e", 100, "gp3", False), VolumeInv("vol-web", 50, "gp3", True)]},
                        inv_addresses={"us-east-1": [AddressInv("eipalloc-e2e", False)]},
                        bills={"2026-10": {"EC2": 90.0}, "2026-11": {"EC2": 120.0, "S3": 5.0}}, mtd=40.0, forecast_rest=110.0)


aws = FakeAwsConnector(sessions={
    OK_ARN: FakeAwsSession(_ro, cost=_cost()),
    BAD_ARN: FakeAwsSession(_rw),
    # what a customer who only typed the account number gets: the role ARN is worked out from the account id
    "arn:aws:iam::123456789012:role/EsySecureWatch-ReadOnly": FakeAwsSession(_ro, cost=_cost())})
import datetime as _d  # noqa: E402

from app.backups.records import BackupRec, Inventory, ResourceRec  # noqa: E402

_t = _d.datetime.now(_d.timezone.utc)
aws.sessions[OK_ARN].inventory = Inventory(
    resources=[ResourceRec("rds", "arn:aws:rds:us-east-1:123456789012:db:orders", "orders-db", "us-east-1", 200),
               ResourceRec("ebs", "arn:aws:ec2:us-east-1::volume/vol-web", "vol-web", "us-east-1", 50),
               ResourceRec("s3", "arn:aws:s3:::scratch", "scratch-bucket", "us-east-1", 0)],
    backups=[BackupRec("arn:aws:rds:us-east-1:123456789012:db:orders", _t - _d.timedelta(hours=3), True, "us-east-1", "aws_backup", True, "arn:aws:rds:us-east-1:123456789012:snapshot:orders-1"),
             BackupRec("arn:aws:rds:us-east-1:123456789012:db:orders", _t - _d.timedelta(hours=3), True, "eu-west-1", "aws_backup", True)],
    covered={"arn:aws:rds:us-east-1:123456789012:db:orders"})
from app.backups.sandbox import FakeSandboxConnector, FakeSandboxSession  # noqa: E402

SBX_ARN = "arn:aws:iam::999988887777:role/e2e-sandbox"
sandbox = FakeSandboxConnector(sessions={SBX_ARN: FakeSandboxSession([PolicyDoc("sbx", {"Statement": [
    {"Effect": "Allow", "Action": ["rds:Describe*"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["rds:RestoreDBInstanceFromDBSnapshot", "rds:DeleteDBInstance", "rds:AddTagsToResource"], "Resource": "*",
     "Condition": {"StringEquals": {"aws:ResourceTag/it-helpdesk-restore-test": "*"}}}]})])})
main.app.dependency_overrides[deps.get_sandbox_connector] = lambda: sandbox
deps.get_sandbox_connector = lambda: sandbox
scanner = FakeScanRunner([
    RawFinding("ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "sg-e2e-open", "us-east-1", "high", True),
    RawFinding("s3_bucket_default_encryption", "arn:aws:s3:::e2e-bucket", "us-east-1", "low", True)])
main.app.dependency_overrides[deps.get_aws_connector] = lambda: aws
deps.get_aws_connector = lambda: aws          # the queue job body looks it up directly
deps.get_scan_runner = lambda: scanner

# Azure: subscription ...1111 has only read-only roles, ...2222 also has Contributor (which must be rejected), ...3333 has no roles.
from app.cloud.azure import FakeAzureArm, RoleDef  # noqa: E402
from app.cloud.azure_cost import Advice, Disk, FakeAzureCostData  # noqa: E402

AZ_OK, AZ_BAD, AZ_NONE = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"
READER_ID, SECURITY_READER_ID, CONTRIBUTOR_ID = "acdd72a7-3385-48ef-bd42-f606fba81ae7", "39bc4728-0917-49c7-9d2c-d95423bc2eb4", "b24988ac-6180-42a0-ab88-20f7382dd24c"
azure_arm = FakeAzureArm(
    assignments={AZ_OK: [READER_ID, SECURITY_READER_ID], AZ_BAD: [READER_ID, CONTRIBUTOR_ID], AZ_NONE: []},
    roles={CONTRIBUTOR_ID: RoleDef("Contributor", actions=("*",))},
    cost=FakeAzureCostData(disks={AZ_OK: [Disk(f"/subscriptions/{AZ_OK}/resourceGroups/e2e/providers/Microsoft.Compute/disks/old-disk", "westeurope")]},
                           vms={AZ_OK: [Advice(f"/subscriptions/{AZ_OK}/resourceGroups/e2e/providers/Microsoft.Compute/virtualMachines/idle-vm", "", 4500, "GBP")]}))
scanner.azure_results = [RawFinding("network_ssh_internet_access_restricted", "/subscriptions/x/networkSecurityGroups/e2e-open", "westeurope", "high", True, account_ref=AZ_OK)]
main.app.dependency_overrides[deps.get_azure_arm_factory] = lambda: (lambda cfg: azure_arm)
deps.get_azure_arm_factory = lambda: (lambda cfg: azure_arm)

# Alert destinations: a connector that accepts everything, except an address or name that contains "refuse".
class E2eAlertConnector:
    n = 0

    def send(self, cfg, alert):
        if "refuse" in " ".join(list(cfg.public.values()) + list(cfg.secret.values())):
            raise SendError("auth_failed")
        E2eAlertConnector.n += 1
        return f"E2E-{E2eAlertConnector.n}" if cfg.kind in ("jira", "servicenow", "zoho_desk") else None


ALERT_CONNECTORS = {k: E2eAlertConnector() for k in ("jira", "servicenow", "zoho_desk", "webhook", "slack", "teams")}
main.app.dependency_overrides[deps.get_alert_connectors] = lambda: ALERT_CONNECTORS
deps.get_alert_connectors = lambda: ALERT_CONNECTORS

# Readiness module: in-memory evidence store, a scanner that flags the EICAR test marker, MFA counts.
provider.mfa = MfaSummary(45, 50)
from datetime import datetime, timedelta, timezone  # noqa: E402

from app.keys.records import KeyRecord  # noqa: E402

_now = datetime.now(timezone.utc)
provider.app_keys = [
    KeyRecord("m365_apps", "app1/cred1", "cred...0001", "Zapier connector", "app_credential", _now - timedelta(days=200), None, "broad", "Mail.ReadWrite"),
    KeyRecord("m365_apps", "app2/cred2", "cred...0002", "reporting-sync", "app_credential", _now - timedelta(days=10), None, "normal", ""),
]
evidence_store, virus_scanner = MemoryStore(), FakeScanner()
main.app.dependency_overrides[deps.get_evidence_store] = lambda: evidence_store
main.app.dependency_overrides[deps.get_virus_scanner] = lambda: virus_scanner

if __name__ == "__main__":
    uvicorn.run(main.app, host="127.0.0.1", port=int(os.environ.get("PORT", "8100")), log_level="warning")
