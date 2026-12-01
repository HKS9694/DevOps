"""Backend for the browser (Playwright) tests: the real app with FAKE external services (identity
provider, DNS, breach data, email), so flows can complete without Microsoft/Google/HIBP/SMTP.
Test code only: production never uses this."""
import os
import pathlib

import uvicorn
from sqlalchemy import select

from app import deps, main
from app import models as m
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
aws = FakeAwsConnector(sessions={
    OK_ARN: FakeAwsSession(_ro, cost=FakeCostData(volumes={"us-east-1": [Volume("vol-e2e", 100, "gp3")]})),
    BAD_ARN: FakeAwsSession(_rw)})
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
