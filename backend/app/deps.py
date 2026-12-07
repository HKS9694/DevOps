"""Shared FastAPI dependencies (kept out of main.py so routers can import them)."""
import os
import secrets

from fastapi import Header, HTTPException

from app import ai_config
from app.ai import TicketAI
from app.breach import BreachSource, HibpSource
from app.db import SessionLocal
from app.domains import DnsResolver, SystemDnsResolver
from app.emailer import EmailSender, SmtpSender
from app.integrations import ProviderFactory
from app.llm import AnthropicLLM
from app.oidc import HttpJwks, OidcConfig, Verifier
from app.provider_factory import provider_for_tenant


def get_provider_factory() -> ProviderFactory:
    """Per-tenant provider from the stored integration. There is deliberately no fake fallback:
    a tenant without a working integration must fail (and escalate), never report a change that
    did not happen."""
    return provider_for_tenant


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _check_token(supplied: str, env_name: str, label: str) -> None:
    expected = os.environ.get(env_name, "")
    if not expected:
        raise HTTPException(503, f"{label} not configured")
    if not secrets.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(401, f"invalid {label} token")


def require_admin_token(x_admin_token: str = Header(default="")):
    _check_token(x_admin_token, "ADMIN_TOKEN", "admin API")


def require_bot_token(x_bot_token: str = Header(default="")):
    _check_token(x_bot_token, "BOT_SERVICE_TOKEN", "bot API")


_ai: TicketAI | None = None


def get_ai() -> TicketAI | None:
    """The AI classifier, or None (rules only) unless globally enabled and a key is configured.
    A tenant must additionally have opted in (checked per ticket)."""
    global _ai
    if not ai_config.llm_enabled() or not os.environ.get("ANTHROPIC_API_KEY"):
        return None
    if _ai is None:
        _ai = TicketAI(AnthropicLLM())
    return _ai


_verifier: Verifier | None = None


def get_oidc() -> Verifier | None:
    """OIDC token verifier from env config, or None (bearer login disabled, fails closed)."""
    global _verifier
    cfg = OidcConfig.from_env()
    if cfg is None:
        return None
    if _verifier is None or _verifier.config != cfg:
        _verifier = Verifier(cfg, HttpJwks(cfg.jwks_url))
    return _verifier


def get_dns() -> DnsResolver:
    return SystemDnsResolver()


def get_breach_source() -> BreachSource | None:
    """The licensed breach-data source, or None when no key is configured (module inert)."""
    key = os.environ.get("HIBP_API_KEY", "")
    if not key:
        return None
    return HibpSource(key, os.environ.get("HIBP_USER_AGENT", "it-helpdesk-leak-alert"))


def get_email_sender() -> EmailSender | None:
    """SMTP sender, or None when SMTP_HOST is not configured (free scan stays off)."""
    host = os.environ.get("SMTP_HOST", "")
    if not host:
        return None
    return SmtpSender(host, int(os.environ.get("SMTP_PORT", "587")), os.environ.get("SMTP_USER", ""),
                      os.environ.get("SMTP_PASSWORD", ""), os.environ.get("SMTP_FROM", ""))


def get_alert_connectors() -> dict:
    """Connectors for the alert destinations, by kind (tests replace this with fakes)."""
    from app.alerts.senders import build_connectors
    return build_connectors()


def get_price_source():
    """The AWS Pricing API (free, public prices) with this deployment's own AWS identity."""
    import boto3

    from app.watchdog.prices import PricingApiSource
    return PricingApiSource(boto3.client("pricing", region_name="us-east-1"))


def get_azure_price_source():
    """Azure's public retail price list (no sign-in)."""
    from app.cloud.azure_prices import AzurePriceSource
    return AzurePriceSource()


def get_aws_connector():
    """Connector that assumes customers' read-only roles, or None unless WATCHDOG_AWS_ACCOUNT_ID
    (our AWS account, which the customer's role trusts) is configured."""
    if not os.environ.get("WATCHDOG_AWS_ACCOUNT_ID"):
        return None
    from app.watchdog.aws import BotoConnector
    return BotoConnector()


def get_azure_arm_factory():
    """Builds the Azure client for a connection's config (tests replace this with a fake). No network until it is used."""
    from app.cloud.azure import HttpAzureArm
    return HttpAzureArm


def get_cloud_providers():
    """Every cloud this deployment can scan, by name. AWS needs WATCHDOG_AWS_ACCOUNT_ID; others are added per provider."""
    from app.cloud.provider import build_registry
    return build_registry(get_aws_connector(), get_scan_runner(), get_azure_arm_factory())


def get_sandbox_connector():
    """Assumes the customer's SANDBOX role for test restores, or None unless WATCHDOG_AWS_ACCOUNT_ID is configured."""
    if not os.environ.get("WATCHDOG_AWS_ACCOUNT_ID"):
        return None
    from app.backups.sandbox import BotoSandboxConnector
    return BotoSandboxConnector()


def get_scan_runner():
    """One Fargate task per scan when the platform configured it (WATCHDOG_ECS_CLUSTER), else a local Prowler subprocess."""
    from app.watchdog.scanner import EcsScanRunner, ProwlerRunner
    if os.environ.get("WATCHDOG_ECS_CLUSTER"):
        return EcsScanRunner.from_env()
    return ProwlerRunner()


def get_queue():
    """RQ when REDIS_URL is set, otherwise run jobs inline (local development only: the request waits)."""
    from app.queue import InlineQueue, RqQueue
    return RqQueue() if os.environ.get("REDIS_URL") else InlineQueue()


def get_evidence_store():
    """S3 (COMPLIANCE_S3_BUCKET) or an encrypted local directory (COMPLIANCE_EVIDENCE_DIR), else None (uploads refused)."""
    from app.compliance.evidence import FileStore, S3Store
    if os.environ.get("COMPLIANCE_S3_BUCKET"):
        return S3Store(os.environ["COMPLIANCE_S3_BUCKET"], os.environ.get("COMPLIANCE_KMS_KEY_ID", ""))
    if os.environ.get("COMPLIANCE_EVIDENCE_DIR"):
        return FileStore(os.environ["COMPLIANCE_EVIDENCE_DIR"])
    return None


def get_virus_scanner():
    """ClamAV over TCP (CLAMD_HOST), else None. With no scanner, uploads are refused: no unscanned files, ever."""
    from app.compliance.evidence import ClamdScanner
    host = os.environ.get("CLAMD_HOST", "")
    return ClamdScanner(host, int(os.environ.get("CLAMD_PORT", "3310"))) if host else None
