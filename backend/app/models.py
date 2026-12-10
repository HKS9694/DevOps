from datetime import datetime, timezone

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    event,
    false,
    text,
    true,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base


def now() -> datetime:
    return datetime.now(timezone.utc)


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    # active | suspended. A suspended company cannot sign in, use the API, bots, extension or agents, and its scheduled jobs are skipped.
    # Only the platform owner changes it (owner console), always with a reason, and every change is audited.
    status: Mapped[str] = mapped_column(String(10), default="active", server_default="active")
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    suspended_reason: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=now, nullable=True)   # existing rows: the migration date
    # Tenant consent to send (redacted) ticket text to an LLM provider. Off unless set by us.
    ai_enabled: Mapped[bool] = mapped_column(default=False, server_default=false())
    # Leaked-password module: switched on by us only (the "paying customer" gate).
    leak_alerts_enabled: Mapped[bool] = mapped_column(default=False, server_default=false())
    # Commercial plan: decides which Product B modules are on (see security_core/plans.py). The per-module switches
    # below stay as explicit overrides set by us.
    plan: Mapped[str] = mapped_column(String(10), default="free", server_default="free")
    # Cloud Watchdog module: switched on by us only (the "paying customer" gate).
    watchdog_enabled: Mapped[bool] = mapped_column(default=False, server_default=false())
    # Readiness (compliance) module: switched on by us only; the tenant picks its frameworks.
    compliance_enabled: Mapped[bool] = mapped_column(default=False, server_default=false())
    compliance_frameworks: Mapped[str] = mapped_column(String(200), default="", server_default="")
    home_region: Mapped[str] = mapped_column(String(8), default="", server_default="")
    # Tenant opt-ins for what happens after an alert (all off by default).
    leak_notify_users: Mapped[bool] = mapped_column(default=False, server_default=false())
    leak_auto_reset: Mapped[bool] = mapped_column(default=False, server_default=false())
    leak_revoke_sessions: Mapped[bool] = mapped_column(default=False, server_default=false())
    # The company's own time zone (IANA name). Scan schedules are read in it. UTC until an administrator sets it.
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", server_default="UTC")
    # The company's AWS ExternalId (Fernet-encrypted). Created once and kept when the connection is removed and added again, so the trust
    # the customer put in their AWS account stays valid. It is an identifier that stops a confused deputy, not a password.
    aws_external_id_enc: Mapped[str | None] = mapped_column(Text, nullable=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    email: Mapped[str] = mapped_column(String(320))
    name: Mapped[str] = mapped_column(String(200))
    manager_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    is_admin: Mapped[bool] = mapped_column(default=False, server_default="0")
    leak_last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Ticket(Base):
    __tablename__ = "tickets"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    requester_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    text: Mapped[str] = mapped_column(Text)
    category: Mapped[str] = mapped_column(String(50))
    # open | waiting_approval | resolved | escalated
    status: Mapped[str] = mapped_column(String(30))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    classifier: Mapped[str] = mapped_column(String(10), default="rules", server_default="rules")
    classifier_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    # Advisory AI text for staff only: sanitised and length-capped, never auto-sent to employees.
    ai_summary: Mapped[str | None] = mapped_column(String(300), nullable=True)
    ai_suggested_reply: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)  # redacted


class ActionRequest(Base):
    __tablename__ = "action_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    ticket_id: Mapped[int | None] = mapped_column(ForeignKey("tickets.id"), nullable=True)      # empty for approvals raised by EsySecure Watch
    summary: Mapped[str | None] = mapped_column(String(300), nullable=True)                      # non-secret one-liner shown to the approver when there is no ticket
    action_type: Mapped[str] = mapped_column(String(50))
    target_user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    requested_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    approver_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    # pending | rejected | expired | done | failed
    status: Mapped[str] = mapped_column(String(30))
    # non-secret JSON parameters, e.g. {"group_id": "...", "group_name": "..."}
    params: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(index=True)
    actor: Mapped[str] = mapped_column(String(320))
    event: Mapped[str] = mapped_column(String(80))
    entity: Mapped[str] = mapped_column(String(50))
    entity_id: Mapped[int | None] = mapped_column(nullable=True)
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


@event.listens_for(AuditLog, "before_update")
@event.listens_for(AuditLog, "before_delete")
def _audit_append_only(mapper, connection, target):
    raise RuntimeError("audit_log is append-only")


class SlackWorkspace(Base):
    """Maps a Slack workspace (team_id) to exactly one tenant."""
    __tablename__ = "slack_workspaces"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    team_id: Mapped[str] = mapped_column(String(32), unique=True)
    bot_token_enc: Mapped[str] = mapped_column(Text)  # Fernet ciphertext, never plaintext
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Notification(Base):
    """Outbox: written in the same transaction as the state change, delivered by bots."""
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    ticket_id: Mapped[int] = mapped_column(ForeignKey("tickets.id"))
    action_id: Mapped[int | None] = mapped_column(ForeignKey("action_requests.id"), nullable=True)
    # approval_requested (to approver) | resolved | escalated (to requester)
    event: Mapped[str] = mapped_column(String(40))
    # pending | delivered | failed
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True)
    detail: Mapped[str | None] = mapped_column(String(500), nullable=True)  # non-secret text
    attempts: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IdentityIntegration(Base):
    """Per-tenant credentials for an identity provider (m365 now, google later)."""
    __tablename__ = "identity_integrations"
    __table_args__ = (UniqueConstraint("tenant_id", "provider"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    provider: Mapped[str] = mapped_column(String(20))
    config_enc: Mapped[str] = mapped_column(Text)  # Fernet-encrypted JSON, incl. client secret
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class LLMUsage(Base):
    """One row per LLM call attempt (including failures). Tokens are the source of truth;
    the cost is an estimate filled in only when prices are configured."""
    __tablename__ = "llm_usage"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    ticket_id: Mapped[int | None] = mapped_column(ForeignKey("tickets.id"), nullable=True)
    purpose: Mapped[str] = mapped_column(String(20))      # classify | qa
    model: Mapped[str] = mapped_column(String(80))
    input_tokens: Mapped[int] = mapped_column(default=0)
    output_tokens: Mapped[int] = mapped_column(default=0)
    cost_usd_micros: Mapped[int | None] = mapped_column(nullable=True)
    outcome: Mapped[str] = mapped_column(String(30))      # ok | error | invalid | timeout | ...
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


class TicketQA(Base):
    """Advisory quality score for a resolved ticket (one per ticket)."""
    __tablename__ = "ticket_qa"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    ticket_id: Mapped[int] = mapped_column(ForeignKey("tickets.id"), unique=True)
    response_seconds: Mapped[int] = mapped_column()
    response_score: Mapped[int] = mapped_column()          # 0-100, deterministic
    correctness: Mapped[str] = mapped_column(String(20))   # correct|incorrect|unclear|not_assessed
    tone_score: Mapped[int | None] = mapped_column(nullable=True)  # 1-5, only when LLM-assessed
    composite: Mapped[int] = mapped_column()               # 0-100
    rationale: Mapped[str | None] = mapped_column(String(500), nullable=True)
    method: Mapped[str] = mapped_column(String(10))        # rules | llm
    scored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


class UserIdentity(Base):
    """Binds an IdP account (issuer + subject) to exactly one of our users, on first login."""
    __tablename__ = "user_identities"
    __table_args__ = (UniqueConstraint("issuer", "subject"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    issuer: Mapped[str] = mapped_column(String(300))
    subject: Mapped[str] = mapped_column(String(255))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class StaffAssignment(Base):
    """Which tenants a member of our staff (identified by IdP role + verified email) may access."""
    __tablename__ = "staff_assignments"
    __table_args__ = (UniqueConstraint("email", "tenant_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), index=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)


class TeamsBot(Base):
    """A customer's Teams bot registration (their own Azure Bot + Entra app). One per tenant."""
    __tablename__ = "teams_bots"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), unique=True)
    bot_key: Mapped[str] = mapped_column(String(64), unique=True)     # opaque id in the messaging URL
    aad_tenant_id: Mapped[str] = mapped_column(String(36))            # the customer's Entra tenant
    app_id: Mapped[str] = mapped_column(String(36))
    app_secret_enc: Mapped[str] = mapped_column(Text)                 # Fernet ciphertext only
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class TeamsConversation(Base):
    """Where to reach a user in Teams (1:1 chat), needed to message them first (approvals)."""
    __tablename__ = "teams_conversations"
    __table_args__ = (UniqueConstraint("tenant_id", "user_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    aad_object_id: Mapped[str] = mapped_column(String(64))
    conversation_id: Mapped[str] = mapped_column(String(256))
    service_url: Mapped[str] = mapped_column(String(200))             # validated against an allowlist
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class VerifiedDomain(Base):
    """An email domain a tenant claims. Nothing is ever scanned unless status == "verified", which
    requires publishing our token in DNS. A domain can be verified by only one tenant at a time."""
    __tablename__ = "verified_domains"
    __table_args__ = (
        UniqueConstraint("tenant_id", "domain"),
        Index("uq_verified_domain_owner", "domain", unique=True,
              postgresql_where=text("status = 'verified'"), sqlite_where=text("status = 'verified'")),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    domain: Mapped[str] = mapped_column(String(253))
    token: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(12), default="pending")   # pending|verified|unverified
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Exposure(Base):
    """A work email address found in a known breach. Facts about the breach only: no passwords,
    hashes or other leaked values are ever stored (there is no column that could hold them)."""
    __tablename__ = "exposures"
    __table_args__ = (UniqueConstraint("tenant_id", "email", "breach_name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    email: Mapped[str] = mapped_column(String(320))
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    breach_name: Mapped[str] = mapped_column(String(100))
    breach_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    data_classes: Mapped[str] = mapped_column(Text, default="[]")     # JSON list of labels
    severity: Mapped[str] = mapped_column(String(8))                  # high | medium | low
    status: Mapped[str] = mapped_column(String(12), default="new")    # new | acknowledged
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RateLimitEvent(Base):
    """One counted attempt on a public endpoint. `key` is a peppered hash (never a raw IP or
    address); rows are purged after two days."""
    __tablename__ = "rate_limit_events"
    __table_args__ = (Index("ix_rate_limit_key_time", "key", "created_at"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class FreeScan(Base):
    """A free single-address breach check. Not tied to a tenant. Holds the token hash, a peppered
    hash of the address (for the per-address limit) and, until the check runs or the link
    expires, the address encrypted; afterwards only a count and a severity band. Purged after 30 days."""
    __tablename__ = "free_scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    email_hash: Mapped[str] = mapped_column(String(64), index=True)
    email_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    consent_version: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    breach_count: Mapped[int | None] = mapped_column(nullable=True)
    severity: Mapped[str | None] = mapped_column(String(8), nullable=True)


class AwsConnection(Base):
    """A tenant's read-only cross-account role. The external ID is not a password but is stored
    encrypted and never logged; AWS credentials obtained by assuming the role are never stored."""
    __tablename__ = "aws_connections"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), unique=True)
    account_id: Mapped[str] = mapped_column(String(12))
    role_arn: Mapped[str] = mapped_column(String(600))
    external_id_enc: Mapped[str] = mapped_column(Text)
    regions: Mapped[str] = mapped_column(String(200), default="", server_default="")       # comma separated; empty = defaults
    status: Mapped[str] = mapped_column(String(12), default="pending")    # pending|connected|rejected|error
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)       # reason codes only
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WatchdogScan(Base):
    __tablename__ = "watchdog_scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    status: Mapped[str] = mapped_column(String(10), default="running")    # running | done | failed
    reason: Mapped[str | None] = mapped_column(String(80), nullable=True)  # reason code only
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    findings_open: Mapped[int] = mapped_column(default=0)
    findings_new: Mapped[int] = mapped_column(default=0)
    provider: Mapped[str] = mapped_column(String(10), default="aws", server_default="aws")
    kind: Mapped[str] = mapped_column(String(8), default="all", server_default="all")      # all | security | cost


class WatchdogFinding(Base):
    """One failing check on one resource. Identifiers and severity only: no resource contents, tags
    or raw scanner output are stored."""
    __tablename__ = "watchdog_findings"
    __table_args__ = (UniqueConstraint("tenant_id", "provider", "account_ref", "check_id", "resource", "region"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    category: Mapped[str] = mapped_column(String(10), default="security")  # security | cost
    check_id: Mapped[str] = mapped_column(String(120))
    resource: Mapped[str] = mapped_column(String(300))
    region: Mapped[str] = mapped_column(String(30), default="")
    severity: Mapped[str] = mapped_column(String(8))                       # high | medium | low
    status: Mapped[str] = mapped_column(String(12), default="new")         # new | acknowledged | resolved
    est_monthly_saving_cents: Mapped[int | None] = mapped_column(nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    provider: Mapped[str] = mapped_column(String(10), default="aws", server_default="aws")
    account_ref: Mapped[str] = mapped_column(String(64), default="", server_default="")    # account / subscription / project id
    currency: Mapped[str] = mapped_column(String(3), default="USD", server_default="USD")  # of est_monthly_saving_cents


class CloudConnection(Base):
    """A tenant's read-only access to a cloud other than AWS (AWS stays in aws_connections). For Azure: the customer's
    own Entra app registration. The client secret is stored encrypted, never returned, never logged, never audited."""
    __tablename__ = "cloud_connections"
    __table_args__ = (UniqueConstraint("tenant_id", "provider"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    provider: Mapped[str] = mapped_column(String(10))                      # azure | gcp
    tenant_ref: Mapped[str] = mapped_column(String(64))                    # Azure: Entra directory (tenant) id
    client_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    secret_enc: Mapped[str] = mapped_column(Text)
    account_refs: Mapped[str] = mapped_column(String(400), default="", server_default="")   # Azure: subscription ids, comma separated
    status: Mapped[str] = mapped_column(String(12), default="pending")     # pending|connected|rejected|error
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)        # reason codes only
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ScanSchedule(Base):
    """When a tenant's cloud scans run. One row per kind (security | cost). Times are the company's local
    wall-clock times, read in tenants.timezone; next_run_at is the next instant (UTC) the tick job acts on."""
    __tablename__ = "scan_schedules"
    __table_args__ = (UniqueConstraint("tenant_id", "kind"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    kind: Mapped[str] = mapped_column(String(8))                                  # security | cost
    frequency: Mapped[str] = mapped_column(String(8))                             # daily | weekly | monthly | interval
    times: Mapped[str] = mapped_column(String(60), default="03:00")               # "HH:MM,HH:MM" (up to 6)
    weekdays: Mapped[str] = mapped_column(String(20), default="", server_default="")   # "0,3" Monday=0, weekly only
    month_rule: Mapped[str] = mapped_column(String(14), default="", server_default="")  # date:15 | first:0 | last, monthly only
    interval_hours: Mapped[int | None] = mapped_column(nullable=True)             # interval only
    enabled: Mapped[bool] = mapped_column(default=True, server_default=true())
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(40), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(320), default="system", server_default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ScanScheduleRun(Base):
    """What the tick job did for a schedule: ran, skipped (with a reason code) or failed. Kept 90 days."""
    __tablename__ = "scan_schedule_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    schedule_id: Mapped[int] = mapped_column(ForeignKey("scan_schedules.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)
    status: Mapped[str] = mapped_column(String(8))                                # ran | skipped | failed
    reason: Mapped[str | None] = mapped_column(String(40), nullable=True)         # reason code only


class Assessment(Base):
    __tablename__ = "assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    pack_id: Mapped[str] = mapped_column(String(40))
    pack_version: Mapped[str] = mapped_column(String(20))
    frameworks: Mapped[str] = mapped_column(String(200))                 # comma separated framework ids
    status: Mapped[str] = mapped_column(String(10), default="open")      # open | archived
    created_by: Mapped[str] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AssessmentAnswer(Base):
    """One answer per control. `control_hash` ties it to the exact question answered: if the question
    changes in a later content version the answer no longer counts until it is reviewed."""
    __tablename__ = "assessment_answers"
    __table_args__ = (UniqueConstraint("assessment_id", "control_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    control_id: Mapped[str] = mapped_column(String(41))
    control_hash: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(8))                        # yes | partly | no | na
    notes: Mapped[str] = mapped_column(Text, default="")                 # secrets redacted before storing
    source: Mapped[str] = mapped_column(String(8), default="manual")     # manual | auto
    source_detail: Mapped[str] = mapped_column(String(200), default="")
    updated_by: Mapped[str] = mapped_column(String(320))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class EvidenceFile(Base):
    """Metadata for an uploaded evidence file. The file itself is in the object store under a random
    key; the display name is a sanitised label and the content type is detected from the content."""
    __tablename__ = "evidence_files"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id"), index=True)
    control_id: Mapped[str] = mapped_column(String(41))
    object_key: Mapped[str] = mapped_column(String(120), unique=True)
    display_name: Mapped[str] = mapped_column(String(100))
    detected_type: Mapped[str] = mapped_column(String(8))
    size_bytes: Mapped[int] = mapped_column()
    sha256: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(10), default="clean")
    uploaded_by: Mapped[str] = mapped_column(String(320))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class SecurityFinding(Base):
    """One security issue in the shared Product B layer, whatever module found it. Modules keep their own detail
    tables; this is what the dashboard, the risk score and the notifications read."""
    __tablename__ = "security_findings"
    __table_args__ = (UniqueConstraint("tenant_id", "module", "dedupe_key"), Index("ix_secfind_tenant_status", "tenant_id", "status"))
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    module: Mapped[str] = mapped_column(String(24))                       # leaks | cloud | shadow_ai | keys | backups | agent_firewall
    severity: Mapped[str] = mapped_column(String(8))                      # low | medium | high | critical
    title: Mapped[str] = mapped_column(String(200))
    why: Mapped[str] = mapped_column(Text, default="")
    fix: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(14), default="open")      # open | acknowledged | fixed | ignored
    dedupe_key: Mapped[str] = mapped_column(String(200))
    source_table: Mapped[str | None] = mapped_column(String(40), nullable=True)
    source_id: Mapped[int | None] = mapped_column(nullable=True)
    fix_action: Mapped[str | None] = mapped_column(String(40), nullable=True)   # an automated fix exists (goes through approval)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    status_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    alerted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityAlert(Base):
    """A notification sent (or queued) for a finding."""
    __tablename__ = "security_alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("security_findings.id"), nullable=True)   # a digest covers many
    finding_ids: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")                   # JSON list of finding ids (no content)
    channel: Mapped[str] = mapped_column(String(10))                      # chat | email
    mode: Mapped[str] = mapped_column(String(8))                          # instant | digest
    recipient_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(8), default="queued")      # queued | sent | failed
    reason: Mapped[str | None] = mapped_column(String(80), nullable=True) # reason code only
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityScan(Base):
    __tablename__ = "security_scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    module: Mapped[str] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(10), default="running")   # running | done | failed
    reason: Mapped[str | None] = mapped_column(String(80), nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    findings_new: Mapped[int] = mapped_column(default=0)
    findings_open: Mapped[int] = mapped_column(default=0)


class VerifiedAsset(Base):
    """Something a tenant has proven it owns (a domain, an AWS account). Written by the verification flows."""
    __tablename__ = "verified_assets"
    __table_args__ = (UniqueConstraint("tenant_id", "type", "value"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    type: Mapped[str] = mapped_column(String(20))                         # domain | aws_account | azure_subscription
    value: Mapped[str] = mapped_column(String(300))
    method: Mapped[str] = mapped_column(String(24))                       # dns_txt | external_id_role
    status: Mapped[str] = mapped_column(String(12), default="verified")  # verified | unverified
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RiskScore(Base):
    """History of the advisory risk score. Not a certification or a guarantee."""
    __tablename__ = "risk_scores"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    score: Mapped[int] = mapped_column()
    breakdown: Mapped[str] = mapped_column(Text, default="{}")            # JSON by module
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ShadowAiPolicy(Base):
    """Per-company policy for the Shadow AI Guard browser extension. The extension stays inert until the company
    has confirmed the employee notice (for the current notice version) and switched the guard on."""
    __tablename__ = "shadow_ai_policies"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), unique=True)
    enabled: Mapped[bool] = mapped_column(default=False, server_default=false())
    notice_version: Mapped[str | None] = mapped_column(String(20), nullable=True)
    notice_confirmed_by: Mapped[str | None] = mapped_column(String(320), nullable=True)
    notice_confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sites_disabled: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")     # JSON list of site ids
    default_action: Mapped[str] = mapped_column(String(8), default="warn", server_default="warn")
    rule_actions: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")       # JSON rule -> action
    keywords: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")           # JSON list of words the company chose
    bulk_email_threshold: Mapped[int] = mapped_column(default=5, server_default="5")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ExtensionToken(Base):
    """A company's enrolment token for the browser extension (only its hash is stored)."""
    __tablename__ = "extension_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str] = mapped_column(String(80))
    created_by: Mapped[str] = mapped_column(String(320))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ShadowAiEvent(Base):
    """A rule hit or a usage count from the extension. There is deliberately no column that could hold what the
    employee typed. Purged after 90 days."""
    __tablename__ = "shadow_ai_events"
    __table_args__ = (Index("ix_shadow_events_tenant_time", "tenant_id", "created_at"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    token_id: Mapped[int] = mapped_column(ForeignKey("extension_tokens.id"), index=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    site: Mapped[str] = mapped_column(String(24))
    rule: Mapped[str] = mapped_column(String(16))                     # a rule id, or "site_use"
    action: Mapped[str] = mapped_column(String(12))
    count: Mapped[int] = mapped_column(default=1)                     # how many matches the rule found in one message
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class KeySource(Base):
    """A connected place we list keys from (AWS IAM reuses the Cloud Watchdog connection). Reason codes only."""
    __tablename__ = "key_sources"
    __table_args__ = (UniqueConstraint("tenant_id", "type", name="uq_key_source"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    type: Mapped[str] = mapped_column(String(16))                     # aws_iam | m365_apps | google_apps
    status: Mapped[str] = mapped_column(String(10), default="pending")  # pending | ok | error
    reason: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ManagedKey(Base):
    """Metadata about one key or app credential. There is deliberately no column for a secret value, and the
    identifier is kept only as a hash plus a masked label (e.g. AKIA...K9LM)."""
    __tablename__ = "managed_keys"
    __table_args__ = (UniqueConstraint("tenant_id", "source", "external_hash", name="uq_managed_key"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    source: Mapped[str] = mapped_column(String(16))
    external_hash: Mapped[str] = mapped_column(String(64))
    label: Mapped[str] = mapped_column(String(80))                    # masked identifier
    name: Mapped[str] = mapped_column(String(200), default="")        # owner-facing name, e.g. the IAM user or app name
    kind: Mapped[str] = mapped_column(String(16))                     # access_key | app_credential | oauth_app
    created_src_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    privilege: Mapped[str] = mapped_column(String(8), default="normal", server_default="normal")   # normal | broad | admin
    privilege_detail: Mapped[str] = mapped_column(String(120), default="", server_default="")
    owner_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="active", server_default="active")      # active | inactive | gone | disable_approved
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_reminded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class KeySettings(Base):
    __tablename__ = "key_settings"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), unique=True)
    unused_days: Mapped[int] = mapped_column(default=90, server_default="90")
    rotate_days: Mapped[int] = mapped_column(default=90, server_default="90")


class BackupResource(Base):
    """A resource whose backups we check. ARNs and names only; nothing about its contents."""
    __tablename__ = "backup_resources"
    __table_args__ = (UniqueConstraint("tenant_id", "arn", name="uq_backup_resource"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    type: Mapped[str] = mapped_column(String(10))
    arn: Mapped[str] = mapped_column(String(500))
    name: Mapped[str] = mapped_column(String(200), default="")
    region: Mapped[str] = mapped_column(String(20), default="")
    size_gb: Mapped[float] = mapped_column(Float, default=0.0)
    tagged_critical: Mapped[bool] = mapped_column(default=False, server_default=false())
    critical_override: Mapped[bool | None] = mapped_column(nullable=True)       # the admin's choice wins over the default rule
    in_use: Mapped[bool] = mapped_column(default=True, server_default=true())
    covered: Mapped[bool] = mapped_column(default=False, server_default=false())          # an AWS Backup plan protects it
    last_backup_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_failed: Mapped[bool] = mapped_column(default=False, server_default=false())
    immutable: Mapped[bool] = mapped_column(default=False, server_default=false())
    cross_region: Mapped[bool] = mapped_column(default=False, server_default=false())
    measured_restore_seconds: Mapped[int | None] = mapped_column(nullable=True)
    latest_ref: Mapped[str | None] = mapped_column(String(500), nullable=True)      # newest good RDS snapshot ARN (for test restores)
    status: Mapped[str] = mapped_column(String(8), default="active", server_default="active")   # active | gone
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class BackupSettings(Base):
    __tablename__ = "backup_settings"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), unique=True)
    freshness_hours: Mapped[int] = mapped_column(default=26, server_default="26")


class SandboxConnection(Base):
    """The customer's SEPARATE sandbox account role for test restores. Without it test restores do not exist for the tenant."""
    __tablename__ = "sandbox_connections"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), unique=True)
    account_id: Mapped[str] = mapped_column(String(12))
    role_arn: Mapped[str] = mapped_column(String(600))
    external_id_enc: Mapped[str] = mapped_column(Text)
    region: Mapped[str] = mapped_column(String(20), default="")
    status: Mapped[str] = mapped_column(String(12), default="pending")     # pending | connected | rejected | error
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RestoreTest(Base):
    __tablename__ = "restore_tests"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    resource_id: Mapped[int] = mapped_column(ForeignKey("backup_resources.id"))
    action_id: Mapped[int | None] = mapped_column(ForeignKey("action_requests.id"), nullable=True)
    requested_by: Mapped[str] = mapped_column(String(320))
    # requested -> approved -> running -> succeeded | failed ; cleanup tracked separately
    status: Mapped[str] = mapped_column(String(12), default="requested")
    cleanup: Mapped[str] = mapped_column(String(10), default="pending", server_default="pending")   # pending | done | failed
    reason: Mapped[str | None] = mapped_column(String(60), nullable=True)
    measured_seconds: Mapped[int | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AiAgent(Base):
    """An AI agent registered with the firewall. Its token is stored only as a hash."""
    __tablename__ = "ai_agents"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_ai_agent_name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    approver_user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    internal: Mapped[bool] = mapped_column(default=False, server_default=false())       # our own agents (Product A), no external token
    status: Mapped[str] = mapped_column(String(10), default="active", server_default="active")   # active | disabled
    created_by: Mapped[str] = mapped_column(String(320), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentTool(Base):
    """The company's rule for one tool. A tool that has no row is blocked (default deny)."""
    __tablename__ = "agent_tools"
    __table_args__ = (UniqueConstraint("tenant_id", "name", name="uq_agent_tool"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    risk: Mapped[str] = mapped_column(String(8))                      # low | medium | high | critical
    rule: Mapped[str] = mapped_column(String(8))                      # allow | approve | block
    per_hour: Mapped[int | None] = mapped_column(nullable=True)
    per_day: Mapped[int | None] = mapped_column(nullable=True)
    description: Mapped[str] = mapped_column(String(200), default="", server_default="")


class AgentAction(Base):
    """Append-only log of every request an agent made to the firewall. No raw arguments, no prompt text: only a short,
    redacted summary. Rows are never updated; only rows older than the retention period may be deleted (database trigger)."""
    __tablename__ = "agent_actions"
    __table_args__ = (Index("ix_agent_actions_tenant_time", "tenant_id", "created_at"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("ai_agents.id"), index=True)
    tool: Mapped[str] = mapped_column(String(64))
    risk: Mapped[str] = mapped_column(String(8), default="", server_default="")
    decision: Mapped[str] = mapped_column(String(16))                 # allow | deny | pending_approval
    reason: Mapped[str] = mapped_column(String(30), default="", server_default="")
    untrusted: Mapped[bool] = mapped_column(default=False, server_default=false())
    summary: Mapped[str] = mapped_column(String(200), default="", server_default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


@event.listens_for(AgentAction, "before_update")
def _agent_actions_append_only(mapper, connection, target):
    raise RuntimeError("agent_actions is append-only")


class AgentApproval(Base):
    """The mutable side of a pending decision: which approval request belongs to which logged action, and whether the agent has collected it."""
    __tablename__ = "agent_approvals"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("ai_agents.id"), index=True)
    agent_action_id: Mapped[int] = mapped_column(ForeignKey("agent_actions.id"), unique=True)
    action_request_id: Mapped[int] = mapped_column(ForeignKey("action_requests.id"), unique=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Enquiry(Base):
    """A message sent through the public website form. Not tied to a tenant (the sender is not a customer user yet), like
    free_scans: a documented exception. Holds what the visitor typed, with secrets redacted, and only a hash of their IP."""
    __tablename__ = "enquiries"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(10))                       # support | project | demo | general
    product: Mapped[str] = mapped_column(String(20), default="", server_default="")   # "" | esyit_manage | esysecure_watch
    name: Mapped[str] = mapped_column(String(100))
    email: Mapped[str] = mapped_column(String(254))
    company: Mapped[str] = mapped_column(String(120), default="", server_default="")
    message: Mapped[str] = mapped_column(Text)
    consent_version: Mapped[str] = mapped_column(String(20))
    ip_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(8), default="new", server_default="new")      # new | handled
    notified: Mapped[bool] = mapped_column(default=False, server_default=false())            # the email to our team went out
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now, index=True)


class AlertDestination(Base):
    """Where a company wants alerts sent: a ticketing tool, a chat channel or a webhook (see app/alerts/destinations.py).
    `public_json` holds the non-secret settings; `secret_enc` holds the encrypted secrets (tokens, passwords, webhook addresses)."""
    __tablename__ = "alert_destinations"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    kind: Mapped[str] = mapped_column(String(12))                         # jira | servicenow | zoho_desk | webhook | slack | teams
    name: Mapped[str] = mapped_column(String(80))
    public_json: Mapped[str] = mapped_column(Text, default="{}")
    secret_enc: Mapped[str] = mapped_column(Text, default="")
    min_severity: Mapped[str] = mapped_column(String(8), default="high")
    modules: Mapped[str] = mapped_column(String(200), default="")         # comma separated module names
    enabled: Mapped[bool] = mapped_column(default=True)
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(40), nullable=True)   # reason code only
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AlertDelivery(Base):
    """One alert for one finding to one destination (an outbox row: queued, then sent or failed). Holds ids and a reason code only."""
    __tablename__ = "alert_deliveries"
    __table_args__ = (Index("ix_alertdel_status", "status", "id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    destination_id: Mapped[int] = mapped_column(ForeignKey("alert_destinations.id"), index=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("security_findings.id"), nullable=True)   # empty for a test message
    mode: Mapped[str] = mapped_column(String(8), default="instant")      # instant | digest | test
    status: Mapped[str] = mapped_column(String(8), default="queued")     # queued | sent | failed
    attempts: Mapped[int] = mapped_column(default=0)
    external_ref: Mapped[str | None] = mapped_column(String(80), nullable=True)   # e.g. the ticket number
    reason: Mapped[str | None] = mapped_column(String(40), nullable=True)
    next_try_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PriceEntry(Base):
    """One public list price (not customer data). Filled by the monthly `refresh-prices` job from the AWS Pricing API."""
    __tablename__ = "price_entries"
    __table_args__ = (UniqueConstraint("provider", "region", "sku"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(8), default="aws")
    region: Mapped[str] = mapped_column(String(24))
    sku: Mapped[str] = mapped_column(String(80))                           # ec2:<type>:linux | ebs:<volume type> | eip:address
    unit: Mapped[str] = mapped_column(String(10))                          # Hrs | GB-Mo
    usd: Mapped[float] = mapped_column(Float)
    source: Mapped[str] = mapped_column(String(20), default="aws_pricing_api")
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class PriceRefresh(Base):
    """One run of the monthly price refresh: what worked, what failed (reason codes only)."""
    __tablename__ = "price_refreshes"
    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(8), default="aws")
    status: Mapped[str] = mapped_column(String(8))                         # ok | partial | failed
    regions_ok: Mapped[str] = mapped_column(String(400), default="")
    regions_failed: Mapped[str] = mapped_column(String(400), default="")
    prices_stored: Mapped[int] = mapped_column(default=0)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class CostSnapshot(Base):
    """The expected monthly cost of what was running at one cost scan (an estimate from list prices, with AWS's own figures beside it)."""
    __tablename__ = "cost_snapshots"
    __table_args__ = (Index("ix_costsnap_tenant", "tenant_id", "provider", "account_ref", "id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    provider: Mapped[str] = mapped_column(String(8))
    account_ref: Mapped[str] = mapped_column(String(80), default="")
    scan_id: Mapped[int | None] = mapped_column(nullable=True)
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    currency: Mapped[str] = mapped_column(String(3), default="USD")
    estimate_total: Mapped[float] = mapped_column(Float, default=0.0)
    unknown_lines: Mapped[int] = mapped_column(default=0)
    last_month: Mapped[float | None] = mapped_column(Float, nullable=True)
    forecast: Mapped[float | None] = mapped_column(Float, nullable=True)
    price_date: Mapped[str] = mapped_column(String(10), default="")
    reason: Mapped[str | None] = mapped_column(String(200), nullable=True)        # codes for parts that could not be read


class CostLine(Base):
    __tablename__ = "cost_lines"
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("cost_snapshots.id"), index=True)
    service: Mapped[str] = mapped_column(String(60))
    region: Mapped[str] = mapped_column(String(24), default="")
    count: Mapped[int] = mapped_column(default=0)
    monthly_usd: Mapped[float | None] = mapped_column(Float, nullable=True)       # empty = price not known
    basis: Mapped[str] = mapped_column(String(200), default="")
    items: Mapped[str] = mapped_column(String(400), default="")                    # a few resource ids, comma separated


class OutboundMessage(Base):
    """An email to one person from EsySecure Watch (outbox: queued, then sent or failed). Subject and body are non-secret text built when it was queued."""
    __tablename__ = "outbound_messages"
    __table_args__ = (Index("ix_outmsg_status", "status", "id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    event: Mapped[str] = mapped_column(String(40))
    action_id: Mapped[int | None] = mapped_column(nullable=True)
    subject: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(8), default="queued")      # queued | sent | failed
    reason: Mapped[str | None] = mapped_column(String(80), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
