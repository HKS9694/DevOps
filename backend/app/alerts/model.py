"""What a connector is given and what it can say back. No network code here, so tests and fakes stay simple."""
from dataclasses import dataclass, field
from typing import Protocol

RETRY = {"timeout", "unreachable", "rate_limited", "server_error"}        # worth another try; everything else is a stop


class SendError(Exception):
    """A delivery failed. `code` is a short reason code (never text from the other system, never a secret)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code

    @property
    def retry(self) -> bool:
        return self.code in RETRY


@dataclass(frozen=True)
class Config:
    kind: str
    public: dict
    secret: dict = field(repr=False)          # tokens, passwords, webhook addresses: never printed


@dataclass(frozen=True)
class Alert:
    """The message. Titles and ids an admin may see; never secrets, resource contents or breach data."""
    severity: str
    title: str
    module: str
    why: str
    link: str
    finding_id: int | None
    test: bool = False


class Connector(Protocol):
    def send(self, cfg: Config, alert: Alert) -> str | None:
        """Deliver the alert. Return a reference (for example a ticket number) or None. Raise SendError on failure."""
        ...


class FakeConnector:
    """For tests: records what it was given and fails on demand."""

    def __init__(self):
        self.sent: list[tuple[Config, Alert]] = []
        self.fail: list[str] = []                 # codes to raise, one per call, oldest first
        self.seq = 0

    def send(self, cfg: Config, alert: Alert) -> str | None:
        if self.fail:
            raise SendError(self.fail.pop(0))
        self.sent.append((cfg, alert))
        self.seq += 1
        return f"FAKE-{self.seq}" if cfg.kind in ("jira", "servicenow", "zoho_desk") else None
