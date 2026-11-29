"""External identity providers sit behind an interface; tests use the fake."""
from collections.abc import Callable
from typing import Protocol


class ProviderError(Exception):
    """Raised for any failure talking to an identity provider. The message is a short,
    non-secret reason code (it is written to the audit log)."""


class IdentityProvider(Protocol):
    def send_reset_link(self, email: str) -> None:
        """Send a provider-hosted reset link. Never sets or returns a password."""


class FakeIdentityProvider:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.sent: list[str] = []

    def send_reset_link(self, email: str) -> None:
        if self.fail:
            raise ProviderError("provider unavailable")
        self.sent.append(email)


# (db session, tenant_id) -> provider configured for that tenant; raises ProviderError if none.
ProviderFactory = Callable[..., IdentityProvider]
