"""External identity providers sit behind an interface; tests use the fake."""
from typing import Protocol


class ProviderError(Exception):
    pass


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
