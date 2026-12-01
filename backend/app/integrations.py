"""Identity providers behind an interface; tests use the fake or a fake Graph transport.

Every provider failure is a ProviderError whose message is a short, non-secret reason code
(it is written to the audit log). Never put credentials, tokens or response bodies in it.
"""
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol


class ProviderError(Exception):
    """Any failure talking to an identity provider (message = safe reason code)."""


@dataclass(frozen=True)
class Group:
    id: str
    name: str


@dataclass(frozen=True)
class MfaSummary:
    """Counts only: how many accounts have multi-factor sign-in set up, out of how many. No names."""
    enrolled: int
    total: int


@dataclass(frozen=True)
class ResetInstructions:
    """Where the user completes a reset themselves. Never contains a password."""
    url: str


class IdentityProvider(Protocol):
    def begin_password_reset(self, email: str) -> ResetInstructions: ...
    def get_group(self, group_id: str) -> Group: ...
    def list_user_groups(self, email: str) -> list[Group]: ...
    def add_user_to_group(self, email: str, group_id: str) -> None: ...
    def remove_user_from_group(self, email: str, group_id: str) -> None: ...
    def disable_user(self, email: str) -> None: ...
    def enable_user(self, email: str) -> None: ...
    def revoke_sessions(self, email: str) -> None:
        """Sign the user out everywhere (existing sessions/tokens stop working)."""
    def mfa_summary(self) -> MfaSummary:
        """Read-only counts for readiness evidence (needs an extra read permission, see docs)."""


# (db session, tenant_id) -> provider configured for that tenant; raises ProviderError if none.
ProviderFactory = Callable[..., IdentityProvider]


class FakeIdentityProvider:
    def __init__(self, fail: bool = False, sspr_url: str = "https://aka.ms/sspr"):
        self.fail = fail
        self.sspr_url = sspr_url
        self.sent: list[str] = []                  # password-reset instructions issued
        self.groups: dict[str, str] = {}           # group id -> name
        self.members: dict[str, set[str]] = {}     # group id -> emails
        self.disabled: set[str] = set()
        self.revoked: list[str] = []
        self.mfa = MfaSummary(0, 0)
        self.app_keys: list = []                   # API Key Watch: KeyRecord lists returned to the inventory
        self.oauth_apps: list = []

    def list_app_credentials(self):
        self._check()
        return list(self.app_keys)

    def list_oauth_apps(self):
        self._check()
        return list(self.oauth_apps)

    def _check(self) -> None:
        if self.fail:
            raise ProviderError("fake_failure")

    def begin_password_reset(self, email):
        self._check()
        self.sent.append(email)
        return ResetInstructions(self.sspr_url)

    def get_group(self, group_id):
        self._check()
        if group_id not in self.groups:
            raise ProviderError("group_not_found")
        return Group(group_id, self.groups[group_id])

    def list_user_groups(self, email):
        self._check()
        return [Group(g, self.groups.get(g, g)) for g, m in self.members.items() if email in m]

    def add_user_to_group(self, email, group_id):
        self._check()
        self.members.setdefault(group_id, set()).add(email)

    def remove_user_from_group(self, email, group_id):
        self._check()
        self.members.setdefault(group_id, set()).discard(email)

    def disable_user(self, email):
        self._check()
        self.disabled.add(email)

    def enable_user(self, email):
        self._check()
        self.disabled.discard(email)

    def mfa_summary(self):
        self._check()
        return self.mfa

    def revoke_sessions(self, email):
        self._check()
        self.revoked.append(email)
