"""What a source hands back for one key. `external_id` is used to build the stored hash and masked label and is never stored."""
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class KeyRecord:
    source: str                       # aws_iam | m365_apps | google_apps
    external_id: str
    label: str                        # already masked, safe to show and store
    name: str
    kind: str                         # access_key | app_credential | oauth_app
    created: datetime | None
    last_used: datetime | None
    privilege: str = "normal"         # normal | broad | admin
    privilege_detail: str = ""
    active: bool = True


def mask(identifier: str) -> str:
    """AKIAIOSFODNN7EXAMPLE -> AKIA...MPLE. Short ids are shown as ...last4 so no full identifier is ever kept."""
    s = identifier.strip()
    return f"{s[:4]}...{s[-4:]}" if len(s) >= 12 else f"...{s[-4:]}"
