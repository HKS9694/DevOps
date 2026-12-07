"""The real connectors for alert destinations. Added kind by kind; a kind without one here is "not available" and its alerts wait."""
from app.alerts.model import Connector


def build_connectors() -> dict[str, Connector]:
    return {}
