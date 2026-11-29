"""AI settings, read from the environment at call time (so tests and deployments can change them)."""
import os

DEFAULT_MODEL = "claude-haiku-5-5"


def _float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return default


def llm_enabled() -> bool:
    """Global kill switch. Off by default; a tenant must also opt in."""
    return os.environ.get("LLM_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")


def model() -> str:
    return os.environ.get("LLM_MODEL", "").strip() or DEFAULT_MODEL


def timeout_seconds() -> float:
    return max(0.5, _float("LLM_TIMEOUT_SECONDS", 2.0))


def confidence_threshold() -> float:
    return min(1.0, max(0.0, _float("LLM_CONFIDENCE_THRESHOLD", 0.7)))


def monthly_token_cap() -> int:
    return int(_float("LLM_MONTHLY_TOKEN_CAP", 2_000_000))


def price_per_mtok() -> tuple[float, float] | None:
    """(input, output) USD per million tokens, only if configured. We never guess prices."""
    pin, pout = os.environ.get("LLM_PRICE_INPUT_PER_MTOK"), os.environ.get("LLM_PRICE_OUTPUT_PER_MTOK")
    if not pin or not pout:
        return None
    try:
        return float(pin), float(pout)
    except ValueError:
        return None
