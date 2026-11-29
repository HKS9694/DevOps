"""LLM access behind an interface. Tests use a fake; production uses the Anthropic SDK.

The model is only ever asked for JSON that matches a schema; callers validate it again. Errors carry
a short reason code and token counts, never the prompt, the response text or credentials.
"""
import json
from dataclasses import dataclass
from typing import Protocol

from app import ai_config


class LLMError(Exception):
    """reason: timeout | rate_limited | auth | error | refusal | truncated | invalid_json"""

    def __init__(self, reason: str, input_tokens: int = 0, output_tokens: int = 0):
        super().__init__(reason)
        self.reason = reason
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens


@dataclass(frozen=True)
class LLMResult:
    data: dict
    input_tokens: int
    output_tokens: int
    model: str


class LLMClient(Protocol):
    model: str

    def complete_json(self, system: str, user: str, schema: dict,
                      max_tokens: int = 1024) -> LLMResult: ...


class AnthropicLLM:
    """Messages API with structured outputs (output_config.format). No tools, no forced
    tool_choice, no thinking parameter: the same request works across current models."""

    def __init__(self, model: str | None = None, timeout: float | None = None, client=None):
        import anthropic
        self._anthropic = anthropic
        self.model = model or ai_config.model()
        # The SDK retries by default; we must stay inside a small latency budget, so no retries.
        self._client = client or anthropic.Anthropic(
            max_retries=0, timeout=timeout or ai_config.timeout_seconds())

    def complete_json(self, system: str, user: str, schema: dict,
                      max_tokens: int = 1024) -> LLMResult:
        a = self._anthropic
        reason = None
        resp = None
        try:
            resp = self._client.messages.create(
                model=self.model, max_tokens=max_tokens, system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": "low",
                               "format": {"type": "json_schema", "schema": schema}})
        except a.APITimeoutError:
            reason = "timeout"
        except a.RateLimitError:
            reason = "rate_limited"
        except a.AuthenticationError:
            reason = "auth"
        except (a.APIConnectionError, a.APIStatusError):
            reason = "error"
        if reason:  # raised outside the except block: no __context__ keeps the SDK error
            raise LLMError(reason)  # (and with it the API's response body) reachable
        tin, tout = resp.usage.input_tokens, resp.usage.output_tokens
        if resp.stop_reason == "refusal":
            raise LLMError("refusal", tin, tout)
        if resp.stop_reason == "max_tokens":
            raise LLMError("truncated", tin, tout)
        text = next((b.text for b in resp.content if b.type == "text"), None)
        try:
            data = json.loads(text) if text else None
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise LLMError("invalid_json", tin, tout)
        return LLMResult(data, tin, tout, self.model)
