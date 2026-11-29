"""The real AnthropicLLM adapter against a mocked HTTP transport (never the real API)."""
import json

import anthropic
import httpx2
import pytest

from app.llm import AnthropicLLM, LLMError

SCHEMA = {"type": "object", "properties": {"a": {"type": "integer"}}, "required": ["a"],
          "additionalProperties": False}
KEY = "sk-ant-test-key-123"


def message(text='{"a": 1}', stop="end_turn", tin=12, tout=5, blocks=None):
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-haiku-5-5",
            "content": blocks if blocks is not None else [{"type": "text", "text": text}],
            "stop_reason": stop, "stop_sequence": None,
            "usage": {"input_tokens": tin, "output_tokens": tout}}


def error(status, kind):
    return httpx2.Response(status, json={"type": "error",
                                         "error": {"type": kind, "message": "secret detail"}})


def adapter(handler, **kw):
    client = anthropic.Anthropic(
        api_key=KEY, max_retries=0, timeout=2.0,
        http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handler)))
    return AnthropicLLM(model="claude-haiku-5-5", client=client, **kw)


def call(llm):
    return llm.complete_json("SYSTEM TEXT", "USER TEXT", SCHEMA, max_tokens=300)


def test_success_parses_json_and_reports_tokens():
    res = call(adapter(lambda r: httpx2.Response(200, json=message(tin=111, tout=22))))
    assert res.data == {"a": 1} and (res.input_tokens, res.output_tokens) == (111, 22)
    assert res.model == "claude-haiku-5-5"


def test_request_shape_is_minimal_and_safe():
    seen = {}

    def h(req):
        seen["body"] = json.loads(req.read())
        seen["key"] = req.headers.get("x-api-key") or req.headers.get("authorization", "")
        seen["calls"] = seen.get("calls", 0) + 1
        return httpx2.Response(200, json=message())
    call(adapter(h))
    body = seen["body"]
    assert body["model"] == "claude-haiku-5-5" and body["max_tokens"] == 300
    assert body["system"] == "SYSTEM TEXT"
    assert body["messages"] == [{"role": "user", "content": "USER TEXT"}]
    assert body["output_config"] == {"effort": "low",
                                     "format": {"type": "json_schema", "schema": SCHEMA}}
    # no tools, no forced tool use, no sampling or thinking params: works across current models
    for forbidden in ("tools", "tool_choice", "temperature", "top_p", "top_k", "thinking"):
        assert forbidden not in body
    assert KEY in seen["key"]  # credentials travel only in the request header


def test_no_sdk_retries_keep_us_inside_the_latency_budget():
    n = []

    def h(req):
        n.append(1)
        return error(500, "api_error")
    with pytest.raises(LLMError):
        call(adapter(h))
    assert len(n) == 1


@pytest.mark.parametrize("status,kind,reason", [
    (429, "rate_limit_error", "rate_limited"),
    (401, "authentication_error", "auth"),
    (500, "api_error", "error"),
    (529, "overloaded_error", "error"),
    (400, "invalid_request_error", "error"),
])
def test_http_errors_map_to_reason_codes(status, kind, reason):
    with pytest.raises(LLMError) as e:
        call(adapter(lambda r: error(status, kind)))
    assert e.value.reason == reason


def test_timeout_and_connection_errors():
    def slow(req):
        raise httpx2.ReadTimeout("slow", request=req)

    def down(req):
        raise httpx2.ConnectError("refused", request=req)
    with pytest.raises(LLMError) as e:
        call(adapter(slow))
    assert e.value.reason == "timeout"
    with pytest.raises(LLMError) as e:
        call(adapter(down))
    assert e.value.reason == "error"


def test_refusal_and_truncation_are_errors_but_tokens_are_kept():
    with pytest.raises(LLMError) as e:
        call(adapter(lambda r: httpx2.Response(200, json=message("", "refusal", 40, 3))))
    assert (e.value.reason, e.value.input_tokens, e.value.output_tokens) == ("refusal", 40, 3)
    with pytest.raises(LLMError) as e:
        call(adapter(lambda r: httpx2.Response(200, json=message('{"a":', "max_tokens", 40, 300))))
    assert e.value.reason == "truncated" and e.value.output_tokens == 300


@pytest.mark.parametrize("text", ["not json", "[1, 2]", '"a string"', "null", ""])
def test_non_object_json_is_invalid(text):
    with pytest.raises(LLMError) as e:
        call(adapter(lambda r: httpx2.Response(200, json=message(text, tin=7, tout=2))))
    assert e.value.reason == "invalid_json" and e.value.input_tokens == 7


def test_response_without_text_block_is_invalid():
    blocks = [{"type": "thinking", "thinking": "", "signature": "x"}]
    with pytest.raises(LLMError) as e:
        call(adapter(lambda r: httpx2.Response(200, json=message(blocks=blocks))))
    assert e.value.reason == "invalid_json"


def test_errors_never_contain_prompt_response_or_key():
    def h(req):
        return httpx2.Response(200, json=message("not json SECRET-OUTPUT"))
    with pytest.raises(LLMError) as e:
        call(adapter(h))
    assert e.value.__context__ is None and e.value.__cause__ is None
    text = repr(e.value) + str(e.value)
    for leak in ("SECRET-OUTPUT", "USER TEXT", "SYSTEM TEXT", KEY):
        assert leak not in text
    with pytest.raises(LLMError) as e:
        call(adapter(lambda r: error(500, "api_error")))
    assert e.value.__context__ is None and e.value.__cause__ is None  # nothing to walk into
    assert "secret detail" not in repr(e.value)
