"""Structured JSON logging with request IDs. Secrets are redacted before output."""
import json
import logging
import os
import re
from contextvars import ContextVar

request_id_var: ContextVar[str] = ContextVar("request_id", default="-")

_SECRET_PATTERNS = [
    re.compile(r"itk_[A-Za-z0-9_\-]+"),  # our tenant API keys
    re.compile(r"(?i)(x-api-key|x-admin-token|authorization|password|secret|token)"
               r"([\"'\s:=]+)([^\s\"',}]+)"),
]


def redact(text: str) -> str:
    text = _SECRET_PATTERNS[0].sub("[REDACTED]", text)
    return _SECRET_PATTERNS[1].sub(lambda mt: f"{mt.group(1)}{mt.group(2)}[REDACTED]", text)


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {"ts": self.formatTime(record), "level": record.levelname,
                "logger": record.name, "msg": redact(record.getMessage()),
                "request_id": request_id_var.get()}
        for k in ("method", "path", "status"):
            if hasattr(record, k):
                data[k] = getattr(record, k)
        if record.exc_info:
            data["exc_type"] = record.exc_info[0].__name__  # no message: may hold secrets
        return json.dumps(data)


def setup_logging() -> None:
    # httpx logs every request URL at INFO (Graph URLs carry user emails): keep it quiet.
    for noisy in ("httpx", "httpx2", "httpcore", "anthropic"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    root = logging.getLogger()
    if any(getattr(h, "_app_json", False) for h in root.handlers):
        return
    handler = logging.StreamHandler()
    handler._app_json = True
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RedactFilter())
    root.addHandler(handler)
    root.setLevel(os.environ.get("LOG_LEVEL", "INFO"))
