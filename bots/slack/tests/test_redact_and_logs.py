import logging

import pytest
from cryptography.fernet import Fernet

from it_slack_bot import crypto
from it_slack_bot.core import Bot
from it_slack_bot.redact import redact
from tests.fakes import FakeBackend, FakeGateway, gateways


@pytest.mark.parametrize("text,secret", [
    ("my password is hunter2", "hunter2"),
    ("password: S3cret!", "S3cret!"),
    ("api key = abcd1234", "abcd1234"),
    ("use xoxb-123-456-abc please", "xoxb-123"),
    ("AKIAABCDEFGHIJKLMNOP leaked", "AKIAABCDEFGHIJKLMNOP"),
    ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"),
])
def test_redact_removes_secret(text, secret):
    assert secret not in redact(text)


def test_redact_keeps_normal_requests_readable():
    t = "I forgot my password and can't log in"
    assert redact(t) == t


def test_crypto_errors_do_not_leak(monkeypatch):
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", "bad-key-value")
    with pytest.raises(crypto.CryptoError) as e:
        crypto.decrypt("whatever")
    assert "bad-key-value" not in str(e.value)
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode())
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt("not-a-token")


def test_nothing_secret_logged(caplog):
    caplog.set_level(logging.DEBUG)
    gw = FakeGateway({"U": "emp@x.com"}, fail_post=True)
    be = FakeBackend()
    bot = Bot(be, gateways({"T_A": gw}))
    bot.handle_text("T_A", "U", "my password is hunter2")
    be.pending = [{"id": 1, "team_id": "T_A", "event": "resolved", "recipient_email": "emp@x.com",
                   "ticket_id": 1, "action_id": None}]
    bot.deliver_notifications()
    assert "hunter2" not in caplog.text
