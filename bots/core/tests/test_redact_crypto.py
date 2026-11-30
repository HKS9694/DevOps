import pytest
from cryptography.fernet import Fernet

from it_bot_core import crypto
from it_bot_core.redact import redact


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


def test_crypto_roundtrip_and_errors_do_not_leak(monkeypatch):
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("ENCRYPTION_KEY", key)
    assert crypto.decrypt(Fernet(key.encode()).encrypt(b"xoxb-token").decode()) == "xoxb-token"
    monkeypatch.setenv("ENCRYPTION_KEY", "bad-key-value")
    with pytest.raises(crypto.CryptoError) as e:
        crypto.decrypt("whatever")
    assert "bad-key-value" not in str(e.value)
    monkeypatch.setenv("ENCRYPTION_KEY", Fernet.generate_key().decode())
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt("not-a-token")


def test_legacy_key_name_still_works(monkeypatch):
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    key = Fernet.generate_key().decode()
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", key)
    assert crypto.decrypt(Fernet(key.encode()).encrypt(b"v").decode()) == "v"
