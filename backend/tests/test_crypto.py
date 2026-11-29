import pytest
from cryptography.fernet import Fernet

from app import crypto


@pytest.fixture()
def key(monkeypatch):
    k = Fernet.generate_key().decode()
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", k)
    return k


def test_roundtrip_and_not_plaintext(key):
    ct = crypto.encrypt("xoxb-secret-token")
    assert "xoxb" not in ct
    assert crypto.decrypt(ct) == "xoxb-secret-token"


def test_missing_key(monkeypatch):
    monkeypatch.delenv("SLACK_TOKEN_ENCRYPTION_KEY", raising=False)
    with pytest.raises(crypto.CryptoError):
        crypto.encrypt("x")


def test_invalid_key_error_does_not_leak(monkeypatch):
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", "not-a-valid-key")
    with pytest.raises(crypto.CryptoError) as e:
        crypto.encrypt("x")
    assert "not-a-valid-key" not in str(e.value)


def test_wrong_key_cannot_decrypt(key, monkeypatch):
    ct = crypto.encrypt("xoxb-secret-token")
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode())
    with pytest.raises(crypto.CryptoError) as e:
        crypto.decrypt(ct)
    assert "xoxb" not in str(e.value)


def test_encryption_key_preferred_over_legacy_name(monkeypatch):
    new, old = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    monkeypatch.setenv("ENCRYPTION_KEY", new)
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", old)
    ct = crypto.encrypt("v")
    assert Fernet(new.encode()).decrypt(ct.encode()) == b"v"


def test_legacy_key_name_still_works(monkeypatch):
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    monkeypatch.setenv("SLACK_TOKEN_ENCRYPTION_KEY", Fernet.generate_key().decode())
    assert crypto.decrypt(crypto.encrypt("v")) == "v"
