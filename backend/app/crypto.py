"""Symmetric encryption for integration credentials (Slack bot tokens, M365/Google config).

The key comes only from the environment. Errors never include key or plaintext material.
"""
import os

from cryptography.fernet import Fernet, InvalidToken, MultiFernet


class CryptoError(Exception):
    pass


def _keys() -> list[str]:
    # ENCRYPTION_KEY is preferred; the old Slack-specific name remains a fallback.
    raw = os.environ.get("ENCRYPTION_KEY") or os.environ.get("SLACK_TOKEN_ENCRYPTION_KEY", "")
    return [k.strip() for k in raw.split(",") if k.strip()]


def _multi() -> MultiFernet:
    """ENCRYPTION_KEY may hold several keys separated by commas, newest first: new data is encrypted with the
    first, old data is still readable with any. That is how a key is rotated without downtime
    (see docs/runbook.md and `python -m app.jobs reencrypt`)."""
    keys = _keys()
    if not keys:
        raise CryptoError("encryption key is not configured")
    try:
        return MultiFernet([Fernet(k.encode()) for k in keys])
    except (ValueError, TypeError):
        raise CryptoError("encryption key is invalid") from None


def _fernet() -> MultiFernet:
    return _multi()


def encrypt(plaintext: str) -> str:
    return _multi().encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str) -> str:
    try:
        return _multi().decrypt(ciphertext.encode()).decode()
    except InvalidToken:
        raise CryptoError("cannot decrypt value") from None


def uses_primary_key(ciphertext: str) -> bool:
    """True if the value is already encrypted with the first (newest) key."""
    keys = _keys()
    if not keys:
        raise CryptoError("encryption key is not configured")
    try:
        Fernet(keys[0].encode()).decrypt(ciphertext.encode())
        return True
    except InvalidToken:
        return False
    except (ValueError, TypeError):
        raise CryptoError("encryption key is invalid") from None


def rotate(ciphertext: str) -> str:
    """The same plaintext encrypted with the newest key (works for values under any listed key)."""
    try:
        return _multi().rotate(ciphertext.encode()).decode()
    except InvalidToken:
        raise CryptoError("cannot decrypt value") from None


def encrypt_bytes(data: bytes) -> bytes:
    return _fernet().encrypt(data)


def decrypt_bytes(data: bytes) -> bytes:
    try:
        return _fernet().decrypt(data)
    except InvalidToken:
        raise CryptoError("cannot decrypt value") from None
