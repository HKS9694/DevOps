"""Symmetric encryption for integration credentials (Slack bot tokens, M365/Google config).

The key comes only from the environment. Errors never include key or plaintext material.
"""
import os

from cryptography.fernet import Fernet, InvalidToken


class CryptoError(Exception):
    pass


def _fernet() -> Fernet:
    # ENCRYPTION_KEY is preferred; the old Slack-specific name remains a fallback.
    key = os.environ.get("ENCRYPTION_KEY") or os.environ.get("SLACK_TOKEN_ENCRYPTION_KEY", "")
    if not key:
        raise CryptoError("encryption key is not configured")
    try:
        return Fernet(key.encode())
    except (ValueError, TypeError):
        raise CryptoError("encryption key is invalid") from None


def encrypt(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode()).decode()


def decrypt(ciphertext: str) -> str:
    try:
        return _fernet().decrypt(ciphertext.encode()).decode()
    except InvalidToken:
        raise CryptoError("cannot decrypt value") from None


def encrypt_bytes(data: bytes) -> bytes:
    return _fernet().encrypt(data)


def decrypt_bytes(data: bytes) -> bytes:
    try:
        return _fernet().decrypt(data)
    except InvalidToken:
        raise CryptoError("cannot decrypt value") from None
