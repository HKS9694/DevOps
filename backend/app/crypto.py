"""Symmetric encryption for integration credentials (Slack bot tokens, later M365/Google).

The key comes only from the environment. Errors never include key or plaintext material.
"""
import os

from cryptography.fernet import Fernet, InvalidToken


class CryptoError(Exception):
    pass


def _fernet() -> Fernet:
    key = os.environ.get("SLACK_TOKEN_ENCRYPTION_KEY", "")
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
