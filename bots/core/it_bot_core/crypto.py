"""Decrypts credentials stored (encrypted) by the backend. Errors never include key material."""
import os

from cryptography.fernet import Fernet, InvalidToken


class CryptoError(Exception):
    pass


def decrypt(ciphertext: str) -> str:
    # Same precedence as the backend: ENCRYPTION_KEY, then the older Slack-specific name.
    key = os.environ.get("ENCRYPTION_KEY") or os.environ.get("SLACK_TOKEN_ENCRYPTION_KEY", "")
    if not key:
        raise CryptoError("encryption key is not configured")
    try:
        return Fernet(key.encode()).decrypt(ciphertext.encode()).decode()
    except (InvalidToken, ValueError, TypeError):
        raise CryptoError("cannot decrypt value") from None
