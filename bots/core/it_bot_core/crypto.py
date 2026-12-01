"""Decrypts credentials stored (encrypted) by the backend. Errors never include key material."""
import os

from cryptography.fernet import Fernet, InvalidToken, MultiFernet


class CryptoError(Exception):
    pass


def decrypt(ciphertext: str) -> str:
    # Same rules as the backend: ENCRYPTION_KEY (or the older Slack-specific name) may list several keys
    # separated by commas, newest first; any of them can decrypt, which is what makes rotation seamless.
    raw = os.environ.get("ENCRYPTION_KEY") or os.environ.get("SLACK_TOKEN_ENCRYPTION_KEY", "")
    keys = [k.strip() for k in raw.split(",") if k.strip()]
    if not keys:
        raise CryptoError("encryption key is not configured")
    try:
        return MultiFernet([Fernet(k.encode()) for k in keys]).decrypt(ciphertext.encode()).decode()
    except (InvalidToken, ValueError, TypeError):
        raise CryptoError("cannot decrypt value") from None
