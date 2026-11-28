import hashlib
import secrets


def new_api_key() -> str:
    return "itk_" + secrets.token_urlsafe(32)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()
