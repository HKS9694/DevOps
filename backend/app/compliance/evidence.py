"""Evidence files for controls: validation, virus scanning and storage behind interfaces.

Rules (each has a test): the type is decided from the file's content, never from its name or the
client's content-type; size and zip-expansion are capped; a file is stored only after a clean scan and
the scan fails closed (scanner missing or down means rejected, nothing stored); object keys are random,
the user's file name is only ever a sanitised display label; files are encrypted at rest (S3 SSE-KMS, or
Fernet for the local store)."""
import io
import os
import re
import secrets
import socket
import struct
import zipfile
from pathlib import Path
from typing import Protocol

from app import crypto

MAX_BYTES_DEFAULT = 10 * 1024 * 1024
MAX_ZIP_ENTRIES = 2000
MAX_ZIP_UNCOMPRESSED = 100 * 1024 * 1024


def max_bytes() -> int:
    try:
        return max(1024, int(float(os.environ.get("COMPLIANCE_MAX_UPLOAD_MB", "10")) * 1024 * 1024))
    except ValueError:
        return MAX_BYTES_DEFAULT


class EvidenceError(Exception):
    """kind: too_large | unsupported_type | empty | unsafe"""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class StoreError(Exception):
    """reason: unavailable | not_found"""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class ScanUnavailable(Exception):
    pass


# ---------------------------------------------------------------- type detection
CONTROL_BYTES = bytes(set(range(32)) - {9, 10, 12, 13}) + b"\x7f"
TYPES = {   # detected type -> (extension, content type served on download)
    "pdf": ("pdf", "application/pdf"), "png": ("png", "image/png"), "jpeg": ("jpg", "image/jpeg"),
    "docx": ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    "xlsx": ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    "text": ("txt", "text/plain; charset=utf-8"),
}


def detect_type(data: bytes) -> str:
    """Raises EvidenceError for empty, oversized or unsupported content."""
    if not data:
        raise EvidenceError("empty")
    if len(data) > max_bytes():
        raise EvidenceError("too_large")
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"PK\x03\x04"):
        return _office_type(data)
    if data.translate(None, CONTROL_BYTES) == data:       # no control bytes: printable text and ordinary whitespace only
        try:
            data.decode("utf-8")
            return "text"
        except UnicodeDecodeError:
            pass
    raise EvidenceError("unsupported_type")


def _office_type(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
            if len(infos) > MAX_ZIP_ENTRIES or sum(i.file_size for i in infos) > MAX_ZIP_UNCOMPRESSED:
                raise EvidenceError("unsafe")                    # zip-bomb guard
            names = {i.filename for i in infos}
    except zipfile.BadZipFile:
        raise EvidenceError("unsupported_type") from None
    if "[Content_Types].xml" in names and any(n.startswith("word/") for n in names):
        return "docx"
    if "[Content_Types].xml" in names and any(n.startswith("xl/") for n in names):
        return "xlsx"
    raise EvidenceError("unsupported_type")


def display_name(raw: str, detected: str) -> str:
    """A safe label: no path, no control or exotic characters, and the extension of the detected type."""
    base = re.split(r"[\\/]", raw or "")[-1]
    stem = base.rsplit(".", 1)[0] if "." in base else base
    stem = re.sub(r"[^\w .()-]", "_", stem, flags=re.ASCII).strip(" ._")[:80] or "evidence"
    return f"{stem}.{TYPES[detected][0]}"


def new_key(tenant_id: int) -> str:
    return f"evidence/{tenant_id}/{secrets.token_hex(16)}"


# ---------------------------------------------------------------- virus scanning
class VirusScanner(Protocol):
    def scan(self, data: bytes) -> bool:
        """True if clean, False if infected. Raises ScanUnavailable if it cannot tell."""


class ClamdScanner:
    """ClamAV daemon over TCP using the INSTREAM command. Written from clamd's protocol description
    and tested against a stand-in server, not a real clamd."""

    def __init__(self, host: str, port: int = 3310, timeout: float = 30.0):
        self._addr, self._timeout = (host, port), timeout

    def scan(self, data: bytes) -> bool:
        try:
            with socket.create_connection(self._addr, timeout=self._timeout) as s:
                s.sendall(b"zINSTREAM\0")
                for i in range(0, len(data), 65536):
                    chunk = data[i:i + 65536]
                    s.sendall(struct.pack("!I", len(chunk)) + chunk)
                s.sendall(struct.pack("!I", 0))
                reply = b""
                while not reply.endswith(b"\0") and len(reply) < 1024:
                    part = s.recv(1024)
                    if not part:
                        break
                    reply += part
        except OSError:
            raise ScanUnavailable from None
        text = reply.rstrip(b"\0").decode("ascii", "replace").strip()
        if text.endswith("OK"):
            return True
        if text.endswith("FOUND"):
            return False
        raise ScanUnavailable                                     # ERROR, size limit, empty reply...


# ---------------------------------------------------------------- storage
class ObjectStore(Protocol):
    def put(self, key: str, data: bytes) -> None: ...
    def get(self, key: str) -> bytes: ...
    def delete(self, key: str) -> None: ...


class FileStore:
    """Local development: Fernet-encrypted files under one directory (key from ENCRYPTION_KEY)."""

    def __init__(self, directory: str):
        self._root = Path(directory).resolve()

    def _path(self, key: str) -> Path:
        p = (self._root / key).resolve()
        if self._root not in p.parents:
            raise StoreError("unavailable")
        return p

    def put(self, key, data):
        p = self._path(key)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(crypto.encrypt_bytes(data))
        except OSError:
            raise StoreError("unavailable") from None

    def get(self, key):
        try:
            return crypto.decrypt_bytes(self._path(key).read_bytes())
        except FileNotFoundError:
            raise StoreError("not_found") from None
        except OSError:
            raise StoreError("unavailable") from None

    def delete(self, key):
        try:
            self._path(key).unlink(missing_ok=True)
        except OSError:
            raise StoreError("unavailable") from None


class S3Store:
    """Private bucket, server-side encryption with a KMS key. `client` is injectable for tests."""

    def __init__(self, bucket: str, kms_key_id: str = "", client=None):
        self._bucket, self._kms = bucket, kms_key_id
        if client is None:
            import boto3
            from botocore.config import Config
            client = boto3.client("s3", config=Config(connect_timeout=5, read_timeout=30, retries={"max_attempts": 3}))
        self._s3 = client

    def put(self, key, data):
        extra = {"ServerSideEncryption": "aws:kms", **({"SSEKMSKeyId": self._kms} if self._kms else {})}
        try:
            self._s3.put_object(Bucket=self._bucket, Key=key, Body=data, **extra)
        except Exception:  # noqa: BLE001 - reason code only; botocore text can contain bucket and request ids
            raise StoreError("unavailable") from None

    def get(self, key):
        try:
            return self._s3.get_object(Bucket=self._bucket, Key=key)["Body"].read()
        except Exception as e:  # noqa: BLE001
            code = getattr(e, "response", {}).get("Error", {}).get("Code", "")
            raise StoreError("not_found" if code in ("NoSuchKey", "404") else "unavailable") from None

    def delete(self, key):
        try:
            self._s3.delete_object(Bucket=self._bucket, Key=key)
        except Exception:  # noqa: BLE001
            raise StoreError("unavailable") from None
