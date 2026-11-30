"""Builds the Teams app package (manifest.json + two icons) for one customer's bot.

    python make_manifest.py --app-id <bot app id> --developer "Your company" \
        --website https://example.com --privacy https://example.com/privacy \
        --terms https://example.com/terms --out helpdesk-teams.zip

The icons are plain placeholder squares: replace them with real artwork before publishing.
"""
import argparse
import json
import re
import struct
import sys
import zipfile
import zlib
from pathlib import Path

GUID = re.compile(r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$")
TEMPLATE = Path(__file__).parent / "manifest" / "manifest.template.json"


def _png(size: int, rgba: tuple[int, int, int, int]) -> bytes:
    raw = b"".join(b"\x00" + bytes(rgba) * size for _ in range(size))

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def build_manifest(app_id: str, developer: str, website: str, privacy: str, terms: str,
                   version: str = "1.0.0") -> dict:
    if not GUID.match(app_id):
        raise ValueError("app id must be a GUID")
    for name, url in (("website", website), ("privacy", privacy), ("terms", terms)):
        if not url.startswith("https://"):
            raise ValueError(f"{name} URL must be https")
    text = TEMPLATE.read_text()
    for key, value in {"APP_ID": app_id.lower(), "VERSION": version, "DEVELOPER_NAME": developer,
                       "WEBSITE_URL": website, "PRIVACY_URL": privacy, "TERMS_URL": terms}.items():
        text = text.replace("{{" + key + "}}", json.dumps(value)[1:-1])   # JSON-safe substitution
    return json.loads(text)


def write_package(path: str, manifest: dict) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(manifest, indent=2))
        z.writestr("color.png", _png(192, (30, 64, 175, 255)))
        z.writestr("outline.png", _png(32, (255, 255, 255, 255)))


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app-id", required=True)
    ap.add_argument("--developer", required=True)
    ap.add_argument("--website", required=True)
    ap.add_argument("--privacy", required=True)
    ap.add_argument("--terms", required=True)
    ap.add_argument("--version", default="1.0.0")
    ap.add_argument("--out", default="helpdesk-teams.zip")
    a = ap.parse_args(argv)
    write_package(a.out, build_manifest(a.app_id, a.developer, a.website, a.privacy, a.terms, a.version))
    print(f"wrote {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
