"""Canonical manifest bytes and a deterministic ZIP layout."""

import io
import json
import stat
import zipfile
from collections.abc import Mapping
from typing import Any

FIXED_TIME = (1980, 1, 1, 0, 0, 0)
UNIX = 3


def manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Return the manifest as indented UTF-8 JSON without a byte order mark (TEEF-PKG-02)."""
    return (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _entry(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
    info.create_system = UNIX
    info.compress_type = zipfile.ZIP_STORED
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    return info


def zip_bytes(manifest: bytes, files: Mapping[str, bytes]) -> bytes:
    """Return a ZIP with manifest.json first, then the files sorted by path.

    Entries are stored uncompressed with a fixed timestamp and permissions, so the same
    input always gives the same bytes.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(_entry("manifest.json"), manifest)
        for path in sorted(files):
            archive.writestr(_entry(path), files[path])
    return buffer.getvalue()
