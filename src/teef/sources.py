"""Open a package source (folder, ZIP archive, or bare manifest) without trusting it.

Package bytes are read into memory and never written to disk. Archive rules are checked
before any entry data is read, and limits are enforced throughout (TEEF-ARC-07).
"""

import os
from dataclasses import dataclass, field
from pathlib import Path

from .context import Limits
from .findings import Finding

MANIFEST = "manifest.json"
ZIP_MAGIC = b"PK\x03\x04"


@dataclass
class RawPackage:
    """What was read from a source, before the manifest is parsed."""

    manifest_bytes: bytes | None = None
    files: dict[str, bytes] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def error(self, rule_id: str, message: str) -> None:
        self.findings.append(Finding(rule_id, "error", message, None))


def _is_link(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


def _open_folder(root: Path, limits: Limits) -> RawPackage:
    raw = RawPackage()
    regular: list[tuple[str, Path]] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(current)
        for name in list(dirnames):
            if _is_link(base / name):
                dirnames.remove(name)
                rel = (base / name).relative_to(root).as_posix()
                raw.error("TEEF-ARC-04", f"{rel!r} is a link, not a folder")
        for name in filenames:
            path = base / name
            rel = path.relative_to(root).as_posix()
            if _is_link(path):
                raw.error("TEEF-ARC-04", f"{rel!r} is a link, not a file")
            elif path.is_file():
                regular.append((rel, path))

    if len(regular) > limits.max_entries:
        raw.error("TEEF-ARC-07", f"{len(regular)} files exceed the limit of {limits.max_entries}")
        return raw
    total = sum(path.stat().st_size for _, path in regular)
    if total > limits.max_expanded_bytes:
        raw.error(
            "TEEF-ARC-07", f"{total} bytes in total exceed the limit of {limits.max_expanded_bytes}"
        )
        return raw

    for rel, path in sorted(regular):
        data = path.read_bytes()
        if rel == MANIFEST:
            raw.manifest_bytes = data
        else:
            raw.files[rel] = data
    if raw.manifest_bytes is None:
        raw.error("TEEF-PKG-04", "no manifest.json at the package root")
    return raw


def _open_bare_manifest(path: Path, limits: Limits) -> RawPackage:
    raw = RawPackage()
    size = path.stat().st_size
    if size > limits.max_archive_bytes:
        raw.error("TEEF-ARC-07", f"{size} bytes exceed the limit of {limits.max_archive_bytes}")
        return raw
    raw.manifest_bytes = path.read_bytes()
    return raw


def _open_zip(path: Path, limits: Limits) -> RawPackage:
    raise NotImplementedError


def open_source(path: Path, limits: Limits) -> RawPackage:
    """Read a folder, ZIP archive, or bare manifest. Raises FileNotFoundError if missing."""
    if not path.exists():
        raise FileNotFoundError(f"no such file or folder: {path}")
    if path.is_dir():
        return _open_folder(path, limits)
    with path.open("rb") as handle:
        magic = handle.read(len(ZIP_MAGIC))
    if magic == ZIP_MAGIC:
        return _open_zip(path, limits)
    return _open_bare_manifest(path, limits)
