"""Open a package source (folder, ZIP archive, or bare manifest) without trusting it.

Package bytes are read into memory and never written to disk. Archive rules are checked
before any entry data is read, and limits are enforced throughout (TEEF-ARC-07).
"""

import io
import os
import re
import stat
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from joserfc.errors import JoseError
from joserfc.jwk import RSAKey

from .context import Limits
from .findings import Finding
from .jose import JWE_ALG, JWE_CTY, JWE_ENC, decrypt_package, jwe_header, looks_like_jwe
from .rules import RESERVED_NAMES

MANIFEST = "manifest.json"
ZIP_MAGIC = b"PK\x03\x04"
CHUNK = 64 * 1024


@dataclass(frozen=True)
class EncryptionInfo:
    """What a package was encrypted for."""

    kid: str | None


@dataclass
class RawPackage:
    """What was read from a source, before the manifest is parsed."""

    manifest_bytes: bytes | None = None
    files: dict[str, bytes] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    encryption: EncryptionInfo | None = None

    def error(self, rule_id: str, message: str) -> None:
        self.findings.append(Finding(rule_id, "error", message, None))


def _is_link(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)
    return path.is_symlink() or bool(is_junction and is_junction())


def _open_folder(root: Path, limits: Limits, *, with_manifest: bool = True) -> RawPackage:
    """Read a package folder. Without ``with_manifest``, a root manifest.json is ignored."""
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
            elif path.is_file() and (with_manifest or rel != MANIFEST):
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
    if with_manifest and raw.manifest_bytes is None:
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


def _segments(name: str) -> list[str]:
    return re.split(r"[\\/]", name)


def _entry_problem(name: str, info: zipfile.ZipInfo) -> tuple[str, str] | None:
    """Return (rule ID, message) when an entry must be rejected by its name or type alone."""
    if name.startswith(("/", "\\")) or re.match(r"[A-Za-z]:", name):
        return "TEEF-ARC-02", f"entry {name!r} uses an absolute path"
    if ".." in _segments(name):
        return "TEEF-ARC-02", f"entry {name!r} uses path traversal"
    if any(segment.split(".")[0].upper() in RESERVED_NAMES for segment in _segments(name)):
        return "TEEF-ARC-03", f"entry {name!r} uses a reserved device name"
    if stat.S_ISLNK(info.external_attr >> 16):
        return "TEEF-ARC-04", f"entry {name!r} is a symbolic link"
    return None


def _read_zip(data: bytes, limits: Limits, raw: RawPackage) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        if len(infos) > limits.max_entries:
            raw.error(
                "TEEF-ARC-07", f"{len(infos)} entries exceed the limit of {limits.max_entries}"
            )
            return
        declared = sum(info.file_size for info in infos)
        if declared > limits.max_expanded_bytes:
            raw.error(
                "TEEF-ARC-07",
                f"entries declare {declared} bytes, over the limit of {limits.max_expanded_bytes}",
            )
            return

        names = [info.orig_filename for info in infos]
        counts = Counter(names)
        folded: dict[str, set[str]] = {}
        for name in names:
            folded.setdefault(name.casefold(), set()).add(name)

        rejected: set[str] = set()
        for name, info in zip(names, infos, strict=True):
            problem = _entry_problem(name, info)
            if problem is not None:
                raw.error(*problem)
                rejected.add(name)
        for name, count in counts.items():
            if count > 1 and name not in rejected:
                raw.error("TEEF-ARC-05", f"entry {name!r} appears {count} times")
                rejected.add(name)
        for group in folded.values():
            if len(group) > 1:
                listed = ", ".join(repr(n) for n in sorted(group))
                raw.error(
                    "TEEF-ARC-06", f"entries {listed} collide when compared case-insensitively"
                )
                rejected |= group

        total = 0
        for name, info in zip(names, infos, strict=True):
            if name in rejected:
                continue
            if info.is_dir():
                if name != "evidence/":
                    raw.error("TEEF-ARC-01", f"undeclared directory entry {name!r}")
                continue
            chunks = []
            with archive.open(info) as entry:
                while chunk := entry.read(CHUNK):
                    total += len(chunk)
                    if total > limits.max_expanded_bytes:
                        raw.error(
                            "TEEF-ARC-07",
                            f"entries expand past the limit of {limits.max_expanded_bytes} bytes",
                        )
                        raw.manifest_bytes, raw.files = None, {}
                        return
                    chunks.append(chunk)
            if name == MANIFEST:
                raw.manifest_bytes = b"".join(chunks)
            else:
                raw.files[name] = b"".join(chunks)

    if MANIFEST not in counts:
        raw.error("TEEF-PKG-04", "no manifest.json at the root of the archive")


def _open_zip_bytes(data: bytes, limits: Limits) -> RawPackage:
    raw = RawPackage()
    try:
        _read_zip(data, limits, raw)
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        ValueError,
        EOFError,
        NotImplementedError,
        RuntimeError,
    ) as error:
        raw.manifest_bytes, raw.files = None, {}
        raw.findings = [f for f in raw.findings if f.rule_id != "TEEF-PKG-04"]
        raw.error("TEEF-PKG-04", f"not a readable ZIP archive: {error}")
    return raw


def _too_large(size: int, limits: Limits) -> RawPackage | None:
    if size <= limits.max_archive_bytes:
        return None
    raw = RawPackage()
    raw.error(
        "TEEF-ARC-07",
        f"archive of {size} bytes exceeds the limit of {limits.max_archive_bytes}",
    )
    return raw


def _open_zip(path: Path, limits: Limits) -> RawPackage:
    refused = _too_large(path.stat().st_size, limits)
    if refused is not None:
        return refused
    return _open_zip_bytes(path.read_bytes(), limits)


def _header_problem(header: dict[str, object]) -> str | None:
    """Name the first problem in the JWE protected header, or None when it is acceptable."""
    for name, required in (("alg", JWE_ALG), ("enc", JWE_ENC), ("cty", JWE_CTY)):
        if header.get(name) != required:
            return f"JWE header {name!r} must be {required!r}"
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        return "JWE header 'kid' is missing"
    if "zip" in header:
        return "JWE header 'zip' (compression) is not allowed"
    if "crit" in header:
        return "JWE header 'crit' is not allowed"
    return None


def _open_jwe(data: bytes, limits: Limits, key: RSAKey | None) -> RawPackage:
    header = jwe_header(data) or {}
    kid = header.get("kid")
    info = EncryptionInfo(kid if isinstance(kid, str) else None)

    def fail(rule_id: str, message: str) -> RawPackage:
        raw = RawPackage(encryption=info)
        raw.error(rule_id, message)
        return raw

    problem = _header_problem(header)
    if problem is not None:
        return fail("TEEF-SIG-03", problem)
    if key is None:
        return fail("TEEF-SIG-04", f"encrypted for kid {info.kid}; no decryption key given")
    try:
        plaintext = decrypt_package(data, key)
    except (JoseError, ValueError) as error:
        return fail("TEEF-SIG-04", f"cannot decrypt with key {key.kid}: {type(error).__name__}")
    raw = _open_zip_bytes(plaintext, limits) if plaintext.startswith(ZIP_MAGIC) else RawPackage()
    if not plaintext.startswith(ZIP_MAGIC):
        raw.error("TEEF-PKG-04", "the decrypted content is not a ZIP archive")
    raw.encryption = info
    return raw


def open_source(
    path: Path,
    limits: Limits,
    base_dir: Path | None = None,
    decryption_key: RSAKey | None = None,
) -> RawPackage:
    """Read a folder, ZIP archive, or bare manifest. Raises FileNotFoundError if missing.

    With ``base_dir``, ``path`` must be a bare manifest, and the package files are read
    from ``base_dir`` with the same checks as a package folder. A manifest.json in
    ``base_dir`` is ignored.
    """
    if not path.exists():
        raise FileNotFoundError(f"no such file or folder: {path}")
    if path.is_dir():
        if base_dir is not None:
            raise ValueError("base_dir applies only to a manifest file, not to a folder")
        return _open_folder(path, limits)
    with path.open("rb") as handle:
        magic = handle.read(len(ZIP_MAGIC))
    if magic == ZIP_MAGIC:
        if base_dir is not None:
            raise ValueError("base_dir applies only to a manifest file, not to a ZIP archive")
        return _open_zip(path, limits)
    # Over max_archive_bytes: fall through, the bare-manifest path reports ARC-07.
    if path.stat().st_size <= limits.max_archive_bytes:
        data = path.read_bytes()
        if looks_like_jwe(data):
            if base_dir is not None:
                raise ValueError("base_dir applies only to a manifest file, not to a JWE package")
            return _open_jwe(data, limits, decryption_key)
    if base_dir is None:
        return _open_bare_manifest(path, limits)

    if not base_dir.exists():
        raise FileNotFoundError(f"no such folder: {base_dir}")
    if not base_dir.is_dir():
        raise NotADirectoryError(f"not a folder: {base_dir}")
    raw = _open_bare_manifest(path, limits)
    if raw.manifest_bytes is None:
        return raw
    folder = _open_folder(base_dir, limits, with_manifest=False)
    raw.files = folder.files
    raw.findings += folder.findings
    return raw
