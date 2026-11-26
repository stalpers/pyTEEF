"""Assemble a TEEF package and write it as a folder or a ZIP."""

import hashlib
import json
import mimetypes
import os
import re
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from joserfc.jwk import RSAKey
from pydantic import ConfigDict, TypeAdapter

from .errors import PackageValidationError
from .findings import Finding
from .jose import encrypt_package, sign_manifest
from .keys import thumbprint
from .models import (
    FILE_PATH_PATTERN,
    Evidence,
    EvidenceKind,
    FileContent,
    Manifest,
    Organization,
    PackageId,
    Questionnaire,
    Subject,
    Timestamp,
)
from .rules import SUPPORTED_SCHEMA_VERSION as SCHEMA_VERSION
from .rules import check_package
from .serialize import manifest_bytes, zip_bytes

_ADAPTER_CONFIG = ConfigDict(regex_engine="python-re")
_PACKAGE_ID: TypeAdapter[str] = TypeAdapter(PackageId, config=_ADAPTER_CONFIG)
_TIMESTAMP: TypeAdapter[datetime] = TypeAdapter(Timestamp, config=_ADAPTER_CONFIG)


class Package:
    """A TEEF package being built: the manifest parts plus the attached file bytes.

    ``package_id`` defaults to a new UUID and ``generated_at`` to the current time in UTC.
    Call :meth:`write_dir` or :meth:`write_zip` to check the package and write it.
    """

    def __init__(
        self,
        publisher: Organization,
        subject: Subject,
        *,
        package_id: str | None = None,
        generated_at: datetime | None = None,
        supersedes: str | None = None,
    ) -> None:
        self.publisher = publisher
        self.subject = subject
        self.package_id = _PACKAGE_ID.validate_python(package_id or str(uuid4()))
        self.generated_at = _TIMESTAMP.validate_python(
            generated_at or datetime.now(UTC).replace(microsecond=0)
        )
        self.supersedes = None if supersedes is None else _PACKAGE_ID.validate_python(supersedes)
        self.questionnaires: list[Questionnaire] = []
        self.evidence: list[Evidence] = []
        self.files: dict[str, bytes] = {}

    @classmethod
    def from_manifest(
        cls, manifest: Manifest, files: Mapping[str, bytes] | None = None
    ) -> "Package":
        """Return a package holding an existing manifest and its attachment bytes."""
        package = cls(
            manifest.publisher,
            manifest.subject,
            package_id=manifest.package_id,
            generated_at=manifest.generated_at,
            supersedes=manifest.supersedes,
        )
        package.questionnaires = list(manifest.questionnaires or [])
        package.evidence = list(manifest.evidence or [])
        package.files = dict(files or {})
        return package

    # --- adding content -----------------------------------------------------------

    def add_evidence(self, evidence: Evidence) -> Evidence:
        """Add an evidence item. Raises ValueError if its ID is already used."""
        if any(e.id == evidence.id for e in self.evidence):
            raise ValueError(f"evidence ID {evidence.id!r} is already used")
        self.evidence.append(evidence)
        return evidence

    def add_questionnaire(self, questionnaire: Questionnaire) -> Questionnaire:
        """Add a questionnaire. Raises ValueError if its ID and version are already used."""
        key = (questionnaire.id, questionnaire.version)
        if any((q.id, q.version) == key for q in self.questionnaires):
            raise ValueError(f"questionnaire {key[0]!r} version {key[1]!r} is already present")
        self.questionnaires.append(questionnaire)
        return questionnaire

    def attach_file(
        self,
        *,
        id: str,
        kind: EvidenceKind,
        title: str,
        source: str | os.PathLike[str] | bytes,
        filename: str | None = None,
        media_type: str | None = None,
        **metadata: Any,
    ) -> Evidence:
        """Attach a file as an evidence item and return the item.

        The file is stored at ``evidence/<filename>``. ``filename`` defaults to the source
        file's name and is required when ``source`` is bytes. ``media_type`` is guessed from
        the extension when omitted. The digest is computed from the bytes. Other keyword
        arguments, such as ``issuer`` or ``valid_from``, are passed to :class:`Evidence`.
        """
        if isinstance(source, bytes | bytearray):
            if filename is None:
                raise ValueError("filename is required when source is bytes")
            data = bytes(source)
        else:
            data = Path(source).read_bytes()
            filename = filename or Path(source).name

        path = f"evidence/{filename}"
        if not re.match(FILE_PATH_PATTERN, path):
            raise ValueError(
                f"file path {path!r} does not match the TEEF pattern {FILE_PATH_PATTERN}: "
                "use a lowercase name of letters, digits, '-' or '_', with one extension"
            )
        if path in self.files:
            raise ValueError(f"file path {path!r} is already used")

        if media_type is None:
            guessed, encoding = mimetypes.MimeTypes().guess_type(filename)
            if guessed is None or encoding is not None:
                raise ValueError(f"cannot guess the media type of {filename!r}; pass media_type")
            media_type = guessed.lower()

        content = FileContent(
            path=path, media_type=media_type, sha256=hashlib.sha256(data).hexdigest()
        )
        evidence = self.add_evidence(
            Evidence(id=id, kind=kind, title=title, content=content, **metadata)
        )
        self.files[path] = data
        return evidence

    # --- checking and writing -----------------------------------------------------

    def manifest(self) -> Manifest:
        """Return the manifest model. Raises ValidationError if the package is empty."""
        return Manifest(
            package_id=self.package_id,
            supersedes=self.supersedes,
            generated_at=self.generated_at,
            publisher=self.publisher,
            subject=self.subject,
            questionnaires=self.questionnaires or None,
            evidence=self.evidence or None,
        )

    def manifest_dict(self) -> dict[str, Any]:
        """Return the manifest JSON as it will be written, without validating it.

        Pydantic keeps an assigned value even when the assignment fails validation, so a
        part can be invalid. The JSON is assembled part by part so that :meth:`check`
        reports such a part as a finding instead of raising.
        """
        data: dict[str, Any] = {"schemaVersion": SCHEMA_VERSION, "packageId": self.package_id}
        if self.supersedes is not None:
            data["supersedes"] = self.supersedes
        data["generatedAt"] = _TIMESTAMP.dump_python(self.generated_at, mode="json")
        data["publisher"] = self.publisher.to_json_dict()
        data["subject"] = self.subject.to_json_dict()
        if self.questionnaires:
            data["questionnaires"] = [q.to_json_dict() for q in self.questionnaires]
        if self.evidence:
            data["evidence"] = [e.to_json_dict() for e in self.evidence]
        return data

    def manifest_bytes(self) -> bytes:
        """Return the exact bytes written as manifest.json."""
        return manifest_bytes(self.manifest_dict())

    def check(self) -> list[Finding]:
        """Check the manifest as it would be written, and the attached files."""
        if not self.questionnaires and not self.evidence:
            return [
                Finding(
                    "TEEF-PKG-07",
                    "error",
                    "package must contain questionnaire responses, evidence, or both",
                    "/",
                )
            ]
        return check_package(json.loads(self.manifest_bytes()), self.files)

    def _checked_manifest_bytes(self) -> bytes:
        findings = self.check()
        if any(f.severity == "error" for f in findings):
            raise PackageValidationError(findings)
        return self.manifest_bytes()

    def write_dir(self, path: str | os.PathLike[str], *, sign_with: RSAKey | None = None) -> Path:
        """Check the package and write it into a new or empty folder.

        With ``sign_with`` (the publisher's private key) a detached ``manifest.jws`` is
        written too.
        """
        data = self._checked_manifest_bytes()
        files = self._with_signature(data, sign_with)
        target = Path(path)
        if target.exists() and (not target.is_dir() or any(target.iterdir())):
            raise FileExistsError(f"{target} exists and is not an empty folder")
        target.mkdir(parents=True, exist_ok=True)
        (target / "manifest.json").write_bytes(data)
        for name, content in files.items():
            file = target / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(content)
        return target

    def _with_signature(self, manifest: bytes, sign_with: RSAKey | None) -> dict[str, bytes]:
        files = dict(self.files)
        if sign_with is not None:
            files["manifest.jws"] = sign_manifest(manifest, sign_with)
        return files

    def write_zip(
        self,
        path: str | os.PathLike[str],
        *,
        overwrite: bool = False,
        sign_with: RSAKey | None = None,
        encrypt_for: RSAKey | None = None,
    ) -> Path:
        """Check the package and write it as a single ZIP file (TEEF-PKG-04).

        ``sign_with`` (the publisher's private key) adds a detached ``manifest.jws``.
        ``encrypt_for`` (the recipient's key) writes a compact JWE holding the ZIP instead.
        """
        data = self._checked_manifest_bytes()
        if (
            sign_with is not None
            and encrypt_for is not None
            and thumbprint(sign_with) == thumbprint(encrypt_for)
        ):
            raise ValueError(
                "TEEF-SIG-11: the signing key and the encryption key must be different keys"
            )
        archive = zip_bytes(data, self._with_signature(data, sign_with))
        if encrypt_for is not None:
            archive = encrypt_package(archive, encrypt_for)
        target = Path(path)
        if target.exists() and not overwrite:
            raise FileExistsError(f"{target} already exists")
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(archive)
            os.replace(temp, target)
        except BaseException:
            Path(temp).unlink(missing_ok=True)
            raise
        return target
