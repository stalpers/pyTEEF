"""Read and verify a received TEEF package."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType

from pydantic import ValidationError

from .context import Context
from .findings import Finding
from .jose import SignatureInfo, check_signature, signature_kid
from .models import Manifest
from .parsing import parse_manifest
from .recipient import run_recipient_checks
from .rules import check_package
from .sources import EncryptionInfo, open_source

SCHEMA_RULES = frozenset({"TEEF-SCHEMA-01", "TEEF-SCHEMA-02"})


@dataclass(frozen=True)
class ReadResult:
    """The outcome of reading a package: findings, and the content where it could be read."""

    source: Path
    findings: tuple[Finding, ...]
    manifest: Manifest | None
    """The loaded manifest, when it parsed and passed the schema check."""
    manifest_bytes: bytes | None
    """The exact manifest bytes as received."""
    files: Mapping[str, bytes]
    """Declared files that were read, keyed by declared path."""
    encryption: EncryptionInfo | None = None
    """What the package was encrypted for, when it was a JWE."""
    signature: SignatureInfo | None = None
    """The manifest signature and its verification status, when manifest.jws is present."""

    @property
    def errors(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.severity == "error")

    @property
    def warnings(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.severity == "warning")

    @property
    def valid(self) -> bool:
        """True when no rule reported an error. Warnings do not make a package invalid."""
        return not self.errors


def _sort_key(finding: Finding) -> tuple[int, str, str]:
    return (0 if finding.severity == "error" else 1, finding.rule_id, finding.location or "")


def _hint_folder(finding: Finding, source: Path) -> Finding:
    """Point a reader of a bare manifest at the folder when its declared files sit there."""
    if finding.rule_id != "TEEF-EV-11" or "is missing" not in finding.message:
        return finding
    if not (source.parent / "evidence").is_dir():
        return finding
    hint = (
        f"; to include the package's files, pass the folder {source.parent} instead, "
        f"or use --basedir {source.parent}"
    )
    return replace(finding, message=finding.message + hint)


def _check_signature(
    files: Mapping[str, bytes], manifest_bytes: bytes, context: Context
) -> tuple[SignatureInfo | None, list[Finding]]:
    """Verify manifest.jws (TEEF-SIG-06 to 08, 12) and require one when asked (TEEF-SIG-13).

    Without trusted keys the signature is only reported as not verified; the TEEF-SIG-12
    warning for that case comes from the recipient checks.
    """
    value = files.get("manifest.jws")
    if value is None:
        if context.require_signature:
            message = "a signature is required but the package has none"
            return None, [Finding("TEEF-SIG-13", "error", message, None)]
        return None, []
    if context.trusted_keys is None:
        info = SignatureInfo(signature_kid(value), "not verified")
        if context.require_signature:
            message = (
                "a signature is required but it could not be verified: no trusted keys were given"
            )
            return info, [Finding("TEEF-SIG-13", "error", message, None)]
        return info, []
    return check_signature(value, manifest_bytes, context.trusted_keys)


def signature_text(result: ReadResult) -> str:
    """Return the signature status as the text output and the report word it."""
    signature = result.signature
    if signature is None:
        if result.encryption is not None and result.manifest_bytes is None:
            return "unknown (package not decrypted)"
        return "none"
    if signature.status == "not verified":
        return "present, not verified"
    return f"{signature.status} (kid {signature.kid})"


def encryption_text(result: ReadResult) -> str | None:
    """Return "Encrypted for kid X" for an encrypted package, otherwise None."""
    if result.encryption is None:
        return None
    return f"Encrypted for kid {result.encryption.kid}"


def read(
    path: str | os.PathLike[str],
    context: Context | None = None,
    *,
    base_dir: str | os.PathLike[str] | None = None,
) -> ReadResult:
    """Open and verify a package given as a folder, a ZIP archive, or a bare manifest.

    With ``base_dir``, ``path`` is a manifest file and the package files are read from
    ``base_dir``, checked like a package folder.

    Package content never makes this raise: problems are reported as findings. Raises
    FileNotFoundError when ``path`` or ``base_dir`` does not exist, OSError when either
    cannot be read, and ValueError when ``base_dir`` is given for a folder or ZIP archive.
    """
    context = context or Context()
    source = Path(path)
    folder = Path(base_dir) if base_dir is not None else None
    raw = open_source(source, context.limits, folder, context.decryption_key)
    findings = list(raw.findings)
    manifest_model: Manifest | None = None
    signature: SignatureInfo | None = None

    if raw.manifest_bytes is not None:
        signature, signature_findings = _check_signature(raw.files, raw.manifest_bytes, context)
        findings += signature_findings
        manifest, parse_findings = parse_manifest(raw.manifest_bytes)
        findings += parse_findings
        if manifest is not None:
            content = check_package(manifest, raw.files)
            findings += content
            if not any(f.rule_id in SCHEMA_RULES for f in content):
                findings += run_recipient_checks(manifest, raw.files, context)
                try:
                    manifest_model = Manifest.model_validate(manifest)
                except ValidationError as error:
                    findings.append(
                        Finding(
                            "TEEF-SCHEMA-01",
                            "error",
                            f"teef could not load a schema-valid manifest: {error}",
                            "/",
                        )
                    )

    if folder is None and source.is_file() and raw.manifest_bytes is not None and not raw.files:
        findings = [_hint_folder(f, source) for f in findings]

    return ReadResult(
        source=source,
        findings=tuple(sorted(findings, key=_sort_key)),
        manifest=manifest_model,
        manifest_bytes=raw.manifest_bytes,
        files=MappingProxyType(dict(raw.files)),
        encryption=raw.encryption,
        signature=signature,
    )
