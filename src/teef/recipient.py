"""Recipient checks: errors that need context, and findings a reviewer must or should see.

Each check takes the parsed manifest, the declared files and the recipient's
:class:`~teef.context.Context`. Checks read the manifest defensively, as in
:mod:`teef.rules`, and run only after the manifest passed the schema check.
"""

from collections.abc import Callable, Mapping
from datetime import date, timedelta
from typing import Any

from .context import Context
from .findings import Finding
from .rules import SIGNATURE_FILES, _date, _dicts, _evidence

RecipientCheck = Callable[[dict[str, Any], Mapping[str, bytes], Context], list[Finding]]


def _warning(rule_id: str, message: str, location: str | None) -> Finding:
    return Finding(rule_id, "warning", message, location)


def _error(rule_id: str, message: str, location: str | None) -> Finding:
    return Finding(rule_id, "error", message, location)


def describe(item: dict[str, Any]) -> str:
    """Name an evidence item for a reviewer: ``title (id)``."""
    title, evidence_id = item.get("title"), item.get("id")
    if isinstance(title, str) and isinstance(evidence_id, str):
        return f"{title} ({evidence_id})"
    return str(evidence_id if isinstance(evidence_id, str) else title)


def same_organization(a: Any, b: Any) -> bool | None:
    """Compare organisations by identifier; None when either lacks one (TEEF-SCOPE-07/08)."""
    if not (isinstance(a, dict) and isinstance(b, dict)):
        return None
    left, right = a.get("identifier"), b.get("identifier")
    if isinstance(left, str) and isinstance(right, str):
        return left == right
    return None


def _same_party(a: Any, b: Any) -> bool:
    """Compare by identifier, falling back to name when either lacks an identifier."""
    same = same_organization(a, b)
    if same is not None:
        return same
    return isinstance(a, dict) and isinstance(b, dict) and a.get("name") == b.get("name")


def _generated_on(manifest: dict[str, Any]) -> date | None:
    value = manifest.get("generatedAt")
    return _date(value[:10]) if isinstance(value, str) else None


# --- context errors ---------------------------------------------------------------


def check_package_id_reuse(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-ID-02: a package ID reused for a different snapshot."""
    package_id = manifest.get("packageId")
    for previous in context.previous_packages:
        same_id = isinstance(previous, dict) and previous.get("packageId") == package_id
        if same_id and previous != manifest:
            return [
                _error(
                    "TEEF-ID-02",
                    f"package ID {package_id} was already received for a different snapshot",
                    "/packageId",
                )
            ]
    return []


def check_superseded_party(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-REF-08: the superseded package has a different publisher or subject."""
    supersedes = manifest.get("supersedes")
    if not isinstance(supersedes, str):
        return []
    findings: list[Finding] = []
    for previous in context.previous_packages:
        if not (isinstance(previous, dict) and previous.get("packageId") == supersedes):
            continue
        differs = []
        if not _same_party(manifest.get("publisher"), previous.get("publisher")):
            differs.append("publisher")
        subject, earlier = manifest.get("subject"), previous.get("subject")
        if not (isinstance(subject, dict) and isinstance(earlier, dict)):
            differs.append("subject")
        elif not _same_party(subject.get("organization"), earlier.get("organization")):
            differs.append("subject organisation")
        elif subject.get("service") != earlier.get("service"):
            differs.append("subject service")
        if differs:
            findings.append(
                _error(
                    "TEEF-REF-08",
                    f"superseded package {supersedes} has a different " + " and ".join(differs),
                    "/supersedes",
                )
            )
    return findings


# --- dates, evidence and proofs ---------------------------------------------------


def check_bridge_coverage(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-DATE-02: a bridge letter that does not start the day after the report ends."""
    items = {item["id"]: item for _, item in _evidence(manifest) if isinstance(item.get("id"), str)}
    findings: list[Finding] = []
    for i, item in _evidence(manifest):
        period = item.get("coveragePeriod")
        start = _date(period.get("from")) if isinstance(period, dict) else None
        if start is None:
            continue
        for _, ref in _dicts(item.get("relatedEvidence")):
            if ref.get("relationship") != "bridges":
                continue
            target = items.get(ref.get("evidenceId"))
            report_period = target.get("coveragePeriod") if target else None
            end = _date(report_period.get("to")) if isinstance(report_period, dict) else None
            if end is None or target is None:
                continue
            expected = end + timedelta(days=1)
            if start == expected:
                continue
            days = abs((start - expected).days)
            kind = "a gap" if start > expected else "an overlap"
            findings.append(
                _warning(
                    "TEEF-DATE-02",
                    f"{describe(item)} starts on {start}, leaving {kind} of {days} days after "
                    f"{describe(target)} ends on {end}",
                    f"/evidence/{i}/coveragePeriod",
                )
            )
    return findings


def check_expiry(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-DATE-05: evidence expired at generation or at intake."""
    generated = _generated_on(manifest)
    findings: list[Finding] = []
    for i, item in _evidence(manifest):
        valid_until = _date(item.get("validUntil"))
        if valid_until is None:
            continue
        location = f"/evidence/{i}/validUntil"
        if generated and valid_until < generated:
            findings.append(
                _warning(
                    "TEEF-DATE-05",
                    f"{describe(item)} expired on {valid_until}, before the package was generated",
                    location,
                )
            )
        elif context.intake_date and valid_until < context.intake_date:
            findings.append(
                _warning(
                    "TEEF-DATE-05",
                    f"{describe(item)} expired on {valid_until}, before intake "
                    f"on {context.intake_date}",
                    location,
                )
            )
    return findings


def check_missing_scope(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-EV-10: evidence without a stated scope."""
    return [
        _warning("TEEF-EV-10", f"{describe(item)} states no scope", f"/evidence/{i}")
        for i, item in _evidence(manifest)
        if item.get("kind") != "certificate" and item.get("scope") is None
    ]


def check_unverified_proofs(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-SIG-12: a signature or timestamp that teef cannot verify."""
    return [
        _warning("TEEF-SIG-12", f"{name} is present but teef does not verify it", None)
        for name in sorted(SIGNATURE_FILES & set(files))
    ]


RECIPIENT_CHECKS: list[RecipientCheck] = [
    check_package_id_reuse,
    check_superseded_party,
    check_bridge_coverage,
    check_expiry,
    check_missing_scope,
    check_unverified_proofs,
]


def run_recipient_checks(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """Run every recipient check."""
    findings: list[Finding] = []
    for check in RECIPIENT_CHECKS:
        findings.extend(check(manifest, files, context))
    return findings
