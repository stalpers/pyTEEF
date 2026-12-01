"""Recipient checks: errors that need context, and findings a reviewer must or should see.

Each check takes the parsed manifest, the declared files and the recipient's
:class:`~teef.context.Context`. Checks read the manifest defensively, as in
:mod:`teef.rules`, and run only after the manifest passed the schema check.
"""

from collections.abc import Callable, Mapping
from datetime import date, timedelta
from typing import Any
from urllib.parse import parse_qsl, urlsplit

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
    """TEEF-SIG-12: a timestamp, or a signature without trusted keys, that teef cannot verify."""
    unverified = SIGNATURE_FILES & set(files)
    if context.trusted_keys is not None:
        unverified -= {"manifest.jws"}
    messages = {
        "manifest.jws": "manifest.jws was not verified: no trusted keys were given"
        " (use --trusted-keys)",
        "manifest.tst": "manifest.tst is present but teef does not verify timestamps",
    }
    return [_warning("TEEF-SIG-12", messages[name], None) for name in sorted(unverified)]


# --- assurance reports and certificates ------------------------------------------


def _details(item: dict[str, Any], key: str) -> dict[str, Any] | None:
    value = item.get(key)
    return value if isinstance(value, dict) else None


def _org_name(value: Any) -> str:
    name = value.get("name") if isinstance(value, dict) else None
    return name if isinstance(name, str) else "an unnamed organisation"


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" + ("" if count == 1 else "s")


def check_assurance_reports(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-AR-07 to 10: opinion, exceptions, carve-outs and user entity controls."""
    findings: list[Finding] = []
    for i, item in _evidence(manifest):
        report = _details(item, "assuranceReport")
        if report is None:
            continue
        base = f"/evidence/{i}/assuranceReport"
        opinion = report.get("opinion")
        if isinstance(opinion, str) and opinion != "unmodified":
            findings.append(
                _warning(
                    "TEEF-AR-07", f"{describe(item)} carries a {opinion} opinion", f"{base}/opinion"
                )
            )
        exceptions = report.get("exceptions")
        if isinstance(exceptions, list) and exceptions:
            findings.append(
                _warning(
                    "TEEF-AR-08",
                    f"{describe(item)} reports {_plural(len(exceptions), 'exception')}",
                    f"{base}/exceptions",
                )
            )
        for k, sub in _dicts(report.get("subserviceOrganizations")):
            if sub.get("method") == "carve-out":
                findings.append(
                    _warning(
                        "TEEF-AR-09",
                        f"{_org_name(sub.get('organization'))} is carved out of {describe(item)}",
                        f"{base}/subserviceOrganizations/{k}",
                    )
                )
        controls = report.get("userEntityControls")
        if isinstance(controls, list) and controls:
            findings.append(
                _warning(
                    "TEEF-AR-10",
                    f"{describe(item)} assumes "
                    f"{_plural(len(controls), 'complementary user entity control')}",
                    f"{base}/userEntityControls",
                )
            )
    return findings


def one_year_before(day: date) -> date:
    """Return the same calendar date one year earlier; 29 February maps to 28 February."""
    try:
        return day.replace(year=day.year - 1)
    except ValueError:
        return day.replace(year=day.year - 1, day=28)


def check_certificates(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-CERT-07, 09 and 10: certificate number, accreditation, last audit age."""
    generated = _generated_on(manifest)
    findings: list[Finding] = []
    for i, item in _evidence(manifest):
        certification = _details(item, "certification")
        if item.get("kind") != "certificate" or certification is None:
            continue
        base = f"/evidence/{i}/certification"
        if certification.get("certificateNumber") is None:
            findings.append(
                _warning(
                    "TEEF-CERT-07",
                    f"{describe(item)} has no certificate number to check against a register",
                    base,
                )
            )
        if certification.get("accreditationBody") is None:
            findings.append(
                _warning(
                    "TEEF-CERT-09",
                    f"{describe(item)} names no accreditation body and may be unaccredited",
                    base,
                )
            )
        audit = certification.get("lastAudit")
        audited = _date(audit.get("date")) if isinstance(audit, dict) else None
        if generated and audited and audited < one_year_before(generated):
            findings.append(
                _warning(
                    "TEEF-CERT-10",
                    f"the last audit of {describe(item)} was on {audited}, more than "
                    "12 months before the package was generated",
                    f"{base}/lastAudit/date",
                )
            )
    return findings


# --- scope ------------------------------------------------------------------------


def _coverage(item: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    for key in ("certification", "assuranceReport"):
        details = _details(item, key)
        if details is not None:
            return key, details
    return None


def _strings(value: Any) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def check_scope_coverage(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-SCOPE-06, 08 and 09: subject organisation and countries against evidence."""
    subject = manifest.get("subject")
    if not isinstance(subject, dict):
        return []
    organization = subject.get("organization")
    scope = subject.get("scope")
    subject_countries = _strings(scope.get("countries")) if isinstance(scope, dict) else []

    findings: list[Finding] = []
    for i, item in _evidence(manifest):
        coverage = _coverage(item)
        if coverage is None:
            continue
        key, details = coverage
        base = f"/evidence/{i}/{key}"

        listed = details.get("organizations")
        if isinstance(organization, dict) and isinstance(listed, list) and listed:
            results = [same_organization(organization, entry) for entry in listed]
            if True not in results:
                names = ", ".join(_org_name(entry) for entry in listed)
                if None in results:
                    findings.append(
                        _warning(
                            "TEEF-SCOPE-08",
                            f"{describe(item)} covers {names}; without identifiers on both "
                            f"sides, check whether {_org_name(organization)} is among them",
                            f"{base}/organizations",
                        )
                    )
                else:
                    findings.append(
                        _warning(
                            "TEEF-SCOPE-06",
                            f"{describe(item)} covers {names}, not {_org_name(organization)}",
                            f"{base}/organizations",
                        )
                    )

        evidence_countries = details.get("countries")
        if subject_countries and isinstance(evidence_countries, list):
            missing = [c for c in subject_countries if c not in evidence_countries]
            if missing:
                findings.append(
                    _warning(
                        "TEEF-SCOPE-09",
                        f"{describe(item)} does not list {', '.join(missing)} from the "
                        "subject scope",
                        f"{base}/countries",
                    )
                )
    return findings


# --- questionnaires and URIs ------------------------------------------------------


def check_known_questionnaires(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-ANS-12: a questionnaire or version the recipient does not know."""
    if context.known_questionnaires is None:
        return []
    findings: list[Finding] = []
    for i, questionnaire in _dicts(manifest.get("questionnaires")):
        pair = (questionnaire.get("id"), questionnaire.get("version"))
        if not all(isinstance(part, str) for part in pair):
            continue
        if pair not in context.known_questionnaires:
            findings.append(
                _warning(
                    "TEEF-ANS-12",
                    f"questionnaire {pair[0]} version {pair[1]} is unknown; do not apply "
                    "its answers automatically",
                    f"/questionnaires/{i}",
                )
            )
    return findings


URI_CREDENTIAL_PARAMS = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "auth",
        "apikey",
        "api_key",
        "key",
        "password",
        "passwd",
        "pwd",
        "secret",
        "sig",
        "signature",
        "x-amz-signature",
        "x-amz-credential",
        "x-amz-security-token",
        "x-goog-signature",
        "x-goog-credential",
    }
)


def _credential_params(uri: str) -> list[str]:
    try:
        parts = urlsplit(uri)
    except ValueError:
        return []
    names = [
        name
        for part in (parts.query, parts.fragment)
        for name, _ in parse_qsl(part, keep_blank_values=True)
    ]
    return sorted({n for n in names if n.lower() in URI_CREDENTIAL_PARAMS})


def check_uri_credentials(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """TEEF-URI-06: an external URI that appears to carry credentials."""
    findings: list[Finding] = []
    for i, item in _evidence(manifest):
        candidates: list[tuple[Any, str]] = []
        content = _details(item, "content")
        if content is not None:
            candidates.append((content.get("uri"), f"/evidence/{i}/content/uri"))
        certification = _details(item, "certification")
        if certification is not None:
            candidates.append(
                (
                    certification.get("verificationUri"),
                    f"/evidence/{i}/certification/verificationUri",
                )
            )
        for uri, location in candidates:
            params = _credential_params(uri) if isinstance(uri, str) else []
            if params:
                findings.append(
                    _warning(
                        "TEEF-URI-06",
                        f"the link for {describe(item)} appears to carry credentials "
                        f"({', '.join(params)}); reject or quarantine it",
                        location,
                    )
                )
    return findings


RECIPIENT_CHECKS: list[RecipientCheck] = [
    check_package_id_reuse,
    check_superseded_party,
    check_bridge_coverage,
    check_expiry,
    check_missing_scope,
    check_unverified_proofs,
    check_assurance_reports,
    check_certificates,
    check_scope_coverage,
    check_known_questionnaires,
    check_uri_credentials,
]


def run_recipient_checks(
    manifest: dict[str, Any], files: Mapping[str, bytes], context: Context
) -> list[Finding]:
    """Run every recipient check."""
    findings: list[Finding] = []
    for check in RECIPIENT_CHECKS:
        findings.extend(check(manifest, files, context))
    return findings
