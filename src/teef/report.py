"""The HTML review report: a static document a buyer's reviewer reads, files or forwards.

The view model places each finding on the item its location points at. The template
(``templates/report.html.j2``) renders it with Jinja2 auto-escaping, so package content
can never become markup.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache

from jinja2 import Environment, PackageLoader, StrictUndefined

from . import SCHEMA_VERSION, __version__
from .catalog import rule_title
from .findings import Finding
from .models import Evidence, FileContent, Manifest
from .reader import ReadResult, encryption_text, signature_text

_LOCATION = re.compile(r"^/(evidence|questionnaires)/(\d+)(?:/responses/(\d+))?(?:/|$)")


@dataclass
class Placement:
    """Findings grouped by the part of the package they concern."""

    package: list[Finding] = field(default_factory=list)
    subject: list[Finding] = field(default_factory=list)
    evidence: dict[int, list[Finding]] = field(default_factory=dict)
    questionnaires: dict[int, list[Finding]] = field(default_factory=dict)
    responses: dict[tuple[int, int], list[Finding]] = field(default_factory=dict)


def _locate(finding: Finding, manifest: Manifest | None) -> tuple[str, tuple[int, ...]]:
    """Return the bucket ("evidence", "response", "questionnaire", "subject", "package")."""
    location = finding.location or ""
    if manifest is None:
        return "package", ()
    match = _LOCATION.match(location)
    if match:
        kind, first, second = match.group(1), int(match.group(2)), match.group(3)
        if kind == "evidence":
            if first < len(manifest.evidence or []):
                return "evidence", (first,)
            return "package", ()
        questionnaires = manifest.questionnaires or []
        if first >= len(questionnaires):
            return "package", ()
        if second is None:
            return "questionnaire", (first,)
        if int(second) < len(questionnaires[first].responses):
            return "response", (first, int(second))
        return "package", ()
    if location == "/subject" or location.startswith("/subject/"):
        return "subject", ()
    return "package", ()


def place_findings(findings: Sequence[Finding], manifest: Manifest | None) -> Placement:
    """Group findings by the evidence item, response, questionnaire or section they concern."""
    placement = Placement()
    for finding in findings:
        bucket, key = _locate(finding, manifest)
        if bucket == "evidence":
            placement.evidence.setdefault(key[0], []).append(finding)
        elif bucket == "response":
            placement.responses.setdefault((key[0], key[1]), []).append(finding)
        elif bucket == "questionnaire":
            placement.questionnaires.setdefault(key[0], []).append(finding)
        elif bucket == "subject":
            placement.subject.append(finding)
        else:
            placement.package.append(finding)
    return placement


def evidence_anchor(evidence: Evidence, index: int) -> str:
    """Return the anchor of an evidence card. Evidence IDs are limited to [a-z0-9._-]."""
    return f"ev-{evidence.id}" if evidence.id else f"ev-{index}"


def finding_target(finding: Finding, manifest: Manifest | None) -> tuple[str, str]:
    """Return (anchor, label) of the item a finding concerns."""
    bucket, key = _locate(finding, manifest)
    if manifest is None or bucket == "package":
        return "package", "Package"
    if bucket == "subject":
        return "subject", "Subject"
    if bucket == "evidence":
        item = (manifest.evidence or [])[key[0]]
        return evidence_anchor(item, key[0]), item.title
    questionnaire = (manifest.questionnaires or [])[key[0]]
    if bucket == "questionnaire":
        return f"q{key[0]}", f"Questionnaire {questionnaire.id} {questionnaire.version}"
    response = questionnaire.responses[key[1]]
    return f"q{key[0]}-r{key[1]}", f"{response.question_id} in {questionnaire.id}"


def format_answer(value: object) -> str:
    """Return an answer as a reviewer reads it: Yes/No, numbers as given, lists joined."""
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    if value is None:
        return ""
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    return str(value)


def short_digest(sha: str) -> str:
    """Return the first 12 characters of a digest, for display."""
    return sha[:12] + "…"


def file_status(result: ReadResult, placement: Placement, index: int, path: str) -> str:
    """Return "matches" when a declared file was read and its digest matched."""
    concerns = placement.evidence.get(index, [])
    if path in result.files and not any(f.rule_id == "TEEF-EV-11" for f in concerns):
        return "matches"
    return "missing or mismatched"


# --- rendering --------------------------------------------------------------------


def count_class(findings: Sequence[Finding]) -> str:
    """Return "error" when any finding is an error, "warning" when there are only warnings."""
    if any(f.severity == "error" for f in findings):
        return "error"
    return "warning" if findings else ""


def count_label(findings: Sequence[Finding]) -> str:
    """Return a count such as "2 errors, 1 warning" for a group of findings."""
    errors = sum(f.severity == "error" for f in findings)
    warnings = len(findings) - errors
    parts = [
        f"{n} {word}{'' if n == 1 else 's'}"
        for n, word in ((errors, "error"), (warnings, "warning"))
        if n
    ]
    return ", ".join(parts)


@cache
def _environment() -> Environment:
    return Environment(
        loader=PackageLoader("teef", "templates"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


_SIDE_FILES = {"manifest.jws": "signature", "manifest.tst": "timestamp"}


def _source_name(result: ReadResult) -> str:
    """Return the name of the file or folder that was read, without its local path."""
    return result.source.resolve().name or str(result.source)


def _title(result: ReadResult) -> str:
    manifest = result.manifest
    if manifest is None:
        return _source_name(result)
    return manifest.subject.service or manifest.subject.organization.name


def render_html(result: ReadResult, *, generated_at: datetime | None = None) -> str:
    """Return the review report for a read result as a self-contained HTML document."""
    manifest = result.manifest
    placement = place_findings(result.findings, manifest)
    evidence = (manifest.evidence or []) if manifest else []
    questionnaires = (manifest.questionnaires or []) if manifest else []

    evidence_ids = {item.id: evidence_anchor(item, i) for i, item in enumerate(evidence)}
    evidence_titles = {item.id: item.title for item in evidence}
    declared = {
        item.content.path: (evidence_anchor(item, i), item.title)
        for i, item in enumerate(evidence)
        if isinstance(item.content, FileContent)
    }
    files = [
        (path, len(data), *declared.get(path, (None, _SIDE_FILES.get(path, "undeclared"))))
        for path, data in sorted(result.files.items())
    ]
    questionnaire_all = [
        placement.questionnaires.get(i, [])
        + [f for (qi, _), found in sorted(placement.responses.items()) if qi == i for f in found]
        for i in range(len(questionnaires))
    ]
    stamp = (generated_at or datetime.now(UTC)).astimezone(UTC)

    template = _environment().get_template("report.html.j2")
    return template.render(
        result=result,
        manifest=manifest,
        placement=placement,
        title=_title(result),
        source_name=_source_name(result),
        evidence_ids=evidence_ids,
        evidence_titles=evidence_titles,
        evidence_all=[f for found in placement.evidence.values() for f in found],
        questionnaire_all=questionnaire_all,
        files=files,
        signature=signature_text(result),
        encryption=encryption_text(result),
        file_sizes={path: len(data) for path, data in result.files.items()},
        has_report_details=any(
            item.assurance_report is not None or item.certification is not None for item in evidence
        ),
        generated_at=stamp.strftime("%Y-%m-%d %H:%M UTC"),
        teef_version=__version__,
        schema_version=SCHEMA_VERSION,
        rule_title=rule_title,
        count_class=count_class,
        count_label=count_label,
        target=lambda finding: finding_target(finding, manifest),
        evanchor=evidence_anchor,
        answer=format_answer,
        digest=short_digest,
        file_status=lambda index, path: file_status(result, placement, index, path),
    )
