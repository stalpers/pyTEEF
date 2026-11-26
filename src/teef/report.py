"""The HTML review report: a static document a buyer's reviewer reads, files or forwards.

The view model places each finding on the item its location points at. The template
(``templates/report.html.j2``) renders it with Jinja2 auto-escaping, so package content
can never become markup.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from .findings import Finding
from .models import Evidence, Manifest
from .reader import ReadResult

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
