"""Package-content rule checks.

The checks work on the parsed manifest JSON, not on the models, so they can run on an
untrusted package that does not load into the models. Each check reads the manifest
defensively: values of the wrong type are skipped, because the schema check reports them.
"""

import hashlib
import json
import re
from collections.abc import Callable, Iterator, Mapping
from datetime import date
from typing import Any

from .findings import Finding
from .schema import check_schema

Check = Callable[[dict[str, Any], Mapping[str, bytes]], list[Finding]]

SUPPORTED_SCHEMA_VERSION = "0.1.0"
SIGNATURE_FILES = frozenset({"manifest.jws", "manifest.tst"})
RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)

_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


# --- defensive readers ------------------------------------------------------------


def _dicts(value: Any) -> Iterator[tuple[int, dict[str, Any]]]:
    """Yield (index, item) for each dict in value, when value is a list."""
    if isinstance(value, list):
        for i, item in enumerate(value):
            if isinstance(item, dict):
                yield i, item


def _evidence(manifest: dict[str, Any]) -> Iterator[tuple[int, dict[str, Any]]]:
    return _dicts(manifest.get("evidence"))


def _date(value: Any) -> date | None:
    if isinstance(value, str) and _DATE_RE.fullmatch(value):
        try:
            return date.fromisoformat(value)
        except ValueError:
            return None
    return None


def _declared_files(manifest: dict[str, Any]) -> Iterator[tuple[int, str, dict[str, Any]]]:
    """Yield (evidence index, path, content) for each file evidence item."""
    for i, item in _evidence(manifest):
        content = item.get("content")
        if isinstance(content, dict) and content.get("mode") == "file":
            path = content.get("path")
            if isinstance(path, str):
                yield i, path, content


def _error(rule_id: str, message: str, location: str) -> Finding:
    return Finding(rule_id, "error", message, location)


# --- checks -----------------------------------------------------------------------


def check_unique_ids(manifest: dict[str, Any], files: Mapping[str, bytes]) -> list[Finding]:
    """TEEF-ID-03: evidence IDs, questionnaires, question IDs and file paths are unique."""
    findings: list[Finding] = []

    seen: set[str] = set()
    for i, item in _evidence(manifest):
        evidence_id = item.get("id")
        if isinstance(evidence_id, str):
            if evidence_id in seen:
                findings.append(
                    _error(
                        "TEEF-ID-03", f"duplicate evidence ID {evidence_id!r}", f"/evidence/{i}/id"
                    )
                )
            seen.add(evidence_id)

    pairs: set[str] = set()
    for i, questionnaire in _dicts(manifest.get("questionnaires")):
        pair = json.dumps([questionnaire.get("id"), questionnaire.get("version")], default=str)
        if pair in pairs:
            findings.append(
                _error(
                    "TEEF-ID-03",
                    f"duplicate questionnaire and version {pair}",
                    f"/questionnaires/{i}",
                )
            )
        pairs.add(pair)
        question_ids: set[str] = set()
        for j, response in _dicts(questionnaire.get("responses")):
            question_id = response.get("questionId")
            if isinstance(question_id, str):
                if question_id in question_ids:
                    findings.append(
                        _error(
                            "TEEF-ID-03",
                            f"duplicate question ID {question_id!r}",
                            f"/questionnaires/{i}/responses/{j}/questionId",
                        )
                    )
                question_ids.add(question_id)

    paths: set[str] = set()
    for i, path, _ in _declared_files(manifest):
        if path in paths:
            findings.append(
                _error("TEEF-ID-03", f"duplicate file path {path!r}", f"/evidence/{i}/content/path")
            )
        paths.add(path)

    return findings


def check_references(manifest: dict[str, Any], files: Mapping[str, bytes]) -> list[Finding]:
    """TEEF-REF-03 to 07: evidence references resolve and are used correctly."""
    findings: list[Finding] = []
    kinds = {
        item["id"]: item.get("kind")
        for _, item in _evidence(manifest)
        if isinstance(item.get("id"), str)
    }

    for i, questionnaire in _dicts(manifest.get("questionnaires")):
        for j, response in _dicts(questionnaire.get("responses")):
            for k, ref in _dicts(response.get("evidenceRefs")):
                target = ref.get("evidenceId")
                if isinstance(target, str) and target not in kinds:
                    findings.append(
                        _error(
                            "TEEF-REF-06",
                            f"evidenceRef {target!r} does not resolve",
                            f"/questionnaires/{i}/responses/{j}/evidenceRefs/{k}/evidenceId",
                        )
                    )

    for i, item in _evidence(manifest):
        for k, ref in _dicts(item.get("relatedEvidence")):
            target = ref.get("evidenceId")
            if not isinstance(target, str):
                continue
            location = f"/evidence/{i}/relatedEvidence/{k}"
            if target == item.get("id"):
                findings.append(_error("TEEF-REF-05", "evidence references itself", location))
            elif target not in kinds:
                findings.append(
                    _error("TEEF-REF-06", f"relatedEvidence {target!r} does not resolve", location)
                )
            if ref.get("relationship") == "bridges":
                if item.get("kind") != "bridge-letter":
                    findings.append(
                        _error(
                            "TEEF-REF-03",
                            "a bridges reference must appear only on a bridge-letter",
                            location,
                        )
                    )
                if target in kinds and kinds[target] != "assurance-report":
                    findings.append(
                        _error(
                            "TEEF-REF-04",
                            "a bridges reference must reference an assurance-report",
                            location,
                        )
                    )

    supersedes = manifest.get("supersedes")
    if isinstance(supersedes, str) and supersedes == manifest.get("packageId"):
        findings.append(
            _error("TEEF-REF-07", "supersedes equals the package's own packageId", "/supersedes")
        )

    return findings


def check_dates(manifest: dict[str, Any], files: Mapping[str, bytes]) -> list[Finding]:
    """TEEF-DATE-03, TEEF-AR-02 and TEEF-AR-03: date ranges are consistent."""
    findings: list[Finding] = []
    for i, item in _evidence(manifest):
        valid_from, valid_until = _date(item.get("validFrom")), _date(item.get("validUntil"))
        if valid_from and valid_until and valid_from > valid_until:
            findings.append(
                _error(
                    "TEEF-DATE-03", "validFrom is later than validUntil", f"/evidence/{i}/validFrom"
                )
            )

        period = item.get("coveragePeriod")
        if not isinstance(period, dict):
            continue
        start, end = _date(period.get("from")), _date(period.get("to"))
        if not (start and end):
            continue
        location = f"/evidence/{i}/coveragePeriod"
        if start > end:
            findings.append(
                _error("TEEF-DATE-03", "coveragePeriod.from is later than to", location)
            )

        report = item.get("assuranceReport")
        report_type = report.get("reportType") if isinstance(report, dict) else None
        if report_type == "type-1" and start != end:
            findings.append(
                _error("TEEF-AR-02", "a type-1 report must cover a single date", location)
            )
        if report_type == "type-2" and start >= end:
            findings.append(
                _error("TEEF-AR-03", "a type-2 report must cover more than one date", location)
            )
    return findings


def check_files(manifest: dict[str, Any], files: Mapping[str, bytes]) -> list[Finding]:
    """TEEF-EV-11, TEEF-ARC-01, TEEF-ARC-03 and TEEF-ARC-06: declared files are sound."""
    findings: list[Finding] = []
    declared: dict[str, int] = {}
    for i, path, content in _declared_files(manifest):
        declared.setdefault(path, i)
        location = f"/evidence/{i}/content"
        if path not in files:
            findings.append(_error("TEEF-EV-11", f"declared file {path!r} is missing", location))
        elif hashlib.sha256(files[path]).hexdigest() != content.get("sha256"):
            findings.append(_error("TEEF-EV-11", f"digest of {path!r} does not match", location))

        for segment in path.split("/"):
            if segment.split(".")[0].upper() in RESERVED_NAMES:
                findings.append(
                    _error(
                        "TEEF-ARC-03", f"{path!r} uses a reserved device name", f"{location}/path"
                    )
                )
                break

    folded: dict[str, str] = {}
    for path, i in declared.items():
        other = folded.setdefault(path.casefold(), path)
        if other != path:
            findings.append(
                _error(
                    "TEEF-ARC-06",
                    f"{path!r} collides with {other!r} when compared case-insensitively",
                    f"/evidence/{i}/content/path",
                )
            )

    for path in sorted(files):
        if path not in declared and path not in SIGNATURE_FILES:
            findings.append(_error("TEEF-ARC-01", f"file {path!r} is not declared", "/"))

    return findings


CONTENT_CHECKS: list[Check] = [check_unique_ids, check_references, check_dates, check_files]

IMPLEMENTED_RULES = frozenset(
    {
        "TEEF-SCHEMA-01",
        "TEEF-SCHEMA-02",
        "TEEF-ID-03",
        "TEEF-REF-03",
        "TEEF-REF-04",
        "TEEF-REF-05",
        "TEEF-REF-06",
        "TEEF-REF-07",
        "TEEF-DATE-03",
        "TEEF-AR-02",
        "TEEF-AR-03",
        "TEEF-EV-11",
        "TEEF-ARC-01",
        "TEEF-ARC-03",
        "TEEF-ARC-06",
    }
)


def check_package(manifest: dict[str, Any], files: Mapping[str, bytes]) -> list[Finding]:
    """Run the schema check and every package-content check.

    ``files`` maps each declared path, such as ``evidence/a.json``, to its bytes.
    """
    if not isinstance(manifest, dict) or manifest.get("schemaVersion") != SUPPORTED_SCHEMA_VERSION:
        version = manifest.get("schemaVersion") if isinstance(manifest, dict) else None
        return [Finding("TEEF-SCHEMA-02", "error", f"unsupported schemaVersion {version!r}", "/")]
    findings = check_schema(manifest)
    for check in CONTENT_CHECKS:
        findings.extend(check(manifest, files))
    return findings
