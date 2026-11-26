"""Acceptance test: every conformance case through teef.read, under the suite's pass rules."""

import json
from datetime import date
from pathlib import Path

import pytest
from conftest import conformance_cases, find_spec_dir

from teef import Context, Limits, read
from teef.parsing import parse_manifest

SPEC = find_spec_dir()
CASES = conformance_cases(SPEC) if SPEC else []

LIMIT_KEYS = {
    "maxArchiveBytes": "max_archive_bytes",
    "maxEntries": "max_entries",
    "maxExpandedBytes": "max_expanded_bytes",
}


def build_context(case: Path, context: dict) -> Context:
    previous = []
    for rel in context.get("previousPackages", []):
        manifest, findings = parse_manifest((case / rel).read_bytes())
        assert findings == [] and manifest is not None
        previous.append(manifest)
    limits = Limits(**{LIMIT_KEYS[k]: v for k, v in context.get("limits", {}).items()})
    intake = context.get("intakeDate")
    known = context.get("knownQuestionnaires")
    return Context(
        previous_packages=tuple(previous),
        intake_date=date.fromisoformat(intake) if intake else None,
        known_questionnaires=frozenset((q["id"], q["version"]) for q in known)
        if known is not None
        else None,
        limits=limits,
    )


def test_case_count(spec_dir) -> None:
    assert len(CASES) >= 60


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.name)
def test_conformance(case: Path) -> None:
    spec = json.loads((case / "case.json").read_text(encoding="utf-8"))
    expected = spec["expected"]
    result = read(case / spec["input"], build_context(case, spec.get("context", {})))

    errors = {f.rule_id for f in result.errors}
    warnings = {f.rule_id for f in result.warnings}
    detail = [(f.rule_id, f.severity, f.message) for f in result.findings]

    if expected["result"] == "any":
        assert set(expected["errors"]) | set(expected["warnings"]) <= errors | warnings, detail
        return
    assert result.valid == (expected["result"] == "valid"), detail
    assert set(expected["errors"]) <= errors, detail
    assert set(expected["warnings"]) <= warnings, detail
