import json
from pathlib import Path

import pytest

from teef import read
from teef.findings import Finding
from teef.models import Manifest
from teef.report import file_status, finding_target, format_answer, place_findings

QUESTIONNAIRE = "https://buyer.example/questionnaires/cloud-due-diligence"


@pytest.fixture
def example(spec_dir: Path) -> Path:
    return spec_dir / "docs/examples/supplier-package"


@pytest.fixture
def manifest(example: Path) -> Manifest:
    data = json.loads((example / "manifest.json").read_text(encoding="utf-8"))
    return Manifest.model_validate(data)


def warn(location: str | None) -> Finding:
    return Finding("TEEF-X-01", "warning", "m", location)


def test_placement_buckets(manifest: Manifest) -> None:
    findings = [
        warn("/evidence/1/content"),
        warn("/questionnaires/0/responses/2/answer"),
        warn("/questionnaires/0"),
        warn("/subject/scope"),
        warn("/supersedes"),
        warn(None),
    ]
    placed = place_findings(findings, manifest)
    assert placed.evidence == {1: [findings[0]]}
    assert placed.responses == {(0, 2): [findings[1]]}
    assert placed.questionnaires == {0: [findings[2]]}
    assert placed.subject == [findings[3]]
    assert placed.package == [findings[4], findings[5]]


@pytest.mark.parametrize(
    "location",
    ["/evidence/99/x", "/evidence/x", "", "/questionnaires/0/responses/99", "/questionnaires/7"],
)
def test_unknown_locations_fall_back_to_package(manifest: Manifest, location: str) -> None:
    placed = place_findings([warn(location)], manifest)
    assert placed.package == [warn(location)]
    assert not placed.evidence and not placed.responses and not placed.questionnaires


def test_no_manifest_puts_everything_on_package() -> None:
    findings = [warn("/evidence/0"), warn("/subject")]
    assert place_findings(findings, None).package == findings


def test_finding_target(manifest: Manifest) -> None:
    assert finding_target(warn("/evidence/5/assuranceReport"), manifest) == (
        "ev-soc2-type2",
        "SOC 2 Type 2 report, Example Cloud Backup",
    )
    assert finding_target(warn("/questionnaires/0/responses/2/answer"), manifest) == (
        "q0-r2",
        f"RESILIENCE-03 in {QUESTIONNAIRE}",
    )
    assert finding_target(warn("/questionnaires/0"), manifest) == (
        "q0",
        f"Questionnaire {QUESTIONNAIRE} 2026-11",
    )
    assert finding_target(warn("/subject"), manifest) == ("subject", "Subject")
    assert finding_target(warn(None), manifest) == ("package", "Package")
    assert finding_target(warn("/evidence/0"), None) == ("package", "Package")


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (True, "Yes"),
        (False, "No"),
        (0, "0"),
        (24.0, "24.0"),
        (["a", "b"], "a, b"),
        ("x\ny", "x\ny"),
        (None, ""),
    ],
)
def test_format_answer(value: object, text: str) -> None:
    assert format_answer(value) == text


def test_file_status(example: Path) -> None:
    path = "evidence/subprocessors.json"
    folder = read(example)
    assert file_status(folder, place_findings(folder.findings, folder.manifest), 2, path) == (
        "matches"
    )
    bare = read(example / "manifest.json")
    assert file_status(bare, place_findings(bare.findings, bare.manifest), 2, path) == (
        "missing or mismatched"
    )
