"""Prove the models against the spec repo's example and conformance manifests."""

import json
from pathlib import Path

import pytest
from conftest import conformance_cases, find_spec_dir
from pydantic import ValidationError

from teef.models import Manifest

SPEC = find_spec_dir()
CASES = conformance_cases(SPEC) if SPEC else []
UNPACKED = [c for c in CASES if (c / "package" / "manifest.json").is_file()]


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def expected(case: Path) -> dict:
    return load(case / "case.json")["expected"]


ROUND_TRIP = [c for c in UNPACKED if c.name.startswith(("valid-", "warn-"))]


def test_cases_found(spec_dir) -> None:
    assert len(ROUND_TRIP) >= 20


def test_example_round_trip(spec_dir) -> None:
    data = load(spec_dir / "docs/examples/supplier-package/manifest.json")
    assert Manifest.model_validate(data).to_json_dict() == data


@pytest.mark.parametrize("case", ROUND_TRIP, ids=lambda c: c.name)
def test_round_trip(case: Path) -> None:
    data = load(case / "package" / "manifest.json")
    assert Manifest.model_validate(data).to_json_dict() == data


STRICTNESS = [c for c in UNPACKED if not c.name.startswith(("pkg-02-", "pkg-03-"))]


@pytest.mark.parametrize("case", STRICTNESS, ids=lambda c: c.name)
def test_strictness(case: Path) -> None:
    data = load(case / "package" / "manifest.json")
    errors = set(expected(case)["errors"])
    if errors & {"TEEF-SCHEMA-01", "TEEF-SCHEMA-02"}:
        with pytest.raises(ValidationError):
            Manifest.model_validate(data)
    else:
        Manifest.model_validate(data)
