import copy
import json

import pytest

from teef import schema


@pytest.fixture
def minimal(spec_dir) -> dict:
    path = spec_dir / "conformance/0.1.0/valid-minimal/package/manifest.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_format_checkers_active() -> None:
    checkers = set(schema.validator().format_checker.checkers)
    assert {"uri", "date-time", "date", "uuid"} <= checkers


def test_valid_minimal_has_no_findings(minimal) -> None:
    assert schema.check_schema(minimal) == []


def test_invalid_date_reported(minimal) -> None:
    m = copy.deepcopy(minimal)
    m["evidence"][0]["issuedOn"] = "2026-02-30"
    findings = schema.check_schema(m)
    assert len(findings) == 1
    assert findings[0].rule_id == "TEEF-SCHEMA-01"
    assert findings[0].severity == "error"
    assert findings[0].location == "/evidence/0/issuedOn"


def test_bad_uri_reported(minimal) -> None:
    m = copy.deepcopy(minimal)
    m["publisher"]["identifier"] = "not a uri"
    findings = schema.check_schema(m)
    assert [f.location for f in findings] == ["/publisher/identifier"]
