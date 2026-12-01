import copy
from datetime import date
from typing import Any

import pytest
from test_rules import manifest, report

from teef.context import Context
from teef.recipient import run_recipient_checks, same_organization

CTX = Context()


def findings(m: dict[str, Any], ctx: Context = CTX, files: dict[str, bytes] | None = None):  # type: ignore[no-untyped-def]
    return run_recipient_checks(m, files or {}, ctx)


def ids(m: dict[str, Any], ctx: Context = CTX, files: dict[str, bytes] | None = None) -> set[str]:
    return {f.rule_id for f in findings(m, ctx, files)}


def bridge_letter(start: str, end: str) -> dict[str, Any]:
    return {
        "id": "bridge",
        "kind": "bridge-letter",
        "title": "Bridge",
        "scope": "All.",
        "coveragePeriod": {"from": start, "to": end},
        "relatedEvidence": [{"evidenceId": "soc2", "relationship": "bridges"}],
        "content": {"mode": "inline", "text": "Bridge."},
    }


def with_bridge(start: str) -> dict[str, Any]:
    m = manifest()
    m["evidence"] += [
        report("soc2", "type-2", "2025-07-01", "2026-06-30"),
        bridge_letter(start, "2026-10-31"),
    ]
    return m


def test_minimal_clean() -> None:
    assert findings(manifest()) == []


def test_replayed_snapshot_is_fine() -> None:
    m = manifest()
    assert ids(m, Context(previous_packages=(copy.deepcopy(m),))) == set()


def test_reused_package_id() -> None:
    m = manifest()
    previous = copy.deepcopy(m)
    previous["generatedAt"] = "2026-10-01T09:00:00Z"
    result = findings(m, Context(previous_packages=(previous,)))
    assert [(f.rule_id, f.severity, f.location) for f in result] == [
        ("TEEF-ID-02", "error", "/packageId")
    ]


def superseded(publisher_id: str, scope: dict[str, Any] | None = None) -> tuple[dict, Context]:
    m = manifest()
    m["publisher"]["identifier"] = "https://supplier.example/id/ag"
    previous = copy.deepcopy(m)
    previous["packageId"] = "0b9d6f3e-8a2c-4e71-b5d4-6c3a1f9e2d80"
    previous["publisher"]["identifier"] = publisher_id
    if scope:
        previous["subject"]["scope"] = scope
    m["supersedes"] = previous["packageId"]
    return m, Context(previous_packages=(previous,))


def test_superseded_different_publisher() -> None:
    m, ctx = superseded("https://other.example/id/publisher")
    assert ids(m, ctx) == {"TEEF-REF-08"}


def test_superseded_same_publisher_different_scope_is_fine() -> None:
    m, ctx = superseded("https://supplier.example/id/ag", {"countries": ["DE"]})
    assert ids(m, ctx) == set()


def test_superseded_different_service() -> None:
    m, ctx = superseded("https://supplier.example/id/ag")
    ctx.previous_packages[0]["subject"]["service"] = "Another service"
    assert ids(m, ctx) == {"TEEF-REF-08"}


def test_bridge_exact_next_day() -> None:
    assert ids(with_bridge("2026-07-01")) == set()


def test_bridge_gap() -> None:
    result = findings(with_bridge("2026-08-01"))
    assert [(f.rule_id, f.severity) for f in result] == [("TEEF-DATE-02", "warning")]
    assert "gap of 31 days" in result[0].message


def test_bridge_overlap() -> None:
    result = findings(with_bridge("2026-06-01"))
    assert [f.rule_id for f in result] == ["TEEF-DATE-02"]
    assert "overlap of 30 days" in result[0].message


def test_expired_at_generation() -> None:
    m = manifest()
    m["evidence"][0]["validUntil"] = "2026-01-01"
    result = findings(m)
    assert [(f.rule_id, f.severity, f.location) for f in result] == [
        ("TEEF-DATE-05", "warning", "/evidence/0/validUntil")
    ]


def test_expired_at_intake() -> None:
    m = manifest()
    m["evidence"][0]["validUntil"] = "2026-12-31"
    assert ids(m) == set()
    result = findings(m, Context(intake_date=date(2027, 1, 15)))
    assert [f.rule_id for f in result] == ["TEEF-DATE-05"]
    assert "intake" in result[0].message


def test_evidence_without_scope() -> None:
    m = manifest()
    del m["evidence"][0]["scope"]
    result = findings(m)
    assert [(f.rule_id, f.severity) for f in result] == [("TEEF-EV-10", "warning")]
    assert "Policy (policy)" in result[0].message


@pytest.mark.parametrize("name", ["manifest.jws", "manifest.tst"])
def test_unverified_proof(name: str) -> None:
    result = findings(manifest(), files={name: b"x"})
    assert [(f.rule_id, f.severity) for f in result] == [("TEEF-SIG-12", "warning")]
    assert "not verif" in result[0].message
    if name == "manifest.jws":
        assert "was not verified" in result[0].message


def test_same_organization() -> None:
    assert same_organization({"identifier": "a"}, {"identifier": "a"}) is True
    assert same_organization({"identifier": "a"}, {"identifier": "b"}) is False
    assert same_organization({"name": "x"}, {"identifier": "a"}) is None
    assert same_organization(None, {"identifier": "a"}) is None


MUTATIONS = [
    lambda m: m.__setitem__("evidence", "x"),
    lambda m: m["evidence"][0].pop("id"),
    lambda m: m["evidence"][0].__setitem__("coveragePeriod", 5),
    lambda m: m["evidence"][0].__setitem__("validUntil", 5),
    lambda m: m.__setitem__("questionnaires", [{"responses": "x"}]),
    lambda m: m["evidence"][0].__setitem__("relatedEvidence", [None]),
    lambda m: m["evidence"].append([]),
    lambda m: m.__setitem__("subject", "x"),
    lambda m: m.__setitem__("generatedAt", None),
    lambda m: m["evidence"].append({"kind": "certificate", "certification": "x"}),
    lambda m: m["evidence"].append({"kind": "assurance-report", "assuranceReport": []}),
]


@pytest.mark.parametrize("mutate", MUTATIONS)
def test_malformed_input_never_raises(mutate: Any) -> None:
    m = manifest()
    mutate(m)
    ctx = Context(
        previous_packages=(manifest(),),
        intake_date=date(2027, 1, 1),
        known_questionnaires=frozenset(),
    )
    assert isinstance(findings(m, ctx), list)
