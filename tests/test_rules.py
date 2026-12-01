import copy
import hashlib
from typing import Any

import pytest

from teef.rules import check_package

DATA = b"Example evidence file.\n"
SHA = hashlib.sha256(DATA).hexdigest()

BASE: dict[str, Any] = {
    "schemaVersion": "0.1.0",
    "packageId": "7c1e2a64-3b0f-4d8e-9a51-2f6b8c0d4e17",
    "generatedAt": "2026-11-26T09:00:00Z",
    "publisher": {"name": "Example Supplier AG"},
    "subject": {"organization": {"name": "Example Supplier AG"}},
    "questionnaires": [
        {
            "id": "https://buyer.example/q",
            "version": "1",
            "responses": [
                {
                    "questionId": "Q-01",
                    "status": "answered",
                    "answer": True,
                    "evidenceRefs": [{"evidenceId": "policy"}],
                }
            ],
        }
    ],
    "evidence": [
        {
            "id": "policy",
            "kind": "policy",
            "title": "Policy",
            "scope": "All.",
            "content": {"mode": "inline", "text": "Example."},
        },
    ],
}


def manifest() -> dict[str, Any]:
    return copy.deepcopy(BASE)


def file_item(id: str, path: str, sha: str = SHA) -> dict[str, Any]:
    return {
        "id": id,
        "kind": "other",
        "title": "File",
        "scope": "All.",
        "content": {"mode": "file", "path": path, "mediaType": "text/plain", "sha256": sha},
    }


def report(id: str, report_type: str, start: str, end: str) -> dict[str, Any]:
    return {
        "id": id,
        "kind": "assurance-report",
        "title": "SOC 2",
        "scope": "All.",
        "coveragePeriod": {"from": start, "to": end},
        "assuranceReport": {"standard": "SOC 2", "reportType": report_type},
        "content": {"mode": "inline", "text": "Report."},
    }


def bridge(id: str, target: str, kind: str = "bridge-letter") -> dict[str, Any]:
    return {
        "id": id,
        "kind": kind,
        "title": "Bridge",
        "scope": "All.",
        "relatedEvidence": [{"evidenceId": target, "relationship": "bridges"}],
        "content": {"mode": "inline", "text": "Bridge."},
    }


def rule_ids(m: dict[str, Any], files: dict[str, bytes] | None = None) -> set[str]:
    return {f.rule_id for f in check_package(m, files or {})}


def test_valid_minimal_clean() -> None:
    assert check_package(manifest(), {}) == []


def test_schema_version_gate() -> None:
    m = manifest()
    m["schemaVersion"] = "9.9.9"
    findings = check_package(m, {})
    assert [f.rule_id for f in findings] == ["TEEF-SCHEMA-02"]


def test_schema_error_reported() -> None:
    m = manifest()
    m["evidence"][0]["kind"] = "unknown-kind"
    assert rule_ids(m) == {"TEEF-SCHEMA-01"}


def test_duplicate_evidence_id() -> None:
    m = manifest()
    m["evidence"].append(copy.deepcopy(m["evidence"][0]))
    assert rule_ids(m) == {"TEEF-ID-03"}


def test_duplicate_questionnaire() -> None:
    m = manifest()
    m["questionnaires"].append(copy.deepcopy(m["questionnaires"][0]))
    assert rule_ids(m) == {"TEEF-ID-03"}


def test_duplicate_question_id() -> None:
    m = manifest()
    responses = m["questionnaires"][0]["responses"]
    responses.append(copy.deepcopy(responses[0]))
    assert rule_ids(m) == {"TEEF-ID-03"}


def test_duplicate_file_path() -> None:
    m = manifest()
    m["evidence"] += [file_item("a", "evidence/a.txt"), file_item("b", "evidence/a.txt")]
    assert rule_ids(m, {"evidence/a.txt": DATA}) == {"TEEF-ID-03"}


def test_bridges_from_non_bridge_letter() -> None:
    m = manifest()
    m["evidence"] += [
        report("soc2", "type-2", "2025-07-01", "2026-06-30"),
        bridge("b", "soc2", kind="other"),
    ]
    assert rule_ids(m) == {"TEEF-REF-03"}


def test_bridges_to_non_assurance_report() -> None:
    m = manifest()
    m["evidence"].append(bridge("b", "policy"))
    assert rule_ids(m) == {"TEEF-REF-04"}


def test_self_reference() -> None:
    m = manifest()
    m["evidence"][0]["relatedEvidence"] = [{"evidenceId": "policy", "relationship": "supplements"}]
    assert rule_ids(m) == {"TEEF-REF-05"}


def test_unresolved_evidence_ref() -> None:
    m = manifest()
    m["questionnaires"][0]["responses"][0]["evidenceRefs"] = [{"evidenceId": "missing"}]
    assert rule_ids(m) == {"TEEF-REF-06"}


def test_unresolved_related_evidence() -> None:
    m = manifest()
    m["evidence"][0]["relatedEvidence"] = [{"evidenceId": "missing", "relationship": "supplements"}]
    assert rule_ids(m) == {"TEEF-REF-06"}


def test_supersedes_self() -> None:
    m = manifest()
    m["supersedes"] = m["packageId"]
    assert rule_ids(m) == {"TEEF-REF-07"}


def test_validity_inverted() -> None:
    m = manifest()
    m["evidence"][0] |= {"validFrom": "2026-06-30", "validUntil": "2026-01-01"}
    assert rule_ids(m) == {"TEEF-DATE-03"}


def test_coverage_inverted() -> None:
    m = manifest()
    m["evidence"][0]["coveragePeriod"] = {"from": "2026-06-30", "to": "2026-01-01"}
    assert rule_ids(m) == {"TEEF-DATE-03"}


def test_type_1_spanning_period() -> None:
    m = manifest()
    m["evidence"].append(report("soc2", "type-1", "2025-07-01", "2026-06-30"))
    assert rule_ids(m) == {"TEEF-AR-02"}


def test_type_2_single_date() -> None:
    m = manifest()
    m["evidence"].append(report("soc2", "type-2", "2026-06-30", "2026-06-30"))
    assert rule_ids(m) == {"TEEF-AR-03"}


def test_missing_file() -> None:
    m = manifest()
    m["evidence"].append(file_item("a", "evidence/a.txt"))
    assert rule_ids(m, {}) == {"TEEF-EV-11"}


def test_digest_mismatch() -> None:
    m = manifest()
    m["evidence"].append(file_item("a", "evidence/a.txt"))
    assert rule_ids(m, {"evidence/a.txt": b"other bytes"}) == {"TEEF-EV-11"}


def test_matching_file_clean() -> None:
    m = manifest()
    m["evidence"].append(file_item("a", "evidence/a.txt"))
    assert rule_ids(m, {"evidence/a.txt": DATA}) == set()


def test_undeclared_file() -> None:
    assert rule_ids(manifest(), {"evidence/extra.txt": DATA}) == {"TEEF-ARC-01"}


def test_manifest_jws_allowed() -> None:
    assert rule_ids(manifest(), {"manifest.jws": b"x"}) == set()


def test_manifest_tst_is_undeclared() -> None:
    # Timestamps (TEEF-SIG-09, 10) are withdrawn, so manifest.tst is an undeclared file.
    assert rule_ids(manifest(), {"manifest.tst": b"y"}) == {"TEEF-ARC-01"}


@pytest.mark.parametrize("name", ["con", "nul.txt", "com1.json", "lpt9"])
def test_reserved_device_name(name: str) -> None:
    m = manifest()
    path = f"evidence/{name}"
    m["evidence"].append(file_item("a", path))
    assert rule_ids(m, {path: DATA}) == {"TEEF-ARC-03"}


def test_console_is_not_reserved() -> None:
    m = manifest()
    m["evidence"].append(file_item("a", "evidence/console.txt"))
    assert rule_ids(m, {"evidence/console.txt": DATA}) == set()


def test_case_collision() -> None:
    # The schema only allows lowercase paths, so a collision also breaks the schema.
    m = manifest()
    m["evidence"] += [file_item("a", "evidence/a.txt"), file_item("b", "evidence/A.txt")]
    ids = rule_ids(m, {"evidence/a.txt": DATA, "evidence/A.txt": DATA})
    assert "TEEF-ARC-06" in ids


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m.__setitem__("evidence", "x"),
        lambda m: m["evidence"][0].pop("id"),
        lambda m: m["evidence"][0].__setitem__("coveragePeriod", 5),
        lambda m: m["evidence"][0].__setitem__("validFrom", 5),
        lambda m: m.__setitem__("questionnaires", [{"responses": "x"}]),
        lambda m: m["questionnaires"][0]["responses"].append(None),
        lambda m: m["evidence"][0].__setitem__("relatedEvidence", [None]),
        lambda m: m["evidence"][0].__setitem__("content", {"mode": "file", "path": 5}),
        lambda m: m["evidence"].append([]),
    ],
)
def test_malformed_input_never_raises(mutate: Any) -> None:
    m = manifest()
    mutate(m)
    findings = check_package(m, {})
    assert isinstance(findings, list)
