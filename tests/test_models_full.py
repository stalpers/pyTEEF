import re

import pytest
from pydantic import ValidationError

from teef.models import (
    AssuranceReport,
    Certification,
    Evidence,
    EvidenceRef,
    InlineContent,
    Manifest,
    Organization,
    Response,
    Subject,
)

ORG = Organization(name="Example Supplier AG")
CONTENT = InlineContent(text="Example.")
CERT = Certification(standard="ISO/IEC 27001:2022", scope="Example Supplier AG.")


def answered(answer: object) -> Response:
    return Response.model_validate({"questionId": "Q", "status": "answered", "answer": answer})


def test_answered_requires_answer() -> None:
    with pytest.raises(ValidationError, match="TEEF-ANS-03"):
        Response(question_id="Q", status="answered")


def test_reference_requires_refs() -> None:
    with pytest.raises(ValidationError, match="TEEF-ANS-04"):
        Response(question_id="Q", status="reference")


def test_reference_rejects_answer() -> None:
    with pytest.raises(ValidationError, match="TEEF-ANS-05"):
        Response(
            question_id="Q",
            status="reference",
            answer=True,
            evidence_refs=[EvidenceRef(evidence_id="a")],
        )


@pytest.mark.parametrize("status", ["unknown", "notApplicable", "withheld"])
def test_no_answer_statuses_reject_refs(status: str) -> None:
    with pytest.raises(ValidationError, match="TEEF-ANS-06"):
        Response.model_validate(
            {"questionId": "Q", "status": status, "evidenceRefs": [{"evidenceId": "a"}]}
        )


def test_true_stays_bool() -> None:
    assert answered(True).to_json_dict()["answer"] is True


def test_false_and_zero_kept() -> None:
    assert answered(False).to_json_dict()["answer"] is False
    zero = answered(0).to_json_dict()["answer"]
    assert zero == 0 and type(zero) is int


def test_string_true_stays_string() -> None:
    assert answered("true").to_json_dict()["answer"] == "true"


def test_float_kept() -> None:
    assert answered(2.5).to_json_dict()["answer"] == 2.5


@pytest.mark.parametrize("value", [float("nan"), float("inf"), ["a", "a"], [], "  ", None, {}])
def test_bad_answers_rejected(value: object) -> None:
    with pytest.raises(ValidationError):
        answered(value)


def test_certificate_requires_certification() -> None:
    with pytest.raises(ValidationError, match="TEEF-CERT-01"):
        Evidence(id="c", kind="certificate", title="Cert", content=CONTENT)


def test_certificate_rejects_common_scope() -> None:
    with pytest.raises(ValidationError, match="TEEF-CERT-03"):
        Evidence(
            id="c", kind="certificate", title="Cert", scope="x", certification=CERT, content=CONTENT
        )


def test_policy_rejects_certification() -> None:
    with pytest.raises(ValidationError, match="TEEF-CERT-02"):
        Evidence(id="p", kind="policy", title="Policy", certification=CERT, content=CONTENT)


def test_policy_rejects_assurance_report() -> None:
    with pytest.raises(ValidationError, match="TEEF-AR-01"):
        Evidence(
            id="p",
            kind="policy",
            title="Policy",
            assurance_report=AssuranceReport(standard="SOC 2"),
            content=CONTENT,
        )


def test_empty_exceptions_list_kept() -> None:
    report = AssuranceReport(standard="SOC 2", exceptions=[])
    assert report.to_json_dict() == {"standard": "SOC 2", "exceptions": []}


def test_manifest_requires_content() -> None:
    with pytest.raises(ValidationError, match="TEEF-PKG-07"):
        Manifest(publisher=ORG, subject=Subject(organization=ORG))


def test_manifest_defaults() -> None:
    evidence = Evidence(id="p", kind="policy", title="Policy", content=CONTENT)
    data = Manifest(
        publisher=ORG, subject=Subject(organization=ORG), evidence=[evidence]
    ).to_json_dict()
    assert data["schemaVersion"] == "0.1.0"
    assert re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}", data["packageId"]
    )
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", data["generatedAt"])
