from datetime import date
from typing import Any

import pytest
from test_recipient_basic import MUTATIONS
from test_rules import manifest

from teef.context import Context
from teef.recipient import one_year_before, run_recipient_checks

SUPPLIER = {"name": "Example Supplier AG", "identifier": "https://supplier.example/id/ag"}


def ids(m: dict[str, Any], ctx: Context | None = None) -> set[str]:
    findings = run_recipient_checks(m, {}, ctx or Context())
    assert all(f.severity == "warning" for f in findings)
    return {f.rule_id for f in findings}


def messages(m: dict[str, Any], ctx: Context | None = None) -> list[str]:
    return [f.message for f in run_recipient_checks(m, {}, ctx or Context())]


def with_report(**details: Any) -> dict[str, Any]:
    m = manifest()
    m["evidence"].append(
        {
            "id": "soc2",
            "kind": "assurance-report",
            "title": "SOC 2 report",
            "scope": "All.",
            "coveragePeriod": {"from": "2025-07-01", "to": "2026-06-30"},
            "assuranceReport": {"standard": "SOC 2", "reportType": "type-2", **details},
            "content": {"mode": "inline", "text": "Report."},
        }
    )
    return m


def with_certificate(**details: Any) -> dict[str, Any]:
    certification = {
        "standard": "ISO/IEC 27001:2022",
        "certificateNumber": "C-1",
        "scope": "All.",
        "accreditationBody": {"name": "Accreditor"},
        **details,
    }
    m = manifest()
    m["evidence"].append(
        {
            "id": "iso",
            "kind": "certificate",
            "title": "ISO certificate",
            "certification": {k: v for k, v in certification.items() if v is not None},
            "content": {"mode": "inline", "text": "Certificate."},
        }
    )
    return m


def test_unmodified_opinion_clean() -> None:
    assert ids(with_report(opinion="unmodified")) == set()


def test_qualified_opinion() -> None:
    assert ids(with_report(opinion="qualified")) == {"TEEF-AR-07"}


def test_exceptions() -> None:
    assert ids(with_report(exceptions=[{"description": "x"}, {"description": "y"}])) == {
        "TEEF-AR-08"
    }
    assert (
        "2 exceptions"
        in messages(with_report(exceptions=[{"description": "x"}, {"description": "y"}]))[0]
    )


def test_empty_exceptions_clean() -> None:
    assert ids(with_report(exceptions=[])) == set()


def test_carve_out() -> None:
    m = with_report(
        subserviceOrganizations=[{"organization": {"name": "Hosting SA"}, "method": "carve-out"}]
    )
    assert ids(m) == {"TEEF-AR-09"}
    assert "Hosting SA" in messages(m)[0]


def test_inclusive_clean() -> None:
    m = with_report(
        subserviceOrganizations=[{"organization": {"name": "Hosting SA"}, "method": "inclusive"}]
    )
    assert ids(m) == set()


def test_user_entity_controls() -> None:
    assert ids(with_report(userEntityControls=["Manage your users."])) == {"TEEF-AR-10"}


def test_complete_certificate_clean() -> None:
    assert ids(with_certificate()) == set()


def test_certificate_without_number() -> None:
    assert ids(with_certificate(certificateNumber=None)) == {"TEEF-CERT-07"}


def test_certificate_without_accreditation() -> None:
    assert ids(with_certificate(accreditationBody=None)) == {"TEEF-CERT-09"}


def test_one_year_before() -> None:
    assert one_year_before(date(2026, 11, 26)) == date(2025, 11, 26)
    assert one_year_before(date(2024, 2, 29)) == date(2023, 2, 28)


def test_last_audit_age() -> None:
    # generatedAt is 2026-11-26
    exactly = with_certificate(lastAudit={"date": "2025-11-26", "type": "surveillance"})
    assert ids(exactly) == set()
    older = with_certificate(lastAudit={"date": "2025-11-25", "type": "surveillance"})
    assert ids(older) == {"TEEF-CERT-10"}


def with_subject_id() -> dict[str, Any]:
    m = manifest()
    m["subject"]["organization"] = dict(SUPPLIER)
    return m


def test_subject_covered_by_identifier() -> None:
    m = with_subject_id()
    m["evidence"] = with_certificate(organizations=[dict(SUPPLIER)])["evidence"]
    assert ids(m) == set()


def test_subject_not_covered() -> None:
    m = with_subject_id()
    other = {"name": "Group AG", "identifier": "https://supplier.example/id/group"}
    m["evidence"] = with_certificate(organizations=[other])["evidence"]
    assert ids(m) == {"TEEF-SCOPE-06"}


def test_missing_identifier_does_not_conclude() -> None:
    m = with_subject_id()
    m["evidence"] = with_certificate(organizations=[{"name": "Example Supplier AG"}])["evidence"]
    assert ids(m) == {"TEEF-SCOPE-08"}
    assert messages(m)[0].count("Example Supplier AG") == 2


def test_report_organisations_checked() -> None:
    m = with_subject_id()
    m["evidence"] = with_report(
        organizations=[{"name": "Other", "identifier": "https://o.example"}]
    )["evidence"]
    assert ids(m) == {"TEEF-SCOPE-06"}


def test_countries_not_covered() -> None:
    m = with_certificate(countries=["CH"])
    m["subject"]["scope"] = {"countries": ["CH", "PT"]}
    assert ids(m) == {"TEEF-SCOPE-09"}
    assert "PT" in messages(m)[0]


def test_countries_covered() -> None:
    m = with_report(countries=["CH", "PT"])
    m["subject"]["scope"] = {"countries": ["PT"]}
    assert ids(m) == set()


def test_unknown_questionnaire() -> None:
    m = manifest()
    assert ids(m) == set()
    assert (
        ids(m, Context(known_questionnaires=frozenset({("https://buyer.example/q", "1")}))) == set()
    )
    assert ids(m, Context(known_questionnaires=frozenset({("https://buyer.example/q", "2")}))) == {
        "TEEF-ANS-12"
    }


def with_uri(uri: str) -> dict[str, Any]:
    m = manifest()
    m["evidence"][0]["content"] = {"mode": "external", "uri": uri}
    return m


@pytest.mark.parametrize(
    "uri",
    [
        "https://x.example/a.pdf?token=x",
        "https://x.example/a.pdf?X-Amz-Signature=abc&X-Amz-Credential=y",
        "https://x.example/a.pdf#access_token=x",
        "https://x.example/a.pdf?page=1&sig=abc",
    ],
)
def test_uri_with_credentials(uri: str) -> None:
    assert ids(with_uri(uri)) == {"TEEF-URI-06"}


@pytest.mark.parametrize(
    "uri",
    [
        "https://x.example/a.pdf?page=2",
        "https://x.example/a.pdf#section-3",
        "https://x.example/token/a.pdf",
    ],
)
def test_uri_without_credentials(uri: str) -> None:
    assert ids(with_uri(uri)) == set()


def test_verification_uri_checked() -> None:
    assert ids(with_certificate(verificationUri="https://cb.example/r?key=1")) == {"TEEF-URI-06"}


@pytest.mark.parametrize(
    "mutate",
    MUTATIONS
    + [
        lambda m: m["subject"].__setitem__("scope", {"countries": "CH"}),
        lambda m: m["questionnaires"][0].__setitem__("id", {"x": 1}),
        lambda m: m["evidence"].append(
            {"kind": "certificate", "certification": {"organizations": "x", "lastAudit": 3}}
        ),
        lambda m: m["evidence"].append({"content": {"mode": "external", "uri": 5}}),
    ],
)
def test_malformed_input_never_raises(mutate: Any) -> None:
    m = manifest()
    mutate(m)
    run_recipient_checks(m, {}, Context(known_questionnaires=frozenset()))
