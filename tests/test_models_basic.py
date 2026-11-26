from datetime import UTC, date, datetime, timedelta, timezone

import pytest
from pydantic import TypeAdapter, ValidationError

from teef.models import (
    CoveragePeriod,
    EvidenceContent,
    EvidenceRef,
    ExternalContent,
    FileContent,
    Organization,
    SubjectScope,
    TeefModel,
    Text,
    Timestamp,
)


class Stamped(TeefModel):
    at: Timestamp


class Texted(TeefModel):
    value: Text


SHA = "0" * 64


def test_camel_and_snake_input() -> None:
    assert EvidenceRef.model_validate({"evidenceId": "a"}).evidence_id == "a"
    assert EvidenceRef(evidence_id="a").to_json_dict() == {"evidenceId": "a"}


def test_unknown_key_rejected() -> None:
    with pytest.raises(ValidationError):
        Organization.model_validate({"name": "x", "nmae": "y"})


@pytest.mark.parametrize("value", ["", "   ", "\n\t"])
def test_blank_text_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        Texted(value=value)


def test_text_with_leading_space_accepted() -> None:
    assert Texted(value=" a").value == " a"


@pytest.mark.parametrize("countries", [["ch"], ["CHE"], ["CH", "CH"], []])
def test_bad_country_lists_rejected(countries: list[str]) -> None:
    with pytest.raises(ValidationError):
        SubjectScope(countries=countries)


def test_empty_subject_scope_rejected() -> None:
    with pytest.raises(ValidationError):
        SubjectScope()


@pytest.mark.parametrize("uri", ["http://x.example/a", "https://user@x.example/"])
def test_https_uri_rejected(uri: str) -> None:
    with pytest.raises(ValidationError):
        ExternalContent(uri=uri)


@pytest.mark.parametrize("value", ["2026-02-30", "2026-1-5", 20260105, "2026-01-05T00:00:00"])
def test_bad_dates_rejected(value: object) -> None:
    with pytest.raises(ValidationError):
        CoveragePeriod.model_validate({"from": value, "to": "2026-06-30"})


def test_datetime_is_not_a_date() -> None:
    with pytest.raises(ValidationError):
        CoveragePeriod(from_=datetime(2026, 1, 1, tzinfo=UTC), to=date(2026, 6, 30))


def test_coverage_period_serialises_from_key() -> None:
    period = CoveragePeriod(from_=date(2026, 1, 1), to=date(2026, 6, 30))
    assert period.to_json_dict() == {"from": "2026-01-01", "to": "2026-06-30"}


def test_aware_timestamp_converted_to_utc() -> None:
    at = datetime(2026, 11, 26, 11, 0, tzinfo=timezone(timedelta(hours=2)))
    assert Stamped(at=at).to_json_dict() == {"at": "2026-11-26T09:00:00Z"}


def test_naive_timestamp_rejected() -> None:
    with pytest.raises(ValidationError):
        Stamped(at=datetime(2026, 11, 26, 9, 0))


@pytest.mark.parametrize("value", ["2026-11-26T09:00:00+02:00", "2026-11-26T09:00:00", "x"])
def test_timestamp_string_must_be_utc_z(value: str) -> None:
    with pytest.raises(ValidationError):
        Stamped.model_validate({"at": value})


def test_timestamp_string_round_trips() -> None:
    assert Stamped.model_validate({"at": "2026-11-26T09:00:00Z"}).to_json_dict() == {
        "at": "2026-11-26T09:00:00Z"
    }


def test_file_path_pattern_enforced() -> None:
    with pytest.raises(ValidationError):
        FileContent.model_validate(
            {
                "mode": "file",
                "path": "evidence/Report.PDF",
                "mediaType": "application/pdf",
                "sha256": SHA,
            }
        )


def test_file_content_defaults_mode() -> None:
    content = FileContent(path="evidence/a.pdf", media_type="application/pdf", sha256=SHA)
    assert content.to_json_dict()["mode"] == "file"


def test_discriminated_union_picks_external() -> None:
    adapter: TypeAdapter[EvidenceContent] = TypeAdapter(EvidenceContent)
    content = adapter.validate_python({"mode": "external", "uri": "https://x.example/a"})
    assert isinstance(content, ExternalContent)
