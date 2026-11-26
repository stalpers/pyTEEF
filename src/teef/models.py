"""Pydantic models for the TEEF 0.1.0 manifest.

The models mirror the JSON Schema. Python attributes use snake_case; JSON keys use the
schema's camelCase names, and either can be used as input. The models enforce what the
schema enforces for a single object. Rules that span items, such as unique IDs and
resolvable references, are checked by :mod:`teef.rules`. The bundled JSON Schema remains
the authority: every package is validated against it before it is written.
"""

import json
import re
from datetime import UTC, date, datetime
from typing import Annotated, Any, Literal, Self, TypeVar
from uuid import uuid4

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    StringConstraints,
    model_validator,
)
from pydantic.alias_generators import to_camel

T = TypeVar("T")


class TeefModel(BaseModel):
    """Base class for all manifest objects."""

    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        extra="forbid",
        regex_engine="python-re",
        validate_assignment=True,
    )

    def to_json_dict(self) -> dict[str, Any]:
        """Return the object as manifest JSON: camelCase keys, unset fields omitted."""
        return self.model_dump(mode="json", by_alias=True, exclude_none=True)


# --- primitive types ---------------------------------------------------------------

Text = Annotated[StrictStr, StringConstraints(pattern=r"\S")]
"""A string containing at least one non-whitespace character."""

Uri = StrictStr
"""A URI. The ``uri`` format itself is checked by the JSON Schema."""

HttpsUri = Annotated[
    StrictStr, StringConstraints(pattern=r"^https://[^/?#\s@]+(?:[/?#]|(?![\s\S]))")
]
EvidenceId = Annotated[
    StrictStr, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}(?![\s\S])")
]
CountryCode = Annotated[StrictStr, StringConstraints(pattern=r"^[A-Z]{2}(?![\s\S])")]
MediaType = Annotated[
    StrictStr,
    StringConstraints(pattern=r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*(?![\s\S])"),
]
Sha256 = Annotated[StrictStr, StringConstraints(pattern=r"^[0-9a-f]{64}(?![\s\S])")]
FILE_PATH_PATTERN = r"^evidence/[a-z0-9][a-z0-9_-]{0,79}(\.[a-z0-9]{1,12})?(?![\s\S])"
FilePath = Annotated[StrictStr, StringConstraints(pattern=FILE_PATH_PATTERN)]
PackageId = Annotated[
    StrictStr,
    StringConstraints(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\s\S])"
    ),
]

_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z")


def _parse_date(value: Any) -> date:
    if isinstance(value, datetime):
        raise ValueError("expected a calendar date, not a datetime")
    if isinstance(value, date):
        return value
    if isinstance(value, str) and _DATE_RE.fullmatch(value):
        return date.fromisoformat(value)
    raise ValueError("expected a calendar date as YYYY-MM-DD")


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value
    if isinstance(value, str) and _TIMESTAMP_RE.fullmatch(value):
        return datetime.fromisoformat(value)
    raise ValueError("expected an RFC 3339 timestamp in UTC ending in Z")


def _format_timestamp(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


Date = Annotated[date, BeforeValidator(_parse_date)]
Timestamp = Annotated[
    datetime,
    BeforeValidator(_parse_timestamp),
    PlainSerializer(_format_timestamp, return_type=str, when_used="json"),
]


def _unique(items: list[T]) -> list[T]:
    seen: set[str] = set()
    for item in items:
        value = item.to_json_dict() if isinstance(item, TeefModel) else item
        key = json.dumps(value, sort_keys=True, default=str)
        if key in seen:
            raise ValueError("items must be unique")
        seen.add(key)
    return items


UniqueList = Annotated[list[T], AfterValidator(_unique)]
NonEmptyUniqueList = Annotated[list[T], Field(min_length=1), AfterValidator(_unique)]


# --- organisations and subject ----------------------------------------------------


class Organization(TeefModel):
    name: Text
    identifier: Uri | None = None


class SubjectScope(TeefModel):
    description: Text | None = None
    countries: NonEmptyUniqueList[CountryCode] | None = None
    components: NonEmptyUniqueList[Text] | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if self.description is None and self.countries is None and self.components is None:
            raise ValueError("TEEF-SCOPE-02: a subject scope must contain at least one field")
        return self


class Subject(TeefModel):
    organization: Organization
    service: Text | None = None
    scope: SubjectScope | None = None


# --- small shared objects ---------------------------------------------------------


class CoveragePeriod(TeefModel):
    from_: Date = Field(alias="from")
    to: Date


class Mapping(TeefModel):
    scheme: Uri
    version: Text | None = None
    id: Text
    relationship: Literal["equivalent", "subset", "superset", "intersects"] | None = None


class EvidenceRef(TeefModel):
    evidence_id: EvidenceId
    locator: Text | None = None


class RelatedEvidenceRef(TeefModel):
    evidence_id: EvidenceId
    relationship: Literal["bridges", "summarizes", "supplements"]


# --- evidence content -------------------------------------------------------------


class InlineContent(TeefModel):
    mode: Literal["inline"] = "inline"
    text: Text


class FileContent(TeefModel):
    mode: Literal["file"] = "file"
    path: FilePath
    media_type: MediaType
    sha256: Sha256


class ExternalContent(TeefModel):
    mode: Literal["external"] = "external"
    uri: HttpsUri
    media_type: MediaType | None = None
    sha256: Sha256 | None = None


EvidenceContent = Annotated[
    InlineContent | FileContent | ExternalContent, Field(discriminator="mode")
]


# --- questionnaires ---------------------------------------------------------------

Answer = (
    StrictBool
    | StrictInt
    | Annotated[StrictFloat, Field(allow_inf_nan=False)]
    | Text
    | NonEmptyUniqueList[Text]
)
"""A string, boolean, number, or list of distinct string choice codes."""

ResponseStatus = Literal["answered", "reference", "unknown", "notApplicable", "withheld"]


class Response(TeefModel):
    question_id: Text
    question_text: Text | None = None
    status: ResponseStatus
    answer: Answer | None = None
    note: Text | None = None
    evidence_refs: NonEmptyUniqueList[EvidenceRef] | None = None
    mappings: NonEmptyUniqueList[Mapping] | None = None

    @model_validator(mode="after")
    def _status_matches_fields(self) -> Self:
        if self.status == "answered":
            if self.answer is None:
                raise ValueError("TEEF-ANS-03: an answered response must carry an answer")
        elif self.status == "reference":
            if self.evidence_refs is None:
                raise ValueError("TEEF-ANS-04: a reference response must carry evidenceRefs")
            if self.answer is not None:
                raise ValueError("TEEF-ANS-05: a reference response must not carry an answer")
        elif self.answer is not None or self.evidence_refs is not None:
            raise ValueError(
                f"TEEF-ANS-06: a {self.status} response must not carry an answer or evidenceRefs"
            )
        return self


class Questionnaire(TeefModel):
    id: Uri
    version: Text
    responses: list[Response] = Field(min_length=1)


# --- assurance reports and certificates -------------------------------------------


class ReportException(TeefModel):
    reference: Text | None = None
    description: Text
    management_response: Text | None = None


class SubserviceOrganization(TeefModel):
    organization: Organization
    method: Literal["carve-out", "inclusive"]
    services: Text | None = None


class AssuranceReport(TeefModel):
    standard: Text
    report_type: Literal["type-1", "type-2"] | None = None
    criteria: NonEmptyUniqueList[Text] | None = None
    organizations: NonEmptyUniqueList[Organization] | None = None
    countries: NonEmptyUniqueList[CountryCode] | None = None
    opinion: Literal["unmodified", "qualified", "adverse", "disclaimer"] | None = None
    exceptions: list[ReportException] | None = None
    subservice_organizations: list[SubserviceOrganization] | None = None
    user_entity_controls: UniqueList[Text] | None = None


class StatementOfApplicability(TeefModel):
    version: Text | None = None
    date: Date | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if self.version is None and self.date is None:
            raise ValueError("TEEF-CERT-04: a statement of applicability needs a version or date")
        return self


class LastAudit(TeefModel):
    date: Date
    type: Literal["initial", "surveillance", "recertification", "annual-assessment"]


class Certification(TeefModel):
    standard: Text
    certificate_number: Text | None = None
    scope: Text
    organizations: NonEmptyUniqueList[Organization] | None = None
    countries: NonEmptyUniqueList[CountryCode] | None = None
    accreditation_body: Organization | None = None
    sites: NonEmptyUniqueList[Text] | None = None
    statement_of_applicability: StatementOfApplicability | None = None
    last_audit: LastAudit | None = None
    verification_uri: HttpsUri | None = None


# --- evidence ---------------------------------------------------------------------

EvidenceKind = Literal[
    "certificate",
    "assurance-report",
    "bridge-letter",
    "penetration-test",
    "continuity-test",
    "architecture-diagram",
    "policy",
    "insurance-certificate",
    "agreement",
    "subprocessor-list",
    "other",
]


class Evidence(TeefModel):
    id: EvidenceId
    kind: EvidenceKind
    title: Text
    issuer: Organization | None = None
    scope: Text | None = None
    issued_on: Date | None = None
    valid_from: Date | None = None
    valid_until: Date | None = None
    coverage_period: CoveragePeriod | None = None
    collected_at: Timestamp | None = None
    related_evidence: NonEmptyUniqueList[RelatedEvidenceRef] | None = None
    assurance_report: AssuranceReport | None = None
    certification: Certification | None = None
    content: EvidenceContent

    @model_validator(mode="after")
    def _kind_specific_fields(self) -> Self:
        if self.assurance_report is not None and self.kind != "assurance-report":
            raise ValueError("TEEF-AR-01: only an assurance-report may carry assuranceReport")
        if self.kind == "certificate":
            if self.certification is None:
                raise ValueError("TEEF-CERT-01: a certificate must carry certification")
            if self.scope is not None:
                raise ValueError(
                    "TEEF-CERT-03: a certificate's scope belongs in certification.scope"
                )
        elif self.certification is not None:
            raise ValueError("TEEF-CERT-02: only a certificate may carry certification")
        return self


# --- manifest ---------------------------------------------------------------------


def _new_package_id() -> str:
    return str(uuid4())


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


class Manifest(TeefModel):
    schema_version: Literal["0.1.0"] = "0.1.0"
    package_id: PackageId = Field(default_factory=_new_package_id)
    supersedes: PackageId | None = None
    generated_at: Timestamp = Field(default_factory=_now)
    publisher: Organization
    subject: Subject
    questionnaires: list[Questionnaire] | None = Field(default=None, min_length=1)
    evidence: list[Evidence] | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def _has_content(self) -> Self:
        if self.questionnaires is None and self.evidence is None:
            raise ValueError(
                "TEEF-PKG-07: a package must contain questionnaire responses, evidence, or both"
            )
        return self
