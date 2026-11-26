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

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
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

HttpsUri = Annotated[StrictStr, StringConstraints(pattern=r"^https://[^/?#\s@]+(?:[/?#]|(?![\s\S]))")]
EvidenceId = Annotated[StrictStr, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}(?![\s\S])")]
CountryCode = Annotated[StrictStr, StringConstraints(pattern=r"^[A-Z]{2}(?![\s\S])")]
MediaType = Annotated[
    StrictStr,
    StringConstraints(
        pattern=r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*(?![\s\S])"
    ),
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


EvidenceContent = Annotated[InlineContent | FileContent | ExternalContent, Field(discriminator="mode")]
