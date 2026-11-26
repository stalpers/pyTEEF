"""Build, verify and read TEEF (TPRM Evidence Exchange Format) packages."""

__version__ = "0.1.0.dev0"

SCHEMA_VERSION = "0.1.0"
"""The TEEF schema version this package reads and writes."""

from .catalog import RULES, rule_title  # noqa: E402
from .context import Context, Limits  # noqa: E402
from .errors import PackageValidationError  # noqa: E402
from .findings import Finding, Severity  # noqa: E402
from .jose import SignatureInfo  # noqa: E402
from .models import (  # noqa: E402
    AssuranceReport,
    Certification,
    CoveragePeriod,
    Evidence,
    EvidenceContent,
    EvidenceKind,
    EvidenceRef,
    ExternalContent,
    FileContent,
    InlineContent,
    LastAudit,
    Manifest,
    Mapping,
    Organization,
    Questionnaire,
    RelatedEvidenceRef,
    ReportException,
    Response,
    ResponseStatus,
    StatementOfApplicability,
    Subject,
    SubjectScope,
    SubserviceOrganization,
)
from .package import Package  # noqa: E402
from .reader import ReadResult, read  # noqa: E402
from .report import render_html  # noqa: E402
from .rules import check_package  # noqa: E402
from .sources import EncryptionInfo  # noqa: E402

__all__ = [
    "RULES",
    "SCHEMA_VERSION",
    "Context",
    "EncryptionInfo",
    "Limits",
    "ReadResult",
    "SignatureInfo",
    "read",
    "render_html",
    "rule_title",
    "AssuranceReport",
    "Certification",
    "CoveragePeriod",
    "Evidence",
    "EvidenceContent",
    "EvidenceKind",
    "EvidenceRef",
    "ExternalContent",
    "FileContent",
    "Finding",
    "InlineContent",
    "LastAudit",
    "Manifest",
    "Mapping",
    "Organization",
    "Package",
    "PackageValidationError",
    "Questionnaire",
    "RelatedEvidenceRef",
    "ReportException",
    "Response",
    "ResponseStatus",
    "Severity",
    "StatementOfApplicability",
    "Subject",
    "SubjectScope",
    "SubserviceOrganization",
    "__version__",
    "check_package",
]
