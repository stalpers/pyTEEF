"""Findings reported by package checks."""

from dataclasses import dataclass
from typing import Literal

Severity = Literal["error", "warning"]


@dataclass(frozen=True)
class Finding:
    """One rule violation or reviewer notice, identified by its TEEF rule ID."""

    rule_id: str
    severity: Severity
    message: str
    location: str | None = None
    """JSON pointer into the manifest, such as ``/evidence/0/kind``."""
