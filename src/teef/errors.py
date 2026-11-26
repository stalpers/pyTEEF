"""Exceptions raised by teef."""

from .findings import Finding


class PackageValidationError(Exception):
    """A package breaks one or more TEEF rules and cannot be written."""

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings
        errors = [f for f in findings if f.severity == "error"]
        lines = [f"{f.rule_id} at {f.location or '/'}: {f.message}" for f in errors]
        super().__init__("package is not valid:\n" + "\n".join(lines))
