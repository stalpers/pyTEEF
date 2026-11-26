# teef

A Python package for building [TEEF](https://github.com/stalpers/TEEF) (TPRM Evidence Exchange Format) packages: questionnaire responses and evidence that a supplier sends to the organisations assessing it.

**Status:** early development, tracking TEEF draft 0.1.0. This release builds and writes packages. Reading and validating received packages comes next.

## Install

From a checkout, with [uv](https://docs.astral.sh/uv/):

```text
uv sync
```

Python 3.11 or later is required.

## Build a package

```python
from datetime import date

from teef import (
    Evidence,
    EvidenceRef,
    InlineContent,
    Organization,
    Package,
    Questionnaire,
    Response,
    Subject,
)

supplier = Organization(name="Example Supplier AG", identifier="https://supplier.example/id/ag")
pkg = Package(
    publisher=supplier,
    subject=Subject(organization=supplier, service="Example Cloud Backup"),
)

pkg.add_evidence(
    Evidence(
        id="backup-policy",
        kind="policy",
        title="Backup policy summary",
        issuer=supplier,
        content=InlineContent(text="The recovery point objective is 24 hours."),
    )
)

pkg.attach_file(
    id="subprocessors",
    kind="subprocessor-list",
    title="Subprocessor list, November 2026",
    source="exports/subprocessors.json",
    issuer=supplier,
    valid_from=date(2026, 11, 1),
)

pkg.add_questionnaire(
    Questionnaire(
        id="https://buyer.example/questionnaires/cloud-due-diligence",
        version="2026-11",
        responses=[
            Response(
                question_id="RESILIENCE-03",
                status="answered",
                answer=24,
                evidence_refs=[EvidenceRef(evidence_id="backup-policy")],
            ),
            Response(
                question_id="PRIVACY-02",
                status="reference",
                evidence_refs=[EvidenceRef(evidence_id="subprocessors")],
            ),
            Response(
                question_id="PRIVACY-04",
                status="notApplicable",
                note="This service does not offer an on-premises deployment.",
            ),
        ],
    )
)

pkg.write_zip("out/package.zip")  # or pkg.write_dir("out/package")
```

The builder fills in `schemaVersion`, a new `packageId`, `generatedAt` in UTC, and each attached file's path, media type and SHA-256 digest. Model fields use snake_case in Python and the spec's camelCase names in JSON. `Manifest.model_validate(data)` and every model accept either.

## What is checked

Mistakes in a single object, such as an `answered` response without an answer or a lowercase country code, fail when the object is created. Before a package is written, `check()` runs on the exact manifest bytes and the attached files:

| Rule | Check |
|---|---|
| TEEF-SCHEMA-01 | The manifest validates against the bundled JSON Schema, with format assertions |
| TEEF-ID-03 | Evidence IDs, questionnaires, question IDs and file paths are unique |
| TEEF-REF-03 to 07 | Evidence references resolve, `bridges` links a bridge letter to an assurance report, no self-references, `supersedes` is not the package's own ID |
| TEEF-DATE-03 | Validity and coverage ranges are not inverted |
| TEEF-AR-02, 03 | Type 1 reports cover one date, type 2 reports cover more than one |
| TEEF-EV-11 | Every declared file is present and matches its digest |
| TEEF-ARC-01, 03, 06 | No undeclared files, reserved device names, or case-insensitive path collisions |

`write_dir` and `write_zip` raise `PackageValidationError` with the findings when any rule is broken, and write nothing. `teef.check_package(manifest_dict, files)` runs the same checks on any manifest.

Not covered yet: reading received packages, archive safety checks on untrusted ZIPs, reviewer warnings, signing, timestamps, and encryption.

## Development

```text
uv run pytest
uv run ruff check .
uv run mypy src
```

Tests that compare against the specification use a checkout of the [spec repository](https://github.com/stalpers/TEEF). They look for it in the folder next to this one, or at the path in `TEEF_SPEC_DIR`, and are skipped when it is not found.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).
