# teef

A Python package for building, verifying and reading [TEEF](https://github.com/stalpers/TEEF) (TPRM Evidence Exchange Format) packages: questionnaire responses and evidence that a supplier sends to the organisations assessing it.

**Status:** early development, tracking TEEF draft 0.1.0. Suppliers can build packages, and recipients can verify and read them. teef passes every case of the TEEF 0.1.0 conformance suite.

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
| TEEF-SIG-03 to 08, 11, 12, 13 | Signing, encryption and signature checks, see "Sign and encrypt". Trusted timestamps (TEEF-SIG-09, 10) are withdrawn from the spec, so a `manifest.tst` is rejected as an undeclared file |

`write_dir` and `write_zip` raise `PackageValidationError` with the findings when any rule is broken, and write nothing. `teef.check_package(manifest_dict, files)` runs the same checks on any manifest.

## Verify a package

`teef verify` checks a package you received, given as a folder, a ZIP archive, or a bare `manifest.json`, and lists what a reviewer must look at:

```text
$ uv run teef verify supplier-package.zip
VALID  supplier-package.zip
0 errors, 5 warnings

Warnings
  TEEF-AR-08    Surface reported exceptions
                SOC 2 Type 2 report, Example Cloud Backup (soc2-type2) reports 1 exception
                at /evidence/5/assuranceReport/exceptions
  TEEF-AR-09    Surface carved-out subservice organisations
                Example Hosting SA is carved out of SOC 2 Type 2 report, Example Cloud Backup (soc2-type2)
                at /evidence/5/assuranceReport/subserviceOrganizations/0
  ...
```

Errors mean the package must be rejected. Warnings are findings the reviewer must or should look at, and do not make a package invalid. The exit code is `0` for a valid package, `1` for an invalid one, and `2` for a usage error.

| Option | Use |
|---|---|
| `--basedir DIR` | When the path is a `manifest.json`, read the package files from `DIR`, checked like a package folder. A `manifest.json` in `DIR` is ignored. |
| `--previous MANIFEST` | A manifest you received before, for package ID reuse and `supersedes` checks. Repeatable. |
| `--intake-date YYYY-MM-DD` | The date you take the package in, for expiry. Defaults to the package's generation date. |
| `--known-questionnaire URI VERSION` | A questionnaire you know. Repeatable. When given, other questionnaires are reported. |
| `--max-archive-bytes`, `--max-entries`, `--max-expanded-bytes` | Archive limits. Defaults: 100 MiB, 1000 entries, 200 MiB. |
| `--json` | Print `{"source", "result", "packageId", "errors", "warnings"}`, each finding with `ruleId`, `title`, `message` and `location`. |
| `--trusted-keys JWKS` | A JWK Set of the publisher keys you trust, used to verify `manifest.jws`. |
| `--require-signature` | Report a package without a verified signature as an error. Needs `--trusted-keys`. |
| `--decryption-key PEM` | Your private key, to read an encrypted package. |
| `--decryption-key-id KID` | The key ID of `--decryption-key`. |
| `--key-password-env NAME` | The environment variable holding the password of `--decryption-key`. |
| `--html FILE` | Also write the HTML review report to `FILE`, replacing an existing file. |

ZIP archives are read in memory and never extracted. Entry names, links, duplicates and limits are checked before any entry is read.

## Read a package in Python

```python
from datetime import date

import teef

result = teef.read(
    "incoming/package.zip",
    teef.Context(intake_date=date(2027, 1, 15)),
)
if result.valid:
    for response in result.manifest.questionnaires[0].responses:
        print(response.question_id, response.status, response.answer)
for finding in result.warnings:
    print(finding.rule_id, teef.rule_title(finding.rule_id), finding.message)
```

`teef.read` never raises because of package content. A broken package is a result with errors, and `result.manifest` is `None` when the manifest does not pass the schema check. `result.files` holds the bytes of the declared files.

Besides every check above, reading adds:

- archive safety (TEEF-ARC-02 to 07)
- manifest encoding and duplicate members (TEEF-PKG-02, 03)
- package ID reuse and `supersedes` checks against previous packages (TEEF-ID-02, TEEF-REF-08)
- these reviewer warnings:

| Rule | Warning |
|---|---|
| TEEF-AR-07 to 10 | Opinion other than unmodified, reported exceptions, carved-out subservice organisations, complementary user entity controls |
| TEEF-CERT-07, 09, 10 | Certificate without a number, without an accreditation body, or last audited more than 12 months ago |
| TEEF-SCOPE-06, 08, 09 | Subject organisation or countries the evidence does not cover, or cannot be compared without identifiers |
| TEEF-DATE-02, 05 | Gap or overlap between a report and its bridge letter; evidence expired at generation or intake |
| TEEF-EV-10 | Evidence without a stated scope |
| TEEF-ANS-12 | A questionnaire or version you did not list as known |
| TEEF-URI-06 | An external link that appears to carry credentials |
| TEEF-SIG-12 | An invalid signature is an error. A signature that teef could not verify because no trusted keys were given is a warning |

Not covered yet: keys held in a KMS or HSM, and checks against questionnaire definitions (TEEF-ANS-11, 14).

## Sign and encrypt

A publisher signs a package so the recipient can tell who produced it and that it was not changed. The signature is a detached JWS over the exact `manifest.json` bytes, stored as `manifest.jws`. A package can also be encrypted for one recipient as a JWE. Use separate keys for signing and for encryption (TEEF-SIG-11), and keep private keys out of packages and version control.

### Create keys

RSA-3072 keys with `openssl`:

```text
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out signing.pem
openssl pkey -in signing.pem -pubout -out signing-public.pem
```

Repeat with other file names for the encryption key pair. `openssl` cannot write JWKs, so build the JWK Set of keys you publish or trust with a few lines of Python:

```python
import json
from pathlib import Path

from joserfc.jwk import RSAKey

key = RSAKey.import_key(
    Path("signing-public.pem").read_bytes(), parameters={"kid": "publisher-2026", "use": "sig"}
)
Path("trusted.jwks").write_text(json.dumps({"keys": [key.as_dict(private=False)]}))
```

### Build a signed or encrypted package

```python
from teef.keys import load_private_key, load_public_key

signer = load_private_key("signing.pem", kid="publisher-2026")
recipient = load_public_key("buyer-public.pem", kid="buyer-2026")

pkg.write_zip("out/package.zip", sign_with=signer)
pkg.write_zip("out/package.jwe", encrypt_for=recipient, sign_with=signer)  # signed, then encrypted
pkg.write_dir("out/package", sign_with=signer)
```

`load_public_key` and `load_private_key` read PEM or JWK files, `load_private_key` takes a `password=` (bytes), and `teef.keys.load_key_set(path)` reads a JWK Set. An existing package can be signed or encrypted afterwards:

```text
uv run teef sign package.zip --key signing.pem --kid publisher-2026 -o signed.zip
uv run teef sign out/package --key signing.pem --kid publisher-2026
uv run teef encrypt signed.zip --recipient-key buyer-public.pem --kid buyer-2026 -o signed.jwe
uv run teef decrypt signed.jwe --key buyer.pem --kid buyer-2026 -o signed.zip
```

`sign` signs a folder in place, or a ZIP into the new ZIP given by `-o`. `--force` replaces an existing `manifest.jws` or output file. `--kid` on `encrypt` is only needed for a PEM key, since a JWK has its own. For a key that is protected by a password, name an environment variable with `--key-password-env NAME`. The password is never taken from the command line.

### Verify and read

```text
uv run teef verify signed.jwe --decryption-key buyer.pem --decryption-key-id buyer-2026 \
    --trusted-keys trusted.jwks --require-signature
```

Without `--trusted-keys` the signature is reported as not verified, with a TEEF-SIG-12 warning. `--require-signature` makes a missing or unverified signature an error (TEEF-SIG-13) and needs `--trusted-keys`; without trusted keys a signature cannot be verified, so `teef verify` refuses the combination. The text output and the HTML report show the signature status and, for an encrypted package, the key it was encrypted for. In Python, pass `teef.Context(trusted_keys=..., decryption_key=...)` to `teef.read`, and read `result.signature` and `result.encryption`.

## Review report

```text
uv run teef verify package.zip --html report.html
```

This writes a self-contained HTML review document next to the usual output:

- **Layout:** a contents sidebar with finding counts per section and evidence item, then the verdict, signature and encryption status, and findings summary, the subject and its scope, every evidence item (issuer, dates, scope, certificate and assurance report details), the questionnaire answers, and the files.
- **Findings:** each finding appears in the summary and again next to the item it concerns.
- **Print:** the report prints cleanly on A4, with the contents list on page 1.
- **Safety:** the report contains no scripts and loads nothing from outside. Supplier links are shown as text, never as clickable links.
- **Confidentiality:** the report repeats package content, so a note at the top asks the reader to handle it like the package.

From Python: `html = teef.render_html(teef.read("package.zip"))`.

## Development

```text
uv run pytest
uv run ruff check .
uv run mypy src
```

Tests that compare against the specification use a checkout of the [spec repository](https://github.com/stalpers/TEEF). They look for it in the folder next to this one, or at the path in `TEEF_SPEC_DIR`, and are skipped when it is not found.

## License

Apache License, Version 2.0. See [LICENSE](https://github.com/stalpers/pyTEEF/blob/main/LICENSE).
