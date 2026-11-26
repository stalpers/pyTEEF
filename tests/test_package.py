import hashlib
import io
import json
import zipfile
from datetime import UTC, date, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from teef.errors import PackageValidationError
from teef.models import (
    Evidence,
    EvidenceRef,
    InlineContent,
    Manifest,
    Organization,
    Questionnaire,
    Response,
    Subject,
)
from teef.package import Package

SUPPLIER = Organization(name="Example Supplier AG")
SUBPROCESSORS = b'{"x": 1}\n'
FIXED_ID = "7c1e2a64-3b0f-4d8e-9a51-2f6b8c0d4e17"
FIXED_TIME = datetime(2026, 11, 26, 9, 0, tzinfo=UTC)


def new_package(**kwargs: object) -> Package:
    return Package(
        publisher=SUPPLIER, subject=Subject(organization=SUPPLIER, service="Backup"), **kwargs
    )  # type: ignore[arg-type]


def example_package() -> Package:
    pkg = new_package(package_id=FIXED_ID, generated_at=FIXED_TIME)
    pkg.add_evidence(
        Evidence(
            id="backup-policy",
            kind="policy",
            title="Backup policy summary",
            content=InlineContent(text="RPO is 24 hours."),
        )
    )
    pkg.attach_file(
        id="subprocessors",
        kind="subprocessor-list",
        title="Subprocessor list",
        source=SUBPROCESSORS,
        filename="subprocessors.json",
        issuer=SUPPLIER,
        valid_from=date(2026, 11, 1),
    )
    pkg.add_questionnaire(
        Questionnaire(
            id="https://buyer.example/q",
            version="2026-11",
            responses=[
                Response(
                    question_id="CERT-01",
                    status="answered",
                    answer=True,
                    evidence_refs=[EvidenceRef(evidence_id="subprocessors")],
                ),
                Response(question_id="FLAG", status="answered", answer=False),
                Response(question_id="COUNT", status="answered", answer=0),
            ],
        )
    )
    return pkg


def read_zip(path: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(path) as z:
        return {name: z.read(name) for name in z.namelist()}


def test_build_from_scratch(tmp_path: Path) -> None:
    pkg = example_package()
    assert pkg.check() == []
    entries = read_zip(pkg.write_zip(tmp_path / "package.zip"))
    assert entries["evidence/subprocessors.json"] == SUBPROCESSORS
    content = json.loads(entries["manifest.json"])["evidence"][1]["content"]
    assert content == {
        "mode": "file",
        "path": "evidence/subprocessors.json",
        "mediaType": "application/json",
        "sha256": hashlib.sha256(SUBPROCESSORS).hexdigest(),
    }


def test_attach_file_from_path(tmp_path: Path) -> None:
    source = tmp_path / "report.pdf"
    source.write_bytes(b"%PDF-1.7\n")
    pkg = new_package()
    evidence = pkg.attach_file(id="report", kind="other", title="Report", source=source)
    assert evidence.content.to_json_dict()["path"] == "evidence/report.pdf"
    assert evidence.content.to_json_dict()["mediaType"] == "application/pdf"
    assert pkg.files["evidence/report.pdf"] == b"%PDF-1.7\n"


def test_rebuild_spec_example(spec_dir: Path, tmp_path: Path) -> None:
    folder = spec_dir / "docs/examples/supplier-package"
    original = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    attachment = (folder / "evidence/subprocessors.json").read_bytes()
    pkg = Package.from_manifest(
        Manifest.model_validate(original), {"evidence/subprocessors.json": attachment}
    )
    assert pkg.check() == []
    out = pkg.write_dir(tmp_path / "out")
    assert json.loads((out / "manifest.json").read_text(encoding="utf-8")) == original
    assert (out / "evidence/subprocessors.json").read_bytes() == attachment


def test_deterministic(tmp_path: Path) -> None:
    first = example_package().write_zip(tmp_path / "a.zip").read_bytes()
    second = example_package().write_zip(tmp_path / "b.zip").read_bytes()
    assert first == second


def test_false_and_zero_survive() -> None:
    responses = json.loads(example_package().manifest_bytes())["questionnaires"][0]["responses"]
    assert responses[1]["answer"] is False
    assert responses[2]["answer"] == 0 and type(responses[2]["answer"]) is int


def test_write_refuses_invalid(tmp_path: Path) -> None:
    pkg = new_package()
    pkg.add_questionnaire(
        Questionnaire(
            id="https://buyer.example/q",
            version="1",
            responses=[
                Response(
                    question_id="Q",
                    status="reference",
                    evidence_refs=[EvidenceRef(evidence_id="missing")],
                ),
            ],
        )
    )
    target = tmp_path / "package.zip"
    with pytest.raises(PackageValidationError) as info:
        pkg.write_zip(target)
    assert "TEEF-REF-06" in {f.rule_id for f in info.value.findings}
    assert "TEEF-REF-06" in str(info.value)
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []


def test_empty_package(tmp_path: Path) -> None:
    pkg = new_package()
    assert [f.rule_id for f in pkg.check()] == ["TEEF-PKG-07"]
    with pytest.raises(PackageValidationError):
        pkg.write_zip(tmp_path / "package.zip")


def test_write_dir_refuses_nonempty(tmp_path: Path) -> None:
    (tmp_path / "existing.txt").write_text("x")
    with pytest.raises(FileExistsError):
        example_package().write_dir(tmp_path)


def test_write_dir_into_empty_existing_folder(tmp_path: Path) -> None:
    out = example_package().write_dir(tmp_path)
    assert sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()) == [
        "evidence/subprocessors.json",
        "manifest.json",
    ]


def test_write_zip_overwrite(tmp_path: Path) -> None:
    target = tmp_path / "package.zip"
    target.write_bytes(b"old")
    with pytest.raises(FileExistsError):
        example_package().write_zip(target)
    example_package().write_zip(target, overwrite=True)
    assert "manifest.json" in read_zip(target)


@pytest.mark.parametrize(
    "filename", ["Report.PDF", "my report.pdf", "../x.pdf", "data.xyz", "data"]
)
def test_attach_file_rejects_filename(filename: str) -> None:
    with pytest.raises(ValueError):
        new_package().attach_file(id="a", kind="other", title="A", source=b"x", filename=filename)


def test_attach_file_with_explicit_media_type() -> None:
    evidence = new_package().attach_file(
        id="a",
        kind="other",
        title="A",
        source=b"x",
        filename="data.xyz",
        media_type="application/x-example",
    )
    assert evidence.content.to_json_dict()["mediaType"] == "application/x-example"


def test_attach_bytes_requires_filename() -> None:
    with pytest.raises(ValueError, match="filename"):
        new_package().attach_file(id="a", kind="other", title="A", source=b"x")


def test_duplicate_ids_rejected_early() -> None:
    pkg = example_package()
    with pytest.raises(ValueError, match="backup-policy"):
        pkg.add_evidence(
            Evidence(
                id="backup-policy", kind="policy", title="Again", content=InlineContent(text="x")
            )
        )


def test_duplicate_questionnaire_rejected_early() -> None:
    pkg = example_package()
    with pytest.raises(ValueError):
        pkg.add_questionnaire(
            Questionnaire(
                id="https://buyer.example/q",
                version="2026-11",
                responses=[Response(question_id="Q", status="unknown")],
            )
        )


def test_duplicate_file_path_rejected_early() -> None:
    pkg = example_package()
    with pytest.raises(ValueError, match="subprocessors.json"):
        pkg.attach_file(
            id="other", kind="other", title="X", source=b"y", filename="subprocessors.json"
        )
    assert pkg.files["evidence/subprocessors.json"] == SUBPROCESSORS


def test_zip_has_manifest_first(tmp_path: Path) -> None:
    data = example_package().write_zip(tmp_path / "p.zip").read_bytes()
    assert zipfile.ZipFile(io.BytesIO(data)).namelist()[0] == "manifest.json"


def test_check_reports_object_left_invalid_by_failed_assignment(tmp_path: Path) -> None:
    pkg = example_package()
    with pytest.raises(ValidationError):
        pkg.evidence[0].kind = "certificate"  # pydantic keeps the value despite the error
    assert "TEEF-SCHEMA-01" in {f.rule_id for f in pkg.check()}
    with pytest.raises(PackageValidationError):
        pkg.write_zip(tmp_path / "package.zip")
