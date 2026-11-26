import json
from pathlib import Path

import pytest
from test_package import example_package

import teef
from teef import Context, read


def test_read_zip_round_trip(tmp_path: Path) -> None:
    pkg = example_package()
    result = read(pkg.write_zip(tmp_path / "p.zip"))
    assert result.valid
    assert result.errors == ()
    assert result.manifest is not None
    assert result.manifest.to_json_dict() == json.loads(pkg.manifest_bytes())
    assert result.manifest_bytes == pkg.manifest_bytes()
    assert dict(result.files) == pkg.files


def test_read_dir_round_trip(tmp_path: Path) -> None:
    pkg = example_package()
    result = read(pkg.write_dir(tmp_path / "p"))
    assert result.valid
    assert dict(result.files) == pkg.files
    assert result.source == tmp_path / "p"


def test_errors_sorted_first(tmp_path: Path) -> None:
    pkg = example_package()
    data = json.loads(pkg.manifest_bytes())
    data["evidence"][0]["relatedEvidence"] = [{"evidenceId": "nope", "relationship": "summarizes"}]
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = read(path, Context())
    severities = [f.severity for f in result.findings]
    assert "error" in severities and "warning" in severities
    assert severities == sorted(severities)  # "error" < "warning"
    assert not result.valid
    assert {f.rule_id for f in result.errors} == {"TEEF-REF-06", "TEEF-EV-11"}


def test_schema_invalid_has_no_manifest_and_no_warnings(tmp_path: Path) -> None:
    data = json.loads(example_package().manifest_bytes())
    data["evidence"][0]["kind"] = "nonsense"
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    result = read(path)
    assert result.manifest is None
    assert "TEEF-SCHEMA-01" in {f.rule_id for f in result.errors}
    assert result.warnings == ()


def test_parse_error_stops(tmp_path: Path) -> None:
    path = tmp_path / "manifest.json"
    path.write_bytes(b"\xef\xbb\xbf{}")
    result = read(path)
    assert [f.rule_id for f in result.findings] == ["TEEF-PKG-02"]
    assert result.manifest is None


def test_missing_path(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        read(tmp_path / "missing.zip")


def test_public_exports() -> None:
    for name in ("read", "ReadResult", "Context", "Limits", "rule_title", "RULES"):
        assert name in teef.__all__


def test_manifest_inside_folder_hints_at_folder(tmp_path: Path) -> None:
    folder = example_package().write_dir(tmp_path / "p")
    result = read(folder / "manifest.json")
    missing = [f for f in result.errors if f.rule_id == "TEEF-EV-11"]
    assert missing
    assert all("pass the folder" in f.message for f in missing)


def test_base_dir_reads_declared_files(tmp_path: Path) -> None:
    folder = example_package().write_dir(tmp_path / "p")
    result = read(folder / "manifest.json", base_dir=folder)
    assert result.valid
    assert set(result.files) == {"evidence/subprocessors.json"}


def test_base_dir_reports_undeclared_files(tmp_path: Path) -> None:
    folder = example_package().write_dir(tmp_path / "p")
    (folder / "evidence" / "extra.txt").write_bytes(b"x")
    result = read(folder / "manifest.json", base_dir=folder)
    assert {f.rule_id for f in result.errors} == {"TEEF-ARC-01"}


def test_base_dir_elsewhere(tmp_path: Path) -> None:
    folder = example_package().write_dir(tmp_path / "p")
    manifest = tmp_path / "copy.json"
    manifest.write_bytes((folder / "manifest.json").read_bytes())
    (folder / "manifest.json").unlink()
    assert read(manifest, base_dir=folder).valid


def test_base_dir_only_for_bare_manifest(tmp_path: Path) -> None:
    pkg = example_package()
    with pytest.raises(ValueError, match="base_dir"):
        read(pkg.write_zip(tmp_path / "p.zip"), base_dir=tmp_path)
    with pytest.raises(ValueError, match="base_dir"):
        read(pkg.write_dir(tmp_path / "d"), base_dir=tmp_path)


def test_base_dir_missing(tmp_path: Path) -> None:
    folder = example_package().write_dir(tmp_path / "p")
    with pytest.raises(FileNotFoundError):
        read(folder / "manifest.json", base_dir=tmp_path / "nope")


def test_missing_file_hint_mentions_basedir(tmp_path: Path) -> None:
    folder = example_package().write_dir(tmp_path / "p")
    result = read(folder / "manifest.json")
    assert all("--basedir" in f.message for f in result.errors if f.rule_id == "TEEF-EV-11")
