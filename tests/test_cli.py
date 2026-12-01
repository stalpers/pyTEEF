import io
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_package import example_package

from teef.cli import main


def valid_zip(tmp_path: Path) -> Path:
    return example_package().write_zip(tmp_path / "valid.zip")


def invalid_manifest(tmp_path: Path) -> Path:
    data = json.loads(example_package().manifest_bytes())
    data["questionnaires"][0]["responses"][0]["evidenceRefs"] = [{"evidenceId": "missing"}]
    del data["evidence"][1]  # drop the file item so only REF-06 is broken
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_valid_package(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", str(valid_zip(tmp_path))]) == 0
    out = capsys.readouterr().out
    assert out.startswith("VALID")
    assert "TEEF-EV-10" in out  # the inline policy states no scope


def test_invalid_package(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", str(invalid_manifest(tmp_path))]) == 1
    out = capsys.readouterr().out
    assert out.startswith("INVALID")
    assert "TEEF-REF-06" in out
    assert "Reject unresolved evidence references" in out
    assert "at /questionnaires/0/responses/0/evidenceRefs/0/evidenceId" in out


def test_no_findings(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pkg = example_package()
    pkg.evidence[0].scope = "All services."
    pkg.evidence[1].scope = "All services."
    assert main(["verify", str(pkg.write_zip(tmp_path / "p.zip"))]) == 0
    assert "No findings." in capsys.readouterr().out


def test_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", "--json", str(invalid_manifest(tmp_path))]) == 1
    data = json.loads(capsys.readouterr().out)
    assert set(data) == {
        "source",
        "result",
        "packageId",
        "errors",
        "warnings",
        "signature",
        "encryption",
    }
    assert data["result"] == "invalid"
    assert data["packageId"] == example_package().package_id  # schema-valid, so it loads
    assert all(set(e) == {"ruleId", "title", "message", "location"} for e in data["errors"])


def test_json_package_id(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", "--json", str(valid_zip(tmp_path))]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["result"] == "valid"
    assert data["packageId"] == example_package().package_id


def test_known_questionnaire(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    args = [
        "verify",
        "--json",
        "--known-questionnaire",
        "https://other.example/q",
        "1",
        str(valid_zip(tmp_path)),
    ]
    assert main(args) == 0
    warnings = {w["ruleId"] for w in json.loads(capsys.readouterr().out)["warnings"]}
    assert "TEEF-ANS-12" in warnings


def test_previous_package(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    previous = json.loads(example_package().manifest_bytes())
    previous["generatedAt"] = "2026-10-01T09:00:00Z"
    prev_path = tmp_path / "previous.json"
    prev_path.write_text(json.dumps(previous), encoding="utf-8")
    assert main(["verify", "--previous", str(prev_path), str(valid_zip(tmp_path))]) == 1
    assert "TEEF-ID-02" in capsys.readouterr().out


def test_limits_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", "--max-entries", "1", str(valid_zip(tmp_path))]) == 1
    assert "TEEF-ARC-07" in capsys.readouterr().out


@pytest.mark.parametrize(
    "make_args",
    [
        lambda tmp: ["verify", str(tmp / "missing.zip")],
        lambda tmp: ["verify", "--previous", str(tmp / "nope.json"), str(tmp / "valid.zip")],
        lambda tmp: ["verify", "--previous", str(tmp / "bad.json"), str(tmp / "valid.zip")],
        lambda tmp: ["verify", "--intake-date", "2026-13-01", str(tmp / "valid.zip")],
        lambda tmp: ["verify", "--max-entries", "zero", str(tmp / "valid.zip")],
        lambda tmp: ["frobnicate"],
        lambda tmp: [],
    ],
)
def test_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str], make_args) -> None:  # type: ignore[no-untyped-def]
    valid_zip(tmp_path)
    (tmp_path / "bad.json").write_bytes(b"not json")
    assert main(make_args(tmp_path)) == 2
    err = capsys.readouterr().err
    assert "teef: error:" in err
    assert "Traceback" not in err


def test_unencodable_console(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pkg = example_package()
    pkg.evidence[0].title = "東京 backup policy"
    path = pkg.write_zip(tmp_path / "p.zip")
    buffer = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(buffer, encoding="cp1252"))
    assert main(["verify", str(path)]) == 0
    sys.stdout.flush()
    assert b"backup policy" in buffer.getvalue()


def test_python_m_teef(tmp_path: Path) -> None:
    path = valid_zip(tmp_path)
    run = subprocess.run(
        [sys.executable, "-m", "teef", "verify", str(path)], capture_output=True, text=True
    )
    assert run.returncode == 0, run.stderr
    assert run.stdout.startswith("VALID")


def test_basedir(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = example_package().write_dir(tmp_path / "p")
    assert main(["verify", str(folder / "manifest.json"), "--basedir", str(folder)]) == 0
    assert capsys.readouterr().out.startswith("VALID")


@pytest.mark.parametrize("target", ["zip", "missing"])
def test_basedir_usage_errors(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], target: str
) -> None:
    folder = example_package().write_dir(tmp_path / "p")
    if target == "zip":
        args = ["verify", str(valid_zip(tmp_path)), "--basedir", str(folder)]
    else:
        args = ["verify", str(folder / "manifest.json"), "--basedir", str(tmp_path / "nope")]
    assert main(args) == 2
    err = capsys.readouterr().err
    assert err.startswith("teef: error:") and "Traceback" not in err


def test_html_report_written(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "report.html"
    assert main(["verify", str(valid_zip(tmp_path)), "--html", str(out)]) == 0
    html = out.read_text(encoding="utf-8")
    assert html.startswith("<!doctype html>") and "VALID" in html
    assert capsys.readouterr().out.startswith("VALID")


def test_html_report_for_invalid_package(tmp_path: Path) -> None:
    out = tmp_path / "report.html"
    assert main(["verify", str(invalid_manifest(tmp_path)), "--html", str(out)]) == 1
    assert "TEEF-REF-06" in out.read_text(encoding="utf-8")


def test_html_report_replaces_existing(tmp_path: Path) -> None:
    out = tmp_path / "report.html"
    out.write_text("old", encoding="utf-8")
    assert main(["verify", str(valid_zip(tmp_path)), "--html", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_html_report_unwritable(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", str(valid_zip(tmp_path)), "--html", str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out.startswith("VALID")
    assert captured.err.startswith("teef: error: cannot write")


def test_html_report_utf8_on_cp1252_console(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pkg = example_package()
    pkg.evidence[0].title = "東京 backup policy"
    path = pkg.write_zip(tmp_path / "p.zip")
    out = tmp_path / "report.html"
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(io.BytesIO(), encoding="cp1252"))
    assert main(["verify", str(path), "--html", str(out)]) == 0
    assert "東京 backup policy" in out.read_bytes().decode("utf-8")
