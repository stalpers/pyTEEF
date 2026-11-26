import os
from pathlib import Path

import pytest

from teef.context import Limits
from teef.sources import open_source

LIMITS = Limits()


def make_folder(root: Path) -> Path:
    (root / "evidence").mkdir(parents=True)
    (root / "manifest.json").write_bytes(b"{}")
    (root / "evidence" / "a.txt").write_bytes(b"abc")
    return root


def rule_ids(raw) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.rule_id for f in raw.findings]


def test_folder_read(tmp_path: Path) -> None:
    raw = open_source(make_folder(tmp_path / "p"), LIMITS)
    assert raw.manifest_bytes == b"{}"
    assert raw.files == {"evidence/a.txt": b"abc"}
    assert raw.findings == []


def test_folder_without_manifest(tmp_path: Path) -> None:
    folder = make_folder(tmp_path / "p")
    (folder / "manifest.json").unlink()
    raw = open_source(folder, LIMITS)
    assert raw.manifest_bytes is None
    assert rule_ids(raw) == ["TEEF-PKG-04"]


def test_folder_entry_limit(tmp_path: Path) -> None:
    raw = open_source(make_folder(tmp_path / "p"), Limits(max_entries=1))
    assert rule_ids(raw) == ["TEEF-ARC-07"]
    assert raw.manifest_bytes is None and raw.files == {}


def test_folder_expanded_size_limit(tmp_path: Path) -> None:
    raw = open_source(make_folder(tmp_path / "p"), Limits(max_expanded_bytes=3))
    assert rule_ids(raw) == ["TEEF-ARC-07"]


def test_folder_symlink(tmp_path: Path) -> None:
    folder = make_folder(tmp_path / "p")
    try:
        os.symlink(folder / "evidence" / "a.txt", folder / "evidence" / "link")
    except OSError:
        pytest.skip("cannot create symbolic links here")
    raw = open_source(folder, LIMITS)
    assert rule_ids(raw) == ["TEEF-ARC-04"]
    assert "evidence/link" not in raw.files


def test_bare_manifest(tmp_path: Path) -> None:
    path = tmp_path / "x.json"
    path.write_bytes(b'{"a": 1}')
    raw = open_source(path, LIMITS)
    assert raw.manifest_bytes == b'{"a": 1}'
    assert raw.files == {} and raw.findings == []


def test_bare_manifest_size_limit(tmp_path: Path) -> None:
    path = tmp_path / "x.json"
    path.write_bytes(b'{"a": 1}')
    raw = open_source(path, Limits(max_archive_bytes=3))
    assert rule_ids(raw) == ["TEEF-ARC-07"]
    assert raw.manifest_bytes is None


def test_missing_path(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        open_source(tmp_path / "missing", LIMITS)


@pytest.mark.skipif(os.name != "nt", reason="junctions are Windows-only")
def test_folder_junction(tmp_path: Path) -> None:
    import subprocess

    folder = make_folder(tmp_path / "p")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"x")
    link = folder / "evidence" / "linked"
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(outside)], check=True, capture_output=True
    )
    raw = open_source(folder, LIMITS)
    assert rule_ids(raw) == ["TEEF-ARC-04"]
    assert not any("secret" in name for name in raw.files)
