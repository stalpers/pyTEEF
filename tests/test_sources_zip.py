import io
import stat
import struct
import zipfile
from pathlib import Path

import pytest

from teef.context import Limits
from teef.sources import open_source

LIMITS = Limits()
MANIFEST = b'{"a": 1}'


def make_zip(
    entries: list[tuple[str, bytes]],
    *,
    symlink: frozenset[str] = frozenset(),
    compression: int = zipfile.ZIP_STORED,
) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.compress_type = compression
            if name in symlink:
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
            elif name.endswith("/"):
                info.external_attr = ((stat.S_IFDIR | 0o755) << 16) | 0x10
            else:
                info.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(info, data)
    return buffer.getvalue()


def open_bytes(tmp_path: Path, data: bytes, limits: Limits = LIMITS):  # type: ignore[no-untyped-def]
    path = tmp_path / "package.zip"
    path.write_bytes(data)
    return open_source(path, limits)


def rule_ids(raw) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.rule_id for f in raw.findings]


def test_zip_read(tmp_path: Path) -> None:
    data = make_zip([("manifest.json", MANIFEST), ("evidence/", b""), ("evidence/a.txt", b"a")])
    raw = open_bytes(tmp_path, data)
    assert raw.findings == []
    assert raw.manifest_bytes == MANIFEST
    assert raw.files == {"evidence/a.txt": b"a"}


def test_extension_does_not_matter(tmp_path: Path) -> None:
    path = tmp_path / "package.teef"
    path.write_bytes(make_zip([("manifest.json", MANIFEST)]))
    assert open_source(path, LIMITS).manifest_bytes == MANIFEST


def test_other_directory_entry(tmp_path: Path) -> None:
    raw = open_bytes(tmp_path, make_zip([("manifest.json", MANIFEST), ("other/", b"")]))
    assert rule_ids(raw) == ["TEEF-ARC-01"]


@pytest.mark.parametrize(
    "name", ["/etc/x", "evidence/../../x", "evidence\\..\\x.txt", "C:/x.txt", "\\x.txt"]
)
def test_absolute_and_traversal(tmp_path: Path, name: str) -> None:
    raw = open_bytes(tmp_path, make_zip([("manifest.json", MANIFEST), (name, b"x")]))
    assert rule_ids(raw) == ["TEEF-ARC-02"]
    assert raw.files == {}
    assert raw.manifest_bytes == MANIFEST


def test_reserved_name(tmp_path: Path) -> None:
    raw = open_bytes(tmp_path, make_zip([("manifest.json", MANIFEST), ("evidence/con.json", b"")]))
    assert rule_ids(raw) == ["TEEF-ARC-03"]
    assert raw.files == {}


def test_symlink_entry(tmp_path: Path) -> None:
    data = make_zip(
        [("manifest.json", MANIFEST), ("evidence/link", b"/etc/passwd")],
        symlink=frozenset({"evidence/link"}),
    )
    raw = open_bytes(tmp_path, data)
    assert rule_ids(raw) == ["TEEF-ARC-04"]
    assert raw.files == {}


def test_duplicate_entry(tmp_path: Path) -> None:
    with pytest.warns(UserWarning):
        data = make_zip([("manifest.json", MANIFEST), ("manifest.json", MANIFEST)])
    raw = open_bytes(tmp_path, data)
    assert rule_ids(raw) == ["TEEF-ARC-05"]
    assert raw.manifest_bytes is None


def test_case_collision(tmp_path: Path) -> None:
    data = make_zip(
        [("manifest.json", MANIFEST), ("evidence/a.json", b"1"), ("evidence/A.json", b"2")]
    )
    raw = open_bytes(tmp_path, data)
    assert rule_ids(raw) == ["TEEF-ARC-06"]
    assert raw.files == {}


def test_manifest_not_at_root(tmp_path: Path) -> None:
    raw = open_bytes(tmp_path, make_zip([("package/manifest.json", MANIFEST)]))
    assert "TEEF-PKG-04" in rule_ids(raw)
    assert raw.manifest_bytes is None


def test_archive_size_limit(tmp_path: Path) -> None:
    raw = open_bytes(
        tmp_path, make_zip([("manifest.json", MANIFEST)]), Limits(max_archive_bytes=10)
    )
    assert rule_ids(raw) == ["TEEF-ARC-07"]


def test_entry_limit(tmp_path: Path) -> None:
    data = make_zip([("manifest.json", MANIFEST), ("evidence/a.txt", b"a")])
    raw = open_bytes(tmp_path, data, Limits(max_entries=1))
    assert rule_ids(raw) == ["TEEF-ARC-07"]
    assert raw.manifest_bytes is None


def test_bomb_rejected_without_reading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = make_zip(
        [("manifest.json", MANIFEST), ("evidence/zeros.bin", bytes(1024**2))],
        compression=zipfile.ZIP_DEFLATED,
    )
    assert len(data) < 10_000

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("entry data was read")

    monkeypatch.setattr(zipfile.ZipFile, "open", refuse)
    raw = open_bytes(tmp_path, data, Limits(max_expanded_bytes=1000))
    assert rule_ids(raw) == ["TEEF-ARC-07"]


def test_garbage_after_magic(tmp_path: Path) -> None:
    raw = open_bytes(tmp_path, b"PK\x03\x04" + b"garbage" * 10)
    assert rule_ids(raw) == ["TEEF-PKG-04"]
    assert raw.manifest_bytes is None


def test_truncated_zip(tmp_path: Path) -> None:
    data = make_zip([("manifest.json", MANIFEST), ("evidence/a.txt", b"a" * 1000)])
    raw = open_bytes(tmp_path, data[: len(data) // 2])
    assert rule_ids(raw) == ["TEEF-PKG-04"]


def test_understated_size_in_central_directory(tmp_path: Path) -> None:
    data = bytearray(make_zip([("manifest.json", MANIFEST), ("evidence/a.txt", b"a" * 1000)]))
    entry = data.rfind(b"PK\x01\x02")  # central directory record of the last entry
    struct.pack_into("<I", data, entry + 24, 10)  # uncompressed size: 1000 -> 10
    raw = open_bytes(tmp_path, bytes(data))
    assert raw.findings and all(f.severity == "error" for f in raw.findings)
    assert "evidence/a.txt" not in raw.files or len(raw.files["evidence/a.txt"]) <= 10
