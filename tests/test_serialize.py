import io
import zipfile

from teef.serialize import manifest_bytes, zip_bytes

MANIFEST = b'{\n  "a": 1\n}\n'
FILES = {"evidence/b.txt": b"b", "evidence/a.txt": b"a"}


def test_manifest_bytes_utf8_without_escapes() -> None:
    data = manifest_bytes({"a": "Zürich"})
    assert data == '{\n  "a": "Zürich"\n}\n'.encode()
    assert not data.startswith(b"\xef\xbb\xbf")


def test_zip_entry_order_and_settings() -> None:
    with zipfile.ZipFile(io.BytesIO(zip_bytes(MANIFEST, FILES))) as z:
        assert z.namelist() == ["manifest.json", "evidence/a.txt", "evidence/b.txt"]
        for info in z.infolist():
            assert info.compress_type == zipfile.ZIP_STORED
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.external_attr >> 16 == 0o100644
        assert z.read("manifest.json") == MANIFEST
        assert z.read("evidence/a.txt") == b"a"


def test_zip_deterministic() -> None:
    assert zip_bytes(MANIFEST, FILES) == zip_bytes(MANIFEST, dict(reversed(FILES.items())))
