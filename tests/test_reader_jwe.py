import base64
import json
import pathlib
from pathlib import Path

import pytest
from joserfc import jwe
from joserfc.jwk import RSAKey

from teef import Context, read
from teef.jose import JWE_ALG, JWE_CTY, JWE_ENC, jwe_header, looks_like_jwe
from teef.models import Evidence, InlineContent, Organization, Subject
from teef.package import Package

SUPPLIER = Organization(name="Example Supplier AG")


def make_key(kid: str) -> RSAKey:
    return RSAKey.generate_key(2048, parameters={"kid": kid}, private=True)


@pytest.fixture(scope="module")
def recipient() -> RSAKey:
    return make_key("recipient-1")


@pytest.fixture(scope="module")
def other() -> RSAKey:
    return make_key("other-1")


def package() -> Package:
    pkg = Package(SUPPLIER, Subject(organization=SUPPLIER, service="Backup"))
    pkg.add_evidence(
        Evidence(id="policy", kind="policy", title="Policy", content=InlineContent(text="RPO 24h."))
    )
    return pkg


def encrypted(tmp_path: Path, recipient: RSAKey) -> Path:
    path = tmp_path / "pkg.jwe"
    package().write_zip(path, encrypt_for=recipient)
    return path


def rules(result) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.rule_id for f in result.findings]


def test_round_trip(tmp_path: Path, recipient: RSAKey) -> None:
    path = encrypted(tmp_path, recipient)
    plain = tmp_path / "plain.zip"
    package().write_zip(plain)
    result = read(path, Context(decryption_key=recipient))
    expected = read(plain)
    assert result.valid
    assert result.encryption is not None and result.encryption.kid == "recipient-1"
    assert dict(result.files) == dict(expected.files)
    assert result.manifest is not None
    assert read(plain).encryption is None


def test_no_key(tmp_path: Path, recipient: RSAKey) -> None:
    result = read(encrypted(tmp_path, recipient))
    assert rules(result) == ["TEEF-SIG-04"]
    assert "recipient-1" in result.findings[0].message
    assert result.manifest is None
    assert result.encryption is not None and result.encryption.kid == "recipient-1"


def test_wrong_key(tmp_path: Path, recipient: RSAKey, other: RSAKey) -> None:
    result = read(encrypted(tmp_path, recipient), Context(decryption_key=other))
    assert rules(result) == ["TEEF-SIG-04"]
    assert "other-1" in result.findings[0].message
    assert result.manifest is None


def test_tampered_ciphertext(tmp_path: Path, recipient: RSAKey) -> None:
    path = encrypted(tmp_path, recipient)
    parts = path.read_bytes().split(b".")
    ct = bytearray(base64.urlsafe_b64decode(parts[3] + b"=" * (-len(parts[3]) % 4)))
    ct[0] ^= 1
    parts[3] = base64.urlsafe_b64encode(bytes(ct)).rstrip(b"=")
    path.write_bytes(b".".join(parts))
    result = read(path, Context(decryption_key=recipient))
    assert rules(result) == ["TEEF-SIG-04"]


def make_jwe(recipient: RSAKey, **changes: object) -> bytes:
    header: dict[str, object] = {
        "alg": JWE_ALG,
        "enc": JWE_ENC,
        "cty": JWE_CTY,
        "kid": recipient.kid,
    }
    for name, value in changes.items():
        if value is None:
            header.pop(name, None)
        else:
            header[name] = value
    registry = jwe.JWERegistry(algorithms=["RSA-OAEP-256", "A256GCM", "A128GCM", "DEF"])
    forged = {k: v for k, v in header.items() if k not in ("crit", "exp")}
    token = jwe.encrypt_compact(forged, b"PK\x03\x04 not a zip", recipient, registry=registry)
    if "crit" in header:  # joserfc refuses to encrypt with crit; forge the header segment
        parts = token.split(".")
        parts[0] = b64(json.dumps(header).encode()).decode()
        token = ".".join(parts)
    return token.encode()


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"enc": "A128GCM"}, "enc"),
        ({"cty": None}, "cty"),
        ({"zip": "DEF"}, "zip"),
        ({"kid": None}, "kid"),
        ({"crit": ["exp"], "exp": 1}, "crit"),
    ],
)
def test_bad_header(
    tmp_path: Path, recipient: RSAKey, changes: dict[str, object], field: str
) -> None:
    path = tmp_path / "bad.jwe"
    path.write_bytes(make_jwe(recipient, **changes))
    result = read(path, Context(decryption_key=recipient))
    assert rules(result) == ["TEEF-SIG-03"]
    assert field in result.findings[0].message
    assert result.manifest is None


def test_non_zip_plaintext(tmp_path: Path, recipient: RSAKey) -> None:
    registry = jwe.JWERegistry(algorithms=["RSA-OAEP-256", "A256GCM"])
    header = {"alg": JWE_ALG, "enc": JWE_ENC, "cty": JWE_CTY, "kid": "recipient-1"}
    token = jwe.encrypt_compact(header, b"hello", recipient, registry=registry)
    path = tmp_path / "p.jwe"
    path.write_text(token)
    result = read(path, Context(decryption_key=recipient))
    assert rules(result) == ["TEEF-PKG-04"]


def test_too_large(tmp_path: Path, recipient: RSAKey) -> None:
    from teef import Limits

    path = encrypted(tmp_path, recipient)
    result = read(path, Context(decryption_key=recipient, limits=Limits(max_archive_bytes=100)))
    assert rules(result) == ["TEEF-ARC-07"]


def test_base_dir_rejected(tmp_path: Path, recipient: RSAKey) -> None:
    with pytest.raises(ValueError):
        read(encrypted(tmp_path, recipient), base_dir=tmp_path)


def b64(data: bytes) -> bytes:
    return base64.urlsafe_b64encode(data).rstrip(b"=")


@pytest.mark.parametrize(
    "data",
    [
        b"a.b.c.d",
        b"a.b.c.d.e.f",
        b"!!!.a.b.c.d",
        b"%s.a.b.c.d" % b64(b"[]"),
        b"%s.a.b.c.d" % b64(b"not json"),
        b"%s.a.b.c.d" % b64(b'{"alg": "x"}'),
        "é.a.b.c.d".encode(),
    ],
)
def test_looks_like_jwe_false(data: bytes) -> None:
    assert not looks_like_jwe(data)


def test_looks_like_jwe_true_and_header() -> None:
    data = b"%s.a.b.c.d" % b64(b'{"enc": "A256GCM", "kid": "k"}')
    assert looks_like_jwe(data)
    assert jwe_header(data) == {"enc": "A256GCM", "kid": "k"}
    assert jwe_header(b"nothing") is None


@pytest.mark.parametrize(
    "content",
    [
        b'{"a": "1.2.3.4.5"}',
        b"%s.a.b.c.d" % b64(b"[]"),
        b"a.b.c.d",
        b"a.b.c.d.e.f",
        b"!!!.a.b.c.d",
        b"%s.a.b.c.d" % b64(b"not json"),
    ],
)
def test_non_jwe_files_read_as_bare_manifests(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "manifest.json"
    path.write_bytes(content)
    result = read(path)
    assert result.encryption is None
    assert not any(r.startswith("TEEF-SIG") for r in rules(result))


def test_never_writes_to_disk(
    tmp_path: Path, recipient: RSAKey, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = encrypted(tmp_path, recipient)

    def boom(*args: object, **kwargs: object) -> None:
        raise AssertionError("write attempted")

    monkeypatch.setattr(pathlib.Path, "write_bytes", boom)
    monkeypatch.setattr(pathlib.Path, "write_text", boom)
    assert read(path, Context(decryption_key=recipient)).valid
