import io
import json
import zipfile
from pathlib import Path

import pytest
from joserfc.jwk import RSAKey
from jwcrypto import jwe as jc_jwe
from jwcrypto import jws as jc_jws
from jwcrypto.jwk import JWK

from teef.errors import PackageValidationError
from teef.models import Evidence, InlineContent, Organization, Subject
from teef.package import Package

SUPPLIER = Organization(name="Example Supplier AG")


def make_key(kid: str) -> RSAKey:
    return RSAKey.generate_key(2048, parameters={"kid": kid}, private=True)


@pytest.fixture(scope="module")
def signer() -> RSAKey:
    return make_key("publisher-1")


@pytest.fixture(scope="module")
def recipient() -> RSAKey:
    return make_key("recipient-1")


def package() -> Package:
    pkg = Package(SUPPLIER, Subject(organization=SUPPLIER, service="Backup"))
    pkg.add_evidence(
        Evidence(id="policy", kind="policy", title="Policy", content=InlineContent(text="RPO 24h."))
    )
    return pkg


def jwk(key: RSAKey, *, private: bool = True) -> JWK:
    return JWK.from_json(json.dumps(key.as_dict(private=private)))


def assert_signed(archive: bytes, key: RSAKey) -> None:
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        manifest = zf.read("manifest.json")
        compact = zf.read("manifest.jws")
    assert compact.isascii() and not compact.endswith(b"\n")
    head, empty, sig = compact.decode("ascii").split(".")
    assert empty == ""
    token = jc_jws.JWS()
    token.deserialize(compact.decode("ascii"))
    token.verify(jwk(key, private=False), alg="PS256", detached_payload=manifest)
    assert token.jose_header["kid"] == key.kid
    assert token.jose_header["alg"] == "PS256"
    assert head and sig


def test_write_zip_signed(tmp_path: Path, signer: RSAKey) -> None:
    out = package().write_zip(tmp_path / "p.zip", sign_with=signer)
    assert_signed(out.read_bytes(), signer)


def test_signing_does_not_change_files(tmp_path: Path, signer: RSAKey) -> None:
    pkg = package()
    pkg.write_zip(tmp_path / "p.zip", sign_with=signer)
    assert "manifest.jws" not in pkg.files


def test_write_dir_signed(tmp_path: Path, signer: RSAKey) -> None:
    out = package().write_dir(tmp_path / "d", sign_with=signer)
    compact = (out / "manifest.jws").read_bytes()
    token = jc_jws.JWS()
    token.deserialize(compact.decode("ascii"))
    token.verify(
        jwk(signer, private=False),
        alg="PS256",
        detached_payload=(out / "manifest.json").read_bytes(),
    )


def decrypt(data: bytes, key: RSAKey) -> tuple[bytes, dict[str, object]]:
    token = jc_jwe.JWE()
    token.deserialize(data.decode("ascii"), jwk(key))
    return token.payload, json.loads(token.objects["protected"])


def test_write_zip_encrypted(tmp_path: Path, recipient: RSAKey) -> None:
    pkg = package()
    out = pkg.write_zip(tmp_path / "p.teef", encrypt_for=recipient)
    plaintext, header = decrypt(out.read_bytes(), recipient)
    assert header == {
        "alg": "RSA-OAEP-256",
        "enc": "A256GCM",
        "cty": "application/zip",
        "kid": "recipient-1",
    }
    with zipfile.ZipFile(io.BytesIO(plaintext)) as zf:
        assert zf.read("manifest.json") == pkg.manifest_bytes()
    assert [p.name for p in tmp_path.iterdir()] == ["p.teef"]


def test_encrypt_for_public_key(tmp_path: Path, recipient: RSAKey) -> None:
    public = RSAKey.import_key(recipient.as_dict(private=False))
    out = package().write_zip(tmp_path / "p.teef", encrypt_for=public)
    plaintext, _ = decrypt(out.read_bytes(), recipient)
    assert zipfile.is_zipfile(io.BytesIO(plaintext))


def test_sign_and_encrypt(tmp_path: Path, signer: RSAKey, recipient: RSAKey) -> None:
    out = package().write_zip(tmp_path / "p.teef", sign_with=signer, encrypt_for=recipient)
    plaintext, _ = decrypt(out.read_bytes(), recipient)
    assert_signed(plaintext, signer)


def test_same_key_rejected(tmp_path: Path, signer: RSAKey) -> None:
    with pytest.raises(ValueError, match="TEEF-SIG-11"):
        package().write_zip(tmp_path / "p.teef", sign_with=signer, encrypt_for=signer)
    assert list(tmp_path.iterdir()) == []


def test_invalid_package_with_sign_writes_nothing(tmp_path: Path, signer: RSAKey) -> None:
    empty = Package(SUPPLIER, Subject(organization=SUPPLIER, service="Backup"))
    with pytest.raises(PackageValidationError):
        empty.write_zip(tmp_path / "p.zip", sign_with=signer)
    with pytest.raises(PackageValidationError):
        empty.write_dir(tmp_path / "d", sign_with=signer)
    assert list(tmp_path.iterdir()) == []


def test_sign_with_public_key_rejected(tmp_path: Path, signer: RSAKey) -> None:
    public = RSAKey.import_key(signer.as_dict(private=False))
    with pytest.raises(ValueError, match="private"):
        package().write_zip(tmp_path / "p.zip", sign_with=public)
    assert list(tmp_path.iterdir()) == []


def test_key_without_kid_rejected(tmp_path: Path) -> None:
    nokid = RSAKey.generate_key(2048, private=True)
    with pytest.raises(ValueError, match="kid"):
        package().write_zip(tmp_path / "p.zip", sign_with=nokid)
    assert list(tmp_path.iterdir()) == []


def test_overwrite_still_honoured(tmp_path: Path, recipient: RSAKey) -> None:
    target = tmp_path / "p.teef"
    package().write_zip(target, encrypt_for=recipient)
    with pytest.raises(FileExistsError):
        package().write_zip(target, encrypt_for=recipient)
    package().write_zip(target, encrypt_for=recipient, overwrite=True)
