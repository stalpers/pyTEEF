import base64
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from joserfc import jws
from joserfc.jwk import KeySet, RSAKey

import teef
from teef import Context, SignatureInfo, read
from teef.models import Evidence, InlineContent, Organization, Subject
from teef.package import Package

SUPPLIER = Organization(name="Example Supplier AG")


def make_key(kid: str) -> RSAKey:
    return RSAKey.generate_key(2048, parameters={"kid": kid}, private=True)


@pytest.fixture(scope="module")
def signer() -> RSAKey:
    return make_key("publisher-1")


@pytest.fixture(scope="module")
def other() -> RSAKey:
    return make_key("other-1")


@pytest.fixture(scope="module")
def recipient() -> RSAKey:
    return make_key("recipient-1")


def public(key: RSAKey, **parameters: str) -> RSAKey:
    return RSAKey.import_key(key.as_dict(private=False), parameters=parameters or None)


def trusted(*keys: RSAKey) -> KeySet:
    return KeySet([public(k) for k in keys])


def package() -> Package:
    pkg = Package(SUPPLIER, Subject(organization=SUPPLIER, service="Backup"))
    pkg.add_evidence(
        Evidence(id="policy", kind="policy", title="Policy", content=InlineContent(text="RPO 24h."))
    )
    return pkg


def signed_zip(tmp_path: Path, key: RSAKey) -> Path:
    path = tmp_path / "signed.zip"
    package().write_zip(path, sign_with=key)
    return path


def entries(path: Path) -> list[tuple[str, bytes]]:
    with zipfile.ZipFile(path) as zf:
        return [(name, zf.read(name)) for name in zf.namelist()]


def rewrite(path: Path, items: list[tuple[str, bytes]]) -> Path:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in items:
            zf.writestr(name, data)
    path.write_bytes(buffer.getvalue())
    return path


def replace_entry(path: Path, name: str, data: bytes) -> Path:
    return rewrite(path, [(n, data if n == name else d) for n, d in entries(path)])


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def manifest_of(path: Path) -> bytes:
    return dict(entries(path))["manifest.json"]


def rules(result: Any) -> list[str]:
    return [f.rule_id for f in result.findings]


def test_signature_info_exported() -> None:
    assert "SignatureInfo" in teef.__all__


def test_verified(tmp_path: Path, signer: RSAKey) -> None:
    result = read(signed_zip(tmp_path, signer), Context(trusted_keys=trusted(signer)))
    assert result.valid, result.findings
    assert result.signature == SignatureInfo(kid="publisher-1", status="verified")
    assert "TEEF-SIG-12" not in rules(result)


def test_not_verified_without_trusted_keys(tmp_path: Path, signer: RSAKey) -> None:
    result = read(signed_zip(tmp_path, signer))
    assert result.valid
    assert result.signature == SignatureInfo(kid="publisher-1", status="not verified")
    sig12 = [f for f in result.warnings if f.rule_id == "TEEF-SIG-12"]
    assert len(sig12) == 1 and "manifest.jws" in sig12[0].message


def test_unsigned_has_no_signature(tmp_path: Path) -> None:
    path = tmp_path / "plain.zip"
    package().write_zip(path)
    result = read(path)
    assert result.valid and result.signature is None


def test_manifest_altered(tmp_path: Path, signer: RSAKey) -> None:
    path = signed_zip(tmp_path, signer)
    altered = json.dumps(json.loads(manifest_of(path)), indent=4).encode()
    replace_entry(path, "manifest.json", altered)
    result = read(path, Context(trusted_keys=trusted(signer)))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-12"]
    assert result.signature == SignatureInfo(kid="publisher-1", status="invalid")
    assert "publisher-1" in result.errors[0].message
    assert result.errors[0].location is None


def test_untrusted_signer(tmp_path: Path, signer: RSAKey, other: RSAKey) -> None:
    result = read(signed_zip(tmp_path, other), Context(trusted_keys=trusted(signer)))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-08"]
    assert "other-1" in result.errors[0].message
    assert result.signature == SignatureInfo(kid="other-1", status="invalid")


def test_trusted_key_for_encryption(tmp_path: Path, signer: RSAKey) -> None:
    keys = KeySet([public(signer, use="enc")])
    result = read(signed_zip(tmp_path, signer), Context(trusted_keys=keys))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-08"]
    assert "publisher-1" in result.errors[0].message


def forged_jws(path: Path, key: RSAKey, header: dict[str, Any], algorithm: str) -> bytes:
    compact = jws.serialize_compact(header, manifest_of(path), key, algorithms=[algorithm])
    return jws.detach_content(compact).encode()


def test_rs256(tmp_path: Path, signer: RSAKey) -> None:
    path = signed_zip(tmp_path, signer)
    value = forged_jws(path, signer, {"alg": "RS256", "kid": "publisher-1"}, "RS256")
    replace_entry(path, "manifest.jws", value)
    result = read(path, Context(trusted_keys=trusted(signer)))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-07"]
    assert result.signature == SignatureInfo(kid="publisher-1", status="invalid")


def test_missing_kid(tmp_path: Path, signer: RSAKey) -> None:
    path = signed_zip(tmp_path, signer)
    replace_entry(path, "manifest.jws", forged_jws(path, signer, {"alg": "PS256"}, "PS256"))
    result = read(path, Context(trusted_keys=trusted(signer)))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-07"]
    assert result.signature == SignatureInfo(kid=None, status="invalid")


def test_attached_payload(tmp_path: Path, signer: RSAKey) -> None:
    path = signed_zip(tmp_path, signer)
    header = {"alg": "PS256", "kid": "publisher-1"}
    compact = jws.serialize_compact(header, manifest_of(path), signer, algorithms=["PS256"])
    replace_entry(path, "manifest.jws", compact.encode())
    result = read(path, Context(trusted_keys=trusted(signer)))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-06"]
    assert result.signature is not None and result.signature.status == "invalid"


def test_b64_false(tmp_path: Path, signer: RSAKey) -> None:
    path = signed_zip(tmp_path, signer)
    _, _, signature = dict(entries(path))["manifest.jws"].decode().split(".")
    header = {"alg": "PS256", "kid": "publisher-1", "b64": False, "crit": ["b64"]}
    replace_entry(path, "manifest.jws", f"{b64(json.dumps(header).encode())}..{signature}".encode())
    result = read(path, Context(trusted_keys=trusted(signer)))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-06"]


@pytest.mark.parametrize("value", [b"not a jws", "é..x".encode(), b"!!!..x", b"a.b"])
def test_malformed(tmp_path: Path, signer: RSAKey, value: bytes) -> None:
    path = replace_entry(signed_zip(tmp_path, signer), "manifest.jws", value)
    result = read(path, Context(trusted_keys=trusted(signer)))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-06"]
    assert result.signature == SignatureInfo(kid=None, status="invalid")


def test_require_signature_unsigned(tmp_path: Path) -> None:
    path = tmp_path / "plain.zip"
    package().write_zip(path)
    result = read(path, Context(require_signature=True))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-13"]
    assert "a signature is required but the package has none" in result.errors[0].message


def test_require_signature_signed(tmp_path: Path, signer: RSAKey) -> None:
    context = Context(trusted_keys=trusted(signer), require_signature=True)
    assert read(signed_zip(tmp_path, signer), context).valid


def test_reordered_zip_still_verifies(tmp_path: Path, signer: RSAKey) -> None:
    path = signed_zip(tmp_path, signer)
    original = entries(path)
    rewrite(path, list(reversed(original)))
    assert [n for n, _ in entries(path)] != [n for n, _ in original]
    result = read(path, Context(trusted_keys=trusted(signer)))
    assert result.valid, result.findings
    assert result.signature is not None and result.signature.status == "verified"


def test_folder_signed(tmp_path: Path, signer: RSAKey) -> None:
    folder = tmp_path / "pkg"
    package().write_dir(folder, sign_with=signer)
    result = read(folder, Context(trusted_keys=trusted(signer)))
    assert result.valid, result.findings
    assert result.signature == SignatureInfo(kid="publisher-1", status="verified")


def test_encrypted_and_signed(tmp_path: Path, signer: RSAKey, recipient: RSAKey) -> None:
    path = tmp_path / "pkg.jwe"
    package().write_zip(path, sign_with=signer, encrypt_for=recipient)
    context = Context(
        trusted_keys=trusted(signer), decryption_key=recipient, require_signature=True
    )
    result = read(path, context)
    assert result.valid, result.findings
    assert result.signature == SignatureInfo(kid="publisher-1", status="verified")
    assert result.encryption is not None and result.encryption.kid == "recipient-1"
