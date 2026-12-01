import json
from pathlib import Path

import pytest
from joserfc import jwe
from joserfc.jwk import KeySet, RSAKey
from jwcrypto import jwe as jc_jwe
from jwcrypto import jws as jc_jws
from jwcrypto.jwk import JWK
from test_package import example_package

from teef import Context, read
from teef.cli import main
from teef.jose import JWE_ALG, JWE_CTY, JWE_ENC, looks_like_jwe, strip_jwe
from teef.reader import signature_text


def make_key(kid: str) -> RSAKey:
    return RSAKey.generate_key(2048, parameters={"kid": kid}, private=True)


@pytest.fixture(scope="module")
def signer() -> RSAKey:
    return make_key("pub-1")


@pytest.fixture(scope="module")
def recipient() -> RSAKey:
    return make_key("rec-1")


@pytest.fixture(scope="module")
def other() -> RSAKey:
    return make_key("other-1")


def trusted(key: RSAKey) -> KeySet:
    return KeySet([RSAKey.import_key(key.as_dict(private=False))])


def run(capsys: pytest.CaptureFixture[str], *argv: object) -> tuple[int, str, str]:
    code = main([str(a) for a in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def write_pem(path: Path, key: RSAKey) -> Path:
    path.write_bytes(key.as_pem(private=True))
    return path


def signed_zip(tmp_path: Path, signer: RSAKey) -> Path:
    return example_package().write_zip(tmp_path / "s.zip", sign_with=signer)


def rules(result: object) -> list[str]:
    return [f.rule_id for f in result.findings]  # type: ignore[attr-defined]


# --- 1: --require-signature without trusted keys ---------------------------------


def test_require_signature_without_trusted_keys(tmp_path: Path, signer: RSAKey) -> None:
    result = read(signed_zip(tmp_path, signer), Context(require_signature=True))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-13"]
    assert "could not be verified: no trusted keys were given" in result.errors[0].message
    assert "TEEF-SIG-12" in [f.rule_id for f in result.warnings]


def test_require_signature_invalid_is_only_sig12(
    tmp_path: Path, signer: RSAKey, other: RSAKey
) -> None:
    path = example_package().write_zip(tmp_path / "forged.zip", sign_with=other)
    result = read(path, Context(trusted_keys=trusted(signer), require_signature=True))
    assert "TEEF-SIG-13" not in rules(result)
    assert not result.valid


def test_cli_require_signature_needs_trusted_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], signer: RSAKey
) -> None:
    code, _, err = run(capsys, "verify", signed_zip(tmp_path, signer), "--require-signature")
    assert code == 2
    assert "--trusted-keys" in err


# --- 2: whitespace around a JWE and in manifest.jws -------------------------------


def encrypted_bytes(tmp_path: Path, recipient: RSAKey) -> bytes:
    path = example_package().write_zip(tmp_path / "e.jwe", encrypt_for=recipient)
    return path.read_bytes()


def test_strip_jwe() -> None:
    assert strip_jwe(b"a.b \t\r\n\n") == b"a.b"
    assert strip_jwe(b" a") == b" a"


@pytest.mark.parametrize("suffix", [b"\n", b"\r\n", b" ", b"\n\n", b" \t\r\n"])
def test_jwe_trailing_whitespace(tmp_path: Path, recipient: RSAKey, suffix: bytes) -> None:
    data = encrypted_bytes(tmp_path, recipient)
    assert looks_like_jwe(strip_jwe(data + suffix))
    path = tmp_path / "ws.jwe"
    path.write_bytes(data + suffix)
    result = read(path, Context(decryption_key=recipient))
    assert result.valid, result.findings
    assert result.encryption is not None


@pytest.mark.parametrize("suffix", [b"\n", b"\r\n"])
def test_cli_trailing_whitespace(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], recipient: RSAKey, suffix: bytes
) -> None:
    path = tmp_path / "ws.jwe"
    path.write_bytes(encrypted_bytes(tmp_path, recipient) + suffix)
    pem = write_pem(tmp_path / "r.pem", recipient)
    out = tmp_path / "out.zip"
    code, _, err = run(capsys, "decrypt", path, "--key", pem, "--kid", "rec-1", "-o", out)
    assert code == 0, err
    code, _, err = run(
        capsys, "sign", path, "--key", pem, "--kid", "rec-1", "-o", tmp_path / "x.zip"
    )
    assert code == 2 and "encrypted" in err


@pytest.mark.parametrize("suffix", [b"\n", b"\r\n", b" "])
def test_manifest_jws_whitespace(tmp_path: Path, signer: RSAKey, suffix: bytes) -> None:
    path = example_package().write_dir(tmp_path / "pkg", sign_with=signer)
    jws_path = path / "manifest.jws"
    jws_path.write_bytes(jws_path.read_bytes() + suffix)
    result = read(path, Context(trusted_keys=trusted(signer)))
    assert [f.rule_id for f in result.errors] == ["TEEF-SIG-06"]
    assert "whitespace" in result.errors[0].message


# --- 3 & 4: decrypt header check and kid hint -------------------------------------


def test_cli_decrypt_checks_header(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], recipient: RSAKey
) -> None:
    registry = jwe.JWERegistry(algorithms=["RSA-OAEP-256", "A256GCM", "A128GCM"])
    header = {"alg": JWE_ALG, "enc": "A128GCM", "cty": JWE_CTY, "kid": "rec-1"}
    token = jwe.encrypt_compact(header, b"PK\x03\x04", recipient, registry=registry)
    path = tmp_path / "bad.jwe"
    path.write_text(token)
    pem = write_pem(tmp_path / "r.pem", recipient)
    code, _, err = run(
        capsys, "decrypt", path, "--key", pem, "--kid", "rec-1", "-o", tmp_path / "o.zip"
    )
    assert code == 2 and "'enc'" in err
    assert not (tmp_path / "o.zip").exists()


def test_read_wrong_key_names_header_kid(tmp_path: Path, recipient: RSAKey, other: RSAKey) -> None:
    path = tmp_path / "e.jwe"
    path.write_bytes(encrypted_bytes(tmp_path, recipient))
    result = read(path, Context(decryption_key=other))
    assert rules(result) == ["TEEF-SIG-04"]
    assert "the package is encrypted for kid rec-1" in result.findings[0].message


def test_cli_decrypt_wrong_key_names_header_kid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], recipient: RSAKey, other: RSAKey
) -> None:
    path = tmp_path / "e.jwe"
    path.write_bytes(encrypted_bytes(tmp_path, recipient))
    pem = write_pem(tmp_path / "o.pem", other)
    code, _, err = run(
        capsys, "decrypt", path, "--key", pem, "--kid", "other-1", "-o", tmp_path / "o.zip"
    )
    assert code == 2 and "encrypted for kid rec-1" in err


# --- 5: signature text of an undecrypted package ----------------------------------


def test_signature_unknown_when_not_decrypted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], recipient: RSAKey
) -> None:
    path = tmp_path / "e.jwe"
    path.write_bytes(encrypted_bytes(tmp_path, recipient))
    result = read(path)
    assert signature_text(result) == "unknown (package not decrypted)"
    _, out, _ = run(capsys, "verify", path)
    assert "Signature: unknown (package not decrypted)" in out


# --- 6: SIG-12 warning text -------------------------------------------------------


def test_sig12_warning_text(tmp_path: Path, signer: RSAKey) -> None:
    result = read(signed_zip(tmp_path, signer))
    message = next(f.message for f in result.warnings if f.rule_id == "TEEF-SIG-12")
    assert (
        message == "manifest.jws was not verified: no trusted keys were given (use --trusted-keys)"
    )


# --- 7: reverse interoperability (jwcrypto -> teef) -------------------------------


def jwk(key: RSAKey, *, private: bool) -> JWK:
    return JWK.from_json(json.dumps(key.as_dict(private=private)))


def test_jwcrypto_signature_verified(tmp_path: Path, signer: RSAKey) -> None:
    folder = example_package().write_dir(tmp_path / "pkg")
    manifest = (folder / "manifest.json").read_bytes()
    token = jc_jws.JWS(manifest)
    token.add_signature(
        jwk(signer, private=True),
        alg="PS256",
        protected=json.dumps({"alg": "PS256", "kid": "pub-1"}),
    )
    head, _, sig = token.serialize(compact=True).split(".")
    (folder / "manifest.jws").write_text(f"{head}..{sig}", encoding="ascii")
    result = read(folder, Context(trusted_keys=trusted(signer)))
    assert result.valid, result.findings
    assert result.signature is not None and result.signature.status == "verified"


def test_jwcrypto_jwe_decrypted(tmp_path: Path, recipient: RSAKey) -> None:
    plain = example_package().write_zip(tmp_path / "p.zip").read_bytes()
    protected = json.dumps({"alg": JWE_ALG, "enc": JWE_ENC, "cty": JWE_CTY, "kid": "rec-1"})
    token = jc_jwe.JWE(plain, protected=protected)
    token.add_recipient(jwk(recipient, private=False))
    path = tmp_path / "jc.jwe"
    path.write_text(token.serialize(compact=True), encoding="ascii")
    result = read(path, Context(decryption_key=recipient))
    assert result.valid, result.findings
    assert result.encryption is not None and result.encryption.kid == "rec-1"
    assert result.manifest is not None
