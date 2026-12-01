import json
from pathlib import Path

import pytest
from joserfc.jwk import KeySet, RSAKey
from test_package import example_package

from teef.cli import main
from teef.serialize import zip_bytes

PASSWORD = "s3cret-Pass-phrase"


def make_key(kid: str) -> RSAKey:
    return RSAKey.generate_key(2048, parameters={"kid": kid}, private=True)


@pytest.fixture(scope="module")
def signer() -> RSAKey:
    return make_key("pub-1")


@pytest.fixture(scope="module")
def recipient() -> RSAKey:
    return make_key("rec-1")


def write_pem(path: Path, key: RSAKey, password: str | None = None) -> Path:
    pem = key.as_pem(private=True, password=password.encode() if password else None)
    path.write_bytes(pem)
    return path


def write_jwks(path: Path, key: RSAKey) -> Path:
    path.write_text(json.dumps(KeySet([key]).as_dict(private=False)), encoding="utf-8")
    return path


def write_public_pem(path: Path, key: RSAKey) -> Path:
    path.write_bytes(key.as_pem(private=False))
    return path


def run(capsys: pytest.CaptureFixture[str], *argv: object) -> tuple[int, str, str]:
    code = main([str(a) for a in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], signer: RSAKey, recipient: RSAKey
) -> None:
    folder = example_package().write_dir(tmp_path / "pkg")
    signer_pem = write_pem(tmp_path / "signer.pem", signer)
    rec_pem = write_pem(tmp_path / "rec.pem", recipient)
    rec_pub = write_public_pem(tmp_path / "rec-pub.pem", recipient)
    jwks = write_jwks(tmp_path / "trusted.jwks", signer)

    code, _, err = run(capsys, "sign", folder, "--key", signer_pem, "--kid", "pub-1")
    assert code == 0, err
    assert (folder / "manifest.jws").is_file()

    files = {
        p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()
    }
    manifest = files.pop("manifest.json")
    plain = tmp_path / "pkg.zip"
    plain.write_bytes(zip_bytes(manifest, files))

    enc = tmp_path / "pkg.jwe"
    code, _, err = run(
        capsys, "encrypt", plain, "--recipient-key", rec_pub, "--kid", "rec-1", "-o", enc
    )
    assert code == 0, err

    decrypt_opts = ["--decryption-key", rec_pem, "--decryption-key-id", "rec-1"]
    code, out, err = run(
        capsys, "verify", enc, *decrypt_opts, "--trusted-keys", jwks, "--require-signature"
    )
    assert code == 0, out + err
    assert "Signature: verified (kid pub-1)" in out
    assert "Encrypted for kid rec-1" in out

    out_zip = tmp_path / "back.zip"
    code, _, err = run(capsys, "decrypt", enc, "--key", rec_pem, "--kid", "rec-1", "-o", out_zip)
    assert code == 0, err
    assert out_zip.read_bytes() == plain.read_bytes()
    code, out, _ = run(capsys, "verify", out_zip, "--trusted-keys", jwks, "--require-signature")
    assert code == 0
    assert "Signature: verified" in out

    code, out, _ = run(capsys, "verify", "--json", enc, *decrypt_opts, "--trusted-keys", jwks)
    data = json.loads(out)
    assert data["signature"] == {"kid": "pub-1", "status": "verified"}
    assert data["encryption"] == {"kid": "rec-1"}


def test_json_null_fields(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    zip_path = example_package().write_zip(tmp_path / "p.zip")
    _, out, _ = run(capsys, "verify", "--json", zip_path)
    data = json.loads(out)
    assert data["signature"] is None and data["encryption"] is None
    _, out, _ = run(capsys, "verify", zip_path)
    assert "Signature: none" in out


def test_sign_zip(tmp_path: Path, capsys: pytest.CaptureFixture[str], signer: RSAKey) -> None:
    zip_path = example_package().write_zip(tmp_path / "p.zip")
    pem = write_pem(tmp_path / "s.pem", signer)
    base = ["sign", zip_path, "--key", pem, "--kid", "pub-1"]
    code, _, err = run(capsys, *base)
    assert code == 2 and "-o" in err
    out = tmp_path / "signed.zip"
    code, _, err = run(capsys, *base, "-o", out)
    assert code == 0, err
    jwks = write_jwks(tmp_path / "t.jwks", signer)
    code, text, _ = run(capsys, "verify", out, "--trusted-keys", jwks)
    assert code == 0 and "Signature: verified (kid pub-1)" in text
    code, _, err = run(capsys, *base, "-o", out)
    assert code == 2 and "exists" in err
    again = ["sign", out, "--key", pem, "--kid", "pub-1", "-o", tmp_path / "x.zip"]
    code, _, err = run(capsys, *again)
    assert code == 2 and "manifest.jws" in err
    code, _, err = run(capsys, *again, "--force")
    assert code == 0, err


def test_sign_folder_existing_jws(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], signer: RSAKey
) -> None:
    folder = example_package().write_dir(tmp_path / "pkg", sign_with=signer)
    pem = write_pem(tmp_path / "s.pem", signer)
    base = ["sign", folder, "--key", pem, "--kid", "pub-1"]
    code, _, err = run(capsys, *base)
    assert code == 2 and "manifest.jws" in err
    code, _, err = run(capsys, *base, "--force")
    assert code == 0, err


def test_sign_invalid_package(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], signer: RSAKey
) -> None:
    folder = tmp_path / "bad"
    folder.mkdir()
    (folder / "manifest.json").write_text("{}", encoding="utf-8")
    pem = write_pem(tmp_path / "s.pem", signer)
    code, _, err = run(capsys, "sign", folder, "--key", pem, "--kid", "pub-1")
    assert code == 2 and err.startswith("teef: error:")
    assert not (folder / "manifest.jws").exists()


def test_sign_jwe_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], signer: RSAKey, recipient: RSAKey
) -> None:
    enc = tmp_path / "p.jwe"
    example_package().write_zip(enc, encrypt_for=recipient)
    pem = write_pem(tmp_path / "s.pem", signer)
    code, _, err = run(
        capsys, "sign", enc, "--key", pem, "--kid", "pub-1", "-o", tmp_path / "o.zip"
    )
    assert code == 2 and "decrypt" in err


def test_encrypt_invalid_and_existing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], recipient: RSAKey
) -> None:
    pub = write_public_pem(tmp_path / "r.pem", recipient)
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"not a zip")
    target = tmp_path / "o.jwe"
    code, _, err = run(
        capsys, "encrypt", bad, "--recipient-key", pub, "--kid", "rec-1", "-o", target
    )
    assert code == 2 and not target.exists()
    good = example_package().write_zip(tmp_path / "g.zip")
    target.write_bytes(b"x")
    args = ["encrypt", good, "--recipient-key", pub, "--kid", "rec-1", "-o", target]
    code, _, err = run(capsys, *args)
    assert code == 2 and target.read_bytes() == b"x"
    code, _, err = run(capsys, *args, "--force")
    assert code == 0, err
    code, _, err = run(capsys, "encrypt", good, "--recipient-key", pub, "-o", tmp_path / "n.jwe")
    assert code == 2 and "kid" in err


def test_decrypt_wrong_key_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], recipient: RSAKey
) -> None:
    enc = tmp_path / "p.jwe"
    example_package().write_zip(enc, encrypt_for=recipient)
    wrong = write_pem(tmp_path / "w.pem", make_key("rec-1"))
    out = tmp_path / "o.zip"
    code, _, err = run(capsys, "decrypt", enc, "--key", wrong, "--kid", "rec-1", "-o", out)
    assert code == 2 and err.startswith("teef: error:") and "Traceback" not in err
    assert not out.exists()
    notjwe = tmp_path / "n.jwe"
    notjwe.write_bytes(b"hello")
    code, _, err = run(capsys, "decrypt", notjwe, "--key", wrong, "--kid", "rec-1", "-o", out)
    assert code == 2 and not out.exists()


def test_password_handling(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    signer: RSAKey,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pem = write_pem(tmp_path / "enc.pem", signer, PASSWORD)
    folder = example_package().write_dir(tmp_path / "pkg")
    base = ["sign", folder, "--key", pem, "--kid", "pub-1"]

    code, out, err = run(capsys, *base)  # no --key-password-env
    assert code == 2 and err.startswith("teef: error:") and "Traceback" not in err

    monkeypatch.delenv("TEEF_TEST_PW", raising=False)
    code, out, err = run(capsys, *base, "--key-password-env", "TEEF_TEST_PW")
    assert code == 2 and "TEEF_TEST_PW" in err and "Traceback" not in err

    monkeypatch.setenv("TEEF_TEST_PW", "wrong-password-value")
    code, out, err = run(capsys, *base, "--key-password-env", "TEEF_TEST_PW")
    assert code == 2 and err.startswith("teef: error:") and "Traceback" not in err
    for text in (out, err):
        assert "wrong-password-value" not in text
        assert "BEGIN" not in text and "PRIVATE KEY" not in text
    assert not (folder / "manifest.jws").exists()

    monkeypatch.setenv("TEEF_TEST_PW", PASSWORD)
    code, out, err = run(capsys, *base, "--key-password-env", "TEEF_TEST_PW")
    assert code == 0, err
    assert PASSWORD not in out + err


def test_decryption_key_requires_kid(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], recipient: RSAKey
) -> None:
    pem = write_pem(tmp_path / "r.pem", recipient)
    zip_path = example_package().write_zip(tmp_path / "p.zip")
    code, _, err = run(capsys, "verify", zip_path, "--decryption-key", pem)
    assert code == 2 and "--decryption-key-id" in err


def test_bad_trusted_keys_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    zip_path = example_package().write_zip(tmp_path / "p.zip")
    code, _, err = run(capsys, "verify", zip_path, "--trusted-keys", tmp_path / "missing.jwks")
    assert code == 2 and err.startswith("teef: error:")
