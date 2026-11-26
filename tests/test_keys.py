from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from joserfc.jwk import ECKey, KeySet, RSAKey

from teef.keys import (
    KeyFileError,
    load_key_set,
    load_private_key,
    load_public_key,
    thumbprint,
)

PASSWORD = b"s3cret-pass-phrase"


@pytest.fixture(scope="module")
def rsa_key() -> RSAKey:
    return RSAKey.generate_key(2048)


@pytest.fixture(scope="module")
def other_rsa_key() -> RSAKey:
    return RSAKey.generate_key(2048)


@pytest.fixture(scope="module")
def ec_key() -> ECKey:
    return ECKey.generate_key("P-256")


@pytest.fixture(scope="module")
def small_pem() -> bytes:
    # Test-only: joserfc may refuse to generate weak keys, so use cryptography directly.
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())


def test_pem_round_trip_gives_kid(tmp_path: Path, rsa_key: RSAKey) -> None:
    p = tmp_path / "k.pem"
    p.write_bytes(rsa_key.as_pem(private=True))
    key = load_private_key(p, kid="k1")
    assert key.kid == "k1"
    assert key.is_private
    assert thumbprint(key) == rsa_key.thumbprint()


def test_encrypted_pem_right_password(tmp_path: Path, rsa_key: RSAKey) -> None:
    p = tmp_path / "k.pem"
    p.write_bytes(rsa_key.as_pem(private=True, password=PASSWORD.decode()))
    assert load_private_key(p, kid="k1", password=PASSWORD).kid == "k1"


def test_encrypted_pem_wrong_or_missing_password(tmp_path: Path, rsa_key: RSAKey) -> None:
    p = tmp_path / "k.pem"
    p.write_bytes(rsa_key.as_pem(private=True, password=PASSWORD.decode()))
    with pytest.raises(KeyFileError) as wrong:
        load_private_key(p, kid="k1", password=b"wrong-password-xyz")
    with pytest.raises(KeyFileError):
        load_private_key(p, kid="k1")
    text = str(wrong.value)
    assert "wrong-password-xyz" not in text
    assert "BEGIN" not in text
    assert "PRIVATE" not in text
    assert "k.pem" in text


def test_non_pem_file(tmp_path: Path) -> None:
    p = tmp_path / "junk.pem"
    p.write_bytes(b"not a key at all")
    with pytest.raises(KeyFileError, match="junk.pem"):
        load_private_key(p, kid="k1")


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(KeyFileError, match="nope.pem"):
        load_private_key(tmp_path / "nope.pem", kid="k1")


def test_ec_key_rejected(tmp_path: Path, ec_key: ECKey) -> None:
    p = tmp_path / "ec.pem"
    p.write_bytes(ec_key.as_pem(private=True))
    with pytest.raises(KeyFileError, match="RSA"):
        load_private_key(p, kid="k1")


def test_small_rsa_rejected(tmp_path: Path, small_pem: bytes) -> None:
    p = tmp_path / "small.pem"
    p.write_bytes(small_pem)
    with pytest.raises(KeyFileError, match="2048"):
        load_private_key(p, kid="k1")


def test_encrypted_small_rsa_rejected(tmp_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    p = tmp_path / "small.pem"
    p.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, BestAvailableEncryption(PASSWORD))
    )
    with pytest.raises(KeyFileError, match="2048"):
        load_private_key(p, kid="k1", password=PASSWORD)


def test_public_pem_needs_kid(tmp_path: Path, rsa_key: RSAKey) -> None:
    p = tmp_path / "pub.pem"
    p.write_bytes(rsa_key.as_pem(private=False))
    assert load_public_key(p, kid="k1").kid == "k1"
    with pytest.raises(KeyFileError, match="kid"):
        load_public_key(p)


def test_public_jwk_uses_own_kid(tmp_path: Path, rsa_key: RSAKey) -> None:
    jwk = rsa_key.as_dict(private=False, kid="own")
    p = tmp_path / "pub.json"
    p.write_text(json.dumps(jwk))
    assert load_public_key(p).kid == "own"
    assert load_public_key(p, kid="own").kid == "own"
    with pytest.raises(KeyFileError, match="kid"):
        load_public_key(p, kid="different")


def test_public_jwk_without_kid_raises(tmp_path: Path, rsa_key: RSAKey) -> None:
    p = tmp_path / "pub.json"
    p.write_text(json.dumps(rsa_key.as_dict(private=False)))
    with pytest.raises(KeyFileError, match="kid"):
        load_public_key(p)


def test_public_ec_rejected(tmp_path: Path, ec_key: ECKey) -> None:
    p = tmp_path / "ec.json"
    p.write_text(json.dumps(ec_key.as_dict(private=False, kid="e")))
    with pytest.raises(KeyFileError, match="RSA"):
        load_public_key(p)


def test_key_set_ok(tmp_path: Path, rsa_key: RSAKey, other_rsa_key: RSAKey) -> None:
    p = tmp_path / "set.json"
    keys = [rsa_key.as_dict(private=False, kid="a"), other_rsa_key.as_dict(private=False, kid="b")]
    p.write_text(json.dumps({"keys": keys}))
    ks = load_key_set(p)
    assert isinstance(ks, KeySet)
    assert sorted(k.kid for k in ks.keys) == ["a", "b"]


def test_key_set_duplicate_kid(tmp_path: Path, rsa_key: RSAKey, other_rsa_key: RSAKey) -> None:
    p = tmp_path / "set.json"
    keys = [rsa_key.as_dict(private=False, kid="a"), other_rsa_key.as_dict(private=False, kid="a")]
    p.write_text(json.dumps({"keys": keys}))
    with pytest.raises(KeyFileError, match="more than once"):
        load_key_set(p)


def test_key_set_entry_without_kid(tmp_path: Path, rsa_key: RSAKey) -> None:
    p = tmp_path / "set.json"
    p.write_text(json.dumps({"keys": [rsa_key.as_dict(private=False)]}))
    with pytest.raises(KeyFileError, match="kid"):
        load_key_set(p)


def test_key_set_non_rsa_entry(tmp_path: Path, ec_key: ECKey) -> None:
    p = tmp_path / "set.json"
    p.write_text(json.dumps({"keys": [ec_key.as_dict(private=False, kid="e")]}))
    with pytest.raises(KeyFileError, match="RSA"):
        load_key_set(p)


def test_key_set_not_json(tmp_path: Path) -> None:
    p = tmp_path / "set.json"
    p.write_text("nope")
    with pytest.raises(KeyFileError, match="set.json"):
        load_key_set(p)
