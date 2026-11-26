"""Load RSA keys for TEEF signing and encryption.

All cryptography is done by joserfc; this module only reads files, applies the
TEEF key rules (RSA only, at least 2048 bits, a kid on every key) and turns
failures into KeyFileError. Messages never contain key material or passwords.
"""

from __future__ import annotations

import json
import os
import warnings
from typing import Any, cast

from joserfc.errors import SecurityWarning
from joserfc.jwk import KeySet, RSAKey
from joserfc.util import urlsafe_b64decode

MIN_RSA_BITS = 2048


class KeyFileError(ValueError):
    """A key file could not be used. The message names the file and the problem."""


def _fail(path: str | os.PathLike[str], problem: str) -> KeyFileError:
    return KeyFileError(f"Key file {os.fspath(path)}: {problem}")


def _read(path: str | os.PathLike[str]) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise _fail(path, f"cannot be read ({exc.strerror or type(exc).__name__}).") from None


def _check(path: str | os.PathLike[str], key: RSAKey) -> RSAKey:
    n = key.as_dict(private=False).get("n")
    if not isinstance(n, str):
        raise _fail(path, "is not an RSA key; only RSA keys are supported.")
    bits = int.from_bytes(urlsafe_b64decode(n.encode("ascii")), "big").bit_length()
    if bits < MIN_RSA_BITS:
        raise _fail(
            path,
            f"RSA key is {bits} bits; at least {MIN_RSA_BITS} bits are required.",
        )
    return key


def _import(
    path: str | os.PathLike[str],
    data: bytes | dict[str, Any],
    kid: str | None,
    password: bytes | None = None,
) -> RSAKey:
    try:
        # Too-small keys are rejected by _check right after, so the warning is only noise.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SecurityWarning)
            return RSAKey.import_key(
                data, parameters={"kid": kid} if kid is not None else None, password=password
            )
    except TypeError:
        raise _fail(path, "is encrypted but no password was given.") from None
    except Exception as exc:
        if "password" in str(exc).lower():
            raise _fail(path, "could not be decrypted; the password is wrong.") from None
        raise _fail(
            path,
            "is not a valid RSA key (expected a PEM or JWK file holding an RSA key).",
        ) from None


def load_private_key(
    path: str | os.PathLike[str], *, kid: str, password: bytes | None = None
) -> RSAKey:
    """Load a private RSA key from a PEM file (optionally encrypted) and give it ``kid``."""
    key = _import(path, _read(path), kid, password)
    if not key.is_private:
        raise _fail(path, "does not hold a private key.")
    return _check(path, key)


def _load_jwk_dict(path: str | os.PathLike[str], data: bytes) -> dict[str, Any] | None:
    stripped = data.lstrip()
    if not stripped.startswith(b"{"):
        return None
    try:
        obj = json.loads(stripped)
    except ValueError:
        raise _fail(path, "is not valid JSON.") from None
    if not isinstance(obj, dict):
        raise _fail(path, "is not a JWK object.")
    return obj


def load_public_key(path: str | os.PathLike[str], *, kid: str | None = None) -> RSAKey:
    """Load a public RSA key from PEM (``kid`` required) or JWK JSON (its own ``kid``)."""
    data = _read(path)
    jwk = _load_jwk_dict(path, data)
    if jwk is None:
        if kid is None:
            raise _fail(path, "is a PEM file, so a kid must be given.")
        return _check(path, _import(path, data, kid))
    own = jwk.get("kid")
    if not isinstance(own, str) or not own:
        raise _fail(path, "JWK has no kid.")
    if kid is not None and kid != own:
        raise _fail(path, f"JWK has kid {own!r}, which does not match the requested kid {kid!r}.")
    return _check(path, _import(path, jwk, None))


def load_key_set(path: str | os.PathLike[str]) -> KeySet:
    """Load a JWK Set where every key is RSA, has a kid, and no kid repeats."""
    data = _read(path)
    try:
        obj = json.loads(data)
    except ValueError:
        raise _fail(path, "is not valid JSON.") from None
    entries = obj.get("keys") if isinstance(obj, dict) else None
    if not isinstance(entries, list) or not entries:
        raise _fail(path, "is not a JWK Set (expected a non-empty 'keys' list).")
    seen: set[str] = set()
    keys: list[RSAKey] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise _fail(path, f"key {index} is not a JWK object.")
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid:
            raise _fail(path, f"key {index} has no kid.")
        if kid in seen:
            raise _fail(path, f"kid {kid!r} appears more than once.")
        seen.add(kid)
        keys.append(_check(path, _import(path, entry, None)))
    return KeySet(cast("list[Any]", keys))  # list is invariant; every entry is an RSAKey


def thumbprint(key: RSAKey) -> str:
    """RFC 7638 thumbprint of ``key`` (base64url SHA-256), computed by joserfc."""
    return key.thumbprint()
