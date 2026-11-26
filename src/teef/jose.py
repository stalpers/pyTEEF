"""Thin JOSE wrappers for TEEF. All cryptography is done by joserfc."""

import base64
import binascii
import json
import re
from typing import Any

from joserfc import jwe, jws
from joserfc.jwk import RSAKey

JWS_HEADER_ALG = "PS256"
JWE_ALG = "RSA-OAEP-256"
JWE_ENC = "A256GCM"
JWE_CTY = "application/zip"


def _kid(key: RSAKey) -> str:
    kid = key.kid
    if not kid:
        raise ValueError("the key has no kid; set one when loading or generating the key")
    return str(kid)


def sign_manifest(manifest: bytes, key: RSAKey) -> bytes:
    """Return the detached compact JWS (PS256) over ``manifest`` as ASCII bytes."""
    if not key.is_private:
        raise ValueError("signing needs a private key; the key given has no private part")
    header = {"alg": JWS_HEADER_ALG, "kid": _kid(key)}
    compact = jws.serialize_compact(header, manifest, key, algorithms=[JWS_HEADER_ALG])
    return jws.detach_content(compact).encode("ascii")


def encrypt_package(zip_bytes: bytes, key: RSAKey) -> bytes:
    """Return ``zip_bytes`` as a compact JWE for ``key`` (RSA-OAEP-256, A256GCM), ASCII bytes."""
    header = {"alg": JWE_ALG, "enc": JWE_ENC, "cty": JWE_CTY, "kid": _kid(key)}
    token = jwe.encrypt_compact(header, zip_bytes, key, algorithms=[JWE_ALG, JWE_ENC])
    return token.encode("ascii")


_SEGMENT = re.compile(rb"^[A-Za-z0-9_-]*$")


def jwe_header(data: bytes) -> dict[str, Any] | None:
    """Return the unverified protected header of a compact JWE, or None if it is not one."""
    if not data.isascii():
        return None
    segments = data.split(b".")
    if len(segments) != 5 or not all(_SEGMENT.match(s) for s in segments):
        return None
    head = segments[0]
    try:
        decoded = base64.urlsafe_b64decode(head + b"=" * (-len(head) % 4))
        header = json.loads(decoded)
    except (binascii.Error, ValueError):
        return None
    if not isinstance(header, dict) or "enc" not in header:
        return None
    return header


def looks_like_jwe(data: bytes) -> bool:
    """True when ``data`` has the shape of a compact JWE (five segments, JSON header with enc)."""
    return jwe_header(data) is not None


def decrypt_package(data: bytes, key: RSAKey) -> bytes:
    """Decrypt a compact JWE with ``key``. Raises joserfc's JoseError on failure."""
    token = jwe.decrypt_compact(data, key, algorithms=[JWE_ALG, JWE_ENC])
    plaintext = token.plaintext
    if plaintext is None:
        raise ValueError("the JWE has no plaintext")
    return plaintext
