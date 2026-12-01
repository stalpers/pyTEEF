"""Thin JOSE wrappers for TEEF. All cryptography is done by joserfc."""

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import Any, Literal

from joserfc import jwe, jws
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, RSAKey

from .findings import Finding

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


_SEGMENT = re.compile(rb"[A-Za-z0-9_-]*")
_WHITESPACE = b" \t\r\n"


def strip_jwe(data: bytes) -> bytes:
    """Drop trailing ASCII whitespace from an outer JWE (a file may end with a newline)."""
    return data.rstrip(_WHITESPACE)


def jwe_header(data: bytes) -> dict[str, Any] | None:
    """Return the unverified protected header of a compact JWE, or None if it is not one."""
    if not data.isascii():
        return None
    segments = data.split(b".")
    if len(segments) != 5 or not all(_SEGMENT.fullmatch(s) for s in segments):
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


def jwe_header_problem(header: dict[str, Any]) -> str | None:
    """Name the first problem in the JWE protected header, or None when it is acceptable."""
    for name, required in (("alg", JWE_ALG), ("enc", JWE_ENC), ("cty", JWE_CTY)):
        if header.get(name) != required:
            return f"JWE header {name!r} must be {required!r}"
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        return "JWE header 'kid' is missing"
    if "zip" in header:
        return "JWE header 'zip' (compression) is not allowed"
    if "crit" in header:
        return "JWE header 'crit' is not allowed"
    return None


def decrypt_failure(header: dict[str, Any], key: RSAKey, error: Exception) -> str:
    """The text for a failed decryption, naming the key the JWE is for when it is another."""
    message = f"cannot decrypt with key {key.kid}: {type(error).__name__}"
    header_kid = header.get("kid")
    if isinstance(header_kid, str) and header_kid != key.kid:
        message += f"; the package is encrypted for kid {header_kid}"
    return message


def decrypt_package(data: bytes, key: RSAKey) -> bytes:
    """Decrypt a compact JWE with ``key``. Raises joserfc's JoseError on failure."""
    token = jwe.decrypt_compact(data, key, algorithms=[JWE_ALG, JWE_ENC])
    plaintext = token.plaintext
    if plaintext is None:
        raise ValueError("the JWE has no plaintext")
    return plaintext


@dataclass(frozen=True)
class SignatureInfo:
    """What a package's ``manifest.jws`` says, and whether teef verified it."""

    kid: str | None
    """The signing key ID from the protected header, when it could be read."""
    status: Literal["verified", "invalid", "not verified"]
    """``not verified`` means the recipient gave no trusted keys."""


def _b64_json(segment: bytes) -> Any:
    try:
        return json.loads(base64.urlsafe_b64decode(segment + b"=" * (-len(segment) % 4)))
    except (binascii.Error, ValueError):
        return None


def jws_header(value: bytes) -> dict[str, Any] | None:
    """Return the unverified protected header of a compact JWS, or None if it is not one."""
    if not value.isascii():
        return None
    segments = value.split(b".")
    if len(segments) != 3 or not all(_SEGMENT.fullmatch(s) for s in segments):
        return None
    header = _b64_json(segments[0])
    return header if isinstance(header, dict) else None


def _header_kid(header: dict[str, Any] | None) -> str | None:
    kid = header.get("kid") if header is not None else None
    return kid if isinstance(kid, str) and kid else None


def signature_kid(value: bytes) -> str | None:
    """The ``kid`` from a compact JWS protected header, or None when it cannot be read."""
    return _header_kid(jws_header(value))


def _invalid(kid: str | None, rule_id: str, message: str) -> tuple[SignatureInfo, list[Finding]]:
    return SignatureInfo(kid, "invalid"), [Finding(rule_id, "error", message, None)]


def check_signature(
    jws_bytes: bytes, manifest_bytes: bytes, trusted: KeySet
) -> tuple[SignatureInfo, list[Finding]]:
    """Verify ``manifest.jws`` over the exact manifest bytes against the trusted keys.

    Checks run in order and the first failure decides: the detached form (TEEF-SIG-06),
    the header values (TEEF-SIG-07), the key lookup by ``kid`` (TEEF-SIG-08), then the
    signature itself, checked by joserfc (TEEF-SIG-12).
    """
    if any(byte in _WHITESPACE for byte in jws_bytes):
        kid = signature_kid(jws_bytes.strip(_WHITESPACE))
        return _invalid(
            kid, "TEEF-SIG-06", "manifest.jws has trailing whitespace; a compact JWS has none"
        )
    header = jws_header(jws_bytes)
    kid = _header_kid(header)
    if header is None:
        return _invalid(None, "TEEF-SIG-06", "manifest.jws is not a compact JWS")
    if jws_bytes.split(b".")[1]:
        return _invalid(kid, "TEEF-SIG-06", "manifest.jws carries its payload; it must be detached")
    if "b64" in header:
        return _invalid(
            kid, "TEEF-SIG-06", "manifest.jws must use standard Base64url payload encoding (b64)"
        )
    alg = header.get("alg")
    if alg != JWS_HEADER_ALG:
        return _invalid(
            kid, "TEEF-SIG-07", f"manifest.jws uses alg {alg!r}; it must be {JWS_HEADER_ALG}"
        )
    if kid is None:
        return _invalid(None, "TEEF-SIG-07", "manifest.jws has no kid in its protected header")
    matches = [key for key in trusted.keys if key.kid == kid]
    if not matches:
        return _invalid(
            kid, "TEEF-SIG-08", f"signing key {kid} is not among the trusted publisher keys"
        )
    key = matches[0]
    if key.get("use") == "enc":
        return _invalid(
            kid, "TEEF-SIG-08", f"trusted key {kid} is an encryption key, not a signing key"
        )
    try:
        jws.deserialize_compact(jws_bytes, key, algorithms=[JWS_HEADER_ALG], payload=manifest_bytes)
    except (JoseError, ValueError):
        return _invalid(
            kid, "TEEF-SIG-12", f"the signature by key {kid} does not verify over manifest.json"
        )
    return SignatureInfo(kid, "verified"), []
