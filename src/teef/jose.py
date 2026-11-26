"""Thin JOSE wrappers for TEEF. All cryptography is done by joserfc."""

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
