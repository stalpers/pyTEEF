"""What a recipient knows from outside the package."""

from dataclasses import dataclass, field
from datetime import date
from typing import Any

from joserfc.jwk import KeySet, RSAKey


@dataclass(frozen=True)
class Limits:
    """Archive limits the recipient applies before extracting attachments (TEEF-ARC-07)."""

    max_archive_bytes: int = 100 * 1024**2
    """Size of the ZIP file, or of a bare manifest."""
    max_entries: int = 1000
    """Number of archive entries, or of files in a folder."""
    max_expanded_bytes: int = 200 * 1024**2
    """Total uncompressed size of all entries."""


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class Context:
    """Recipient context for reading a package.

    ``previous_packages`` are the parsed manifests of packages already received, used for
    package ID reuse (TEEF-ID-02) and ``supersedes`` checks (TEEF-REF-08). ``intake_date``
    is the date the package is taken in for review (TEEF-DATE-05). ``known_questionnaires``
    holds ``(id, version)`` pairs; when it is ``None``, TEEF-ANS-12 is not applied.
    """

    previous_packages: tuple[dict[str, Any], ...] = ()
    intake_date: date | None = None
    known_questionnaires: frozenset[tuple[str, str]] | None = None
    limits: Limits = field(default=DEFAULT_LIMITS)
    trusted_keys: KeySet | None = None
    """Public keys whose signatures are trusted (used when verifying signatures)."""
    decryption_key: RSAKey | None = None
    """The recipient's private key, for decrypting an encrypted package."""
    require_signature: bool = False
    """Report an unsigned package as an error."""

    def __post_init__(self) -> None:
        object.__setattr__(self, "previous_packages", tuple(self.previous_packages))
        if self.known_questionnaires is not None:
            object.__setattr__(self, "known_questionnaires", frozenset(self.known_questionnaires))
