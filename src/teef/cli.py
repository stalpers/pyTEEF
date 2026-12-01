"""The ``teef`` command line: ``verify``, ``sign``, ``encrypt`` and ``decrypt``."""

import argparse
import contextlib
import json
import os
import sys
import zipfile
from datetime import date
from pathlib import Path
from typing import Any, NoReturn

from joserfc.errors import JoseError
from joserfc.jwk import RSAKey

from .catalog import rule_title
from .context import Context, Limits
from .findings import Finding
from .jose import (
    decrypt_failure,
    decrypt_package,
    encrypt_package,
    jwe_header,
    jwe_header_problem,
    sign_manifest,
    strip_jwe,
)
from .keys import KeyFileError, load_key_set, load_private_key, load_public_key
from .parsing import parse_manifest
from .reader import ReadResult, encryption_text, read, signature_text
from .report import render_html
from .serialize import zip_bytes

EXIT_VALID, EXIT_INVALID, EXIT_USAGE = 0, 1, 2


class UsageError(Exception):
    """A problem with the command line or its input files, not with the package."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise UsageError(message)


def _date(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid date {value!r}, expected YYYY-MM-DD") from None


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError(f"expected a positive whole number, got {value!r}")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="teef", description="Work with TEEF evidence exchange packages.")
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    verify = commands.add_parser(
        "verify",
        help="check a received package and list its findings",
        description="Check a package given as a folder, a ZIP archive, or a manifest.json.",
    )
    verify.add_argument("path", type=Path, help="package folder, ZIP archive, or manifest.json")
    verify.add_argument(
        "--basedir",
        type=Path,
        metavar="DIR",
        help="when PATH is a manifest file, read the package files from DIR",
    )
    verify.add_argument(
        "--previous",
        action="append",
        type=Path,
        default=[],
        metavar="MANIFEST",
        help="manifest of a package already received (repeatable)",
    )
    verify.add_argument(
        "--intake-date",
        type=_date,
        metavar="YYYY-MM-DD",
        help="date the package is taken in for review (default: its generation date)",
    )
    verify.add_argument(
        "--known-questionnaire",
        action="append",
        nargs=2,
        metavar=("URI", "VERSION"),
        help="a questionnaire and version you know (repeatable); unknown ones are then reported",
    )
    defaults = Limits()
    verify.add_argument(
        "--max-archive-bytes", type=_positive_int, default=defaults.max_archive_bytes, metavar="N"
    )
    verify.add_argument(
        "--max-entries", type=_positive_int, default=defaults.max_entries, metavar="N"
    )
    verify.add_argument(
        "--max-expanded-bytes", type=_positive_int, default=defaults.max_expanded_bytes, metavar="N"
    )
    verify.add_argument(
        "--trusted-keys",
        type=Path,
        metavar="JWKS",
        help="JWK Set of the publisher keys you trust; the signature is then verified",
    )
    verify.add_argument(
        "--require-signature",
        action="store_true",
        help="report a package without a verified signature as an error (needs --trusted-keys)",
    )
    verify.add_argument(
        "--decryption-key", type=Path, metavar="PEM", help="your private key, to open a JWE"
    )
    verify.add_argument(
        "--decryption-key-id", metavar="KID", help="key ID of --decryption-key (required with it)"
    )
    _password_option(verify, "--decryption-key")
    verify.add_argument("--json", action="store_true", help="print the result as JSON")
    verify.add_argument(
        "--html",
        type=Path,
        metavar="FILE",
        help="also write the HTML review report to FILE (replaces an existing file)",
    )
    _add_sig_commands(commands)
    return parser


def _password_option(parser: argparse.ArgumentParser, key_option: str) -> None:
    parser.add_argument(
        "--key-password-env",
        metavar="NAME",
        help=f"name of the environment variable holding the password of {key_option}",
    )


def _add_sig_commands(commands: Any) -> None:
    sign = commands.add_parser(
        "sign",
        help="add a detached signature (manifest.jws) to a package",
        description="Sign a package folder in place, or a ZIP archive into a new ZIP (-o).",
    )
    sign.add_argument("path", type=Path, help="package folder or ZIP archive")
    sign.add_argument("--key", type=Path, required=True, metavar="PEM", help="private key (PEM)")
    sign.add_argument("--kid", required=True, metavar="KID", help="key ID to put in the signature")
    sign.add_argument("-o", "--output", type=Path, metavar="OUT", help="new ZIP (required for ZIP)")
    sign.add_argument("--force", action="store_true", help="replace an existing signature or file")
    _password_option(sign, "--key")

    encrypt = commands.add_parser(
        "encrypt",
        help="encrypt a ZIP package for a recipient",
        description="Encrypt a package ZIP as a JWE for the recipient's public key.",
    )
    encrypt.add_argument("path", type=Path, help="package ZIP archive")
    encrypt.add_argument(
        "--recipient-key", type=Path, required=True, metavar="FILE", help="public key (PEM or JWK)"
    )
    encrypt.add_argument("--kid", metavar="KID", help="key ID of a PEM key (a JWK has its own)")
    encrypt.add_argument("-o", "--output", type=Path, required=True, metavar="OUT.jwe")
    encrypt.add_argument("--force", action="store_true", help="replace an existing output file")

    decrypt = commands.add_parser(
        "decrypt",
        help="decrypt an encrypted package to a ZIP",
        description="Decrypt a JWE package with your private key.",
    )
    decrypt.add_argument("path", type=Path, help="encrypted package (JWE)")
    decrypt.add_argument("--key", type=Path, required=True, metavar="PEM", help="private key (PEM)")
    decrypt.add_argument("--kid", required=True, metavar="KID", help="key ID of the key")
    decrypt.add_argument("-o", "--output", type=Path, required=True, metavar="OUT.zip")
    decrypt.add_argument("--force", action="store_true", help="replace an existing output file")
    _password_option(decrypt, "--key")


def _load_previous(path: Path) -> dict[str, Any]:
    try:
        data = path.read_bytes()
    except OSError as error:
        raise UsageError(f"cannot read previous package {path}: {error.strerror}") from None
    manifest, findings = parse_manifest(data)
    if manifest is None:
        raise UsageError(f"previous package {path} is not a valid manifest: {findings[0].message}")
    return manifest


def _password(name: str | None) -> bytes | None:
    if name is None:
        return None
    value = os.environ.get(name)
    if value is None:
        raise UsageError(f"environment variable {name} (--key-password-env) is not set")
    return value.encode()


def _private_key(path: Path, kid: str, password_env: str | None) -> RSAKey:
    try:
        return load_private_key(path, kid=kid, password=_password(password_env))
    except KeyFileError as error:
        raise UsageError(str(error)) from None


def _context(args: argparse.Namespace) -> Context:
    known = args.known_questionnaire
    if args.decryption_key is not None and args.decryption_key_id is None:
        raise UsageError("--decryption-key requires --decryption-key-id")
    decryption_key = None
    if args.decryption_key is not None:
        decryption_key = _private_key(
            args.decryption_key, args.decryption_key_id, args.key_password_env
        )
    if args.require_signature and args.trusted_keys is None:
        raise UsageError("--require-signature needs --trusted-keys to verify the signature")
    trusted = None
    if args.trusted_keys is not None:
        try:
            trusted = load_key_set(args.trusted_keys)
        except KeyFileError as error:
            raise UsageError(str(error)) from None
    return Context(
        trusted_keys=trusted,
        decryption_key=decryption_key,
        require_signature=args.require_signature,
        previous_packages=tuple(_load_previous(p) for p in args.previous),
        intake_date=args.intake_date,
        known_questionnaires=frozenset((uri, version) for uri, version in known) if known else None,
        limits=Limits(
            max_archive_bytes=args.max_archive_bytes,
            max_entries=args.max_entries,
            max_expanded_bytes=args.max_expanded_bytes,
        ),
    )


def _finding_lines(finding: Finding, width: int) -> list[str]:
    indent = " " * (width + 4)
    lines = [
        f"  {finding.rule_id:<{width}}  {rule_title(finding.rule_id)}",
        f"{indent}{finding.message}",
    ]
    if finding.location:
        lines.append(f"{indent}at {finding.location}")
    return lines


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" + ("" if n == 1 else "s")


def _sig_lines(result: ReadResult) -> list[str]:
    lines = [f"Signature: {signature_text(result)}"]
    encryption = encryption_text(result)
    if encryption is not None:
        lines.append(encryption)
    return lines


def format_text(result: ReadResult) -> str:
    """Return the findings as a report for a reviewer."""
    lines = [f"{'VALID' if result.valid else 'INVALID'}  {result.source}"]
    if not result.findings:
        lines += _sig_lines(result)
        lines += ["", "No findings."]
        return "\n".join(lines) + "\n"
    lines.append(
        f"{_count(len(result.errors), 'error')}, {_count(len(result.warnings), 'warning')}"
    )
    lines += _sig_lines(result)
    width = max(len(f.rule_id) for f in result.findings)
    for heading, group in (("Errors", result.errors), ("Warnings", result.warnings)):
        if group:
            lines += ["", heading]
            for finding in group:
                lines += _finding_lines(finding, width)
    return "\n".join(lines) + "\n"


def _finding_json(finding: Finding) -> dict[str, Any]:
    return {
        "ruleId": finding.rule_id,
        "title": rule_title(finding.rule_id),
        "message": finding.message,
        "location": finding.location,
    }


def to_json(result: ReadResult) -> dict[str, Any]:
    """Return the result in the stable JSON shape used by ``--json``."""
    return {
        "source": str(result.source),
        "result": "valid" if result.valid else "invalid",
        "packageId": result.manifest.package_id if result.manifest else None,
        "errors": [_finding_json(f) for f in result.errors],
        "warnings": [_finding_json(f) for f in result.warnings],
        "signature": (
            {"kid": result.signature.kid, "status": result.signature.status}
            if result.signature
            else None
        ),
        "encryption": {"kid": result.encryption.kid} if result.encryption else None,
    }


def _verify(args: argparse.Namespace) -> int:
    context = _context(args)
    try:
        result = read(args.path, context, base_dir=args.basedir)
    except FileNotFoundError as error:
        raise UsageError(str(error)) from None
    except ValueError as error:
        raise UsageError(f"--basedir {str(error).removeprefix('base_dir ')}") from None
    except OSError as error:
        raise UsageError(f"cannot read {error.filename or args.path}: {error.strerror}") from None
    if args.json:
        sys.stdout.write(json.dumps(to_json(result), indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(format_text(result))
    if args.html is not None:
        sys.stdout.flush()
        try:
            args.html.write_text(render_html(result), encoding="utf-8")
        except OSError as error:
            raise UsageError(f"cannot write {args.html}: {error.strerror}") from None
    return EXIT_VALID if result.valid else EXIT_INVALID


def _read_input(path: Path, what: str) -> bytes:
    try:
        return path.read_bytes()
    except OSError as error:
        raise UsageError(f"cannot read {what} {path}: {error.strerror}") from None


def _read_checked(path: Path) -> ReadResult:
    try:
        result = read(path, Context())
    except FileNotFoundError as error:
        raise UsageError(str(error)) from None
    except OSError as error:
        raise UsageError(f"cannot read {error.filename or path}: {error.strerror}") from None
    if result.errors:
        first = result.errors[0]
        raise UsageError(
            f"{path} has {_count(len(result.errors), 'error')} "
            f"(first: {first.rule_id} {first.message}); run 'teef verify' and fix them first"
        )
    return result


def _write_new(path: Path, data: bytes, force: bool) -> None:
    try:
        with path.open("wb" if force else "xb") as handle:
            handle.write(data)
    except FileExistsError:
        raise UsageError(f"{path} exists; use --force to replace it") from None
    except OSError as error:
        raise UsageError(f"cannot write {path}: {error.strerror}") from None


def _refuse_existing(path: Path, force: bool) -> None:
    if path.exists() and not force:
        raise UsageError(f"{path} exists; use --force to replace it")


def _refuse_jwe(path: Path, advice: str) -> None:
    if path.is_file() and jwe_header(strip_jwe(_read_input(path, "package"))) is not None:
        raise UsageError(f"{path} is an encrypted package; {advice}")


def _sign(args: argparse.Namespace) -> int:
    path: Path = args.path
    if path.is_file() and not zipfile.is_zipfile(path):
        _refuse_jwe(path, "decrypt it first")
        raise UsageError(f"{path} is not a package folder or ZIP archive")
    in_place = path.is_dir()
    if not in_place and args.output is None:
        raise UsageError("signing a ZIP archive needs -o OUT for the new ZIP")
    if in_place and args.output is not None:
        raise UsageError("-o applies to ZIP archives only; a folder is signed in place")
    key = _private_key(args.key, args.kid, args.key_password_env)
    result = _read_checked(path)
    manifest_bytes = result.manifest_bytes
    if manifest_bytes is None:
        raise UsageError(f"{path} has no readable manifest")
    if in_place:
        target = path / "manifest.jws"
        _refuse_existing(target, args.force)
    else:
        target = args.output
        _refuse_existing(target, args.force)
        if "manifest.jws" in result.files and not args.force:
            raise UsageError(f"{path} already has a manifest.jws; use --force to replace it")
    try:
        jws = sign_manifest(manifest_bytes, key)
    except (JoseError, ValueError) as error:
        raise UsageError(f"cannot sign with key {args.kid}: {type(error).__name__}") from None
    if in_place:
        _write_new(target, jws, force=True)
    else:
        files = dict(result.files)
        files["manifest.jws"] = jws
        _write_new(target, zip_bytes(manifest_bytes, files), args.force)
    return EXIT_VALID


def _encrypt(args: argparse.Namespace) -> int:
    path: Path = args.path
    if not path.is_file():
        raise UsageError(f"{path} is not a ZIP archive")
    _refuse_jwe(path, "it is already encrypted")
    if not zipfile.is_zipfile(path):
        raise UsageError(f"{path} is not a ZIP archive")
    try:
        key = load_public_key(args.recipient_key, kid=args.kid)
    except KeyFileError as error:
        raise UsageError(str(error)) from None
    _refuse_existing(args.output, args.force)
    _read_checked(path)
    try:
        data = encrypt_package(_read_input(path, "package"), key)
    except (JoseError, ValueError) as error:
        raise UsageError(f"cannot encrypt for key {key.kid}: {type(error).__name__}") from None
    _write_new(args.output, data, args.force)
    return EXIT_VALID


def _decrypt(args: argparse.Namespace) -> int:
    data = strip_jwe(_read_input(args.path, "package"))
    header = jwe_header(data)
    if header is None:
        raise UsageError(f"{args.path} is not an encrypted package (compact JWE)")
    problem = jwe_header_problem(header)
    if problem is not None:
        raise UsageError(f"{args.path} cannot be decrypted: {problem}")
    key = _private_key(args.key, args.kid, args.key_password_env)
    _refuse_existing(args.output, args.force)
    try:
        plain = decrypt_package(data, key)
    except (JoseError, ValueError) as error:
        raise UsageError(decrypt_failure(header, key, error)) from None
    _write_new(args.output, plain, args.force)
    return EXIT_VALID


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return its exit code."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        with contextlib.suppress(ValueError, OSError):
            reconfigure(errors="replace")
    try:
        args = build_parser().parse_args(argv)
        handlers = {"verify": _verify, "sign": _sign, "encrypt": _encrypt, "decrypt": _decrypt}
        return handlers[args.command](args)
    except UsageError as error:
        sys.stderr.write(f"teef: error: {error}\n")
        return EXIT_USAGE
