"""The ``teef`` command line: ``teef verify PATH``."""

import argparse
import contextlib
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any, NoReturn

from .catalog import rule_title
from .context import Context, Limits
from .findings import Finding
from .parsing import parse_manifest
from .reader import ReadResult, read
from .report import render_html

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
    verify.add_argument("--json", action="store_true", help="print the result as JSON")
    verify.add_argument(
        "--html",
        type=Path,
        metavar="FILE",
        help="also write the HTML review report to FILE (replaces an existing file)",
    )
    return parser


def _load_previous(path: Path) -> dict[str, Any]:
    try:
        data = path.read_bytes()
    except OSError as error:
        raise UsageError(f"cannot read previous package {path}: {error.strerror}") from None
    manifest, findings = parse_manifest(data)
    if manifest is None:
        raise UsageError(f"previous package {path} is not a valid manifest: {findings[0].message}")
    return manifest


def _context(args: argparse.Namespace) -> Context:
    known = args.known_questionnaire
    return Context(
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


def format_text(result: ReadResult) -> str:
    """Return the findings as a report for a reviewer."""
    lines = [f"{'VALID' if result.valid else 'INVALID'}  {result.source}"]
    if not result.findings:
        lines += ["", "No findings."]
        return "\n".join(lines) + "\n"
    lines.append(
        f"{_count(len(result.errors), 'error')}, {_count(len(result.warnings), 'warning')}"
    )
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


def main(argv: list[str] | None = None) -> int:
    """Run the command line and return its exit code."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        with contextlib.suppress(ValueError, OSError):
            reconfigure(errors="replace")
    try:
        args = build_parser().parse_args(argv)
        return _verify(args)
    except UsageError as error:
        sys.stderr.write(f"teef: error: {error}\n")
        return EXIT_USAGE
