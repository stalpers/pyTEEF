"""Parse manifest bytes: UTF-8 JSON without a BOM, no duplicate members (TEEF-PKG-02, 03)."""

import json
from collections.abc import Iterator
from typing import Any

from .findings import Finding
from .schema import json_pointer

UTF8_BOM = b"\xef\xbb\xbf"


class _DuplicateMembers(dict[str, Any]):
    """A JSON object that contained a duplicate member name."""

    duplicate: str = ""


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            marked = _DuplicateMembers(pairs)
            marked.duplicate = key
            return marked
        result[key] = value
    return result


def _find_duplicate(
    value: Any, path: tuple[Any, ...] = ()
) -> Iterator[tuple[tuple[Any, ...], str]]:
    """Yield (path, key) for each object with a duplicate member, in document order."""
    if isinstance(value, _DuplicateMembers):
        yield path, value.duplicate
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _find_duplicate(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _find_duplicate(item, (*path, index))


def _pkg02(message: str) -> tuple[None, list[Finding]]:
    return None, [Finding("TEEF-PKG-02", "error", message, "/")]


def parse_manifest(data: bytes) -> tuple[dict[str, Any] | None, list[Finding]]:
    """Return the parsed manifest object, or None and the error that prevented parsing."""
    if data.startswith(UTF8_BOM):
        return _pkg02("manifest starts with a UTF-8 byte order mark")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        return _pkg02(f"manifest is not valid UTF-8: {error.reason} at byte {error.start}")
    try:
        value = json.loads(text, object_pairs_hook=_object)
    except json.JSONDecodeError as error:
        return _pkg02(f"manifest is not valid JSON: {error.msg} at line {error.lineno}")
    except RecursionError:
        return _pkg02("manifest is nested too deeply to parse")
    if not isinstance(value, dict):
        return _pkg02("manifest is not a JSON object")

    try:
        duplicate = next(_find_duplicate(value), None)
    except RecursionError:
        return _pkg02("manifest is nested too deeply to parse")
    if duplicate is not None:
        path, key = duplicate
        message = f"duplicate member name {key!r}"
        return None, [Finding("TEEF-PKG-03", "error", message, json_pointer(path))]
    return value, []
