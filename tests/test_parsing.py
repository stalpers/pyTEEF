import json

import pytest

from teef.parsing import parse_manifest


def rule_ids(data: bytes) -> list[str]:
    return [f.rule_id for f in parse_manifest(data)[1]]


def test_valid_object() -> None:
    assert parse_manifest(b'{"a": 1}') == ({"a": 1}, [])


def test_non_ascii_text() -> None:
    assert parse_manifest('{"a": "Zürich"}'.encode()) == ({"a": "Zürich"}, [])


@pytest.mark.parametrize("data", [b"\xef\xbb\xbf{}", b"\xff{}", b"{", b"[]", b"", b"null"])
def test_pkg_02(data: bytes) -> None:
    manifest, findings = parse_manifest(data)
    assert manifest is None
    assert [f.rule_id for f in findings] == ["TEEF-PKG-02"]
    assert findings[0].severity == "error"


def test_duplicate_member_at_root() -> None:
    manifest, findings = parse_manifest(b'{"a": 1, "a": 2}')
    assert manifest is None
    assert [(f.rule_id, f.location) for f in findings] == [("TEEF-PKG-03", "/")]


def test_duplicate_member_nested() -> None:
    _, findings = parse_manifest(b'{"x": [{"b": 1, "b": 1}]}')
    assert [(f.rule_id, f.location) for f in findings] == [("TEEF-PKG-03", "/x/0")]


def test_same_key_in_different_objects_is_fine() -> None:
    assert rule_ids(b'{"a": {"k": 1}, "b": {"k": 2}}') == []


def test_deep_nesting() -> None:
    value: object = 1
    for _ in range(50):
        value = {"n": value}
    assert parse_manifest(json.dumps(value).encode())[0] == value


def test_absurd_nesting_is_pkg_02() -> None:
    assert rule_ids(b"[" * 100_000 + b"]" * 100_000) == ["TEEF-PKG-02"]
