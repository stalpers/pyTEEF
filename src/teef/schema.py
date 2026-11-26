"""Validation of a manifest against the bundled TEEF JSON Schema (TEEF-SCHEMA-01)."""

import json
from collections.abc import Iterable
from functools import cache
from importlib.resources import files
from typing import Any

from jsonschema import Draft202012Validator

from .findings import Finding

SCHEMA_FILE = "tprm-evidence-exchange-0.1.0.schema.json"


@cache
def load_schema() -> dict[str, Any]:
    """Return the bundled JSON Schema for schema version 0.1.0."""
    text = (files("teef") / "schemas" / SCHEMA_FILE).read_text(encoding="utf-8")
    schema: dict[str, Any] = json.loads(text)
    return schema


@cache
def validator() -> Draft202012Validator:
    """Return a Draft 2020-12 validator with format assertions enabled."""
    return Draft202012Validator(load_schema(), format_checker=Draft202012Validator.FORMAT_CHECKER)


def json_pointer(path: Iterable[Any]) -> str:
    """Return the JSON pointer for a sequence of keys and indexes."""
    parts = [str(p).replace("~", "~0").replace("/", "~1") for p in path]
    return "/" + "/".join(parts)


def check_schema(manifest: dict[str, Any]) -> list[Finding]:
    """Return one TEEF-SCHEMA-01 error per schema validation error, sorted by location."""
    findings = [
        Finding("TEEF-SCHEMA-01", "error", error.message, json_pointer(error.absolute_path))
        for error in validator().iter_errors(manifest)
    ]
    return sorted(findings, key=lambda f: (f.location or "", f.message))
