"""Run the package-content rule checks against the unpacked conformance cases."""

import json
from pathlib import Path

import pytest
from conftest import conformance_cases, find_spec_dir

from teef.rules import IMPLEMENTED_RULES, check_package

SPEC = find_spec_dir()
CASES = conformance_cases(SPEC) if SPEC else []


def read_case(case: Path) -> dict:
    return json.loads((case / "case.json").read_text(encoding="utf-8"))


PACKAGE_CASES = [c for c in CASES if read_case(c)["input"] == "package"]


def package_files(package: Path) -> dict[str, bytes]:
    return {
        p.relative_to(package).as_posix(): p.read_bytes()
        for p in package.rglob("*")
        if p.is_file() and p.name != "manifest.json"
    }


@pytest.mark.parametrize("case", PACKAGE_CASES, ids=lambda c: c.name)
def test_conformance_case(case: Path) -> None:
    spec = read_case(case)
    expected = spec["expected"]
    errors = set(expected["errors"])
    if case.name.startswith(("pkg-02-", "pkg-03-")):
        pytest.skip("byte-level manifest check: step 2")
    if errors and spec.get("context", {}).get("previousPackages"):
        pytest.skip("needs previously received packages: step 2")
    if not errors <= IMPLEMENTED_RULES:
        pytest.skip(f"rule not implemented yet: {sorted(errors - IMPLEMENTED_RULES)}")

    package = case / "package"
    manifest = json.loads((package / "manifest.json").read_text(encoding="utf-8"))
    reported = {f.rule_id for f in check_package(manifest, package_files(package))
                if f.severity == "error"}

    if expected["result"] == "valid":
        assert reported == set()
    elif expected["result"] == "invalid":
        assert errors <= reported
