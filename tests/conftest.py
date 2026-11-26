import os
from pathlib import Path

import pytest

DEFAULT_SPEC_DIR = Path(__file__).resolve().parent.parent.parent / "TPRM Evidence Exchange Format"


def find_spec_dir() -> Path | None:
    """Return the TEEF spec repo folder, or None when it is not available."""
    path = Path(os.environ.get("TEEF_SPEC_DIR", DEFAULT_SPEC_DIR))
    return path if (path / "docs" / "architecture.md").is_file() else None


@pytest.fixture(scope="session")
def spec_dir() -> Path:
    path = find_spec_dir()
    if path is None:
        pytest.skip("spec repo not found; set TEEF_SPEC_DIR")
    return path


def conformance_cases(spec_dir: Path) -> list[Path]:
    """Return the sorted case folders of the 0.1.0 conformance suite."""
    root = spec_dir / "conformance" / "0.1.0"
    return sorted(p for p in root.iterdir() if (p / "case.json").is_file())
