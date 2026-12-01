from importlib.metadata import version
from importlib.resources import files


def test_version_constants() -> None:
    import teef

    assert teef.__version__ == version("teef")
    assert teef.SCHEMA_VERSION == "0.1.0"


def test_bundled_schema_matches_spec_repo(spec_dir) -> None:
    bundled = files("teef") / "schemas" / "tprm-evidence-exchange-0.1.0.schema.json"
    original = spec_dir / "docs/schema/tprm-evidence-exchange-0.1.0.schema.json"
    assert bundled.read_bytes() == original.read_bytes()
