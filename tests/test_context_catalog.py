import re

from teef.catalog import RULES, rule_title
from teef.context import Context, Limits

RULE_ROW = re.compile(r"^\| (TEEF-[A-Z]+-\d{2}) \| (.+?) \| [a-z]+ \| [a-z]+ \|$")


def test_defaults() -> None:
    assert Context().limits == Limits()
    assert Limits().max_entries == 1000
    assert Limits().max_archive_bytes == 100 * 1024**2
    assert Limits().max_expanded_bytes == 200 * 1024**2


def test_context_normalises_collections() -> None:
    ctx = Context(previous_packages=[{}], known_questionnaires={("u", "1")})  # type: ignore[arg-type]
    assert ctx.previous_packages == ({},)
    assert ctx.known_questionnaires == frozenset({("u", "1")})
    assert Context().known_questionnaires is None


def test_catalog_matches_spec(spec_dir) -> None:
    text = (spec_dir / "docs/architecture.md").read_text(encoding="utf-8")
    spec_rules = {
        m.group(1): m.group(2) for line in text.splitlines() if (m := RULE_ROW.match(line))
    }
    assert len(spec_rules) == 115
    assert spec_rules == RULES
    assert list(spec_rules) == list(RULES)


def test_rule_title() -> None:
    assert rule_title("TEEF-AR-09") == "Surface carved-out subservice organisations"
    assert rule_title("TEEF-XX-99") == "TEEF-XX-99"
