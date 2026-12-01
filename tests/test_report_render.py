import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import conformance_cases, find_spec_dir
from test_conformance_full import build_context

from teef import (
    Evidence,
    EvidenceRef,
    InlineContent,
    Mapping,
    Organization,
    Package,
    Questionnaire,
    Response,
    Subject,
    read,
    render_html,
)

GENERATED = datetime(2026, 11, 27, 12, 0, tzinfo=UTC)
HOSTILE = '<script>alert(1)</script>"><img src=x onerror=alert(1)>{{ 7*7 }}{% raw %}'


def example_html(spec_dir: Path) -> str:
    return render_html(read(spec_dir / "docs/examples/supplier-package"), generated_at=GENERATED)


def anchors_resolve(html: str) -> None:
    ids = set(re.findall(r'\sid="([^"]+)"', html))
    for target in re.findall(r'href="#([^"]*)"', html):
        assert target in ids, f"#{target} has no target"


def test_example_complete(spec_dir: Path) -> None:
    html = example_html(spec_dir)
    result = read(spec_dir / "docs/examples/supplier-package")
    for finding in result.findings:
        assert html.count(finding.message.replace("'", "&#39;")) == 2, finding.message
    assert result.manifest is not None
    for item in result.manifest.evidence or []:
        assert f'id="ev-{item.id}"' in html
    anchors_resolve(html)
    for text in (
        "Example Hosting SA",
        "CC6.2",
        "ECB-27001-0423",
        "Yes",
        "24",
        "notApplicable",
        "VALID",
        "Example Cloud Backup",
    ):
        assert text in html


def test_no_scripts_or_external_links(spec_dir: Path) -> None:
    html = example_html(spec_dir)
    assert "<script" not in html.lower()
    assert all(h.startswith("#") for h in re.findall(r'href="([^"]*)"', html))
    assert " src=" not in html
    assert "default-src 'none'; style-src 'unsafe-inline'" in html


def hostile_package(tmp_path: Path) -> Path:
    org = Organization(name="Supplier " + HOSTILE)
    pkg = Package(publisher=org, subject=Subject(organization=org, service="Service " + HOSTILE))
    pkg.add_evidence(
        Evidence(
            id="ev1",
            kind="policy",
            title="Title " + HOSTILE,
            scope="Scope " + HOSTILE,
            issuer=org,
            content=InlineContent(text="Text " + HOSTILE),
        )
    )
    pkg.add_questionnaire(
        Questionnaire(
            id="https://buyer.example/q",
            version="1",
            responses=[
                Response(
                    question_id="Q1",
                    question_text="Question " + HOSTILE,
                    status="answered",
                    answer="Answer " + HOSTILE,
                    note="Note " + HOSTILE,
                    evidence_refs=[EvidenceRef(evidence_id="ev1", locator="Locator " + HOSTILE)],
                    mappings=[Mapping(scheme="https://framework.example", id="Map " + HOSTILE)],
                ),
            ],
        )
    )
    return pkg.write_dir(tmp_path / "hostile")


def test_hostile_content_escaped(tmp_path: Path) -> None:
    html = render_html(read(hostile_package(tmp_path)), generated_at=GENERATED)
    assert "<script>alert" not in html
    assert "<img src=x" not in html
    assert "onerror=alert(1)>" not in html
    assert html.count("&lt;script&gt;") >= 10
    assert "{{ 7*7 }}" in html
    anchors_resolve(html)


def write_manifest(tmp_path: Path, data: dict) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def example_data(spec_dir: Path) -> dict:
    path = spec_dir / "docs/examples/supplier-package/manifest.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_schema_invalid_renders_notice(spec_dir: Path, tmp_path: Path) -> None:
    data = example_data(spec_dir)
    data["evidence"][0]["kind"] = "nonsense"
    result = read(write_manifest(tmp_path, data))
    html = render_html(result, generated_at=GENERATED)
    assert "could not be read because the manifest failed the checks above" in html
    assert 'id="evidence"' not in html
    assert "INVALID" in html
    assert "TEEF-SCHEMA-01" in html
    anchors_resolve(html)


def test_invalid_but_loaded_renders_content(spec_dir: Path, tmp_path: Path) -> None:
    data = example_data(spec_dir)
    data["questionnaires"][0]["responses"][0]["evidenceRefs"] = [{"evidenceId": "missing"}]
    html = render_html(
        read(write_manifest(tmp_path, data), base_dir=spec_dir / "docs/examples/supplier-package"),
        generated_at=GENERATED,
    )
    assert 'id="evidence"' in html and "INVALID" in html
    row = html.index('id="q0-r0"')
    assert "does not resolve" in html[row : row + 3000]
    anchors_resolve(html)


def test_empty_sections(tmp_path: Path) -> None:
    org = Organization(name="Supplier AG")
    pkg = Package(publisher=org, subject=Subject(organization=org))
    pkg.add_evidence(
        Evidence(
            id="p", kind="policy", title="Policy", scope="All.", content=InlineContent(text="x")
        )
    )
    html = render_html(read(pkg.write_dir(tmp_path / "p")), generated_at=GENERATED)
    assert 'id="questionnaires"' not in html
    assert 'href="#questionnaires"' not in html
    assert 'id="files"' not in html
    anchors_resolve(html)


def test_deterministic(spec_dir: Path) -> None:
    assert example_html(spec_dir) == example_html(spec_dir)


SPEC = find_spec_dir()


@pytest.mark.parametrize("case", conformance_cases(SPEC) if SPEC else [], ids=lambda c: c.name)
def test_all_conformance_cases_render(case: Path) -> None:
    spec = json.loads((case / "case.json").read_text(encoding="utf-8"))
    result = read(case / spec["input"], build_context(case, spec.get("context", {})))
    html = render_html(result, generated_at=GENERATED)
    assert html.startswith("<!doctype html>")
    anchors_resolve(html)


def test_css_requirements(spec_dir: Path) -> None:
    html = example_html(spec_dir)
    for needle in (
        "@media print",
        "@page",
        "size: A4",
        "break-inside: avoid",
        "overflow-wrap: anywhere",
        "position: sticky",
        "min-width: 900px",
    ):
        assert needle in html, needle


def test_source_shows_name_not_local_path(tmp_path: Path) -> None:
    org = Organization(name="Supplier AG")
    pkg = Package(publisher=org, subject=Subject(organization=org))
    pkg.add_evidence(
        Evidence(
            id="p", kind="policy", title="Policy", scope="All.", content=InlineContent(text="x")
        )
    )
    path = pkg.write_zip(tmp_path / "private-folder" / "incoming.zip")
    html = render_html(read(path), generated_at=GENERATED)
    assert "incoming.zip" in html
    assert "private-folder" not in html
    assert str(tmp_path) not in html


def signed_encrypted_report(tmp_path: Path, *, signed: bool = True, encrypted: bool = True) -> str:
    from joserfc.jwk import KeySet, RSAKey

    from teef import Context

    signer = RSAKey.generate_key(2048, parameters={"kid": "pub-1"}, private=True)
    recipient = RSAKey.generate_key(2048, parameters={"kid": "rec-1"}, private=True)
    supplier = Organization(name="Example Supplier AG")
    pkg = Package(supplier, Subject(organization=supplier, service="Backup"))
    pkg.add_evidence(
        Evidence(id="policy", kind="policy", title="Policy", content=InlineContent(text="RPO 24h."))
    )
    path = tmp_path / ("p.jwe" if encrypted else "p.zip")
    pkg.write_zip(
        path,
        sign_with=signer if signed else None,
        encrypt_for=recipient if encrypted else None,
    )
    context = Context(decryption_key=recipient, trusted_keys=KeySet([signer]))
    return render_html(read(path, context), generated_at=GENERATED)


def test_report_signed_and_encrypted(tmp_path: Path) -> None:
    html = signed_encrypted_report(tmp_path)
    assert "<dt>Signature</dt><dd>verified (kid pub-1)</dd>" in html
    assert "<dt>Encryption</dt><dd>Encrypted for kid rec-1</dd>" in html
    row = re.search(r"<tr[^>]*>(?:(?!</tr>).)*manifest\.jws.*?</tr>", html, re.S)
    assert row is not None
    assert "signature" in row.group(0) and "undeclared" not in row.group(0)


def test_report_unsigned_says_none(tmp_path: Path) -> None:
    html = signed_encrypted_report(tmp_path, signed=False, encrypted=False)
    assert "<dt>Signature</dt><dd>none</dd>" in html
    assert "<dt>Encryption</dt>" not in html


def test_report_signature_without_manifest(tmp_path: Path) -> None:
    folder = tmp_path / "pkg"
    folder.mkdir()
    (folder / "manifest.json").write_text("{}", encoding="utf-8")
    (folder / "manifest.jws").write_text("a..b", encoding="utf-8")
    html = render_html(read(folder), generated_at=GENERATED)
    assert "<dt>Signature</dt>" in html and "present, not verified" in html
