import teef


def test_public_api() -> None:
    for name in teef.__all__:
        assert getattr(teef, name) is not None
    assert {
        "Package",
        "Evidence",
        "FileContent",
        "check_package",
        "Manifest",
        "PackageValidationError",
        "Finding",
        "EvidenceKind",
    } <= set(teef.__all__)
