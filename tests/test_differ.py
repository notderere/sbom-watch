"""Tests for SBOM differ."""

from pathlib import Path

from sbom_watch.differ.compare import compare
from sbom_watch.models import Component, SBOMDocument, SBOMFormat, SBOMMetadata
from sbom_watch.parsers.cyclonedx import parse_cyclonedx

FIXTURES = Path(__file__).parent / "fixtures"


def test_diff_added_components():
    old = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    new = parse_cyclonedx(FIXTURES / "sbom_v2.json")
    diff = compare(old, new)

    added_names = {c.name for c in diff.added}
    assert "requets" in added_names
    assert "colorama" in added_names


def test_diff_removed_components():
    old = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    new = parse_cyclonedx(FIXTURES / "sbom_v2.json")
    diff = compare(old, new)

    removed_names = {c.name for c in diff.removed}
    assert "lodash" in removed_names


def test_diff_version_changes():
    old = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    new = parse_cyclonedx(FIXTURES / "sbom_v2.json")
    diff = compare(old, new)

    assert len(diff.version_changes) == 1
    vc = diff.version_changes[0]
    assert vc.component_name == "requests"
    assert vc.old_version == "2.31.0"
    assert vc.new_version == "2.32.0"


def test_diff_metadata_changes():
    old = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    new = parse_cyclonedx(FIXTURES / "sbom_v2.json")
    diff = compare(old, new)

    hash_changes = [m for m in diff.metadata_changes if m.field_name == "hashes"]
    assert len(hash_changes) == 1
    assert hash_changes[0].component_name == "requests"


def test_diff_empty_when_identical():
    doc = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    diff = compare(doc, doc)
    assert diff.is_empty
    assert diff.total_changes == 0


def test_diff_total_changes():
    old = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    new = parse_cyclonedx(FIXTURES / "sbom_v2.json")
    diff = compare(old, new)
    assert diff.total_changes > 0


def _doc(components: tuple[Component, ...]) -> SBOMDocument:
    return SBOMDocument(
        format=SBOMFormat.CYCLONEDX,
        spec_version="1.6",
        metadata=SBOMMetadata(),
        components=components,
    )


def test_diff_multi_version_duplicate_added():
    """npm SBOMs routinely carry the same package at two versions; the extra
    version must show up as added, not be silently collapsed."""
    lib_v1 = Component(name="lib", version="1.0.0", ecosystem="npm")
    lib_v2 = Component(name="lib", version="2.0.0", ecosystem="npm")

    diff = compare(_doc((lib_v1,)), _doc((lib_v1, lib_v2)))
    assert diff.version_changes == ()
    assert [c.version for c in diff.added] == ["2.0.0"]
    assert diff.removed == ()


def test_diff_multi_version_duplicate_removed():
    lib_v1 = Component(name="lib", version="1.0.0", ecosystem="npm")
    lib_v2 = Component(name="lib", version="2.0.0", ecosystem="npm")

    diff = compare(_doc((lib_v1, lib_v2)), _doc((lib_v2,)))
    assert diff.version_changes == ()
    assert [c.version for c in diff.removed] == ["1.0.0"]
    assert diff.added == ()


def test_diff_multi_version_swap_is_version_change():
    """With one unmatched version on each side, the swap is a version change
    even when another version of the same package is present on both sides."""
    lib_v1 = Component(name="lib", version="1.0.0", ecosystem="npm")
    lib_v2 = Component(name="lib", version="2.0.0", ecosystem="npm")
    lib_v3 = Component(name="lib", version="3.0.0", ecosystem="npm")

    diff = compare(_doc((lib_v1, lib_v2)), _doc((lib_v1, lib_v3)))
    assert len(diff.version_changes) == 1
    vc = diff.version_changes[0]
    assert (vc.old_version, vc.new_version) == ("2.0.0", "3.0.0")
    assert diff.added == ()
    assert diff.removed == ()


def test_diff_multi_version_identical_sets_is_empty():
    lib_v1 = Component(name="lib", version="1.0.0", ecosystem="npm")
    lib_v2 = Component(name="lib", version="2.0.0", ecosystem="npm")

    diff = compare(_doc((lib_v1, lib_v2)), _doc((lib_v2, lib_v1)))
    assert diff.is_empty
