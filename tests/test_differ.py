"""Tests for SBOM differ."""

from pathlib import Path

from sbom_watch.differ.compare import compare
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
