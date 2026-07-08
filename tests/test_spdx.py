"""Tests for the SPDX parser and format auto-detection."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from sbom_watch.cli import cli
from sbom_watch.differ.compare import compare
from sbom_watch.models import SBOMFormat
from sbom_watch.parsers.detect import parse_sbom, parse_sbom_str
from sbom_watch.parsers.spdx import parse_spdx, parse_spdx_str

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_spdx_document_basics():
    doc = parse_spdx(FIXTURES / "spdx_v1.json")
    assert doc.format == SBOMFormat.SPDX
    assert doc.spec_version == "2.3"
    assert doc.metadata.tool_name == "syft"
    assert doc.metadata.tool_version == "1.0.0"
    # The DESCRIBES target is the document subject, not a component.
    assert doc.metadata.component_name == "my-web-app"
    assert doc.metadata.component_version == "1.0.0"
    names = {c.name for c in doc.components}
    assert names == {"requests", "flask", "lodash"}


def test_parse_spdx_component_details():
    doc = parse_spdx(FIXTURES / "spdx_v1.json")
    requests = next(c for c in doc.components if c.name == "requests")
    assert requests.version == "2.31.0"
    assert requests.ecosystem == "pypi"
    assert requests.package_url == "pkg:pypi/requests@2.31.0"
    assert requests.licenses == ("Apache-2.0",)
    assert requests.hashes["SHA256"] == "abc123"
    assert requests.supplier == "PSF"
    assert requests.bom_ref == "SPDXRef-Package-requests"


def test_parse_spdx_license_falls_back_to_declared():
    doc = parse_spdx(FIXTURES / "spdx_v1.json")
    flask = next(c for c in doc.components if c.name == "flask")
    # licenseConcluded is NOASSERTION -> licenseDeclared wins.
    assert flask.licenses == ("BSD-3-Clause",)


def test_parse_spdx_dependencies_keyed_by_spdxid():
    doc = parse_spdx(FIXTURES / "spdx_v1.json")
    assert doc.dependencies["SPDXRef-RootPackage"] == (
        "SPDXRef-Package-requests",
        "SPDXRef-Package-flask",
        "SPDXRef-Package-lodash",
    )
    requests = next(c for c in doc.components if c.name == "requests")
    assert requests.graph_ref == "SPDXRef-Package-requests"


def test_spdx_diff_detects_changes():
    old = parse_spdx(FIXTURES / "spdx_v1.json")
    new = parse_spdx(FIXTURES / "spdx_v2.json")
    diff = compare(old, new)

    assert {c.name for c in diff.added} == {"requets"}
    assert {c.name for c in diff.removed} == {"lodash"}
    assert len(diff.version_changes) == 1
    assert diff.version_changes[0].component_name == "requests"


def test_parse_sbom_auto_detects_both_formats():
    spdx_doc = parse_sbom(FIXTURES / "spdx_v1.json")
    cdx_doc = parse_sbom(FIXTURES / "sbom_v1.json")
    assert spdx_doc.format == SBOMFormat.SPDX
    assert cdx_doc.format == SBOMFormat.CYCLONEDX


def test_parse_sbom_rejects_unknown_format():
    with pytest.raises(ValueError, match="Unrecognized SBOM format"):
        parse_sbom_str(json.dumps({"something": "else"}))


def test_parse_spdx_rejects_unsupported_version():
    with pytest.raises(ValueError, match="spdxVersion"):
        parse_spdx_str(json.dumps({"spdxVersion": "SPDX-3.0", "packages": []}))


def test_parse_spdx_rejects_invalid_json():
    with pytest.raises(ValueError, match="invalid JSON"):
        parse_spdx_str("{oops")


def test_parse_spdx_tolerates_malformed_entries():
    doc = parse_spdx_str(json.dumps({
        "spdxVersion": "SPDX-2.2",
        "packages": [
            "not-an-object",
            {"SPDXID": "SPDXRef-x", "name": "x", "versionInfo": "1.0",
             "externalRefs": "not-a-list", "checksums": None},
        ],
        "relationships": [{"relationshipType": "DEPENDS_ON"}, "junk"],
    }))
    assert len(doc.components) == 1
    assert doc.components[0].name == "x"
    assert doc.dependencies == {}


def test_cli_diff_works_with_spdx_input():
    """End to end: the typosquat in the SPDX pair must be detected."""
    result = CliRunner().invoke(cli, [
        "diff",
        str(FIXTURES / "spdx_v1.json"),
        str(FIXTURES / "spdx_v2.json"),
        "--skip-enrichment",
        "--format", "json",
    ])
    assert result.exit_code == 1
    data = json.loads(result.output)
    detectors = {f["detector"] for f in data["findings"]}
    assert "typosquatting" in detectors
    assert any(f["component"] == "requets" for f in data["findings"])


def test_cli_diff_mixed_formats():
    """A CycloneDX baseline can be compared against an SPDX snapshot."""
    result = CliRunner().invoke(cli, [
        "diff",
        str(FIXTURES / "sbom_v1.json"),
        str(FIXTURES / "spdx_v1.json"),
        "--skip-enrichment",
        "--format", "json",
    ])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["decision"] in {"pass", "warn", "review", "block"}
