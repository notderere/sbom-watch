"""Tests for CycloneDX parser."""

import json
from pathlib import Path

import pytest

from sbom_watch.models import SBOMFormat
from sbom_watch.parsers.cyclonedx import parse_cyclonedx, parse_cyclonedx_str

FIXTURES = Path(__file__).parent / "fixtures"


def test_parse_cyclonedx_format():
    doc = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    assert doc.format == SBOMFormat.CYCLONEDX
    assert doc.spec_version == "1.6"


def test_parse_cyclonedx_metadata():
    doc = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    assert doc.metadata.tool_name == "trivy"
    assert doc.metadata.component_name == "my-web-app"
    assert doc.metadata.component_version == "1.0.0"


def test_parse_cyclonedx_components():
    doc = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    assert len(doc.components) == 3
    names = {c.name for c in doc.components}
    assert names == {"requests", "flask", "lodash"}


def test_parse_cyclonedx_component_details():
    doc = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    requests = next(c for c in doc.components if c.name == "requests")
    assert requests.version == "2.31.0"
    assert requests.ecosystem == "pypi"
    assert requests.package_url == "pkg:pypi/requests@2.31.0"
    assert "Apache-2.0" in requests.licenses
    assert requests.hashes["SHA-256"] == "abc123"


def test_parse_cyclonedx_dependencies():
    doc = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    assert "pkg:pypi/requests@2.31.0" in doc.dependencies
    deps = doc.dependencies["pkg:pypi/requests@2.31.0"]
    assert "pkg:pypi/urllib3@2.1.0" in deps


def test_component_map():
    doc = parse_cyclonedx(FIXTURES / "sbom_v1.json")
    cmap = doc.component_map
    assert "pypi:requests" in cmap
    assert "npm:lodash" in cmap
    assert cmap["pypi:requests"].version == "2.31.0"


def test_rejects_non_cyclonedx_document():
    with pytest.raises(ValueError, match="CycloneDX"):
        parse_cyclonedx_str(json.dumps({"spdxVersion": "SPDX-2.3", "packages": []}))


def test_rejects_unsupported_cyclonedx_version():
    content = json.dumps({"bomFormat": "CycloneDX", "specVersion": "9.9", "components": []})
    with pytest.raises(ValueError, match="specVersion"):
        parse_cyclonedx_str(content)


def test_rejects_top_level_non_object():
    with pytest.raises(ValueError, match="Malformed CycloneDX"):
        parse_cyclonedx_str(json.dumps([1, 2, 3]))


def test_rejects_components_not_a_list():
    content = json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": {"oops": 1}}
    )
    with pytest.raises(ValueError, match="components"):
        parse_cyclonedx_str(content)


def test_skips_non_dict_component_entries():
    content = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": ["not-an-object", {"name": "ok", "version": "1.0", "purl": "pkg:npm/ok@1.0"}],
    })
    doc = parse_cyclonedx_str(content)
    assert len(doc.components) == 1
    assert doc.components[0].name == "ok"


def test_coerces_null_and_numeric_fields():
    content = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": None, "version": 123, "purl": "pkg:npm/x@1"}],
    })
    doc = parse_cyclonedx_str(content)
    comp = doc.components[0]
    assert comp.name == ""
    assert comp.version == "123"


def test_parses_bom_ref_distinct_from_purl():
    content = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "bom-ref": "uuid-1234",
            "name": "lib",
            "version": "1.0",
            "purl": "pkg:npm/lib@1.0",
        }],
    })
    doc = parse_cyclonedx_str(content)
    comp = doc.components[0]
    assert comp.bom_ref == "uuid-1234"
    assert comp.graph_ref == "uuid-1234"


def test_graph_ref_falls_back_to_purl():
    content = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": "lib", "version": "1.0", "purl": "pkg:npm/lib@1.0"}],
    })
    doc = parse_cyclonedx_str(content)
    assert doc.components[0].graph_ref == "pkg:npm/lib@1.0"


def test_parse_tolerates_malformed_component_fields() -> None:
    """A malformed SBOM (wrong JSON types) must parse without crashing."""
    raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "name": "x",
                    "version": "1.0",
                    "purl": 12345,  # number instead of string
                    "licenses": "MIT",  # string instead of list
                    "hashes": {"alg": "SHA-256", "content": "abc"},  # dict not list
                    "externalReferences": "https://example.com",  # string not list
                }
            ],
        }
    )
    doc = parse_cyclonedx_str(raw)
    comp = doc.components[0]
    assert comp.name == "x"
    assert comp.package_url == "12345"
    assert comp.licenses == ()
    assert dict(comp.hashes) == {}
    assert comp.external_refs == ()


def test_rejects_invalid_json() -> None:
    with pytest.raises(ValueError, match="invalid JSON"):
        parse_cyclonedx_str("{not valid json")


def test_parses_nested_component_assemblies() -> None:
    """CycloneDX components may nest sub-components; they must be flattened."""
    content = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{
            "name": "bundle",
            "version": "1.0",
            "purl": "pkg:npm/bundle@1.0",
            "components": [
                {"name": "inner", "version": "2.0", "purl": "pkg:npm/inner@2.0"},
                {
                    "name": "middle", "version": "3.0", "purl": "pkg:npm/middle@3.0",
                    "components": [
                        {"name": "deep", "version": "4.0", "purl": "pkg:npm/deep@4.0"},
                    ],
                },
            ],
        }],
    })
    doc = parse_cyclonedx_str(content)
    names = {c.name for c in doc.components}
    assert names == {"bundle", "inner", "middle", "deep"}


def test_ecosystem_comes_only_from_purl() -> None:
    """The CycloneDX component *type* ('library') is not an ecosystem and must
    not leak into the diff identity key when the purl is absent."""
    content = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": "no-purl-lib", "version": "1.0", "type": "library"}],
    })
    doc = parse_cyclonedx_str(content)
    assert doc.components[0].ecosystem == ""


def test_dependencies_drop_non_string_depends_on_entries() -> None:
    content = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [],
        "dependencies": [
            {"ref": "root", "dependsOn": ["ok-ref", {"ref": "bogus"}, 42, None]},
        ],
    })
    doc = parse_cyclonedx_str(content)
    assert doc.dependencies["root"] == ("ok-ref",)


def test_parse_drops_null_license_values() -> None:
    raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"name": "y", "version": "2.0", "licenses": [{"license": {"id": None}}]}
            ],
        }
    )
    doc = parse_cyclonedx_str(raw)
    assert doc.components[0].licenses == ("",)
