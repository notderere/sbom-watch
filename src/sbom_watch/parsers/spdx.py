"""SPDX JSON parser for specification versions 2.2 and 2.3.

Maps SPDX ``packages`` into the same :class:`Component` model the CycloneDX
parser produces, and ``DEPENDS_ON`` relationships into the dependency graph
(keyed by SPDXID, which :attr:`Component.graph_ref` resolves through
``bom_ref``). The package the document DESCRIBES becomes the document
metadata subject and is excluded from the component list, mirroring how
CycloneDX keeps the root component out of ``components``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from sbom_watch.models import Component, SBOMDocument, SBOMFormat, SBOMMetadata

_NO_LICENSE_VALUES = frozenset({"", "NOASSERTION", "NONE"})


def parse_spdx(source: str | Path) -> SBOMDocument:
    return parse_spdx_str(Path(source).read_text(encoding="utf-8"))


def parse_spdx_str(content: str) -> SBOMDocument:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed SPDX document: invalid JSON ({exc})") from exc
    return parse_spdx_dict(data)


def parse_spdx_dict(data: Any) -> SBOMDocument:
    if not isinstance(data, dict):
        raise ValueError(
            f"Malformed SPDX document: expected a JSON object, got {type(data).__name__}"
        )
    data = cast("dict[str, Any]", data)

    spdx_version = str(data.get("spdxVersion", ""))
    if not spdx_version.startswith("SPDX-2."):
        raise ValueError(
            f"Unsupported spdxVersion {spdx_version!r}; supported: SPDX-2.2, SPDX-2.3"
        )
    spec_version = spdx_version.removeprefix("SPDX-")

    packages_raw = data.get("packages", [])
    if not isinstance(packages_raw, list):
        raise ValueError("Malformed SPDX document: 'packages' must be a list")

    relationships = _dict_items(data.get("relationships"))
    described_ids = {
        str(rel.get("relatedSpdxElement", ""))
        for rel in relationships
        if str(rel.get("relationshipType", "")).upper() == "DESCRIBES"
    }

    components: list[Component] = []
    root_component: Component | None = None
    for pkg in _dict_items(packages_raw):
        component = _parse_package(pkg)
        if component.bom_ref and component.bom_ref in described_ids:
            root_component = root_component or component
        else:
            components.append(component)

    dependencies: dict[str, tuple[str, ...]] = {}
    for rel in relationships:
        if str(rel.get("relationshipType", "")).upper() != "DEPENDS_ON":
            continue
        source_id = str(rel.get("spdxElementId", ""))
        target_id = str(rel.get("relatedSpdxElement", ""))
        if source_id and target_id:
            dependencies[source_id] = (*dependencies.get(source_id, ()), target_id)

    return SBOMDocument(
        format=SBOMFormat.SPDX,
        spec_version=spec_version,
        metadata=_parse_metadata(data, root_component),
        components=tuple(components),
        dependencies=dependencies,
    )


def _dict_items(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [
        cast("dict[str, Any]", item)
        for item in cast("list[object]", value)
        if isinstance(item, dict)
    ]


def _parse_package(pkg: dict[str, Any]) -> Component:
    purl = _purl_from_external_refs(pkg.get("externalRefs"))
    ecosystem = _ecosystem_from_purl(purl)

    hashes = {
        str(c["algorithm"]): str(c["checksumValue"])
        for c in _dict_items(pkg.get("checksums"))
        if "algorithm" in c and "checksumValue" in c
    }

    license_value = ""
    for key in ("licenseConcluded", "licenseDeclared"):
        candidate = str(pkg.get(key) or "")
        if candidate not in _NO_LICENSE_VALUES:
            license_value = candidate
            break

    supplier_raw = str(pkg.get("supplier") or "")
    # SPDX suppliers look like "Organization: Acme" / "Person: Jane"; keep the name.
    supplier = supplier_raw.partition(":")[2].strip() if ":" in supplier_raw else supplier_raw
    if supplier_raw.upper() == "NOASSERTION":
        supplier = ""

    return Component(
        name=str(pkg.get("name") or ""),
        version=str(pkg.get("versionInfo") or ""),
        package_url=purl,
        ecosystem=ecosystem,
        licenses=(license_value,) if license_value else (),
        hashes=hashes,
        supplier=supplier,
        bom_ref=str(pkg.get("SPDXID") or ""),
    )


def _purl_from_external_refs(refs: Any) -> str:
    for ref in _dict_items(refs):
        if str(ref.get("referenceType", "")) == "purl":
            return str(ref.get("referenceLocator") or "")
    return ""


def _ecosystem_from_purl(purl: str) -> str:
    if not purl.startswith("pkg:"):
        return ""
    parts = purl[4:].split("/", 1)
    return parts[0] if parts else ""


def _parse_metadata(data: dict[str, Any], root: Component | None) -> SBOMMetadata:
    creation_raw = data.get("creationInfo", {})
    creation = (
        cast("dict[str, Any]", creation_raw) if isinstance(creation_raw, dict) else {}
    )

    tool_name = ""
    tool_version = ""
    creators_raw = creation.get("creators", [])
    creators = (
        [str(c) for c in cast("list[Any]", creators_raw)]
        if isinstance(creators_raw, list)
        else []
    )
    for creator in creators:
        if creator.startswith("Tool:"):
            # SPDX convention: "Tool: name-version"
            tool = creator.removeprefix("Tool:").strip()
            tool_name, _, tool_version = tool.rpartition("-")
            if not tool_name:
                tool_name, tool_version = tool, ""
            break

    return SBOMMetadata(
        tool_name=tool_name,
        tool_version=tool_version,
        timestamp=str(creation.get("created", "")),
        component_name=root.name if root else str(data.get("name", "")),
        component_version=root.version if root else "",
    )
