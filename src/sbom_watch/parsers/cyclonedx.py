"""CycloneDX JSON parser for specification versions 1.4 through 1.6."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from sbom_watch.models import Component, SBOMDocument, SBOMFormat, SBOMMetadata


def parse_cyclonedx(source: str | Path) -> SBOMDocument:
    path = Path(source)
    return parse_cyclonedx_str(path.read_text(encoding="utf-8"))


def parse_cyclonedx_str(content: str) -> SBOMDocument:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed CycloneDX document: invalid JSON ({exc})") from exc
    return _parse_dict(data)


def parse_cyclonedx_dict(data: dict[str, Any]) -> SBOMDocument:
    """Parse an already-decoded CycloneDX JSON object (used by the format
    auto-detection dispatcher to avoid decoding the document twice)."""
    return _parse_dict(data)


_SUPPORTED_VERSIONS = ("1.4", "1.5", "1.6")


def _parse_dict(data: Any) -> SBOMDocument:
    # SBOMs are untrusted, attacker-influenced input: validate the shape at the
    # boundary and fail with clear ValueErrors instead of leaking AttributeError.
    if not isinstance(data, dict):
        raise ValueError(
            f"Malformed CycloneDX document: expected a JSON object, got {type(data).__name__}"
        )
    data = cast(dict[str, Any], data)

    if data.get("bomFormat") != "CycloneDX":
        raise ValueError("Not a CycloneDX document (missing or invalid bomFormat)")

    spec_version: str = str(data.get("specVersion", "1.6"))
    if spec_version not in _SUPPORTED_VERSIONS:
        raise ValueError(
            f"Unsupported specVersion '{spec_version}'; supported: {', '.join(_SUPPORTED_VERSIONS)}"
        )

    meta_raw = data.get("metadata", {})
    meta_dict: dict[str, Any] = cast(dict[str, Any], meta_raw) if isinstance(meta_raw, dict) else {}
    metadata = _parse_metadata(meta_dict)

    components_raw = data.get("components", [])
    if not isinstance(components_raw, list):
        raise ValueError("Malformed CycloneDX document: 'components' must be a list")
    components = tuple(_flatten_components(cast(list[Any], components_raw)))

    deps_raw = data.get("dependencies", [])
    deps_list: list[Any] = cast(list[Any], deps_raw) if isinstance(deps_raw, list) else []
    dependencies = _parse_dependencies(deps_list)
    return SBOMDocument(
        format=SBOMFormat.CYCLONEDX,
        spec_version=spec_version,
        metadata=metadata,
        components=components,
        dependencies=dependencies,
    )


def _parse_metadata(meta: dict[str, Any]) -> SBOMMetadata:
    tool_name = ""
    tool_version = ""
    tools: Any = meta.get("tools", [])
    tool_list: list[dict[str, Any]]
    if isinstance(tools, dict):
        tools_dict = cast(dict[str, Any], tools)
        raw_tool_list = tools_dict.get("components", []) or tools_dict.get("tools", [])
        tool_list = [
            cast(dict[str, Any], item)
            for item in cast(list[Any], raw_tool_list)
            if isinstance(item, dict)
        ]
    elif isinstance(tools, list):
        tool_list = [
            cast(dict[str, Any], item) for item in cast(list[Any], tools) if isinstance(item, dict)
        ]
    else:
        tool_list = []

    if tool_list:
        first_tool = tool_list[0]
        tool_name = str(first_tool.get("name", ""))
        tool_version = str(first_tool.get("version", ""))

    comp_value = meta.get("component", {})
    comp = cast(dict[str, Any], comp_value) if isinstance(comp_value, dict) else {}
    return SBOMMetadata(
        tool_name=tool_name,
        tool_version=tool_version,
        timestamp=str(meta.get("timestamp", "")),
        component_name=str(comp.get("name", "")),
        component_version=str(comp.get("version", "")),
    )


def _dict_items(value: Any) -> list[dict[str, Any]]:
    """Return only the dict elements of a JSON value that should be a list.

    Tolerates malformed SBOMs where a list field is null, a scalar, or a single
    object instead of a list — such input yields an empty list rather than a
    crash.
    """
    if not isinstance(value, list):
        return []
    result: list[dict[str, Any]] = []
    for item in cast("list[object]", value):
        if isinstance(item, dict):
            result.append(cast("dict[str, Any]", item))
    return result


def _flatten_components(raw_components: list[Any]) -> list[Component]:
    """Parse a component list, recursing into nested sub-assemblies.

    CycloneDX allows a component to carry its own ``components`` list
    (assemblies); those nested entries are real dependencies and must not be
    silently dropped.
    """
    result: list[Component] = []
    for entry in raw_components:
        if not isinstance(entry, dict):
            continue
        entry_dict = cast("dict[str, Any]", entry)
        result.append(_parse_component(entry_dict))
        nested = entry_dict.get("components")
        if isinstance(nested, list):
            result.extend(_flatten_components(cast("list[Any]", nested)))
    return result


def _parse_component(comp: dict[str, Any]) -> Component:
    # Untrusted JSON: coerce scalars to str and guard list fields so a malformed
    # SBOM fails cleanly (or is ignored) instead of raising AttributeError.
    purl: str = str(comp.get("purl") or "")
    # Ecosystem comes exclusively from the purl type. Falling back to the
    # CycloneDX component *type* ("library", "application", ...) would mix two
    # unrelated taxonomies into the diff identity key and flip a component's
    # identity depending on whether its generator emitted a purl.
    ecosystem = _ecosystem_from_purl(purl)
    licenses = tuple(_extract_license(lic) for lic in _dict_items(comp.get("licenses")))
    hashes = {
        str(h["alg"]): str(h["content"])
        for h in _dict_items(comp.get("hashes"))
        if "alg" in h and "content" in h
    }
    ext_refs = tuple(
        str(ref.get("url"))
        for ref in _dict_items(comp.get("externalReferences"))
        if ref.get("url")
    )
    supplier_raw = comp.get("supplier", {})
    supplier = (
        str(cast(dict[str, Any], supplier_raw).get("name", ""))
        if isinstance(supplier_raw, dict)
        else ""
    )

    # Coerce to str: untrusted JSON may carry null/number names or versions.
    name = str(comp.get("name") or "")
    version = str(comp.get("version") or "")
    bom_ref = str(comp.get("bom-ref") or "")

    return Component(
        name=name,
        version=version,
        package_url=purl,
        ecosystem=ecosystem,
        licenses=licenses,
        hashes=hashes,
        supplier=supplier,
        external_refs=ext_refs,
        bom_ref=bom_ref,
    )


def _extract_license(lic: dict[str, Any]) -> str:
    if "license" in lic:
        inner = lic["license"]
        if isinstance(inner, dict):
            inner_d = cast("dict[str, Any]", inner)
            return str(inner_d.get("id") or inner_d.get("name") or "")
        return ""
    if "expression" in lic:
        return str(lic["expression"] or "")
    return ""


def _ecosystem_from_purl(purl: str) -> str:
    if not purl.startswith("pkg:"):
        return ""
    parts = purl[4:].split("/", 1)
    return parts[0] if parts else ""


def _parse_dependencies(deps: list[Any]) -> dict[str, tuple[str, ...]]:
    result: dict[str, tuple[str, ...]] = {}
    for dep in deps:
        if not isinstance(dep, dict):
            continue
        dep_dict = cast(dict[str, Any], dep)
        ref = str(dep_dict.get("ref", ""))
        depends_on_raw = dep_dict.get("dependsOn", [])
        # Only string refs are valid; stringifying dicts/numbers would invent
        # bogus graph nodes from malformed input.
        depends_on = (
            tuple(d for d in cast(list[Any], depends_on_raw) if isinstance(d, str))
            if isinstance(depends_on_raw, list)
            else ()
        )
        if ref:
            result[ref] = depends_on
    return result
