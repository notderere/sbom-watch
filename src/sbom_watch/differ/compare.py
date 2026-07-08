"""SBOM difference engine: compare two SBOMDocument values."""

from __future__ import annotations

from sbom_watch.models import (
    Component,
    MetadataChange,
    SBOMDiff,
    SBOMDocument,
    VersionChange,
)


def compare(old: SBOMDocument, new: SBOMDocument) -> SBOMDiff:
    """Diff two SBOMs, tolerating multiple versions of the same package.

    Components are grouped by ``ecosystem:name``; within a group versions are
    matched exactly. A single unmatched version on each side is classified as a
    :class:`VersionChange`; any other combination is reported as plain
    added/removed entries so that multi-version SBOMs (common in npm lockfiles)
    are never silently collapsed.
    """
    old_groups = _group_by_key(old.components)
    new_groups = _group_by_key(new.components)

    added: list[Component] = []
    removed: list[Component] = []
    version_changes: list[VersionChange] = []
    metadata_changes: list[MetadataChange] = []

    for key in sorted(old_groups.keys() | new_groups.keys()):
        old_by_version = {c.version: c for c in old_groups.get(key, [])}
        new_by_version = {c.version: c for c in new_groups.get(key, [])}

        if not old_by_version:
            added.extend(new_by_version[v] for v in sorted(new_by_version))
            continue
        if not new_by_version:
            removed.extend(old_by_version[v] for v in sorted(old_by_version))
            continue

        common_versions = old_by_version.keys() & new_by_version.keys()
        only_old = [old_by_version[v] for v in sorted(old_by_version.keys() - common_versions)]
        only_new = [new_by_version[v] for v in sorted(new_by_version.keys() - common_versions)]

        for version in sorted(common_versions):
            metadata_changes.extend(
                _metadata_diff(old_by_version[version], new_by_version[version])
            )

        if len(only_old) == 1 and len(only_new) == 1:
            old_comp, new_comp = only_old[0], only_new[0]
            version_changes.append(
                VersionChange(
                    component_name=old_comp.name,
                    ecosystem=old_comp.ecosystem,
                    old_version=old_comp.version,
                    new_version=new_comp.version,
                    old_component=old_comp,
                    new_component=new_comp,
                )
            )
            metadata_changes.extend(_metadata_diff(old_comp, new_comp))
        else:
            removed.extend(only_old)
            added.extend(only_new)

    return SBOMDiff(
        added=tuple(added),
        removed=tuple(removed),
        version_changes=tuple(version_changes),
        metadata_changes=tuple(metadata_changes),
    )


def _group_by_key(components: tuple[Component, ...]) -> dict[str, list[Component]]:
    groups: dict[str, list[Component]] = {}
    for comp in components:
        groups.setdefault(comp.key, []).append(comp)
    return groups


def _metadata_diff(old: Component, new: Component) -> list[MetadataChange]:
    changes: list[MetadataChange] = []
    for field_name, old_val, new_val in _metadata_fields(old, new):
        if old_val != new_val:
            changes.append(
                MetadataChange(
                    component_name=old.name,
                    ecosystem=old.ecosystem,
                    field_name=field_name,
                    old_value=str(old_val),
                    new_value=str(new_val),
                    component=new,
                )
            )
    return changes


def _metadata_fields(
    old: Component, new: Component
) -> list[tuple[str, object, object]]:
    return [
        ("supplier", old.supplier, new.supplier),
        ("licenses", old.licenses, new.licenses),
        ("hashes", old.hashes, new.hashes),
    ]
