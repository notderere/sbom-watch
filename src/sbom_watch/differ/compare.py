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
    old_map = old.component_map
    new_map = new.component_map

    old_keys = set(old_map.keys())
    new_keys = set(new_map.keys())

    added_keys = new_keys - old_keys
    removed_keys = old_keys - new_keys
    common_keys = old_keys & new_keys

    added = tuple(new_map[k] for k in sorted(added_keys))
    removed = tuple(old_map[k] for k in sorted(removed_keys))

    version_changes: list[VersionChange] = []
    metadata_changes: list[MetadataChange] = []

    for key in sorted(common_keys):
        old_comp = old_map[key]
        new_comp = new_map[key]

        if old_comp.version != new_comp.version:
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

        for field_name, old_val, new_val in _metadata_fields(old_comp, new_comp):
            if old_val != new_val:
                metadata_changes.append(
                    MetadataChange(
                        component_name=old_comp.name,
                        ecosystem=old_comp.ecosystem,
                        field_name=field_name,
                        old_value=str(old_val),
                        new_value=str(new_val),
                        component=new_comp,
                    )
                )

    return SBOMDiff(
        added=added,
        removed=removed,
        version_changes=tuple(version_changes),
        metadata_changes=tuple(metadata_changes),
    )


def _metadata_fields(
    old: Component, new: Component
) -> list[tuple[str, object, object]]:
    return [
        ("supplier", old.supplier, new.supplier),
        ("licenses", old.licenses, new.licenses),
        ("hashes", old.hashes, new.hashes),
    ]
