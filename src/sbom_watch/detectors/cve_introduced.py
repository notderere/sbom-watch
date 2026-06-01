"""CVE introduced detector: flags added/updated components that introduce new CVEs."""

from __future__ import annotations

from sbom_watch.models import (
    Advisory,
    Component,
    DetectorType,
    EnrichmentResult,
    Finding,
    VersionChange,
)


def detect_cve_introduced(
    added_components: tuple[Component, ...],
    version_changes: tuple[VersionChange, ...],
    enrichments: dict[str, EnrichmentResult],
    old_enrichments: dict[str, EnrichmentResult] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []

    for comp in added_components:
        enrichment = enrichments.get(comp.key)
        if enrichment is None:
            continue
        for advisory in enrichment.advisories:
            findings.append(_finding_from_advisory(comp.name, comp.ecosystem, advisory))

    for vc in version_changes:
        key = f"{vc.ecosystem}:{vc.component_name}"
        new_e = enrichments.get(key)
        old_e = (old_enrichments or {}).get(key)

        if new_e is None:
            continue

        old_ids: set[str] = {a.id for a in old_e.advisories} if old_e else set()
        for advisory in new_e.advisories:
            if advisory.id not in old_ids:
                findings.append(
                    _finding_from_advisory(vc.component_name, vc.ecosystem, advisory)
                )

    return findings


def _finding_from_advisory(name: str, ecosystem: str, advisory: Advisory) -> Finding:
    return Finding(
        severity=advisory.severity,
        detector_type=DetectorType.CVE_INTRODUCED,
        component_name=name,
        ecosystem=ecosystem,
        message=f"Component '{name}' introduces {advisory.id}: {advisory.summary}",
        evidence={
            "advisory_id": advisory.id,
            "aliases": list(advisory.aliases),
            "fixed_version": advisory.fixed_version,
        },
    )
