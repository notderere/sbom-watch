"""Transitive burst detector: flags if a single added dependency pulls too many transitives."""

from __future__ import annotations

from collections.abc import Mapping

from sbom_watch.models import (
    Component,
    DetectorType,
    Finding,
    SBOMDocument,
    Severity,
)


def detect_transitive_burst(
    added_components: tuple[Component, ...],
    new_sbom: SBOMDocument,
    threshold: int = 10,
) -> list[Finding]:
    findings: list[Finding] = []
    direct_added = [c for c in added_components if c.is_direct]

    for comp in direct_added:
        transitive_count = _count_transitives(comp.graph_ref, new_sbom.dependencies)
        if transitive_count > threshold:
            # Confidence grows with how far the count exceeds the threshold:
            # just above the threshold scores ~0.5, and it saturates at 1.0
            # once the count reaches twice the threshold. (Scaling against
            # the trigger threshold itself would always yield 1.0, because
            # this branch only runs when count > threshold.)
            base_score = min(1.0, transitive_count / (2 * threshold)) if threshold > 0 else 1.0
            findings.append(
                Finding(
                    severity=Severity.MEDIUM,
                    detector_type=DetectorType.TRANSITIVE_BURST,
                    component_name=comp.name,
                    ecosystem=comp.ecosystem,
                    base_score=round(base_score, 4),
                    message=(
                        f"Package '{comp.name}@{comp.version}' pulls {transitive_count} "
                        f"transitive dependencies (threshold: {threshold})"
                    ),
                    evidence={
                        "transitive_count": transitive_count,
                        "threshold": threshold,
                    },
                )
            )

    return findings


def _count_transitives(purl: str, deps: Mapping[str, tuple[str, ...]]) -> int:
    visited: set[str] = set()
    queue = list(deps.get(purl, ()))

    while queue:
        current = queue.pop()
        if current in visited:
            continue
        visited.add(current)
        queue.extend(deps.get(current, ()))

    return len(visited)
