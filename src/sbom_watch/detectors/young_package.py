"""Young package detector: flags added packages published less than N days ago."""

from __future__ import annotations

from sbom_watch.models import (
    Component,
    DetectorType,
    EnrichmentResult,
    Finding,
    Severity,
)


def detect_young_packages(
    added_components: tuple[Component, ...],
    enrichments: dict[str, EnrichmentResult],
    max_age_days: int = 30,
) -> list[Finding]:
    findings: list[Finding] = []

    for comp in added_components:
        enrichment = enrichments.get(comp.key)
        if enrichment is None:
            continue

        if enrichment.publish_date and 0 <= enrichment.age_days < max_age_days:
            # Risk decays linearly with age: a package published today has
            # confidence 1.0, one at the threshold approaches 0.0.
            base_score = max(0.0, 1.0 - enrichment.age_days / max_age_days)
            findings.append(
                Finding(
                    severity=Severity.MEDIUM,
                    detector_type=DetectorType.YOUNG_PACKAGE,
                    component_name=comp.name,
                    ecosystem=comp.ecosystem,
                    base_score=round(base_score, 4),
                    message=(
                        f"Package '{comp.name}@{comp.version}' was published "
                        f"only {enrichment.age_days} days ago (threshold: {max_age_days})"
                    ),
                    evidence={
                        "age_days": enrichment.age_days,
                        "publish_date": enrichment.publish_date,
                        "threshold": max_age_days,
                    },
                )
            )

    return findings
