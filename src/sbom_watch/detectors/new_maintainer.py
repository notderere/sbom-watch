"""New maintainer detector: flags version changes where the maintainer set changed."""

from __future__ import annotations

from sbom_watch.models import (
    DetectorType,
    EnrichmentResult,
    Finding,
    Severity,
    VersionChange,
)


def detect_new_maintainer(
    version_changes: tuple[VersionChange, ...],
    old_enrichments: dict[str, EnrichmentResult],
    new_enrichments: dict[str, EnrichmentResult],
    downloads_threshold: int = 10_000,
) -> list[Finding]:
    findings: list[Finding] = []

    for vc in version_changes:
        key = f"{vc.ecosystem}:{vc.component_name}"
        old_e = old_enrichments.get(key)
        new_e = new_enrichments.get(key)
        if old_e is None or new_e is None:
            continue

        old_set = set(old_e.maintainers)
        new_set = set(new_e.maintainers)

        if not old_set or not new_set:
            continue

        added_maintainers = new_set - old_set
        if not added_maintainers:
            continue

        # Only suppress when download data is present AND shows low traffic:
        # maintainer rotation on low-traffic packages is routine. A count of 0
        # means "unknown" (e.g. PyPI has no download stats in its JSON API, or
        # the npm downloads endpoint failed) — missing data must not silence a
        # maintainer-takeover signal, so those emit with reduced confidence.
        downloads_known = new_e.weekly_downloads > 0
        if downloads_known and new_e.weekly_downloads <= downloads_threshold:
            continue

        findings.append(
            Finding(
                severity=Severity.HIGH,
                detector_type=DetectorType.NEW_MAINTAINER,
                component_name=vc.component_name,
                ecosystem=vc.ecosystem,
                base_score=1.0 if downloads_known else 0.7,
                message=(
                    f"Package '{vc.component_name}' version {vc.old_version} to {vc.new_version}: "
                    f"new maintainer(s) added: {', '.join(sorted(added_maintainers))}"
                ),
                evidence={
                    "old_maintainers": sorted(old_set),
                    "new_maintainers": sorted(new_set),
                    "added": sorted(added_maintainers),
                    "weekly_downloads": new_e.weekly_downloads,
                },
            )
        )

    return findings
