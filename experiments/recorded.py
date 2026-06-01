"""Recorded enrichment fixtures for reproducible online-mode experiments.

The three enrichment-dependent detectors (new_maintainer, young_package,
cve_introduced) require data from package registries and the OSV database. To
keep experiments fully reproducible and offline, the registry/OSV responses are
recorded here as deterministic ``EnrichmentResult`` values and injected into the
pipeline instead of issuing live network requests. The values mirror the public
record of each modelled incident.
"""

from __future__ import annotations

from sbom_watch.models import Advisory, EnrichmentResult, Severity

# CVE-2021-23337: command injection in lodash, CVSS 7.2 (HIGH).
LODASH_ADVISORY = Advisory(
    id="CVE-2021-23337",
    summary="Command injection in lodash via template",
    severity=Severity.HIGH,  # CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H -> 7.2
    fixed_version="4.17.21",
)

# Recorded enrichment per scenario directory: (new_enrichments, old_enrichments),
# both keyed by Component.key == "{ecosystem}:{name}".
SCENARIO_ENRICHMENTS: dict[
    str, tuple[dict[str, EnrichmentResult], dict[str, EnrichmentResult]]
] = {
    # Scenario 2 — event-stream maintainer takeover (2018). 3.3.4 -> 3.3.6.
    "scenario_02_maintainer_takeover": (
        {
            "npm:event-stream": EnrichmentResult(
                component_name="event-stream", ecosystem="npm", version="3.3.6",
                maintainers=("right9ctrl",), weekly_downloads=2_000_000,
            )
        },
        {
            "npm:event-stream": EnrichmentResult(
                component_name="event-stream", ecosystem="npm", version="3.3.4",
                maintainers=("dominictarr",), weekly_downloads=2_000_000,
            )
        },
    ),
    # Scenario 3 — newly published package, 5 days old.
    "scenario_03_young_package": (
        {
            "npm:super-fast-logger": EnrichmentResult(
                component_name="super-fast-logger", ecosystem="npm", version="0.1.0",
                publish_date="2026-05-20T00:00:00Z", age_days=5, weekly_downloads=12,
            )
        },
        {},
    ),
    # Scenario 6 — lodash 4.17.20 carries CVE-2021-23337.
    "scenario_06_cve_introduced": (
        {
            "npm:lodash": EnrichmentResult(
                component_name="lodash", ecosystem="npm", version="4.17.20",
                weekly_downloads=40_000_000, advisories=(LODASH_ADVISORY,),
            )
        },
        {},
    ),
}
