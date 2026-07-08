"""Run the sbom-watch experimental suite and produce the results tables.

Everything here is reproducible and offline:

* Offline mode runs the three signal-only detectors (typosquatting,
  dependency_confusion, transitive_burst) on the six fixed scenarios.
* Enriched mode injects *recorded* registry/OSV responses (experiments/recorded.py)
  so the three enrichment-dependent detectors (new_maintainer, young_package,
  cve_introduced) run deterministically without any network access.
* The false-positive corpus runs each detector on legitimate inputs and counts
  spurious findings.
* The real-project section runs the system on lodash (CVE fix + downgrade) and
  express (clean update) SBOM pairs with recorded advisories.
* Timings are measured with time.perf_counter on the offline pipeline.

Produces: table_4_1 (detection), table_4_2 (false positives), table_4_4
(real-project), and timings.csv.
"""

from __future__ import annotations

import asyncio
import csv
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from recorded import SCENARIO_ENRICHMENTS

from sbom_watch.detectors.cve_introduced import detect_cve_introduced
from sbom_watch.detectors.dependency_confusion import detect_dependency_confusion
from sbom_watch.detectors.new_maintainer import detect_new_maintainer
from sbom_watch.detectors.transitive_burst import detect_transitive_burst
from sbom_watch.detectors.typosquatting import detect_typosquatting
from sbom_watch.detectors.young_package import detect_young_packages
from sbom_watch.differ.compare import compare
from sbom_watch.models import (
    Advisory,
    Component,
    EnrichmentResult,
    SBOMDocument,
    SBOMFormat,
    SBOMMetadata,
    Severity,
    VersionChange,
)
from sbom_watch.parsers.cyclonedx import parse_cyclonedx
from sbom_watch.pipeline import run_pipeline

SCENARIOS_DIR = Path(__file__).parent / "scenarios"
REAL_PROJECTS_DIR = Path(__file__).parent / "real_projects"
RESULTS_DIR = Path(__file__).parent / "results"
DATA_DIR = Path(__file__).parent.parent / "data"


@dataclass(frozen=True)
class ScenarioSpec:
    name: str
    directory: str
    expected_detector: str
    requires_enrichment: bool
    internal_prefixes: list[str] | None = None


@dataclass
class ScenarioResult:
    name: str
    expected_detector: str
    requires_enrichment: bool
    offline_score: float
    offline_decision: str
    offline_detectors: list[str]
    enriched_score: float
    enriched_decision: str
    enriched_detectors: list[str]
    unchanged_control_findings: int


SCENARIOS: list[ScenarioSpec] = [
    ScenarioSpec("Typosquatting", "scenario_01_typosquatting", "typosquatting", False),
    ScenarioSpec("Maintainer Takeover", "scenario_02_maintainer_takeover",
                 "new_maintainer", True),
    ScenarioSpec("Young Package", "scenario_03_young_package", "young_package", True),
    ScenarioSpec("Transitive Burst", "scenario_04_transitive_burst",
                 "transitive_burst", False),
    ScenarioSpec("Dependency Confusion", "scenario_05_dependency_confusion",
                 "dependency_confusion", False, internal_prefixes=["@internal-co/"]),
    ScenarioSpec("CVE Introduction", "scenario_06_cve_introduced", "cve_introduced", True),
]


async def run_scenario(scenario: ScenarioSpec) -> ScenarioResult:
    scenario_dir = SCENARIOS_DIR / scenario.directory
    before = scenario_dir / "before.json"
    after = scenario_dir / "after.json"
    prefixes = scenario.internal_prefixes

    offline = await run_pipeline(before, after, internal_prefixes=prefixes, skip_enrichment=True)

    new_enr, old_enr = SCENARIO_ENRICHMENTS.get(scenario.directory, ({}, {}))
    enriched = await run_pipeline(
        before, after, internal_prefixes=prefixes,
        enrichments=new_enr or None, old_enrichments=old_enr or None,
        skip_enrichment=not (new_enr or old_enr),
    )

    fp_control = await run_pipeline(before, before, skip_enrichment=True)

    return ScenarioResult(
        name=scenario.name,
        expected_detector=scenario.expected_detector,
        requires_enrichment=scenario.requires_enrichment,
        offline_score=offline.aggregate_score,
        offline_decision=offline.decision.value,
        offline_detectors=[f.detector_type.value for f in offline.findings],
        enriched_score=enriched.aggregate_score,
        enriched_decision=enriched.decision.value,
        enriched_detectors=[f.detector_type.value for f in enriched.findings],
        unchanged_control_findings=len(fp_control.findings),
    )


# --------------------------------------------------------------------------- #
# False-positive corpus
# --------------------------------------------------------------------------- #
@dataclass
class FprResult:
    detector: str
    cases: int
    false_positives: int

    @property
    def rate(self) -> float:
        return 0.0 if self.cases == 0 else self.false_positives / self.cases


def _popular(ecosystem: str, n: int) -> list[str]:
    path = DATA_DIR / f"popular_{ecosystem}.json"
    names: list[str] = json.loads(path.read_text())
    return names[:n]


def _vc(name: str, old: str, new: str) -> VersionChange:
    return VersionChange(
        component_name=name, ecosystem="npm", old_version=old, new_version=new,
        old_component=Component(name=name, version=old, ecosystem="npm"),
        new_component=Component(name=name, version=new, ecosystem="npm"),
    )


def fpr_corpus() -> list[FprResult]:
    results: list[FprResult] = []

    # Typosquatting: 50 genuinely-popular npm packages must not flag themselves.
    popular = _popular("npm", 50)
    typo_comps = tuple(Component(name=n, version="1.0.0", ecosystem="npm") for n in popular)
    typo_findings = detect_typosquatting(typo_comps, max_distance=2)
    results.append(FprResult("typosquatting", len(popular), len(typo_findings)))

    # New maintainer: 20 version updates with an unchanged maintainer set.
    maint_cases = 20
    maint_fp = 0
    for i in range(maint_cases):
        name = f"stable-pkg-{i}"
        vc = _vc(name, "1.0.0", "1.1.0")
        e = {f"npm:{name}": EnrichmentResult(
            component_name=name, ecosystem="npm", version="1.1.0",
            maintainers=("owner-a", "owner-b"), weekly_downloads=500_000,
        )}
        maint_fp += len(detect_new_maintainer((vc,), e, e))
    results.append(FprResult("new_maintainer", maint_cases, maint_fp))

    # Young package: 15 added packages older than the 30-day threshold.
    young_cases = 15
    young_comps = tuple(
        Component(name=f"mature-pkg-{i}", version="2.0.0", ecosystem="npm")
        for i in range(young_cases)
    )
    young_enr = {
        c.key: EnrichmentResult(
            component_name=c.name, ecosystem="npm", version=c.version,
            publish_date="2024-01-01T00:00:00Z", age_days=400,
        )
        for c in young_comps
    }
    young_findings = detect_young_packages(young_comps, young_enr, max_age_days=30)
    results.append(FprResult("young_package", young_cases, len(young_findings)))

    # Dependency confusion: 30 public packages that do not match the internal prefix.
    dc_cases = 30
    dc_comps = tuple(
        Component(name=n, version="1.0.0", ecosystem="npm") for n in _popular("npm", dc_cases)
    )
    dc_findings = detect_dependency_confusion(dc_comps, internal_prefixes=["@acme-internal/"])
    results.append(FprResult("dependency_confusion", dc_cases, len(dc_findings)))

    # Transitive burst: 10 packages each pulling fewer than the threshold (10).
    tb_cases = 10
    tb_fp = 0
    for i in range(tb_cases):
        purl = f"pkg:npm/lib-{i}@1.0.0"
        comp = Component(name=f"lib-{i}", version="1.0.0", package_url=purl, ecosystem="npm")
        deps = {purl: tuple(f"pkg:npm/sub-{i}-{j}@1.0.0" for j in range(5))}
        sbom = SBOMDocument(
            format=SBOMFormat.CYCLONEDX, spec_version="1.6",
            metadata=SBOMMetadata(), components=(comp,), dependencies=deps,
        )
        tb_fp += len(detect_transitive_burst((comp,), sbom, threshold=10))
    results.append(FprResult("transitive_burst", tb_cases, tb_fp))

    # CVE introduced: 20 updates whose advisory set does not grow.
    cve_cases = 20
    cve_fp = 0
    adv = Advisory(id="CVE-2020-0001", summary="pre-existing", severity=Severity.MEDIUM)
    for i in range(cve_cases):
        name = f"patched-pkg-{i}"
        vc = _vc(name, "1.0.0", "1.0.1")
        old_e = {f"npm:{name}": EnrichmentResult(
            component_name=name, ecosystem="npm", version="1.0.0", advisories=(adv,))}
        new_e = {f"npm:{name}": EnrichmentResult(
            component_name=name, ecosystem="npm", version="1.0.1", advisories=(adv,))}
        cve_fp += len(detect_cve_introduced((), (vc,), new_e, old_e))
    results.append(FprResult("cve_introduced", cve_cases, cve_fp))

    return results


# --------------------------------------------------------------------------- #
# Real-project апробація
# --------------------------------------------------------------------------- #
@dataclass
class ApprobationResult:
    name: str
    score: float
    decision: str
    detectors: list[str]


def _lodash_enrichment(version: str) -> EnrichmentResult:
    advisories = (
        (Advisory(id="CVE-2021-23337",
                  summary="Command injection in lodash via template",
                  severity=Severity.HIGH, fixed_version="4.17.21"),)
        if version == "4.17.20" else ()
    )
    return EnrichmentResult(
        component_name="lodash", ecosystem="npm", version=version,
        maintainers=("jdalton",), weekly_downloads=40_000_000, advisories=advisories,
    )


def _express_enrichment(version: str) -> EnrichmentResult:
    return EnrichmentResult(
        component_name="express", ecosystem="npm", version=version,
        maintainers=("dougwilson",), weekly_downloads=30_000_000,
    )


async def _run_real_project(
    name: str, before: Path, after: Path,
    enrich_fn: Callable[[str], EnrichmentResult],
    component: str,
) -> ApprobationResult:
    old_doc = parse_cyclonedx(before)
    new_doc = parse_cyclonedx(after)
    diff = compare(old_doc, new_doc)
    old_enr: dict[str, EnrichmentResult] = {}
    new_enr: dict[str, EnrichmentResult] = {}
    for vc in diff.version_changes:
        if vc.component_name == component:
            old_enr[f"npm:{component}"] = enrich_fn(vc.old_version)
            new_enr[f"npm:{component}"] = enrich_fn(vc.new_version)
    report = await run_pipeline(
        before, after, enrichments=new_enr or None, old_enrichments=old_enr or None,
        skip_enrichment=not (new_enr or old_enr),
    )
    return ApprobationResult(
        name=name, score=report.aggregate_score, decision=report.decision.value,
        detectors=[f.detector_type.value for f in report.findings],
    )


async def run_approbation() -> list[ApprobationResult]:
    lodash_before = REAL_PROJECTS_DIR / "lodash_cve_fix" / "before.json"
    lodash_after = REAL_PROJECTS_DIR / "lodash_cve_fix" / "after.json"
    express_before = REAL_PROJECTS_DIR / "express_clean" / "before.json"
    express_after = REAL_PROJECTS_DIR / "express_clean" / "after.json"

    return [
        await _run_real_project(
            "lodash 4.17.20->4.17.21 (CVE fix)", lodash_before, lodash_after,
            _lodash_enrichment, "lodash"),
        await _run_real_project(
            "lodash 4.17.21->4.17.20 (downgrade)", lodash_after, lodash_before,
            _lodash_enrichment, "lodash"),
        await _run_real_project(
            "express 4.18.2->4.19.2 (clean update)", express_before, express_after,
            _express_enrichment, "express"),
    ]


# --------------------------------------------------------------------------- #
# Timings
# --------------------------------------------------------------------------- #
async def measure_timings() -> list[tuple[str, float]]:
    """Measure offline pipeline stages on the largest scenario (transitive burst)."""
    scenario_dir = SCENARIOS_DIR / "scenario_04_transitive_burst"
    before = scenario_dir / "before.json"
    after = scenario_dir / "after.json"

    runs = 20
    parse_ms = _bench(lambda: (parse_cyclonedx(before), parse_cyclonedx(after)), runs)

    old_doc = parse_cyclonedx(before)
    new_doc = parse_cyclonedx(after)
    diff_ms = _bench(lambda: compare(old_doc, new_doc), runs)

    # Whole offline analysis (parse + diff + detect + score).
    start = time.perf_counter()
    for _ in range(runs):
        await run_pipeline(before, after, skip_enrichment=True)
    total_ms = (time.perf_counter() - start) * 1000 / runs

    return [
        ("parse_two_sboms_ms", round(parse_ms, 3)),
        ("diff_ms", round(diff_ms, 3)),
        ("full_offline_analysis_ms", round(total_ms, 3)),
    ]


def _bench(fn: Callable[[], object], runs: int) -> float:
    start = time.perf_counter()
    for _ in range(runs):
        fn()
    return (time.perf_counter() - start) * 1000 / runs


# --------------------------------------------------------------------------- #
# Writers
# --------------------------------------------------------------------------- #
def write_detection_csv(results: list[ScenarioResult]) -> None:
    path = RESULTS_DIR / "table_4_1_detection_results.csv"
    with open(path, "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow([
            "Scenario", "Expected Detector", "Requires Enrichment",
            "Offline Score", "Offline Decision", "Offline Detectors",
            "Enriched Score", "Enriched Decision", "Enriched Detectors",
        ])
        for r in results:
            writer.writerow([
                r.name, r.expected_detector, r.requires_enrichment,
                r.offline_score, r.offline_decision, "; ".join(r.offline_detectors),
                r.enriched_score, r.enriched_decision, "; ".join(r.enriched_detectors),
            ])
    print(f"Detection results written to {path}")


def write_fpr_csv(results: list[FprResult]) -> None:
    path = RESULTS_DIR / "table_4_2_false_positive_rate.csv"
    total_cases = sum(r.cases for r in results)
    total_fp = sum(r.false_positives for r in results)
    with open(path, "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["Detector", "Legitimate Cases", "False Positives", "FPR"])
        for r in results:
            writer.writerow([r.detector, r.cases, r.false_positives, f"{r.rate:.2%}"])
        overall = 0.0 if total_cases == 0 else total_fp / total_cases
        writer.writerow(["TOTAL", total_cases, total_fp, f"{overall:.2%}"])
    print(f"False-positive results written to {path}")


def write_approbation_csv(results: list[ApprobationResult]) -> None:
    path = RESULTS_DIR / "table_4_4_real_projects.csv"
    with open(path, "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["Case", "Score", "Decision", "Detectors"])
        for r in results:
            writer.writerow([r.name, r.score, r.decision, "; ".join(r.detectors) or "-"])
    print(f"Real-project results written to {path}")


def write_timings_csv(timings: list[tuple[str, float]]) -> None:
    path = RESULTS_DIR / "timings.csv"
    with open(path, "w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["Stage", "Milliseconds (mean of 20 runs)"])
        for stage, ms in timings:
            writer.writerow([stage, ms])
    print(f"Timings written to {path}")


async def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    print("Running sbom-watch experimental suite...\n")

    results: list[ScenarioResult] = []
    for scenario in SCENARIOS:
        if not (SCENARIOS_DIR / scenario.directory).exists():
            print(f"  SKIP: {scenario.name} (directory not found)")
            continue
        r = await run_scenario(scenario)
        observed = r.expected_detector in r.enriched_detectors
        flag = "OK" if observed else "MISSING"
        print(
            f"  {r.name}: offline={r.offline_score}/{r.offline_decision}  "
            f"enriched={r.enriched_score}/{r.enriched_decision}  "
            f"[{r.expected_detector}: {flag}]"
        )
        results.append(r)

    print("\nFalse-positive corpus:")
    fpr = fpr_corpus()
    for r in fpr:
        print(f"  {r.detector}: {r.false_positives}/{r.cases} false positives ({r.rate:.2%})")

    print("\nReal-project апробація:")
    approbation = await run_approbation()
    for r in approbation:
        print(f"  {r.name}: score={r.score}/{r.decision} [{', '.join(r.detectors) or 'none'}]")

    print("\nTimings (offline, mean of 20 runs):")
    timings = await measure_timings()
    for stage, ms in timings:
        print(f"  {stage}: {ms} ms")

    print()
    write_detection_csv(results)
    write_fpr_csv(fpr)
    write_approbation_csv(approbation)
    write_timings_csv(timings)

    offline_hits = sum(1 for r in results if not r.requires_enrichment
                       and r.expected_detector in r.offline_detectors)
    offline_total = sum(1 for r in results if not r.requires_enrichment)
    enriched_hits = sum(1 for r in results if r.expected_detector in r.enriched_detectors)
    print(
        f"\nSummary: offline {offline_hits}/{offline_total} signal-only detectors fired; "
        f"enriched {enriched_hits}/{len(results)} expected detectors fired; "
        f"false positives {sum(r.false_positives for r in fpr)}/{sum(r.cases for r in fpr)}."
    )


if __name__ == "__main__":
    asyncio.run(main())
