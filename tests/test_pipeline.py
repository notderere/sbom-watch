"""End-to-end pipeline test."""

import asyncio
from pathlib import Path

import httpx
import pytest

from sbom_watch import pipeline
from sbom_watch.models import (
    Advisory,
    Decision,
    DetectorType,
    EnrichmentResult,
    Severity,
)
from sbom_watch.pipeline import run_pipeline

FIXTURES = Path(__file__).parent / "fixtures"


def test_full_pipeline_offline():
    report = asyncio.run(
        run_pipeline(
            FIXTURES / "sbom_v1.json",
            FIXTURES / "sbom_v2.json",
            skip_enrichment=True,
        )
    )
    assert report.diff.total_changes > 0
    assert len(report.diff.added) == 2
    assert len(report.diff.removed) == 1
    assert len(report.diff.version_changes) == 1


def test_enrichment_failure_degrades_gracefully(monkeypatch):
    """A registry that 404s every request must not crash the pipeline; the
    affected component is simply analyzed without enrichment data."""
    real_client = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404)

    def _mock_client(*args, **kwargs):
        return real_client(transport=httpx.MockTransport(handler))

    monkeypatch.setattr(pipeline.httpx, "AsyncClient", _mock_client)

    report = asyncio.run(
        run_pipeline(
            FIXTURES / "sbom_v1.json",
            FIXTURES / "sbom_v2.json",
        )
    )
    # Network-dependent detectors stay silent, offline detectors still fire.
    assert report.diff.total_changes > 0
    assert all(
        f.detector_type != DetectorType.YOUNG_PACKAGE for f in report.findings
    )
    assert any(
        f.detector_type == DetectorType.TYPOSQUATTING for f in report.findings
    )


def test_crashing_detector_does_not_abort_pipeline(monkeypatch):
    """One raising detector must not discard every other detector's findings."""
    def _boom(*args, **kwargs):
        raise RuntimeError("detector exploded")

    monkeypatch.setattr(pipeline, "detect_dependency_confusion", _boom)
    report = asyncio.run(
        run_pipeline(
            FIXTURES / "sbom_v1.json",
            FIXTURES / "sbom_v2.json",
            skip_enrichment=True,
        )
    )
    # The typosquatting finding from the other detector must survive.
    assert any(
        f.detector_type == DetectorType.TYPOSQUATTING for f in report.findings
    )


def test_typosquatting_detected_in_pipeline():
    report = asyncio.run(
        run_pipeline(
            FIXTURES / "sbom_v1.json",
            FIXTURES / "sbom_v2.json",
            skip_enrichment=True,
        )
    )
    typosquat_findings = [
        f for f in report.findings if f.detector_type == DetectorType.TYPOSQUATTING
    ]
    assert len(typosquat_findings) >= 1
    assert any("requets" in f.component_name for f in typosquat_findings)


def test_pipeline_decision_with_typosquat():
    report = asyncio.run(
        run_pipeline(
            FIXTURES / "sbom_v1.json",
            FIXTURES / "sbom_v2.json",
            skip_enrichment=True,
        )
    )
    assert report.decision in (Decision.BLOCK, Decision.REVIEW, Decision.WARN)
    assert report.aggregate_score > 0


def test_pipeline_with_dependency_confusion():
    report = asyncio.run(
        run_pipeline(
            FIXTURES / "sbom_v1.json",
            FIXTURES / "sbom_v2.json",
            internal_prefixes=["colorama"],
            skip_enrichment=True,
        )
    )
    confusion_findings = [
        f for f in report.findings if f.detector_type == DetectorType.DEPENDENCY_CONFUSION
    ]
    assert len(confusion_findings) >= 1


def test_identical_sboms_pass():
    report = asyncio.run(
        run_pipeline(
            FIXTURES / "sbom_v1.json",
            FIXTURES / "sbom_v1.json",
            skip_enrichment=True,
        )
    )
    assert report.decision == Decision.PASS
    assert report.aggregate_score == 0.0
    assert len(report.findings) == 0


def test_injected_enrichments_bypass_network():
    # sbom_v2 adds 'requets' and 'colorama'; inject young-package enrichment for
    # one of them. No network is touched because enrichments are supplied.
    report = asyncio.run(
        run_pipeline(
            FIXTURES / "sbom_v1.json",
            FIXTURES / "sbom_v2.json",
            enrichments={
                "pypi:colorama": EnrichmentResult(
                    component_name="colorama", ecosystem="pypi", version="0.4.6",
                    publish_date="2026-05-25T00:00:00Z", age_days=3,
                )
            },
        )
    )
    young = [f for f in report.findings if f.detector_type == DetectorType.YOUNG_PACKAGE]
    assert len(young) == 1
    assert young[0].severity == Severity.MEDIUM
    assert young[0].base_score == round(1 - 3 / 30, 4)


@pytest.mark.asyncio
async def test_enriched_version_change_uses_both_old_and_new_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def enrich_pypi_stub(
        name: str, version: str, client: httpx.AsyncClient
    ) -> EnrichmentResult:
        del client
        maintainers = ("maintainer-a",)
        downloads = 1
        if name == "requests" and version == "2.32.0":
            maintainers = ("maintainer-a", "maintainer-b")
            downloads = 200_000
        return EnrichmentResult(
            component_name=name,
            ecosystem="pypi",
            version=version,
            maintainers=maintainers,
            weekly_downloads=downloads,
        )

    async def query_osv_stub(
        name: str, version: str, ecosystem: str, client: httpx.AsyncClient
    ) -> tuple[Advisory, ...]:
        del ecosystem, client
        if name == "requests" and version == "2.32.0":
            return (
                Advisory(
                    id="OSV-NEW",
                    summary="new advisory in changed version",
                    severity=Severity.HIGH,
                ),
            )
        return ()

    monkeypatch.setitem(pipeline.ENRICHER_MAP, "pypi", enrich_pypi_stub)
    monkeypatch.setattr(pipeline, "query_osv", query_osv_stub)

    report = await run_pipeline(FIXTURES / "sbom_v1.json", FIXTURES / "sbom_v2.json")
    detector_types = {finding.detector_type for finding in report.findings}

    assert DetectorType.NEW_MAINTAINER in detector_types
    assert DetectorType.CVE_INTRODUCED in detector_types
