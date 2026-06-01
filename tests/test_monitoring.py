"""Tests for repeated SBOM monitoring."""

import asyncio
from pathlib import Path

import pytest

from sbom_watch.models import SBOMDocument
from sbom_watch.monitoring import service

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.mark.asyncio
async def test_check_project_once_compares_against_prior_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert hasattr(service, "check_project_once")
    sbom_path = tmp_path / "current.json"
    sbom_path.write_text((FIXTURES / "sbom_v1.json").read_text(encoding="utf-8"), encoding="utf-8")
    project = service.MonitoredProject(name="example", sbom_path=str(sbom_path))

    captured: list[tuple[SBOMDocument, SBOMDocument]] = []
    original_fn = service.run_pipeline_from_docs

    async def capture_diff(
        old_sbom: SBOMDocument,
        new_sbom: SBOMDocument,
        **_: object,
    ):
        captured.append((old_sbom, new_sbom))
        return await original_fn(old_sbom, new_sbom, skip_enrichment=True)

    monkeypatch.setattr(service, "run_pipeline_from_docs", capture_diff)

    previous = await service.check_project_once(project, None, skip_enrichment=True)
    sbom_path.write_text((FIXTURES / "sbom_v2.json").read_text(encoding="utf-8"), encoding="utf-8")
    current = await service.check_project_once(project, previous, skip_enrichment=True)

    assert current is not None
    assert len(captured) == 1
    assert captured[0][0].metadata.component_version == "1.0.0"
    assert captured[0][1].metadata.component_version == "1.1.0"


@pytest.mark.asyncio
async def test_missing_current_snapshot_keeps_monitor_baseline(tmp_path: Path) -> None:
    previous = service.parse_cyclonedx(FIXTURES / "sbom_v1.json")
    project = service.MonitoredProject(name="example", sbom_path=str(tmp_path / "missing.json"))

    current = await service.check_project_once(project, previous, skip_enrichment=True)

    assert current is previous


@pytest.mark.asyncio
async def test_monitor_loop_carries_prior_document_forward(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prior = service.parse_cyclonedx(FIXTURES / "sbom_v1.json")
    observed_previous: list[SBOMDocument | None] = []
    sleep_count = 0

    async def capture_check(
        project: service.MonitoredProject,
        previous: SBOMDocument | None,
    ) -> SBOMDocument:
        observed_previous.append(previous)
        return prior

    async def stop_after_second_iteration(_: float) -> None:
        nonlocal sleep_count
        sleep_count += 1
        if sleep_count == 2:
            raise asyncio.CancelledError

    monkeypatch.setattr(service, "check_project_once", capture_check)
    monkeypatch.setattr(service.asyncio, "sleep", stop_after_second_iteration)

    with pytest.raises(asyncio.CancelledError):
        await service.monitor_project(
            service.MonitoredProject(name="example", sbom_path="unused.json")
        )

    assert observed_previous == [None, prior]
