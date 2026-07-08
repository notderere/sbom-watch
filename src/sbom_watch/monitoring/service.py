"""Continuous monitoring service with background scheduling."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from pathlib import Path

from sbom_watch.models import DiffReport, SBOMDocument
from sbom_watch.parsers.cyclonedx import parse_cyclonedx
from sbom_watch.pipeline import run_pipeline_from_docs

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class MonitoredProject:
    name: str
    sbom_path: str
    interval_seconds: int = 300
    internal_prefixes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # A non-positive interval would turn the monitor loop into a hot loop
        # hammering the filesystem and registry APIs.
        if self.interval_seconds < 1:
            raise ValueError(
                f"interval_seconds must be >= 1 (got {self.interval_seconds})"
            )


async def check_project_once(
    project: MonitoredProject,
    previous: SBOMDocument | None,
    skip_enrichment: bool = False,
) -> SBOMDocument | None:
    path = Path(project.sbom_path)
    if not path.exists():
        return previous

    try:
        current = parse_cyclonedx(path)

        if previous is not None:
            report = await run_pipeline_from_docs(
                previous,
                current,
                skip_enrichment=skip_enrichment,
                internal_prefixes=list(project.internal_prefixes),
            )
            if not report.diff.is_empty:
                _handle_report(project.name, report)

        return current
    except Exception as exc:
        logger.warning("Error monitoring %s: %s", project.name, exc)
        return previous


async def monitor_project(project: MonitoredProject) -> None:
    previous: SBOMDocument | None = None

    while True:
        previous = await check_project_once(project, previous)
        await asyncio.sleep(project.interval_seconds)


def _handle_report(project_name: str, report: DiffReport) -> None:
    logger.info(
        "%s: decision=%s, score=%.1f, findings=%d",
        project_name,
        report.decision.value,
        report.aggregate_score,
        len(report.findings),
    )


async def run_monitor(projects: list[MonitoredProject]) -> None:
    tasks = [asyncio.create_task(monitor_project(p)) for p in projects]
    await asyncio.gather(*tasks)
