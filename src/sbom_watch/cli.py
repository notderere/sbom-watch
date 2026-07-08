"""CLI entry point for sbom-watch."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from sbom_watch import __version__
from sbom_watch.models import Decision, DiffReport

console = Console()

MAX_SBOM_BYTES = 50 * 1024 * 1024


@click.group()
@click.version_option(version=__version__)
def cli() -> None:
    """sbom-watch: Analyze SBOM changes for supply-chain risk signals."""


@cli.command()
@click.argument("path", type=click.Path(exists=True))
def ingest(path: str) -> None:
    """Ingest and store a SBOM file."""
    from sbom_watch.parsers.cyclonedx import parse_cyclonedx
    from sbom_watch.storage.db import get_session, init_db
    from sbom_watch.storage.models import StoredSBOM

    sbom_path = Path(path)
    if sbom_path.stat().st_size > MAX_SBOM_BYTES:
        raise click.ClickException("SBOM file exceeds 50 MB limit")

    init_db()
    doc = parse_cyclonedx(path)
    with get_session() as session:
        stored = StoredSBOM(
            project_name=doc.metadata.component_name or "unknown",
            version=doc.metadata.component_version or "0.0.0",
            format=doc.format.value,
            spec_version=doc.spec_version,
            component_count=len(doc.components),
            raw_content=sbom_path.read_text(encoding="utf-8"),
        )
        session.add(stored)
        session.commit()
    console.print(f"[green]Ingested SBOM: {len(doc.components)} components[/green]")


@cli.command()
@click.argument("old", type=click.Path(exists=True))
@click.argument("new", type=click.Path(exists=True))
@click.option("--skip-enrichment", is_flag=True, help="Skip registry enrichment (offline mode)")
@click.option(
    "--internal-prefix", multiple=True,
    help="Internal package prefixes for dependency confusion detection",
)
@click.option("--format", "output_format", default="text", type=click.Choice(["text", "json"]))
@click.option("--store", is_flag=True, help="Store the report for API and dashboard retrieval")
def diff(
    old: str, new: str, skip_enrichment: bool,
    internal_prefix: tuple[str, ...], output_format: str, store: bool,
) -> None:
    """Compare two SBOMs and report findings."""
    from sbom_watch.pipeline import run_pipeline

    report = asyncio.run(run_pipeline(
        old, new,
        internal_prefixes=list(internal_prefix) if internal_prefix else None,
        skip_enrichment=skip_enrichment,
    ))

    stored_diff_id: int | None = None
    if store:
        from sbom_watch.parsers.cyclonedx import parse_cyclonedx
        from sbom_watch.storage.db import init_db, store_diff_report

        old_doc = parse_cyclonedx(old)
        new_doc = parse_cyclonedx(new)
        init_db()
        stored_diff_id = store_diff_report(
            report,
            project_name=new_doc.metadata.component_name or "unknown",
            old_version=old_doc.metadata.component_version or "unknown",
            new_version=new_doc.metadata.component_version or "unknown",
        )

    if output_format == "json":
        result = {
            "decision": report.decision.value,
            "aggregate_score": report.aggregate_score,
            "added": len(report.diff.added),
            "removed": len(report.diff.removed),
            "version_changes": len(report.diff.version_changes),
            "findings": [
                {
                    "severity": f.severity.value,
                    "detector": f.detector_type.value,
                    "component": f.component_name,
                    "score": f.score,
                    "message": f.message,
                }
                for f in report.findings
            ],
        }
        if stored_diff_id is not None:
            result["stored_diff_id"] = stored_diff_id
        click.echo(json.dumps(result, indent=2))
    else:
        _print_report(report)
        if stored_diff_id is not None:
            console.print(f"[green]Stored diff report: {stored_diff_id}[/green]")

    if report.decision == Decision.BLOCK:
        sys.exit(1)


@cli.command()
@click.option("--host", default="127.0.0.1", help="Bind address")
@click.option("--port", default=8000, help="Port number")
def serve(host: str, port: int) -> None:
    """Start the API server and dashboard."""
    import uvicorn

    from sbom_watch.storage.db import init_db

    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print(
            "[yellow]Warning: binding to a non-loopback address exposes the "
            "read-only API without authentication or rate limiting.[/yellow]"
        )
    init_db()
    uvicorn.run("sbom_watch.api.app:app", host=host, port=port, reload=False)


@cli.group()
def monitor() -> None:
    """Monitoring configuration commands."""


@monitor.command()
def start() -> None:
    """Report that monitored projects require configuration."""
    console.print("[yellow]Monitoring service: configure projects in .sbom-watch.yml[/yellow]")


@cli.group()
def ci() -> None:
    """GitLab CI integration commands."""


@ci.command(name="diff")
@click.argument("old", type=click.Path(exists=True))
@click.argument("new", type=click.Path(exists=True))
@click.option("--skip-enrichment", is_flag=True)
@click.option(
    "--format", "output_format", default="text",
    type=click.Choice(["text", "json", "sarif"]),
)
@click.option("--output", "output_path", default=None, type=click.Path())
def ci_diff(
    old: str, new: str, skip_enrichment: bool,
    output_format: str, output_path: str | None,
) -> None:
    """Run SBOM diff in CI pipeline context."""
    from sbom_watch.gitlab_integration.ci_stage import exit_with_decision, gitlab_env, write_sarif
    from sbom_watch.pipeline import run_pipeline

    env = gitlab_env()
    console.print(
        f"[blue]CI mode: project={env['project_id']}, "
        f"branch={env['default_branch']}[/blue]"
    )

    report = asyncio.run(run_pipeline(
        old, new, skip_enrichment=skip_enrichment,
    ))

    if output_format == "sarif" and output_path:
        findings = [
            {
                "detector_type": f.detector_type.value,
                "severity": f.severity.value,
                "message": f.message,
            }
            for f in report.findings
        ]
        write_sarif(findings, output_path)
        console.print(f"[green]SARIF written to {output_path}[/green]")

    exit_with_decision(report.decision)


def _print_report(report: DiffReport) -> None:
    color = {"pass": "green", "warn": "yellow", "review": "orange3", "block": "red"}
    decision_color = color.get(report.decision.value, "white")

    console.print()
    decision_label = report.decision.value.upper()
    console.print(
        f"[bold {decision_color}]Decision: {decision_label}"
        f"[/bold {decision_color}]  Score: {report.aggregate_score:.1f}"
    )
    added = len(report.diff.added)
    removed = len(report.diff.removed)
    changed = len(report.diff.version_changes)
    console.print(f"  Added: {added}  Removed: {removed}  Changed: {changed}")

    if report.findings:
        table = Table(title="Findings")
        table.add_column("Severity", style="bold")
        table.add_column("Detector")
        table.add_column("Component")
        table.add_column("Score", justify="right")
        table.add_column("Message")

        sev_colors = {
            "critical": "red", "high": "orange3",
            "medium": "yellow", "low": "blue", "info": "dim",
        }
        for f in report.findings:
            sev_color = sev_colors.get(f.severity.value, "white")
            table.add_row(
                f"[{sev_color}]{f.severity.value}[/{sev_color}]",
                f.detector_type.value,
                f.component_name,
                f"{f.score:.1f}",
                f.message,
            )
        console.print(table)
    else:
        console.print("[green]  No findings[/green]")
    console.print()
