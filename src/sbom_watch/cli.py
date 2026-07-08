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
from sbom_watch.models import Decision, DiffReport, SBOMDocument

console = Console()

MAX_SBOM_BYTES = 50 * 1024 * 1024

DEFAULT_POLICY_FILE = "policy.yaml"

_policy_option = click.option(
    "--policy", "policy_path", default=None, type=click.Path(exists=True, dir_okay=False),
    help=f"Policy YAML with weights/thresholds (default: ./{DEFAULT_POLICY_FILE} if present)",
)
_fail_on_option = click.option(
    "--fail-on", default="block", type=click.Choice(["warn", "review", "block"]),
    show_default=True,
    help="Exit non-zero when the decision reaches this level",
)
_cache_option = click.option(
    "--cache", "use_cache", is_flag=True,
    help="Cache registry enrichment in the local database (read + write)",
)
_cache_ttl_option = click.option(
    "--cache-ttl-days", default=7.0, show_default=True, type=click.FloatRange(min_open=True),
    help="Max age of cached enrichment entries",
)
_offline_option = click.option(
    "--offline", is_flag=True,
    help="Enrich from the local cache only, without any network access",
)


@click.group()
@click.version_option(version=__version__)
def cli() -> None:
    """sbom-watch: Analyze SBOM changes for supply-chain risk signals."""


def _load_sbom(path: str) -> SBOMDocument:
    """Parse an SBOM for CLI use: size-capped, with parse errors surfaced as
    clean CLI errors instead of tracebacks."""
    from sbom_watch.parsers.detect import parse_sbom

    sbom_path = Path(path)
    if sbom_path.stat().st_size > MAX_SBOM_BYTES:
        raise click.ClickException(f"SBOM file exceeds 50 MB limit: {path}")
    try:
        return parse_sbom(sbom_path)
    except (ValueError, OSError) as exc:
        raise click.ClickException(f"Cannot parse SBOM {path}: {exc}") from exc


def _resolve_policy(policy_path: str | None):
    """Load the policy file (explicit flag, or ./policy.yaml when present)."""
    from sbom_watch.config import load_policy

    if policy_path is None:
        default = Path(DEFAULT_POLICY_FILE)
        if not default.exists():
            return None
        policy_path = str(default)
    try:
        return load_policy(policy_path)
    except (ValueError, OSError) as exc:
        raise click.ClickException(f"Invalid policy file {policy_path}: {exc}") from exc


def _report_to_json(report: DiffReport) -> dict[str, object]:
    return {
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


def _exit_for_decision(decision: Decision, fail_on: str) -> None:
    if decision.rank >= Decision(fail_on).rank:
        sys.exit(1)


def _make_cache(use_cache: bool, offline: bool, ttl_days: float):
    """Build the enrichment cache when --cache or --offline asks for one."""
    if not (use_cache or offline):
        return None
    from sbom_watch.storage.db import init_db
    from sbom_watch.storage.enrichment_cache import EnrichmentCache

    init_db()
    return EnrichmentCache(ttl_days=ttl_days)


@cli.command()
@click.argument("path", type=click.Path(exists=True))
def ingest(path: str) -> None:
    """Ingest and store a SBOM file."""
    from sbom_watch.storage.db import get_session, init_db
    from sbom_watch.storage.models import StoredSBOM

    sbom_path = Path(path)
    doc = _load_sbom(path)
    init_db()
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
@_policy_option
@_fail_on_option
@_cache_option
@_cache_ttl_option
@_offline_option
def diff(
    old: str, new: str, skip_enrichment: bool,
    internal_prefix: tuple[str, ...], output_format: str, store: bool,
    policy_path: str | None, fail_on: str,
    use_cache: bool, cache_ttl_days: float, offline: bool,
) -> None:
    """Compare two SBOMs and report findings."""
    from sbom_watch.pipeline import run_pipeline_from_docs

    old_doc = _load_sbom(old)
    new_doc = _load_sbom(new)
    policy = _resolve_policy(policy_path)

    report = asyncio.run(run_pipeline_from_docs(
        old_doc, new_doc,
        internal_prefixes=list(internal_prefix) if internal_prefix else None,
        skip_enrichment=skip_enrichment,
        config=policy,
        cache=_make_cache(use_cache, offline, cache_ttl_days),
        offline=offline,
    ))

    stored_diff_id: int | None = None
    if store:
        from sbom_watch.storage.db import init_db, store_diff_report

        init_db()
        stored_diff_id = store_diff_report(
            report,
            project_name=new_doc.metadata.component_name or "unknown",
            old_version=old_doc.metadata.component_version or "unknown",
            new_version=new_doc.metadata.component_version or "unknown",
        )

    if output_format == "json":
        result = _report_to_json(report)
        if stored_diff_id is not None:
            result["stored_diff_id"] = stored_diff_id
        click.echo(json.dumps(result, indent=2))
    else:
        _print_report(report)
        if stored_diff_id is not None:
            console.print(f"[green]Stored diff report: {stored_diff_id}[/green]")

    _exit_for_decision(report.decision, fail_on)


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
@click.option(
    "--output", "output_path", default=None, type=click.Path(dir_okay=False),
    help="Write json/sarif output to this file instead of stdout",
)
@_policy_option
@_fail_on_option
@_cache_option
@_cache_ttl_option
@_offline_option
@click.option(
    "--comment", "post_comment", is_flag=True,
    help="Post the report as a merge-request comment (needs MR context and GITLAB_TOKEN)",
)
def ci_diff(
    old: str, new: str, skip_enrichment: bool,
    output_format: str, output_path: str | None,
    policy_path: str | None, fail_on: str,
    use_cache: bool, cache_ttl_days: float, offline: bool,
    post_comment: bool,
) -> None:
    """Run SBOM diff in CI pipeline context."""
    from sbom_watch.gitlab_integration.ci_stage import (
        build_sarif,
        decision_message,
        gitlab_env,
        sarif_findings,
    )
    from sbom_watch.pipeline import run_pipeline_from_docs

    env = gitlab_env()
    console.print(
        f"[blue]CI mode: project={env['project_id']}, "
        f"branch={env['default_branch']}[/blue]"
    )

    old_doc = _load_sbom(old)
    new_doc = _load_sbom(new)
    policy = _resolve_policy(policy_path)

    report = asyncio.run(run_pipeline_from_docs(
        old_doc, new_doc, skip_enrichment=skip_enrichment, config=policy,
        cache=_make_cache(use_cache, offline, cache_ttl_days), offline=offline,
    ))

    if output_format == "text":
        _print_report(report)
    else:
        if output_format == "json":
            rendered = json.dumps(_report_to_json(report), indent=2)
        else:
            rendered = json.dumps(build_sarif(sarif_findings(report)), indent=2)
        if output_path:
            Path(output_path).write_text(rendered + "\n", encoding="utf-8")
            console.print(f"[green]{output_format} written to {output_path}[/green]")
        else:
            click.echo(rendered)

    if post_comment:
        _post_mr_comment_safely(report, env)

    click.echo(decision_message(report.decision))
    _exit_for_decision(report.decision, fail_on)


def _post_mr_comment_safely(report: DiffReport, env: dict[str, str]) -> None:
    """Post the report to the merge request; a comment failure must never
    fail the CI job on its own."""
    import httpx

    from sbom_watch.gitlab_integration import mr_commenter

    if not env["merge_request_iid"] or not env["token"]:
        console.print(
            "[yellow]--comment: no merge-request context or token; skipping[/yellow]"
        )
        return
    try:
        posted = asyncio.run(mr_commenter.post_mr_comment(
            report,
            env["project_id"],
            env["merge_request_iid"],
            env["gitlab_url"],
            env["token"],
        ))
    except (httpx.HTTPError, ValueError) as exc:
        console.print(f"[yellow]--comment: failed to post MR comment: {exc}[/yellow]")
        return
    if posted:
        console.print("[green]Posted MR comment[/green]")
    else:
        console.print("[yellow]--comment: GitLab rejected the MR comment[/yellow]")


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
