"""GitLab CI stage integration: run an sbom-watch comparison in CI context."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

import click
import httpx

from sbom_watch.models import Decision


def _validate_gitlab_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Invalid GitLab URL: {url}")
    return url.rstrip("/")


def _validate_project_id(project_id: str) -> str:
    if not project_id.isdigit():
        raise ValueError(f"Invalid project ID (must be numeric): {project_id}")
    return project_id


async def get_baseline_sbom(
    project_id: str,
    default_branch: str,
    artifact_path: str,
    gitlab_url: str,
    token: str,
) -> str | None:
    gitlab_url = _validate_gitlab_url(gitlab_url)
    project_id = _validate_project_id(project_id)
    if ".." in artifact_path:
        raise ValueError(f"Invalid artifact path: {artifact_path}")

    url = (
        f"{gitlab_url}/api/v4/projects/{project_id}"
        f"/jobs/artifacts/{default_branch}/raw/{artifact_path}"
        f"?job=sbom-generate"
    )
    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.get(
            url,
            headers={"PRIVATE-TOKEN": token},
        )
        if resp.status_code == 200:
            return resp.text
    return None


def gitlab_env() -> dict[str, str]:
    return {
        "project_id": os.environ.get("CI_PROJECT_ID", ""),
        "default_branch": os.environ.get("CI_DEFAULT_BRANCH", "main"),
        "merge_request_iid": os.environ.get("CI_MERGE_REQUEST_IID", ""),
        "gitlab_url": os.environ.get("CI_SERVER_URL", "https://gitlab.com"),
        "token": os.environ.get("GITLAB_TOKEN", os.environ.get("CI_JOB_TOKEN", "")),
        "pipeline_url": os.environ.get("CI_PIPELINE_URL", ""),
    }


def exit_with_decision(decision: Decision) -> None:
    if decision == Decision.BLOCK:
        click.echo("sbom-watch: BLOCKED - critical supply-chain risks detected")
        sys.exit(1)
    elif decision == Decision.REVIEW:
        click.echo("sbom-watch: REVIEW - findings require manual review")
        sys.exit(0)
    elif decision == Decision.WARN:
        click.echo("sbom-watch: WARN - minor findings detected")
        sys.exit(0)
    else:
        click.echo("sbom-watch: PASS - no significant risks detected")
        sys.exit(0)


def write_sarif(findings: list[dict[str, str]], output_path: str | Path) -> None:
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sbom-watch",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/vladyslavdzysiuk/sbom-watch",
                    }
                },
                "results": [
                    {
                        "ruleId": f.get("detector_type", "unknown"),
                        "level": _sarif_level(f.get("severity", "medium")),
                        "message": {"text": f.get("message", "")},
                    }
                    for f in findings
                ],
            }
        ],
    }
    Path(output_path).write_text(json.dumps(sarif, indent=2))


def _sarif_level(severity: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning",
            "low": "note", "info": "note"}.get(severity, "warning")
