"""GitLab CI stage integration: run an sbom-watch comparison in CI context."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import click
import httpx

from sbom_watch import __version__
from sbom_watch.models import Decision, DetectorType, DiffReport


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


_DECISION_MESSAGES: dict[Decision, str] = {
    Decision.BLOCK: "sbom-watch: BLOCKED - critical supply-chain risks detected",
    Decision.REVIEW: "sbom-watch: REVIEW - findings require manual review",
    Decision.WARN: "sbom-watch: WARN - minor findings detected",
    Decision.PASS: "sbom-watch: PASS - no significant risks detected",
}


def decision_message(decision: Decision) -> str:
    return _DECISION_MESSAGES[decision]


def exit_with_decision(decision: Decision, fail_on: Decision = Decision.BLOCK) -> None:
    click.echo(decision_message(decision))
    sys.exit(1 if decision.rank >= fail_on.rank else 0)


_RULE_DESCRIPTIONS: dict[str, str] = {
    DetectorType.TYPOSQUATTING.value:
        "Added package name is within edit distance of a popular package",
    DetectorType.DEPENDENCY_CONFUSION.value:
        "Added package matches an internal naming pattern",
    DetectorType.YOUNG_PACKAGE.value:
        "Added package was published very recently",
    DetectorType.NEW_MAINTAINER.value:
        "Version change accompanied by a maintainer-set change",
    DetectorType.TRANSITIVE_BURST.value:
        "Single added dependency pulls an unusually large transitive subtree",
    DetectorType.CVE_INTRODUCED.value:
        "Added or updated component carries known vulnerability advisories",
}


def sarif_findings(report: DiffReport) -> list[dict[str, str]]:
    """Flatten report findings into the dicts consumed by build_sarif."""
    findings: list[dict[str, str]] = []
    for f in report.findings:
        version = str(f.evidence.get("package_version") or f.evidence.get("version") or "")
        findings.append(
            {
                "detector_type": f.detector_type.value,
                "severity": f.severity.value,
                "message": f.message,
                "component_name": f.component_name,
                "ecosystem": f.ecosystem,
                "version": version,
            }
        )
    return findings


def build_sarif(findings: list[dict[str, str]]) -> dict[str, Any]:
    rules = [
        {
            "id": detector.value,
            "name": detector.value,
            "shortDescription": {"text": _RULE_DESCRIPTIONS[detector.value]},
        }
        for detector in DetectorType
    ]
    results: list[dict[str, Any]] = []
    for f in findings:
        result: dict[str, Any] = {
            "ruleId": f.get("detector_type", "unknown"),
            "level": _sarif_level(f.get("severity", "medium")),
            "message": {"text": f.get("message", "")},
        }
        component = f.get("component_name", "")
        if component:
            fingerprint = ":".join(
                (f.get("detector_type", ""), f.get("ecosystem", ""),
                 component, f.get("version", ""))
            )
            result["partialFingerprints"] = {"sbomWatch/finding": fingerprint}
        results.append(result)
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sbom-watch",
                        "version": __version__,
                        "informationUri": "https://github.com/vladyslavdzysiuk/sbom-watch",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(findings: list[dict[str, str]], output_path: str | Path) -> None:
    Path(output_path).write_text(json.dumps(build_sarif(findings), indent=2))


def _sarif_level(severity: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning",
            "low": "note", "info": "note"}.get(severity, "warning")
