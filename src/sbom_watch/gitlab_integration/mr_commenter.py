"""Post structured findings as a GitLab merge request comment."""

from __future__ import annotations

from urllib.parse import urlparse

import httpx

from sbom_watch.models import DiffReport


def _escape_md(s: str) -> str:
    return s.replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")


def _validate_gitlab_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Invalid GitLab URL: {url}")
    return url.rstrip("/")


async def post_mr_comment(
    report: DiffReport,
    project_id: str,
    mr_iid: str,
    gitlab_url: str,
    token: str,
) -> bool:
    gitlab_url = _validate_gitlab_url(gitlab_url)
    if not project_id.isdigit():
        raise ValueError(f"Invalid project ID: {project_id}")
    if not mr_iid.isdigit():
        raise ValueError(f"Invalid MR IID: {mr_iid}")

    body = _format_comment(report)
    url = f"{gitlab_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/notes"

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(
            url,
            headers={"PRIVATE-TOKEN": token},
            json={"body": body},
        )
        return resp.status_code in (200, 201)


def _format_comment(report: DiffReport) -> str:
    lines = [
        "## sbom-watch Report",
        "",
        f"**Decision:** {report.decision.value.upper()} | "
        f"**Score:** {report.aggregate_score:.1f}",
        "",
        "| Metric | Count |",
        "|--------|-------|",
        f"| Components added | {len(report.diff.added)} |",
        f"| Components removed | {len(report.diff.removed)} |",
        f"| Version changes | {len(report.diff.version_changes)} |",
        f"| Findings | {len(report.findings)} |",
    ]

    if report.findings:
        lines.extend(["", "### Findings", ""])
        lines.append("| Severity | Detector | Component | Score | Message |")
        lines.append("|----------|----------|-----------|-------|---------|")
        for f in report.findings:
            lines.append(
                f"| {_escape_md(f.severity.value)} | {_escape_md(f.detector_type.value)} | "
                f"`{_escape_md(f.component_name)}` | {f.score:.1f} | {_escape_md(f.message)} |"
            )

    lines.extend(["", "---", "*[sbom-watch](https://github.com/notderere/sbom-watch)*"])
    return "\n".join(lines)
