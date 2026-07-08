"""GitHub repository enricher."""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from sbom_watch.enrichers.retry_policy import retry_on_transient
from sbom_watch.models import EnrichmentResult

GITHUB_API = "https://api.github.com"
# The repo segment must allow dots ("socket.io"); a trailing ".git" suffix is
# stripped separately below. Excluding "." here would truncate dotted names
# and silently query the wrong repository.
_GITHUB_URL_RE = re.compile(r"github\.com[/:](?P<owner>[^/\s]+)/(?P<repo>[^/\s#?]+)")
# owner/repo come from untrusted registry JSON; only GitHub-legal characters
# may be interpolated into the API path.
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9_.-]+$")


def _as_int(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return 0
    return 0


@retry(retry=retry_on_transient, stop=stop_after_attempt(3), wait=wait_exponential(min=1, max=10))
async def enrich_github(
    repo_url: str, client: httpx.AsyncClient
) -> dict[str, object]:
    match = _GITHUB_URL_RE.search(repo_url)
    if not match:
        return {}

    owner = match.group("owner")
    repo = match.group("repo").removesuffix(".git")
    if not (_SAFE_SEGMENT.match(owner) and _SAFE_SEGMENT.match(repo)):
        return {}

    token = os.environ.get("GITHUB_TOKEN", "")
    headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    resp = await client.get(
        f"{GITHUB_API}/repos/{owner}/{repo}",
        headers=headers,
        timeout=10.0,
    )
    if resp.status_code != 200:
        return {}

    data = resp.json()
    stars = data.get("stargazers_count", 0)
    archived = data.get("archived", False)
    created_at = data.get("created_at", "")
    pushed_at = data.get("pushed_at", "")

    age_days = 0
    if created_at:
        try:
            created_dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
            if created_dt.tzinfo is None:
                created_dt = created_dt.replace(tzinfo=UTC)
            age_days = (datetime.now(UTC) - created_dt).days
        except ValueError:
            pass

    return {
        "stars": stars,
        "is_archived": archived,
        "age_days": age_days,
        "last_commit_date": pushed_at,
    }


def apply_github_data(
    enrichment: EnrichmentResult, github_data: dict[str, object]
) -> EnrichmentResult:
    if not github_data:
        return enrichment
    return EnrichmentResult(
        component_name=enrichment.component_name,
        ecosystem=enrichment.ecosystem,
        version=enrichment.version,
        publish_date=enrichment.publish_date,
        maintainers=enrichment.maintainers,
        previous_maintainers=enrichment.previous_maintainers,
        weekly_downloads=enrichment.weekly_downloads,
        repository_url=enrichment.repository_url,
        last_versions=enrichment.last_versions,
        stars=_as_int(github_data.get("stars", 0)),
        age_days=enrichment.age_days,
        last_commit_date=str(github_data.get("last_commit_date", "")),
        is_archived=bool(github_data.get("is_archived", False)),
        advisories=enrichment.advisories,
    )
