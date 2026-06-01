"""PyPI registry enricher."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast
from urllib.parse import quote

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from sbom_watch.models import EnrichmentResult


@retry(stop=stop_after_attempt(3), wait=wait_exponential(min=1, max=10))
async def enrich_pypi(name: str, version: str, client: httpx.AsyncClient) -> EnrichmentResult:
    resp = await client.get(f"https://pypi.org/pypi/{quote(name, safe='')}/json")
    resp.raise_for_status()
    data = resp.json()

    info = cast(dict[str, Any], data.get("info", {}))
    releases = cast(dict[str, list[dict[str, Any]]], data.get("releases", {}))

    publish_date = ""
    age_days = 0
    version_files = releases.get(version, [])
    if version_files:
        upload_time = version_files[0].get("upload_time_iso_8601", "")
        if upload_time:
            publish_date = upload_time
            try:
                pub_dt = datetime.fromisoformat(upload_time.replace("Z", "+00:00"))
                age_days = (datetime.now(UTC) - pub_dt).days
            except ValueError:
                pass

    maintainer = info.get("maintainer", "") or info.get("author", "")
    maintainers = (maintainer,) if maintainer else ()

    versions_list = list(releases.keys())
    last_versions = tuple(versions_list[-5:]) if versions_list else ()

    repo_url = ""
    project_urls_raw = info.get("project_urls", {})
    project_urls = (
        cast(dict[str, Any], project_urls_raw)
        if isinstance(project_urls_raw, dict)
        else {}
    )
    for key in ("Source", "Repository", "Homepage", "Code"):
        candidate = project_urls.get(key)
        if isinstance(candidate, str):
            repo_url = candidate
            break

    return EnrichmentResult(
        component_name=name,
        ecosystem="pypi",
        version=version,
        publish_date=publish_date,
        maintainers=maintainers,
        repository_url=repo_url,
        last_versions=last_versions,
        age_days=age_days,
    )
