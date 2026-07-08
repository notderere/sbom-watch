"""npm registry enricher."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from urllib.parse import quote

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from sbom_watch.enrichers.retry_policy import retry_on_transient
from sbom_watch.models import EnrichmentResult

logger = logging.getLogger(__name__)


@retry(retry=retry_on_transient, stop=stop_after_attempt(3), wait=wait_exponential(min=1, max=10))
async def enrich_npm(name: str, version: str, client: httpx.AsyncClient) -> EnrichmentResult:
    resp = await client.get(f"https://registry.npmjs.org/{quote(name, safe='@/')}", timeout=10.0)
    resp.raise_for_status()
    data = resp.json()

    publish_date, age_days = _parse_age(data.get("time", {}), version)
    maintainers = _parse_maintainers(data.get("maintainers", []))
    last_versions = _parse_last_versions(data.get("versions", {}))
    repo_url = _parse_repo_url(data.get("repository", {}))
    downloads = await _fetch_weekly_downloads(name, client)

    version_data = data.get("versions", {}).get(version, {})
    version_maintainers = _parse_maintainers(
        version_data.get("maintainers", data.get("maintainers", []))
    )

    return EnrichmentResult(
        component_name=name,
        ecosystem="npm",
        version=version,
        publish_date=publish_date,
        maintainers=version_maintainers or maintainers,
        weekly_downloads=downloads,
        repository_url=repo_url,
        last_versions=last_versions,
        age_days=age_days,
    )


def _parse_age(time_map: dict[str, str], version: str) -> tuple[str, int]:
    publish_date = time_map.get(version, "")
    age_days = 0
    if publish_date:
        try:
            pub_dt = datetime.fromisoformat(publish_date.replace("Z", "+00:00"))
            if pub_dt.tzinfo is None:
                # A naive registry timestamp would make the aware/naive
                # subtraction below raise TypeError; assume UTC.
                pub_dt = pub_dt.replace(tzinfo=UTC)
            age_days = (datetime.now(UTC) - pub_dt).days
        except ValueError:
            pass
    return publish_date, age_days


def _parse_maintainers(raw: list[dict[str, str]]) -> tuple[str, ...]:
    return tuple(m.get("name", "") for m in raw if m.get("name"))


def _parse_last_versions(versions: dict[str, object]) -> tuple[str, ...]:
    versions_list = list(versions.keys())
    return tuple(versions_list[-5:]) if versions_list else ()


def _parse_repo_url(repo: dict[str, str] | str) -> str:
    if isinstance(repo, dict):
        return repo.get("url", "")
    return repo


async def _fetch_weekly_downloads(name: str, client: httpx.AsyncClient) -> int:
    # Download stats are optional decoration: any failure here — transport
    # error, non-200, or a malformed 200 body — must not poison the main
    # enrichment result, so JSON parsing stays inside the try block.
    try:
        dl_resp = await client.get(
            f"https://api.npmjs.org/downloads/point/last-week/{quote(name, safe='@/')}",
            timeout=5.0,
        )
        if dl_resp.status_code == 200:
            raw = dl_resp.json().get("downloads", 0)
            return int(raw or 0)
    except (httpx.HTTPError, ValueError, TypeError) as exc:
        logger.debug("Download stats unavailable for %s: %s", name, exc)
    return 0
