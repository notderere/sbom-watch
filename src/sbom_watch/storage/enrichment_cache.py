"""Persistent enrichment cache backed by the StoredEnrichment table.

Registry enrichment dominates pipeline wall-clock time and re-queries npm,
PyPI, OSV and GitHub for the same package versions on every run. The cache
stores serialized :class:`EnrichmentResult` values keyed by
``(ecosystem, name, version)`` with a TTL, enabling fast repeated CI runs and
a true offline mode.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sbom_watch.models import Advisory, EnrichmentResult, Severity
from sbom_watch.storage.db import get_session
from sbom_watch.storage.models import StoredEnrichment

DEFAULT_TTL_DAYS = 7.0


class EnrichmentCache:
    """Read/write-through cache for registry enrichment results."""

    def __init__(self, ttl_days: float = DEFAULT_TTL_DAYS) -> None:
        if ttl_days <= 0:
            raise ValueError(f"ttl_days must be positive (got {ttl_days})")
        self.ttl_days = ttl_days

    def get(self, ecosystem: str, name: str, version: str) -> EnrichmentResult | None:
        cutoff = datetime.now(UTC) - timedelta(days=self.ttl_days)
        with get_session() as session:
            row = (
                session.query(StoredEnrichment)
                .filter_by(ecosystem=ecosystem, component_name=name, version=version)
                .one_or_none()
            )
            if row is None or row.fetched_at < cutoff:
                return None
            return _enrichment_from_json(row.data)

    def put(self, result: EnrichmentResult) -> None:
        with get_session() as session:
            row = (
                session.query(StoredEnrichment)
                .filter_by(
                    ecosystem=result.ecosystem,
                    component_name=result.component_name,
                    version=result.version,
                )
                .one_or_none()
            )
            if row is None:
                row = StoredEnrichment(
                    ecosystem=result.ecosystem,
                    component_name=result.component_name,
                    version=result.version,
                )
                session.add(row)
            row.data = _enrichment_to_json(result)
            row.fetched_at = datetime.now(UTC)
            session.commit()


def _enrichment_to_json(result: EnrichmentResult) -> dict[str, Any]:
    return {
        "component_name": result.component_name,
        "ecosystem": result.ecosystem,
        "version": result.version,
        "publish_date": result.publish_date,
        "maintainers": list(result.maintainers),
        "previous_maintainers": list(result.previous_maintainers),
        "weekly_downloads": result.weekly_downloads,
        "repository_url": result.repository_url,
        "last_versions": list(result.last_versions),
        "stars": result.stars,
        "age_days": result.age_days,
        "last_commit_date": result.last_commit_date,
        "is_archived": result.is_archived,
        "advisories": [
            {
                "id": a.id,
                "summary": a.summary,
                "severity": a.severity.value,
                "aliases": list(a.aliases),
                "fixed_version": a.fixed_version,
            }
            for a in result.advisories
        ],
    }


def _enrichment_from_json(data: dict[str, Any]) -> EnrichmentResult:
    advisories: list[Advisory] = []
    for raw in cast("list[dict[str, Any]]", data.get("advisories", [])):
        try:
            severity = Severity(raw.get("severity", Severity.MEDIUM.value))
        except ValueError:
            severity = Severity.MEDIUM
        advisories.append(
            Advisory(
                id=str(raw.get("id", "")),
                summary=str(raw.get("summary", "")),
                severity=severity,
                aliases=tuple(cast("list[str]", raw.get("aliases", []))),
                fixed_version=str(raw.get("fixed_version", "")),
            )
        )
    return EnrichmentResult(
        component_name=str(data.get("component_name", "")),
        ecosystem=str(data.get("ecosystem", "")),
        version=str(data.get("version", "")),
        publish_date=str(data.get("publish_date", "")),
        maintainers=tuple(cast("list[str]", data.get("maintainers", []))),
        previous_maintainers=tuple(cast("list[str]", data.get("previous_maintainers", []))),
        weekly_downloads=int(data.get("weekly_downloads", 0) or 0),
        repository_url=str(data.get("repository_url", "")),
        last_versions=tuple(cast("list[str]", data.get("last_versions", []))),
        stars=int(data.get("stars", 0) or 0),
        age_days=int(data.get("age_days", 0) or 0),
        last_commit_date=str(data.get("last_commit_date", "")),
        is_archived=bool(data.get("is_archived", False)),
        advisories=tuple(advisories),
    )
