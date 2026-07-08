"""Tests for the persistent enrichment cache and offline mode."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from sbom_watch import pipeline
from sbom_watch.models import (
    Advisory,
    Component,
    DetectorType,
    EnrichmentResult,
    SBOMDocument,
    SBOMFormat,
    SBOMMetadata,
    Severity,
)
from sbom_watch.pipeline import run_pipeline_from_docs
from sbom_watch.storage import db as db_module
from sbom_watch.storage.enrichment_cache import EnrichmentCache
from sbom_watch.storage.models import StoredEnrichment


@pytest.fixture()
def cache_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> EnrichmentCache:
    monkeypatch.setenv("SBOM_WATCH_DB", f"sqlite:///{tmp_path}/cache.db")
    db_module.init_db()
    return EnrichmentCache(ttl_days=7.0)


def _sample_result() -> EnrichmentResult:
    return EnrichmentResult(
        component_name="left-pad",
        ecosystem="npm",
        version="1.3.0",
        publish_date="2026-06-01T00:00:00Z",
        maintainers=("dev-a", "dev-b"),
        weekly_downloads=12345,
        repository_url="https://github.com/acme/left-pad",
        last_versions=("1.2.0", "1.3.0"),
        stars=42,
        age_days=10,
        is_archived=False,
        advisories=(
            Advisory(
                id="GHSA-xxxx",
                summary="bad",
                severity=Severity.HIGH,
                aliases=("CVE-2026-1",),
                fixed_version="1.3.1",
            ),
        ),
    )


def test_cache_round_trips_full_enrichment(cache_db: EnrichmentCache) -> None:
    cache_db.put(_sample_result())
    cached = cache_db.get("npm", "left-pad", "1.3.0")

    assert cached == _sample_result()
    assert cached is not None
    assert cached.advisories[0].severity is Severity.HIGH


def test_cache_miss_for_unknown_version(cache_db: EnrichmentCache) -> None:
    cache_db.put(_sample_result())
    assert cache_db.get("npm", "left-pad", "9.9.9") is None


def test_cache_put_overwrites_instead_of_duplicating(cache_db: EnrichmentCache) -> None:
    cache_db.put(_sample_result())
    cache_db.put(_sample_result())
    with db_module.get_session() as session:
        assert session.query(StoredEnrichment).count() == 1


def test_cache_expires_after_ttl(cache_db: EnrichmentCache) -> None:
    cache_db.put(_sample_result())
    with db_module.get_session() as session:
        row = session.query(StoredEnrichment).one()
        row.fetched_at = datetime.now(UTC) - timedelta(days=8)
        session.commit()

    assert cache_db.get("npm", "left-pad", "1.3.0") is None


def test_cache_rejects_non_positive_ttl() -> None:
    with pytest.raises(ValueError, match="ttl_days"):
        EnrichmentCache(ttl_days=0)


def _doc(components: tuple[Component, ...]) -> SBOMDocument:
    return SBOMDocument(
        format=SBOMFormat.CYCLONEDX,
        spec_version="1.6",
        metadata=SBOMMetadata(),
        components=components,
    )


def _young_package_docs() -> tuple[SBOMDocument, SBOMDocument]:
    old = _doc(())
    new = _doc((
        Component(
            name="fresh-pkg", version="1.0.0", ecosystem="npm",
            package_url="pkg:npm/fresh-pkg@1.0.0",
        ),
    ))
    return old, new


def _npm_handler_factory(counter: dict[str, int]):
    published = (datetime.now(UTC) - timedelta(days=2)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        counter["requests"] = counter.get("requests", 0) + 1
        host = request.url.host
        if host == "registry.npmjs.org":
            return httpx.Response(200, json={
                "time": {"1.0.0": published},
                "maintainers": [{"name": "dev"}],
                "versions": {"1.0.0": {}},
            })
        if host == "api.npmjs.org":
            return httpx.Response(200, json={"downloads": 100})
        if host == "api.osv.dev":
            return httpx.Response(200, json={"vulns": []})
        return httpx.Response(404)

    return handler


def test_pipeline_cache_avoids_network_on_second_run(
    cache_db: EnrichmentCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    counter: dict[str, int] = {}
    handler = _npm_handler_factory(counter)
    real_client = httpx.AsyncClient

    def _mock_client(*args: object, **kwargs: object) -> httpx.AsyncClient:
        return real_client(transport=httpx.MockTransport(handler))

    monkeypatch.setattr(pipeline.httpx, "AsyncClient", _mock_client)
    old, new = _young_package_docs()

    first = asyncio.run(run_pipeline_from_docs(old, new, cache=cache_db))
    assert counter["requests"] > 0
    assert any(
        f.detector_type == DetectorType.YOUNG_PACKAGE for f in first.findings
    )

    counter["requests"] = 0
    second = asyncio.run(run_pipeline_from_docs(old, new, cache=cache_db))
    assert counter["requests"] == 0, "second run must be served from the cache"
    assert any(
        f.detector_type == DetectorType.YOUNG_PACKAGE for f in second.findings
    )


def test_pipeline_offline_uses_cache_without_network(
    cache_db: EnrichmentCache, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _no_network(*args: object, **kwargs: object) -> httpx.AsyncClient:
        raise AssertionError("offline mode must not construct an HTTP client")

    published = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    cache_db.put(EnrichmentResult(
        component_name="fresh-pkg", ecosystem="npm", version="1.0.0",
        publish_date=published, age_days=2,
    ))
    monkeypatch.setattr(pipeline.httpx, "AsyncClient", _no_network)

    old, new = _young_package_docs()
    report = asyncio.run(run_pipeline_from_docs(old, new, cache=cache_db, offline=True))

    assert any(
        f.detector_type == DetectorType.YOUNG_PACKAGE for f in report.findings
    )
