"""Deterministic tests for external-metadata parsing logic."""

from datetime import UTC, datetime, timedelta

import httpx
import pytest

from sbom_watch.enrichers.github import apply_github_data, enrich_github
from sbom_watch.enrichers.npm import enrich_npm
from sbom_watch.enrichers.osv import _extract_severity, query_osv
from sbom_watch.enrichers.pypi import enrich_pypi
from sbom_watch.enrichers.retry_policy import _is_transient
from sbom_watch.models import EnrichmentResult, Severity


def _status_error(code: int) -> httpx.HTTPStatusError:
    request = httpx.Request("GET", "https://example.com")
    return httpx.HTTPStatusError(
        "boom", request=request, response=httpx.Response(code, request=request)
    )


def test_retry_policy_retries_only_transient_failures() -> None:
    assert _is_transient(_status_error(500)) is True
    assert _is_transient(_status_error(429)) is True
    # A 404 is a definitive answer; retrying it three times with backoff
    # just slows the pipeline down for every missing package.
    assert _is_transient(_status_error(404)) is False
    assert _is_transient(httpx.ConnectError("net down")) is True
    assert _is_transient(ValueError("not http at all")) is False


@pytest.mark.asyncio
async def test_enricher_does_not_retry_404() -> None:
    attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await enrich_pypi("does-not-exist", "1.0", client)

    assert attempts["count"] == 1


@pytest.mark.asyncio
async def test_npm_enrichment_parses_registry_data_and_downloads() -> None:
    published = (datetime.now(UTC) - timedelta(days=10)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        if "downloads/point" in str(request.url):
            return httpx.Response(200, json={"downloads": 321})
        return httpx.Response(
            200,
            json={
                "time": {"1.2.3": published},
                "maintainers": [{"name": "root"}],
                "versions": {
                    "1.2.2": {},
                    "1.2.3": {"maintainers": [{"name": "release-owner"}]},
                },
                "repository": {"url": "https://github.com/acme/pkg.git"},
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await enrich_npm("pkg", "1.2.3", client)

    assert result.maintainers == ("release-owner",)
    assert result.weekly_downloads == 321
    assert result.repository_url == "https://github.com/acme/pkg.git"
    assert result.last_versions == ("1.2.2", "1.2.3")
    assert result.age_days >= 9


@pytest.mark.asyncio
async def test_npm_enrichment_tolerates_invalid_date_and_unavailable_downloads() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "downloads/point" in str(request.url):
            return httpx.Response(503)
        return httpx.Response(
            200,
            json={"time": {"1.0.0": "not-a-date"}, "versions": {"1.0.0": {}}},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await enrich_npm("pkg", "1.0.0", client)

    assert result.age_days == 0
    assert result.weekly_downloads == 0


@pytest.mark.asyncio
async def test_pypi_enrichment_extracts_release_owner_and_repository() -> None:
    published = (datetime.now(UTC) - timedelta(days=4)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "pypistats.org":
            return httpx.Response(200, json={"data": {"last_week": 54321}})
        assert str(request.url).endswith("/pypi/demo/json")
        return httpx.Response(
            200,
            json={
                "info": {
                    "maintainer": "",
                    "author": "author-name",
                    "project_urls": {"Source": "https://github.com/acme/demo"},
                },
                "releases": {
                    "0.9": [],
                    "1.0": [{"upload_time_iso_8601": published}],
                },
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await enrich_pypi("demo", "1.0", client)

    assert result.maintainers == ("author-name",)
    assert result.repository_url == "https://github.com/acme/demo"
    assert result.last_versions == ("0.9", "1.0")
    assert result.age_days >= 3
    assert result.weekly_downloads == 54321


@pytest.mark.asyncio
async def test_pypi_download_stats_failure_does_not_poison_enrichment() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "pypistats.org":
            return httpx.Response(200, text="not json at all")
        return httpx.Response(
            200,
            json={"info": {"author": "a"}, "releases": {}},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await enrich_pypi("demo", "1.0", client)

    assert result.weekly_downloads == 0
    assert result.maintainers == ("a",)


@pytest.mark.asyncio
async def test_osv_query_maps_severity_aliases_and_fixed_version() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/query"
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "OSV-1",
                        "summary": "critical issue",
                        "aliases": ["CVE-1"],
                        "severity": [{"score": "9.8"}],
                        "affected": [
                            {
                                "package": {"name": "demo", "ecosystem": "PyPI"},
                                "ranges": [{"events": [{"fixed": "1.1"}]}],
                            }
                        ],
                    },
                    {
                        "id": "OSV-2",
                        "details": "fallback severity",
                        "database_specific": {"severity": "MODERATE"},
                    },
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        advisories = await query_osv("demo", "1.0", "pypi", client)

    assert advisories[0].severity == Severity.CRITICAL
    assert advisories[0].fixed_version == "1.1"
    assert advisories[0].aliases == ("CVE-1",)
    assert advisories[1].severity == Severity.MEDIUM
    invalid_score = {"severity": [{"score": "bad"}], "database_specific": {}}
    assert _extract_severity(invalid_score) == Severity.MEDIUM


@pytest.mark.asyncio
async def test_osv_numeric_severity_and_unicode_name() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = request.read().decode("utf-8")
        # Unicode package names must survive the query payload intact.
        assert "пакунок-囲碁" in payload
        return httpx.Response(200, json={
            "vulns": [
                {"id": "OSV-1", "summary": "s",
                 "severity": [{"type": "CVSS_V3", "score": "9.8"}]},
                {"id": "OSV-2", "summary": "s",
                 "severity": [{"type": "CVSS_V3", "score": "5.0"}]},
                {"id": "OSV-3", "summary": "s",
                 "severity": [{"type": "CVSS_V3", "score": "0.5"}]},
            ],
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        advisories = await query_osv("пакунок-囲碁", "1.0", "pypi", client)

    assert [a.severity for a in advisories] == [
        Severity.CRITICAL, Severity.MEDIUM, Severity.LOW,
    ]


@pytest.mark.asyncio
async def test_osv_http_error_propagates_for_pipeline_isolation() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await query_osv("x", "1.0", "npm", client)


def test_extract_severity_parses_cvss_vector_string() -> None:
    # OSV typically returns a CVSS vector string, not a bare number.
    critical = {
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        ]
    }
    assert _extract_severity(critical) == Severity.CRITICAL

    high = {
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}
        ]
    }
    assert _extract_severity(high) == Severity.HIGH


@pytest.mark.asyncio
async def test_github_enrichment_and_merge_are_defensive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "secret")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer secret"
        return httpx.Response(
            200,
            json={
                "stargazers_count": "42",
                "archived": True,
                "created_at": (datetime.now(UTC) - timedelta(days=40)).isoformat(),
                "pushed_at": "2026-05-01T00:00:00Z",
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        github_data = await enrich_github("https://github.com/acme/pkg.git", client)
        assert await enrich_github("https://example.invalid/acme/pkg", client) == {}

    base = EnrichmentResult(component_name="pkg", ecosystem="npm", version="1.0", age_days=2)
    merged = apply_github_data(base, github_data)
    assert merged.stars == 42
    assert merged.is_archived is True
    assert merged.age_days == 2
    assert apply_github_data(base, {}) == base
