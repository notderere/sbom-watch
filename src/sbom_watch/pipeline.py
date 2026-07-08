"""Main pipeline: parse, diff, enrich, detect, score, and report."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from pathlib import Path

import httpx
from tenacity import RetryError

from sbom_watch.config import DEFAULT_POLICY, PolicyConfig
from sbom_watch.detectors.cve_introduced import detect_cve_introduced
from sbom_watch.detectors.dependency_confusion import detect_dependency_confusion
from sbom_watch.detectors.new_maintainer import detect_new_maintainer
from sbom_watch.detectors.transitive_burst import detect_transitive_burst
from sbom_watch.detectors.typosquatting import detect_typosquatting
from sbom_watch.detectors.young_package import detect_young_packages
from sbom_watch.differ.compare import compare
from sbom_watch.enrichers.github import apply_github_data, enrich_github
from sbom_watch.enrichers.npm import enrich_npm
from sbom_watch.enrichers.osv import query_osv
from sbom_watch.enrichers.pypi import enrich_pypi
from sbom_watch.models import (
    Component,
    DiffReport,
    EnrichmentResult,
    Finding,
    SBOMDocument,
)
from sbom_watch.parsers.cyclonedx import parse_cyclonedx
from sbom_watch.scoring.risk import build_report
from sbom_watch.storage.enrichment_cache import EnrichmentCache

logger = logging.getLogger(__name__)

# Bound concurrent registry requests so enrichment does not flood remote APIs.
_MAX_CONCURRENCY = 10


def _resolve_config(
    config: PolicyConfig | None,
    internal_prefixes: list[str] | None,
    transitive_threshold: int | None,
    block_threshold: float | None,
    review_threshold: float | None,
    warn_threshold: float | None,
) -> PolicyConfig:
    base = config or DEFAULT_POLICY
    overrides: dict[str, object] = {}
    if internal_prefixes is not None:
        overrides["internal_prefixes"] = tuple(internal_prefixes)
    if transitive_threshold is not None:
        overrides["transitive_threshold"] = transitive_threshold
    if block_threshold is not None:
        overrides["block_threshold"] = block_threshold
    if review_threshold is not None:
        overrides["review_threshold"] = review_threshold
    if warn_threshold is not None:
        overrides["warn_threshold"] = warn_threshold
    return base.model_copy(update=overrides) if overrides else base


async def run_pipeline(
    old_path: str | Path,
    new_path: str | Path,
    internal_prefixes: list[str] | None = None,
    skip_enrichment: bool = False,
    config: PolicyConfig | None = None,
    transitive_threshold: int | None = None,
    block_threshold: float | None = None,
    review_threshold: float | None = None,
    warn_threshold: float | None = None,
    enrichments: dict[str, EnrichmentResult] | None = None,
    old_enrichments: dict[str, EnrichmentResult] | None = None,
    cache: EnrichmentCache | None = None,
    offline: bool = False,
) -> DiffReport:
    old_sbom = parse_cyclonedx(old_path)
    new_sbom = parse_cyclonedx(new_path)
    return await run_pipeline_from_docs(
        old_sbom, new_sbom,
        internal_prefixes=internal_prefixes,
        skip_enrichment=skip_enrichment,
        config=config,
        transitive_threshold=transitive_threshold,
        block_threshold=block_threshold,
        review_threshold=review_threshold,
        warn_threshold=warn_threshold,
        enrichments=enrichments,
        old_enrichments=old_enrichments,
        cache=cache,
        offline=offline,
    )


async def run_pipeline_from_docs(
    old_sbom: SBOMDocument,
    new_sbom: SBOMDocument,
    internal_prefixes: list[str] | None = None,
    skip_enrichment: bool = False,
    config: PolicyConfig | None = None,
    transitive_threshold: int | None = None,
    block_threshold: float | None = None,
    review_threshold: float | None = None,
    warn_threshold: float | None = None,
    enrichments: dict[str, EnrichmentResult] | None = None,
    old_enrichments: dict[str, EnrichmentResult] | None = None,
    cache: EnrichmentCache | None = None,
    offline: bool = False,
) -> DiffReport:
    policy = _resolve_config(
        config, internal_prefixes, transitive_threshold,
        block_threshold, review_threshold, warn_threshold,
    )
    diff = compare(old_sbom, new_sbom)

    new_enrichments: dict[str, EnrichmentResult] = dict(enrichments) if enrichments else {}
    prev_enrichments: dict[str, EnrichmentResult] = (
        dict(old_enrichments) if old_enrichments else {}
    )

    # Recorded enrichments (e.g. reproducible experiments) bypass the network.
    if not skip_enrichment and enrichments is None:
        new_components = diff.added + tuple(
            vc.new_component for vc in diff.version_changes
        )
        old_components = tuple(vc.old_component for vc in diff.version_changes)
        if offline:
            # Cache-only enrichment: no network access at all.
            offline_cache = cache or EnrichmentCache()
            new_enrichments = _enrich_from_cache(new_components, offline_cache)
            prev_enrichments = _enrich_from_cache(old_components, offline_cache)
        else:
            async with httpx.AsyncClient(timeout=10.0) as client:
                new_enrichments = await _enrich_components(new_components, client, cache)
                prev_enrichments = await _enrich_components(old_components, client, cache)

    all_findings: list[Finding] = []

    all_findings.extend(_run_detector(
        "typosquatting", detect_typosquatting,
        diff.added, max_distance=policy.typosquatting_max_distance,
    ))
    all_findings.extend(_run_detector(
        "dependency_confusion", detect_dependency_confusion,
        diff.added,
        internal_prefixes=list(policy.internal_prefixes),
        internal_patterns=list(policy.internal_patterns),
    ))
    all_findings.extend(_run_detector(
        "young_package", detect_young_packages,
        diff.added, new_enrichments, max_age_days=policy.young_max_age_days,
    ))
    all_findings.extend(_run_detector(
        "transitive_burst", detect_transitive_burst,
        diff.added, new_sbom, threshold=policy.transitive_threshold,
    ))
    all_findings.extend(_run_detector(
        "cve_introduced", detect_cve_introduced,
        diff.added, diff.version_changes, new_enrichments, prev_enrichments,
    ))

    if new_enrichments or prev_enrichments:
        all_findings.extend(_run_detector(
            "new_maintainer", detect_new_maintainer,
            diff.version_changes, prev_enrichments, new_enrichments,
            downloads_threshold=policy.maintainer_downloads_threshold,
        ))

    return build_report(diff, tuple(all_findings), config=policy)


def _run_detector(
    name: str,
    detector: Callable[..., list[Finding]],
    *args: object,
    **kwargs: object,
) -> list[Finding]:
    """Isolate detector failures: one crashing detector must not abort the run
    and discard every other detector's findings."""
    try:
        return detector(*args, **kwargs)
    except Exception:
        logger.exception("Detector %r failed; its findings are skipped", name)
        return []


ENRICHER_MAP = {
    "npm": enrich_npm,
    "pypi": enrich_pypi,
}


def _enrich_from_cache(
    components: tuple[Component, ...],
    cache: EnrichmentCache,
) -> dict[str, EnrichmentResult]:
    results: dict[str, EnrichmentResult] = {}
    for comp in components:
        if comp.ecosystem not in ENRICHER_MAP:
            continue
        cached = cache.get(comp.ecosystem, comp.name, comp.version)
        if cached is not None:
            results[comp.key] = cached
    return results


async def _enrich_components(
    components: tuple[Component, ...],
    client: httpx.AsyncClient,
    cache: EnrichmentCache | None = None,
) -> dict[str, EnrichmentResult]:
    semaphore = asyncio.Semaphore(_MAX_CONCURRENCY)

    async def _bounded(comp: Component) -> tuple[str, EnrichmentResult] | None:
        async with semaphore:
            return await _enrich_one(comp, client, cache)

    gathered = await asyncio.gather(*[_bounded(c) for c in components])
    results: dict[str, EnrichmentResult] = {}
    for item in gathered:
        if item is not None:
            key, result = item
            results[key] = result
    return results


async def _enrich_one(
    comp: Component,
    client: httpx.AsyncClient,
    cache: EnrichmentCache | None = None,
) -> tuple[str, EnrichmentResult] | None:
    enricher = ENRICHER_MAP.get(comp.ecosystem)
    if enricher is None:
        return None

    if cache is not None:
        cached = cache.get(comp.ecosystem, comp.name, comp.version)
        if cached is not None:
            return comp.key, cached

    try:
        result = await enricher(comp.name, comp.version, client)
        advisories = await query_osv(comp.name, comp.version, comp.ecosystem, client)

        if result.repository_url:
            github_data = await enrich_github(result.repository_url, client)
            result = apply_github_data(result, github_data)

        result = EnrichmentResult(
            component_name=result.component_name,
            ecosystem=result.ecosystem,
            version=result.version,
            publish_date=result.publish_date,
            maintainers=result.maintainers,
            weekly_downloads=result.weekly_downloads,
            repository_url=result.repository_url,
            last_versions=result.last_versions,
            age_days=result.age_days,
            stars=result.stars,
            is_archived=result.is_archived,
            last_commit_date=result.last_commit_date,
            advisories=advisories,
        )
        if cache is not None:
            # Only successful enrichments are cached; failures must stay
            # retryable on the next run.
            cache.put(result)
        return comp.key, result
    except (
        httpx.HTTPError,
        json.JSONDecodeError,
        ValueError,
        KeyError,
        RetryError,
    ) as exc:
        # RetryError is raised by tenacity when all enrichment retries are
        # exhausted (e.g. a registry API is down); degrade gracefully instead
        # of crashing the whole pipeline.
        logger.warning("Enrichment failed for %s: %s", comp.key, exc)
        return None
