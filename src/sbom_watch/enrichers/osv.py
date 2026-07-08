"""OSV (Open Source Vulnerability) database enricher."""

from __future__ import annotations

from typing import Any

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential

from sbom_watch.enrichers.cvss import cvss_base_score
from sbom_watch.enrichers.retry_policy import retry_on_transient
from sbom_watch.models import Advisory, Severity

OSV_API = "https://api.osv.dev/v1/query"

ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "maven": "Maven",
    "golang": "Go",
    "nuget": "NuGet",
    "cargo": "crates.io",
}


@retry(retry=retry_on_transient, stop=stop_after_attempt(3), wait=wait_exponential(min=1, max=10))
async def query_osv(
    name: str, version: str, ecosystem: str, client: httpx.AsyncClient
) -> tuple[Advisory, ...]:
    osv_ecosystem = ECOSYSTEM_MAP.get(ecosystem, ecosystem)
    payload = {
        "version": version,
        "package": {"name": name, "ecosystem": osv_ecosystem},
    }
    resp = await client.post(OSV_API, json=payload, timeout=10.0)
    resp.raise_for_status()
    data = resp.json()

    advisories: list[Advisory] = []
    for vuln in data.get("vulns", []):
        vuln_id = vuln.get("id", "")
        summary = vuln.get("summary", vuln.get("details", ""))[:200]
        aliases = tuple(vuln.get("aliases", []))
        severity = _extract_severity(vuln)
        fixed = _extract_fixed_version(vuln, name, osv_ecosystem)

        advisories.append(
            Advisory(
                id=vuln_id,
                summary=summary,
                severity=severity,
                aliases=aliases,
                fixed_version=fixed,
            )
        )

    return tuple(advisories)


def _severity_from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def _extract_severity(vuln: dict[str, Any]) -> Severity:
    for sev in vuln.get("severity", []):
        score_str = str(sev.get("score", "") or "")
        if not score_str:
            continue
        # OSV CVSS_V3/V4 entries carry a *vector string*, not a bare number.
        try:
            return _severity_from_score(float(score_str))
        except ValueError:
            base = cvss_base_score(score_str)
            if base is not None:
                return _severity_from_score(base)

    db_severity = str(vuln.get("database_specific", {}).get("severity", "") or "")
    severity_map = {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MODERATE": Severity.MEDIUM,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }
    return severity_map.get(db_severity.upper(), Severity.MEDIUM)


def _extract_fixed_version(vuln: dict[str, Any], name: str, ecosystem: str) -> str:
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("name") == name and pkg.get("ecosystem") == ecosystem:
            fixed = _fixed_from_ranges(affected.get("ranges", []))
            if fixed:
                return fixed
    return ""


def _fixed_from_ranges(ranges: list[dict[str, Any]]) -> str:
    for rng in ranges:
        for event in rng.get("events", []):
            if "fixed" in event:
                return event["fixed"]
    return ""
