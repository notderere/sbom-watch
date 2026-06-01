"""Dependency confusion detector: flags packages matching internal naming patterns."""

from __future__ import annotations

import re

from sbom_watch.models import (
    Component,
    DetectorType,
    Finding,
    Severity,
)


def detect_dependency_confusion(
    added_components: tuple[Component, ...],
    internal_prefixes: list[str] | None = None,
    internal_patterns: list[str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    prefixes = internal_prefixes or []
    patterns: list[re.Pattern[str]] = []
    for p in (internal_patterns or []):
        try:
            patterns.append(re.compile(p))
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern {p!r}: {exc}") from exc

    for comp in added_components:
        matched_prefix = _matches_prefix(comp.name, prefixes)
        matched_pattern = _matches_pattern(comp.name, patterns)

        if matched_prefix or matched_pattern:
            match_detail = matched_prefix or matched_pattern or ""
            findings.append(
                Finding(
                    severity=Severity.CRITICAL,
                    detector_type=DetectorType.DEPENDENCY_CONFUSION,
                    component_name=comp.name,
                    ecosystem=comp.ecosystem,
                    message=(
                        f"Package '{comp.name}' matches internal naming pattern '{match_detail}' "
                        f"- possible dependency confusion attack"
                    ),
                    evidence={
                        "matched_rule": match_detail,
                        "version": comp.version,
                        "ecosystem": comp.ecosystem,
                    },
                )
            )

    return findings


def _matches_prefix(name: str, prefixes: list[str]) -> str:
    for prefix in prefixes:
        if name.startswith(prefix):
            return prefix
    return ""


def _matches_pattern(name: str, patterns: list[re.Pattern[str]]) -> str:
    for pattern in patterns:
        if pattern.match(name):
            return pattern.pattern
    return ""
