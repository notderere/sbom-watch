"""Typosquatting detector: flags new packages with names similar to popular ones."""

from __future__ import annotations

import json
import re
from pathlib import Path

from Levenshtein import distance as levenshtein_distance

from sbom_watch.models import (
    Component,
    DetectorType,
    Finding,
    Severity,
)

DATA_DIR = Path(__file__).parent.parent.parent.parent / "data"

_popular_packages: dict[str, list[str]] = {}

_PEP503_SEPARATORS = re.compile(r"[-_.]+")


def normalize_name(name: str, ecosystem: str) -> str:
    """Normalize a package name to its registry's canonical form.

    npm names are case-insensitive (lowercased); PyPI names follow PEP 503
    (lowercased with runs of ``-``, ``_`` and ``.`` collapsed to a single ``-``).
    This prevents case/separator-only differences from being scored as typos.
    """
    lowered = name.strip().lower()
    if ecosystem == "pypi":
        return _PEP503_SEPARATORS.sub("-", lowered)
    return lowered


def _base_score_for_distance(dist: int) -> float:
    return 1.0 if dist == 1 else 0.7


def _load_popular(ecosystem: str) -> list[str]:
    if ecosystem not in _popular_packages:
        path = DATA_DIR / f"popular_{ecosystem}.json"
        if path.exists():
            _popular_packages[ecosystem] = json.loads(path.read_text())
        else:
            _popular_packages[ecosystem] = []
    return list(_popular_packages[ecosystem])


def detect_typosquatting(
    added_components: tuple[Component, ...],
    max_distance: int = 2,
) -> list[Finding]:
    findings: list[Finding] = []

    for comp in added_components:
        popular = _load_popular(comp.ecosystem)
        if not popular:
            continue

        comp_norm = normalize_name(comp.name, comp.ecosystem)
        popular_norm = {normalize_name(p, comp.ecosystem): p for p in popular}

        # A package whose normalized name is already popular is legitimate.
        if comp_norm in popular_norm:
            continue

        for norm_name, popular_name in popular_norm.items():
            dist = levenshtein_distance(comp_norm, norm_name)
            if 0 < dist <= max_distance:
                severity = Severity.CRITICAL if dist == 1 else Severity.HIGH
                findings.append(
                    Finding(
                        severity=severity,
                        detector_type=DetectorType.TYPOSQUATTING,
                        component_name=comp.name,
                        ecosystem=comp.ecosystem,
                        base_score=_base_score_for_distance(dist),
                        message=(
                            f"Package '{comp.name}' is {dist} edit(s) away "
                            f"from popular package '{popular_name}'"
                        ),
                        evidence={
                            "popular_package": popular_name,
                            "distance": dist,
                            "package_version": comp.version,
                        },
                    )
                )
                break

    return findings
