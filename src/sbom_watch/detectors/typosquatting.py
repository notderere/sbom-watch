"""Typosquatting detector: flags new packages with names similar to popular ones."""

from __future__ import annotations

import json
import logging
import re
from importlib import resources

from Levenshtein import distance as levenshtein_distance

from sbom_watch.models import (
    Component,
    DetectorType,
    Finding,
    Severity,
)

logger = logging.getLogger(__name__)

# Ecosystems that ship a popular-package list inside the package. A repo-root
# data directory would silently vanish in an installed wheel and disable the
# detector; package data survives installation.
_BUNDLED_ECOSYSTEMS = frozenset({"npm", "pypi"})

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
        loaded: list[str] = []
        resource = resources.files("sbom_watch") / "data" / f"popular_{ecosystem}.json"
        try:
            loaded = json.loads(resource.read_text(encoding="utf-8"))
        except (FileNotFoundError, OSError, ValueError) as exc:
            if ecosystem in _BUNDLED_ECOSYSTEMS:
                # Never disable the detector silently for an ecosystem that is
                # supposed to have data.
                logger.warning(
                    "Popular-package list for %r unavailable (%s); "
                    "typosquatting detection disabled for this ecosystem",
                    ecosystem, exc,
                )
        _popular_packages[ecosystem] = loaded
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

        # Report the *closest* popular package, not the first within range:
        # a distance-2 name early in the list must not shadow a distance-1
        # (CRITICAL) collision appearing later.
        best_name = ""
        best_dist = max_distance + 1
        for norm_name, popular_name in popular_norm.items():
            dist = levenshtein_distance(comp_norm, norm_name)
            if 0 < dist < best_dist:
                best_dist = dist
                best_name = popular_name
                if dist == 1:
                    break  # cannot get closer (0 is excluded above)

        if best_dist <= max_distance:
            severity = Severity.CRITICAL if best_dist == 1 else Severity.HIGH
            findings.append(
                Finding(
                    severity=severity,
                    detector_type=DetectorType.TYPOSQUATTING,
                    component_name=comp.name,
                    ecosystem=comp.ecosystem,
                    base_score=_base_score_for_distance(best_dist),
                    message=(
                        f"Package '{comp.name}' is {best_dist} edit(s) away "
                        f"from popular package '{best_name}'"
                    ),
                    evidence={
                        "popular_package": best_name,
                        "distance": best_dist,
                        "package_version": comp.version,
                    },
                )
            )

    return findings
