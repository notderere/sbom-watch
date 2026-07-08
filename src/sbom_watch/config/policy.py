"""Policy configuration model and loader.

The risk model weights, decision thresholds and detector parameters are
expressed as a single :class:`PolicyConfig`. Defaults are embedded so the
system runs without any configuration file; a project may override any subset
of values through a ``policy.yaml`` file (see ``policy.yaml`` in the repository
root for the documented default values).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from sbom_watch.models import DetectorType, Severity

_DEFAULT_SEVERITY_WEIGHTS: dict[str, float] = {
    Severity.CRITICAL.value: 10.0,
    Severity.HIGH.value: 7.0,
    Severity.MEDIUM.value: 4.0,
    Severity.LOW.value: 2.0,
    Severity.INFO.value: 0.5,
}

_DEFAULT_DETECTOR_WEIGHTS: dict[str, float] = {
    DetectorType.TYPOSQUATTING.value: 1.5,
    DetectorType.DEPENDENCY_CONFUSION.value: 1.5,
    DetectorType.NEW_MAINTAINER.value: 1.3,
    DetectorType.CVE_INTRODUCED.value: 1.2,
    DetectorType.YOUNG_PACKAGE.value: 1.0,
    DetectorType.TRANSITIVE_BURST.value: 0.8,
}


class PolicyConfig(BaseModel):
    """Validated, immutable policy controlling detection and scoring."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    severity_weights: dict[str, float] = Field(
        default_factory=lambda: dict(_DEFAULT_SEVERITY_WEIGHTS)
    )
    detector_weights: dict[str, float] = Field(
        default_factory=lambda: dict(_DEFAULT_DETECTOR_WEIGHTS)
    )

    block_threshold: float = 15.0
    review_threshold: float = 8.0
    warn_threshold: float = 3.0
    diminishing_coefficient: float = 0.3

    internal_prefixes: tuple[str, ...] = ()
    internal_patterns: tuple[str, ...] = ()

    typosquatting_max_distance: int = 2
    young_max_age_days: int = 30
    transitive_threshold: int = 10
    maintainer_downloads_threshold: int = 10_000

    @model_validator(mode="after")
    def _validate_consistency(self) -> PolicyConfig:
        if not (self.block_threshold >= self.review_threshold >= self.warn_threshold >= 0):
            raise ValueError(
                "Decision thresholds must satisfy block >= review >= warn >= 0 "
                f"(got block={self.block_threshold}, review={self.review_threshold}, "
                f"warn={self.warn_threshold})"
            )
        if self.diminishing_coefficient < 0:
            raise ValueError("diminishing_coefficient must be >= 0")
        for name, value in (
            ("typosquatting_max_distance", self.typosquatting_max_distance),
            ("young_max_age_days", self.young_max_age_days),
            ("transitive_threshold", self.transitive_threshold),
            ("maintainer_downloads_threshold", self.maintainer_downloads_threshold),
        ):
            if value < 1:
                raise ValueError(f"{name} must be >= 1 (got {value})")
        for pattern in self.internal_patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid internal_patterns regex {pattern!r}: {exc}") from exc
        return self

    def severity_weight(self, severity: Severity) -> float:
        return self.severity_weights.get(severity.value, 1.0)

    def detector_weight(self, detector: DetectorType) -> float:
        return self.detector_weights.get(detector.value, 1.0)


DEFAULT_POLICY = PolicyConfig()


def load_policy(path: str | Path | None) -> PolicyConfig:
    """Load a :class:`PolicyConfig` from a YAML file, or return the default.

    Unknown keys raise a validation error so typos in ``policy.yaml`` fail fast
    rather than being silently ignored.
    """
    if path is None:
        return DEFAULT_POLICY

    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Policy file not found: {config_path}")

    raw: Any = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if raw is None:
        return DEFAULT_POLICY
    if not isinstance(raw, dict):
        raise ValueError(f"Policy file {config_path} must contain a mapping at the top level")

    return PolicyConfig.model_validate(raw)
