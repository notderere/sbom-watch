"""Core data models for sbom-watch."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any


class SBOMFormat(Enum):
    CYCLONEDX = "cyclonedx"
    SPDX = "spdx"


class DiffChangeType(Enum):
    ADDED = "added"
    REMOVED = "removed"
    VERSION_CHANGED = "version_changed"
    METADATA_CHANGED = "metadata_changed"


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Decision(Enum):
    PASS = "pass"
    WARN = "warn"
    REVIEW = "review"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        """Escalation order for threshold comparisons (PASS < WARN < REVIEW < BLOCK)."""
        return _DECISION_RANK[self]


_DECISION_RANK: dict[Decision, int] = {
    Decision.PASS: 0,
    Decision.WARN: 1,
    Decision.REVIEW: 2,
    Decision.BLOCK: 3,
}


class DetectorType(Enum):
    TYPOSQUATTING = "typosquatting"
    NEW_MAINTAINER = "new_maintainer"
    YOUNG_PACKAGE = "young_package"
    DEPENDENCY_CONFUSION = "dependency_confusion"
    TRANSITIVE_BURST = "transitive_burst"
    CVE_INTRODUCED = "cve_introduced"


def _freeze_dict[K, V](value: Mapping[K, V]) -> Mapping[K, V]:
    return MappingProxyType(dict(value))


def _empty_hashes() -> Mapping[str, str]:
    return {}


def _empty_dependencies() -> Mapping[str, tuple[str, ...]]:
    return {}


def _empty_values() -> Mapping[str, Any]:
    return {}


@dataclass(frozen=True)
class Component:
    name: str
    version: str
    package_url: str = ""
    ecosystem: str = ""
    licenses: tuple[str, ...] = ()
    hashes: Mapping[str, str] = field(default_factory=_empty_hashes)
    supplier: str = ""
    external_refs: tuple[str, ...] = ()
    is_direct: bool = True
    depth: int = 0
    bom_ref: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "hashes", _freeze_dict(self.hashes))

    def __hash__(self) -> int:
        # The dataclass-generated hash would TypeError on the mappingproxy
        # `hashes` field; hash on the identity-carrying immutable fields.
        return hash((self.name, self.version, self.package_url, self.ecosystem))

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}"

    @property
    def graph_ref(self) -> str:
        """Identifier used to look this component up in the dependency graph.

        CycloneDX keys its dependency graph by ``bom-ref``, which is an arbitrary
        identifier and is not required to equal the package URL. We prefer the
        parsed ``bom_ref`` and fall back to ``package_url`` for SBOMs (and tests)
        whose generators reuse the purl as the bom-ref.
        """
        return self.bom_ref or self.package_url


@dataclass(frozen=True)
class SBOMMetadata:
    tool_name: str = ""
    tool_version: str = ""
    timestamp: str = ""
    component_name: str = ""
    component_version: str = ""


@dataclass(frozen=True)
class SBOMDocument:
    format: SBOMFormat
    spec_version: str
    metadata: SBOMMetadata
    components: tuple[Component, ...] = ()
    dependencies: Mapping[str, tuple[str, ...]] = field(default_factory=_empty_dependencies)

    def __post_init__(self) -> None:
        object.__setattr__(self, "dependencies", _freeze_dict(self.dependencies))

    @property
    def component_map(self) -> dict[str, Component]:
        return {c.key: c for c in self.components}


@dataclass(frozen=True)
class VersionChange:
    component_name: str
    ecosystem: str
    old_version: str
    new_version: str
    old_component: Component
    new_component: Component


@dataclass(frozen=True)
class MetadataChange:
    component_name: str
    ecosystem: str
    field_name: str
    old_value: str
    new_value: str
    component: Component


@dataclass(frozen=True)
class SBOMDiff:
    added: tuple[Component, ...] = ()
    removed: tuple[Component, ...] = ()
    version_changes: tuple[VersionChange, ...] = ()
    metadata_changes: tuple[MetadataChange, ...] = ()

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.version_changes or self.metadata_changes)

    @property
    def total_changes(self) -> int:
        return (
            len(self.added) + len(self.removed)
            + len(self.version_changes) + len(self.metadata_changes)
        )


@dataclass(frozen=True)
class EnrichmentResult:
    component_name: str
    ecosystem: str
    version: str
    publish_date: str = ""
    maintainers: tuple[str, ...] = ()
    previous_maintainers: tuple[str, ...] = ()
    weekly_downloads: int = 0
    repository_url: str = ""
    last_versions: tuple[str, ...] = ()
    stars: int = 0
    age_days: int = 0
    last_commit_date: str = ""
    is_archived: bool = False
    advisories: tuple[Advisory, ...] = ()
    raw: Mapping[str, Any] = field(default_factory=_empty_values)

    def __post_init__(self) -> None:
        object.__setattr__(self, "raw", _freeze_dict(self.raw))


@dataclass(frozen=True)
class Advisory:
    id: str
    summary: str
    severity: Severity = Severity.MEDIUM
    aliases: tuple[str, ...] = ()
    fixed_version: str = ""


@dataclass(frozen=True)
class Finding:
    severity: Severity
    detector_type: DetectorType
    component_name: str
    ecosystem: str
    message: str
    evidence: Mapping[str, Any] = field(default_factory=_empty_values)
    base_score: float = 1.0
    score: float = 0.0

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence", _freeze_dict(self.evidence))


@dataclass(frozen=True)
class DiffReport:
    diff: SBOMDiff
    findings: tuple[Finding, ...] = ()
    aggregate_score: float = 0.0
    decision: Decision = Decision.PASS
