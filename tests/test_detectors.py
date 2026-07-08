"""Tests for all detectors."""

import pytest

from sbom_watch.detectors.cve_introduced import detect_cve_introduced
from sbom_watch.detectors.dependency_confusion import detect_dependency_confusion
from sbom_watch.detectors.new_maintainer import detect_new_maintainer
from sbom_watch.detectors.transitive_burst import detect_transitive_burst
from sbom_watch.detectors.typosquatting import _popular_packages, detect_typosquatting
from sbom_watch.detectors.young_package import detect_young_packages
from sbom_watch.models import (
    Advisory,
    Component,
    DetectorType,
    EnrichmentResult,
    SBOMDocument,
    SBOMFormat,
    SBOMMetadata,
    Severity,
    VersionChange,
)


class TestTyposquatting:
    @pytest.fixture(autouse=True)
    def _isolated_popular_cache(self):
        """Pin a known popular list AND restore the module cache afterwards,
        so these tests never leak state into other test modules."""
        saved = dict(_popular_packages)
        _popular_packages.clear()
        _popular_packages["pypi"] = ["requests", "flask", "django", "numpy", "pandas"]
        yield
        _popular_packages.clear()
        _popular_packages.update(saved)

    def test_detects_typosquat(self):
        comps = (Component(name="requets", version="1.0.0", ecosystem="pypi"),)
        findings = detect_typosquatting(comps, max_distance=2)
        assert len(findings) == 1
        assert findings[0].detector_type == DetectorType.TYPOSQUATTING
        assert "requets" in findings[0].message
        assert "requests" in findings[0].message

    def test_ignores_legitimate_package(self):
        comps = (Component(name="requests", version="2.31.0", ecosystem="pypi"),)
        findings = detect_typosquatting(comps, max_distance=2)
        assert len(findings) == 0

    def test_ignores_distant_name(self):
        comps = (Component(name="my-custom-lib", version="1.0.0", ecosystem="pypi"),)
        findings = detect_typosquatting(comps, max_distance=2)
        assert len(findings) == 0

    def test_critical_severity_for_distance_1(self):
        comps = (Component(name="reqests", version="1.0.0", ecosystem="pypi"),)
        findings = detect_typosquatting(comps, max_distance=2)
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL
        assert findings[0].base_score == 1.0

    def test_distance_2_is_high_with_reduced_base_score(self):
        # 'reqeusts' swaps the adjacent 'u' and 'e' -> Levenshtein distance 2.
        comps = (Component(name="reqeusts", version="1.0.0", ecosystem="pypi"),)
        findings = detect_typosquatting(comps, max_distance=2)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert findings[0].base_score == 0.7

    def test_case_variant_of_popular_is_not_a_typosquat(self):
        # 'Requests' normalizes to the popular 'requests' -> legitimate, no finding.
        comps = (Component(name="Requests", version="2.31.0", ecosystem="pypi"),)
        findings = detect_typosquatting(comps, max_distance=2)
        assert len(findings) == 0

    def test_reports_closest_popular_package_not_first_match(self):
        # An earlier distance-2 entry must not shadow a later distance-1 one:
        # candidate 'flasky' vs ['flack' (d=2), 'flasks' (d=1)].
        _popular_packages["pypi"] = ["flack", "flasks"]
        comps = (Component(name="flasky", version="1.0.0", ecosystem="pypi"),)
        findings = detect_typosquatting(comps, max_distance=2)
        assert len(findings) == 1
        # Must attribute to the *closest* name and score it CRITICAL (d=1),
        # not HIGH for the earlier d=2 entry.
        assert findings[0].evidence["popular_package"] == "flasks"
        assert findings[0].evidence["distance"] == 1
        assert findings[0].severity == Severity.CRITICAL


class TestYoungPackage:
    def test_detects_young_package(self):
        comps = (Component(name="new-pkg", version="0.1.0", ecosystem="npm"),)
        enrichments = {
            "npm:new-pkg": EnrichmentResult(
                component_name="new-pkg", ecosystem="npm",
                version="0.1.0", age_days=5, publish_date="2026-05-20",
            )
        }
        findings = detect_young_packages(comps, enrichments, max_age_days=30)
        assert len(findings) == 1
        assert findings[0].detector_type == DetectorType.YOUNG_PACKAGE
        assert findings[0].severity == Severity.MEDIUM
        # base_score decays linearly: 1 - 5/30 ~= 0.8333
        assert abs(findings[0].base_score - (1 - 5 / 30)) < 1e-3

    def test_detects_package_published_today_when_date_is_present(self):
        comps = (Component(name="just-published", version="0.1.0", ecosystem="npm"),)
        enrichments = {
            "npm:just-published": EnrichmentResult(
                component_name="just-published", ecosystem="npm",
                version="0.1.0", age_days=0, publish_date="2026-05-25T00:00:00Z",
            )
        }
        findings = detect_young_packages(comps, enrichments, max_age_days=30)
        assert len(findings) == 1

    def test_ignores_unknown_publication_date(self):
        comps = (Component(name="unknown-date", version="0.1.0", ecosystem="npm"),)
        enrichments = {
            "npm:unknown-date": EnrichmentResult(
                component_name="unknown-date", ecosystem="npm",
                version="0.1.0", age_days=0,
            )
        }
        findings = detect_young_packages(comps, enrichments, max_age_days=30)
        assert findings == []

    def test_ignores_old_package(self):
        comps = (Component(name="old-pkg", version="5.0.0", ecosystem="npm"),)
        enrichments = {
            "npm:old-pkg": EnrichmentResult(
                component_name="old-pkg", ecosystem="npm",
                version="5.0.0", age_days=365,
            )
        }
        findings = detect_young_packages(comps, enrichments, max_age_days=30)
        assert len(findings) == 0


class TestNewMaintainer:
    def test_detects_maintainer_change(self):
        vc = VersionChange(
            component_name="event-stream", ecosystem="npm",
            old_version="3.3.4", new_version="3.3.6",
            old_component=Component(name="event-stream", version="3.3.4", ecosystem="npm"),
            new_component=Component(name="event-stream", version="3.3.6", ecosystem="npm"),
        )
        old_e = {"npm:event-stream": EnrichmentResult(
            component_name="event-stream", ecosystem="npm", version="3.3.4",
            maintainers=("original-dev",), weekly_downloads=1_500_000,
        )}
        new_e = {"npm:event-stream": EnrichmentResult(
            component_name="event-stream", ecosystem="npm", version="3.3.6",
            maintainers=("original-dev", "attacker"), weekly_downloads=1_500_000,
        )}
        findings = detect_new_maintainer((vc,), old_e, new_e)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_ignores_low_traffic_package(self):
        vc = VersionChange(
            component_name="tiny-lib", ecosystem="npm",
            old_version="1.0.0", new_version="1.1.0",
            old_component=Component(name="tiny-lib", version="1.0.0", ecosystem="npm"),
            new_component=Component(name="tiny-lib", version="1.1.0", ecosystem="npm"),
        )
        old_e = {"npm:tiny-lib": EnrichmentResult(
            component_name="tiny-lib", ecosystem="npm", version="1.0.0",
            maintainers=("dev-a",), weekly_downloads=500,
        )}
        new_e = {"npm:tiny-lib": EnrichmentResult(
            component_name="tiny-lib", ecosystem="npm", version="1.1.0",
            maintainers=("dev-a", "dev-b"), weekly_downloads=500,
        )}
        # Maintainer changed but weekly downloads are below the activation floor.
        findings = detect_new_maintainer((vc,), old_e, new_e, downloads_threshold=10_000)
        assert len(findings) == 0

    def test_fires_with_reduced_confidence_when_downloads_unknown(self):
        # PyPI's JSON API has no download stats, so weekly_downloads is 0
        # ("unknown") for the whole ecosystem. Missing data must not silence
        # a maintainer takeover; it lowers confidence instead.
        vc = VersionChange(
            component_name="somepkg", ecosystem="pypi",
            old_version="1.0.0", new_version="1.0.1",
            old_component=Component(name="somepkg", version="1.0.0", ecosystem="pypi"),
            new_component=Component(name="somepkg", version="1.0.1", ecosystem="pypi"),
        )
        old_e = {"pypi:somepkg": EnrichmentResult(
            component_name="somepkg", ecosystem="pypi", version="1.0.0",
            maintainers=("original-dev",), weekly_downloads=0,
        )}
        new_e = {"pypi:somepkg": EnrichmentResult(
            component_name="somepkg", ecosystem="pypi", version="1.0.1",
            maintainers=("original-dev", "attacker"), weekly_downloads=0,
        )}
        findings = detect_new_maintainer((vc,), old_e, new_e, downloads_threshold=10_000)
        assert len(findings) == 1
        assert findings[0].base_score == 0.7

    def test_ignores_same_maintainers(self):
        vc = VersionChange(
            component_name="lodash", ecosystem="npm",
            old_version="4.17.20", new_version="4.17.21",
            old_component=Component(name="lodash", version="4.17.20", ecosystem="npm"),
            new_component=Component(name="lodash", version="4.17.21", ecosystem="npm"),
        )
        e = {"npm:lodash": EnrichmentResult(
            component_name="lodash", ecosystem="npm", version="4.17.21",
            maintainers=("jdalton",),
        )}
        findings = detect_new_maintainer((vc,), e, e)
        assert len(findings) == 0


class TestDependencyConfusion:
    def test_detects_internal_prefix(self):
        comps = (Component(name="@internal-co/utils", version="1.0.0", ecosystem="npm"),)
        findings = detect_dependency_confusion(comps, internal_prefixes=["@internal-co/"])
        assert len(findings) == 1
        assert findings[0].detector_type == DetectorType.DEPENDENCY_CONFUSION
        assert findings[0].severity == Severity.CRITICAL

    def test_detects_pattern_match(self):
        comps = (Component(name="mycompany-auth-lib", version="1.0.0", ecosystem="pypi"),)
        findings = detect_dependency_confusion(comps, internal_patterns=[r"mycompany-.*"])
        assert len(findings) == 1

    def test_ignores_public_package(self):
        comps = (Component(name="requests", version="2.31.0", ecosystem="pypi"),)
        findings = detect_dependency_confusion(comps, internal_prefixes=["@internal/"])
        assert len(findings) == 0


class TestCVEIntroduced:
    def test_detects_cve_in_added_component(self):
        comps = (Component(name="lodash", version="4.17.20", ecosystem="npm"),)
        enrichments = {
            "npm:lodash": EnrichmentResult(
                component_name="lodash", ecosystem="npm", version="4.17.20",
                advisories=(
                    Advisory(id="CVE-2021-23337", summary="Command injection in lodash",
                             severity=Severity.HIGH),
                ),
            )
        }
        findings = detect_cve_introduced(comps, (), enrichments)
        assert len(findings) == 1
        assert "CVE-2021-23337" in findings[0].message

    def test_ignores_already_known_cve(self):
        vc = VersionChange(
            component_name="pkg", ecosystem="npm",
            old_version="1.0", new_version="1.1",
            old_component=Component(name="pkg", version="1.0", ecosystem="npm"),
            new_component=Component(name="pkg", version="1.1", ecosystem="npm"),
        )
        adv = Advisory(id="CVE-2024-1234", summary="test", severity=Severity.MEDIUM)
        old_e = {"npm:pkg": EnrichmentResult(
            component_name="pkg", ecosystem="npm", version="1.0",
            advisories=(adv,),
        )}
        new_e = {"npm:pkg": EnrichmentResult(
            component_name="pkg", ecosystem="npm", version="1.1",
            advisories=(adv,),
        )}
        findings = detect_cve_introduced((), (vc,), new_e, old_e)
        assert len(findings) == 0


class TestTransitiveBurst:
    def _make_sbom(self, deps: dict[str, tuple[str, ...]]) -> SBOMDocument:
        return SBOMDocument(
            format=SBOMFormat.CYCLONEDX,
            spec_version="1.6",
            metadata=SBOMMetadata(),
            components=(),
            dependencies=deps,
        )

    def test_detects_burst_above_threshold(self):
        deps = {
            "pkg:pypi/mega-framework@1.0.0": ("dep-1", "dep-2", "dep-3"),
            "dep-1": ("dep-4", "dep-5", "dep-6"),
            "dep-2": ("dep-7", "dep-8", "dep-9"),
            "dep-3": ("dep-10", "dep-11", "dep-12"),
        }
        comp = Component(
            name="mega-framework", version="1.0.0",
            package_url="pkg:pypi/mega-framework@1.0.0", ecosystem="pypi",
        )
        findings = detect_transitive_burst((comp,), self._make_sbom(deps), threshold=5)
        assert len(findings) == 1
        assert findings[0].detector_type == DetectorType.TRANSITIVE_BURST
        assert findings[0].severity == Severity.MEDIUM

    def test_no_finding_below_threshold(self):
        deps = {"pkg:pypi/small@1.0.0": ("dep-1", "dep-2")}
        comp = Component(
            name="small", version="1.0.0",
            package_url="pkg:pypi/small@1.0.0", ecosystem="pypi",
        )
        findings = detect_transitive_burst((comp,), self._make_sbom(deps), threshold=10)
        assert len(findings) == 0

    def test_handles_cyclic_dependencies(self):
        deps = {
            "pkg:pypi/cyclic@1.0.0": ("dep-a",),
            "dep-a": ("dep-b",),
            "dep-b": ("dep-a",),
        }
        comp = Component(
            name="cyclic", version="1.0.0",
            package_url="pkg:pypi/cyclic@1.0.0", ecosystem="pypi",
        )
        findings = detect_transitive_burst((comp,), self._make_sbom(deps), threshold=10)
        assert len(findings) == 0

    def test_empty_dependencies(self):
        comp = Component(
            name="standalone", version="1.0.0",
            package_url="pkg:pypi/standalone@1.0.0", ecosystem="pypi",
        )
        findings = detect_transitive_burst((comp,), self._make_sbom({}), threshold=10)
        assert len(findings) == 0

    def test_resolves_graph_by_bom_ref_not_purl(self):
        # Real generators key the dependency graph by an arbitrary bom-ref,
        # not the purl. The detector must follow bom-ref.
        deps = {
            "uuid-root": ("uuid-1", "uuid-2", "uuid-3"),
            "uuid-1": ("uuid-4", "uuid-5", "uuid-6"),
        }
        comp = Component(
            name="mega", version="1.0.0",
            package_url="pkg:pypi/mega@1.0.0", ecosystem="pypi",
            bom_ref="uuid-root",
        )
        findings = detect_transitive_burst((comp,), self._make_sbom(deps), threshold=5)
        assert len(findings) == 1
        assert findings[0].evidence["transitive_count"] == 6

    def test_base_score_grows_with_excess(self):
        deps = {
            "pkg:pypi/mega@1.0.0": tuple(f"d{i}" for i in range(16)),
        }
        comp = Component(
            name="mega", version="1.0.0",
            package_url="pkg:pypi/mega@1.0.0", ecosystem="pypi",
        )
        findings = detect_transitive_burst((comp,), self._make_sbom(deps), threshold=10)
        assert len(findings) == 1
        # 16 transitives, threshold 10 -> min(1.0, 16/20) == 0.8: the score
        # must differentiate a mild burst from an extreme one.
        assert findings[0].base_score == 0.8

    def test_base_score_saturates_at_twice_threshold(self):
        deps = {
            "pkg:pypi/mega@1.0.0": tuple(f"d{i}" for i in range(25)),
        }
        comp = Component(
            name="mega", version="1.0.0",
            package_url="pkg:pypi/mega@1.0.0", ecosystem="pypi",
        )
        findings = detect_transitive_burst((comp,), self._make_sbom(deps), threshold=10)
        assert len(findings) == 1
        # 25 transitives, threshold 10 -> min(1.0, 25/20) == 1.0
        assert findings[0].base_score == 1.0
