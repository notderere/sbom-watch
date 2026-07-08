"""Tests for risk scoring."""

from sbom_watch.models import (
    Decision,
    DetectorType,
    Finding,
    SBOMDiff,
    Severity,
)
from sbom_watch.scoring.risk import (
    build_report,
    decide,
    explain_decision,
    score_finding,
    score_findings,
)


def test_score_applies_base_score():
    # young_package: MEDIUM(4.0) * weight(1.0) * base_score(0.8333) ~= 3.33
    f = Finding(
        severity=Severity.MEDIUM,
        detector_type=DetectorType.YOUNG_PACKAGE,
        component_name="super-fast-logger",
        ecosystem="npm",
        message="young",
        base_score=1 - 5 / 30,
    )
    assert score_finding(f) == 3.33


def test_zero_base_score_stays_zero():
    # A detector-assigned confidence of 0.0 must not be silently promoted to
    # full confidence by a falsy check.
    f = Finding(
        severity=Severity.CRITICAL,
        detector_type=DetectorType.TYPOSQUATTING,
        component_name="x",
        ecosystem="npm",
        message="zero confidence",
        base_score=0.0,
    )
    assert score_finding(f) == 0.0


def test_out_of_range_base_score_is_clamped():
    f = Finding(
        severity=Severity.MEDIUM,
        detector_type=DetectorType.YOUNG_PACKAGE,
        component_name="x",
        ecosystem="npm",
        message="overconfident",
        base_score=3.5,
    )
    # MEDIUM(4.0) * weight(1.0) * clamp(3.5 -> 1.0)
    assert score_finding(f) == 4.0


def test_base_score_defaults_to_one():
    f = Finding(
        severity=Severity.CRITICAL,
        detector_type=DetectorType.DEPENDENCY_CONFUSION,
        component_name="@internal/x",
        ecosystem="npm",
        message="depconf",
    )
    assert f.base_score == 1.0
    assert score_finding(f) == 15.0  # 10 * 1.5 * 1.0


def test_explain_decision_lists_findings_in_ukrainian():
    diff = SBOMDiff()
    findings = (
        Finding(severity=Severity.CRITICAL, detector_type=DetectorType.TYPOSQUATTING,
                component_name="requets", ecosystem="pypi", message="typo"),
    )
    report = build_report(diff, findings)
    text = explain_decision(report)
    assert "BLOCK" in text
    assert "requets" in text
    assert "typosquatting" in text


def test_explain_decision_handles_empty():
    report = build_report(SBOMDiff(), ())
    text = explain_decision(report)
    assert "PASS" in text


def test_score_critical_typosquatting():
    f = Finding(
        severity=Severity.CRITICAL,
        detector_type=DetectorType.TYPOSQUATTING,
        component_name="requets",
        ecosystem="pypi",
        message="test",
    )
    score = score_finding(f)
    assert score == 15.0  # 10.0 * 1.5


def test_score_medium_transitive():
    f = Finding(
        severity=Severity.MEDIUM,
        detector_type=DetectorType.TRANSITIVE_BURST,
        component_name="big-lib",
        ecosystem="npm",
        message="test",
    )
    score = score_finding(f)
    assert score == 3.2  # 4.0 * 0.8


def test_score_findings_sorted():
    findings = (
        Finding(severity=Severity.LOW, detector_type=DetectorType.YOUNG_PACKAGE,
                component_name="a", ecosystem="npm", message="low"),
        Finding(severity=Severity.CRITICAL, detector_type=DetectorType.TYPOSQUATTING,
                component_name="b", ecosystem="pypi", message="critical"),
    )
    scored, aggregate = score_findings(findings)
    assert scored[0].score > scored[1].score
    assert aggregate > 0


def test_decide_pass():
    assert decide(0.0) == Decision.PASS
    assert decide(2.9) == Decision.PASS


def test_decide_warn():
    assert decide(3.0) == Decision.WARN
    assert decide(7.9) == Decision.WARN


def test_decide_review():
    assert decide(8.0) == Decision.REVIEW
    assert decide(14.9) == Decision.REVIEW


def test_decide_block():
    assert decide(15.0) == Decision.BLOCK
    assert decide(100.0) == Decision.BLOCK


def test_build_report():
    diff = SBOMDiff()
    findings = (
        Finding(severity=Severity.CRITICAL, detector_type=DetectorType.TYPOSQUATTING,
                component_name="requets", ecosystem="pypi", message="typosquat"),
    )
    report = build_report(diff, findings)
    assert report.aggregate_score > 0
    assert report.decision == Decision.BLOCK
    assert len(report.findings) == 1
    assert report.findings[0].score > 0


def test_empty_report():
    diff = SBOMDiff()
    report = build_report(diff, ())
    assert report.aggregate_score == 0.0
    assert report.decision == Decision.PASS
