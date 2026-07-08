"""Composite risk scoring for SBOM diff findings.

The composite score of a single finding is

    score = w_severity * w_detector * base_score

where ``base_score`` in [0, 1] is the per-finding confidence assigned by the
detector. Findings are aggregated in descending score order with a diminishing
factor ``1 / (1 + k * i)`` applied to the i-th finding (``k`` is the policy's
``diminishing_coefficient``), so a flood of minor findings cannot dominate.
"""

from __future__ import annotations

from sbom_watch.config import DEFAULT_POLICY, PolicyConfig
from sbom_watch.models import Decision, DiffReport, Finding, SBOMDiff

# Backwards-compatible module-level views of the default weights.
SEVERITY_WEIGHTS = dict(DEFAULT_POLICY.severity_weights)
DETECTOR_WEIGHTS = dict(DEFAULT_POLICY.detector_weights)


def score_finding(finding: Finding, config: PolicyConfig = DEFAULT_POLICY) -> float:
    base = config.severity_weight(finding.severity)
    detector_weight = config.detector_weight(finding.detector_type)
    # Clamp to [0, 1]: a detector-assigned confidence of 0.0 must stay 0.0
    # (a falsy check would silently promote it to full confidence).
    confidence = min(max(finding.base_score, 0.0), 1.0)
    return round(base * detector_weight * confidence, 2)


def score_findings(
    findings: tuple[Finding, ...], config: PolicyConfig = DEFAULT_POLICY
) -> tuple[tuple[Finding, ...], float]:
    scored: list[Finding] = []
    for f in findings:
        s = score_finding(f, config)
        scored.append(
            Finding(
                severity=f.severity,
                detector_type=f.detector_type,
                component_name=f.component_name,
                ecosystem=f.ecosystem,
                message=f.message,
                evidence=f.evidence,
                base_score=f.base_score,
                score=s,
            )
        )

    sorted_findings = tuple(sorted(scored, key=lambda f: f.score, reverse=True))
    aggregate = _aggregate_score(sorted_findings, config.diminishing_coefficient)
    return sorted_findings, aggregate


def _aggregate_score(findings: tuple[Finding, ...], coefficient: float = 0.3) -> float:
    if not findings:
        return 0.0

    total = 0.0
    for i, f in enumerate(findings):
        diminishing = 1.0 / (1.0 + coefficient * i)
        total += f.score * diminishing

    return round(total, 2)


def decide(aggregate_score: float, block_threshold: float = 15.0,
           review_threshold: float = 8.0, warn_threshold: float = 3.0) -> Decision:
    if aggregate_score >= block_threshold:
        return Decision.BLOCK
    if aggregate_score >= review_threshold:
        return Decision.REVIEW
    if aggregate_score >= warn_threshold:
        return Decision.WARN
    return Decision.PASS


def build_report(diff: SBOMDiff, findings: tuple[Finding, ...],
                 config: PolicyConfig = DEFAULT_POLICY) -> DiffReport:
    scored_findings, aggregate = score_findings(findings, config)
    decision = decide(
        aggregate,
        config.block_threshold,
        config.review_threshold,
        config.warn_threshold,
    )
    return DiffReport(
        diff=diff,
        findings=scored_findings,
        aggregate_score=aggregate,
        decision=decision,
    )


_DECISION_LABELS: dict[Decision, str] = {
    Decision.BLOCK: "ЗАБЛОКОВАНО (BLOCK)",
    Decision.REVIEW: "ПОТРІБЕН РЕВ'Ю (REVIEW)",
    Decision.WARN: "ПОПЕРЕДЖЕННЯ (WARN)",
    Decision.PASS: "ПРОЙДЕНО (PASS)",
}


def explain_decision(report: DiffReport, config: PolicyConfig = DEFAULT_POLICY) -> str:
    """Render a human-readable Ukrainian explanation of the risk decision.

    Lists every finding with its rank, raw score, diminishing factor and the
    resulting contribution, then the aggregate score and the threshold that
    produced the decision.
    """
    lines: list[str] = [
        f"Рішення: {_DECISION_LABELS[report.decision]}; "
        f"сукупний бал = {report.aggregate_score}",
    ]

    if not report.findings:
        lines.append("Знахідок немає — зміни вважаються безпечними.")
        return "\n".join(lines)

    for i, f in enumerate(report.findings):
        diminishing = round(1.0 / (1.0 + config.diminishing_coefficient * i), 3)
        contribution = round(f.score * diminishing, 2)
        lines.append(
            f"  [{i + 1}] {f.detector_type.value} / {f.component_name}: "
            f"серйозність={f.severity.value}, базовий бал={round(f.base_score, 2)}, "
            f"score={f.score}, коефіцієнт спадання={diminishing}, "
            f"внесок={contribution}"
        )

    threshold_note = {
        Decision.BLOCK: f"бал >= порога блокування ({config.block_threshold})",
        Decision.REVIEW: f"бал >= порога рев'ю ({config.review_threshold})",
        Decision.WARN: f"бал >= порога попередження ({config.warn_threshold})",
        Decision.PASS: f"бал < порога попередження ({config.warn_threshold})",
    }[report.decision]
    lines.append(f"Підстава рішення: {threshold_note}.")
    return "\n".join(lines)
