"""Tests for GitLab-compatible CLI report generation."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from sbom_watch.cli import cli

SCENARIOS = Path(__file__).parents[1] / "experiments" / "scenarios"


def test_ci_diff_writes_sarif_from_pipeline_findings(tmp_path: Path) -> None:
    report_path = tmp_path / "sbom-watch.sarif"
    scenario = SCENARIOS / "scenario_01_typosquatting"

    result = CliRunner().invoke(
        cli,
        [
            "ci",
            "diff",
            str(scenario / "before.json"),
            str(scenario / "after.json"),
            "--skip-enrichment",
            "--format",
            "sarif",
            "--output",
            str(report_path),
        ],
    )

    assert result.exit_code == 1
    sarif = json.loads(report_path.read_text(encoding="utf-8"))
    results = sarif["runs"][0]["results"]
    assert results[0]["ruleId"] == "typosquatting"
    assert results[0]["level"] == "error"
    # Richer SARIF: rules catalog, real version, per-finding fingerprint.
    driver = sarif["runs"][0]["tool"]["driver"]
    assert any(rule["id"] == "typosquatting" for rule in driver["rules"])
    from sbom_watch import __version__

    assert driver["version"] == __version__
    assert "sbomWatch/finding" in results[0]["partialFingerprints"]


def test_ci_diff_json_format_prints_report_to_stdout() -> None:
    scenario = SCENARIOS / "scenario_01_typosquatting"

    result = CliRunner().invoke(
        cli,
        [
            "ci",
            "diff",
            str(scenario / "before.json"),
            str(scenario / "after.json"),
            "--skip-enrichment",
            "--format",
            "json",
        ],
    )

    assert result.exit_code == 1
    # The JSON payload must actually be printed (this format used to be
    # accepted and silently discarded).
    json_start = result.output.index("{")
    json_end = result.output.rindex("}") + 1
    payload = json.loads(result.output[json_start:json_end])
    assert payload["decision"] == "block"
    assert payload["findings"][0]["detector"] == "typosquatting"


def test_ci_diff_sarif_without_output_goes_to_stdout() -> None:
    scenario = SCENARIOS / "scenario_01_typosquatting"

    result = CliRunner().invoke(
        cli,
        [
            "ci",
            "diff",
            str(scenario / "before.json"),
            str(scenario / "after.json"),
            "--skip-enrichment",
            "--format",
            "sarif",
        ],
    )

    assert result.exit_code == 1
    json_start = result.output.index("{")
    json_end = result.output.rindex("}") + 1
    sarif = json.loads(result.output[json_start:json_end])
    assert sarif["runs"][0]["results"][0]["ruleId"] == "typosquatting"


def test_ci_diff_comment_posts_to_merge_request(
    monkeypatch: "pytest.MonkeyPatch",
) -> None:
    scenario = SCENARIOS / "scenario_01_typosquatting"
    monkeypatch.setenv("CI_PROJECT_ID", "17")
    monkeypatch.setenv("CI_MERGE_REQUEST_IID", "4")
    monkeypatch.setenv("GITLAB_TOKEN", "secret")

    calls: dict[str, object] = {}

    async def _fake_post(report, project_id, mr_iid, gitlab_url, token):
        calls["project_id"] = project_id
        calls["mr_iid"] = mr_iid
        calls["decision"] = report.decision.value
        return True

    from sbom_watch.gitlab_integration import mr_commenter

    monkeypatch.setattr(mr_commenter, "post_mr_comment", _fake_post)

    result = CliRunner().invoke(
        cli,
        [
            "ci",
            "diff",
            str(scenario / "before.json"),
            str(scenario / "after.json"),
            "--skip-enrichment",
            "--comment",
        ],
    )

    assert result.exit_code == 1
    assert "Posted MR comment" in result.output
    assert calls == {"project_id": "17", "mr_iid": "4", "decision": "block"}


def test_ci_diff_comment_skips_outside_merge_request(
    monkeypatch: "pytest.MonkeyPatch",
) -> None:
    scenario = SCENARIOS / "scenario_01_typosquatting"
    monkeypatch.delenv("CI_MERGE_REQUEST_IID", raising=False)

    result = CliRunner().invoke(
        cli,
        [
            "ci",
            "diff",
            str(scenario / "before.json"),
            str(scenario / "after.json"),
            "--skip-enrichment",
            "--comment",
        ],
    )

    # Missing MR context must not crash or change the exit semantics.
    assert result.exit_code == 1
    assert "skipping" in result.output


def test_ci_diff_fail_on_review_blocks_review_decisions(tmp_path: Path) -> None:
    """--fail-on review must turn a REVIEW decision into a failing job."""
    scenario = SCENARIOS / "scenario_01_typosquatting"
    # Raise the block threshold so this scenario lands on REVIEW instead.
    policy = tmp_path / "policy.yaml"
    policy.write_text("block_threshold: 50.0\n", encoding="utf-8")

    args = [
        "ci",
        "diff",
        str(scenario / "before.json"),
        str(scenario / "after.json"),
        "--skip-enrichment",
        "--policy",
        str(policy),
    ]

    default_run = CliRunner().invoke(cli, args)
    assert "REVIEW" in default_run.output
    assert default_run.exit_code == 0  # default --fail-on block

    strict_run = CliRunner().invoke(cli, [*args, "--fail-on", "review"])
    assert strict_run.exit_code == 1
