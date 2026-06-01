"""Tests for GitLab-compatible CLI report generation."""

import json
from pathlib import Path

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
