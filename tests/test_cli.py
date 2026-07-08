"""Tests for CLI commands."""

import json
from pathlib import Path

from click.testing import CliRunner

from sbom_watch.cli import cli

FIXTURES = Path(__file__).parent / "fixtures"


class TestIngestCommand:
    def test_ingest_stores_sbom(self, tmp_path):
        runner = CliRunner()
        result = runner.invoke(cli, ["ingest", str(FIXTURES / "sbom_v1.json")])
        assert result.exit_code == 0
        assert "Ingested SBOM" in result.output

    def test_ingest_rejects_nonexistent_file(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["ingest", "/nonexistent/path.json"])
        assert result.exit_code != 0


class TestDiffCommand:
    def test_diff_text_output(self):
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
        ])
        assert result.exit_code == 1
        assert "BLOCK" in result.output

    def test_diff_json_output(self):
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
            "--format", "json",
        ])
        assert result.exit_code == 1
        data = json.loads(result.output)
        assert data["decision"] == "block"
        assert data["aggregate_score"] == 15.0
        assert len(data["findings"]) >= 1

    def test_diff_json_with_store(self):
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
            "--format", "json",
            "--store",
        ])
        assert result.exit_code == 1
        data = json.loads(result.output)
        assert "stored_diff_id" in data
        assert isinstance(data["stored_diff_id"], int)

    def test_diff_identical_sboms_pass(self):
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v1.json"),
            "--skip-enrichment",
        ])
        assert result.exit_code == 0
        assert "PASS" in result.output

    def test_diff_with_internal_prefix(self):
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
            "--internal-prefix", "colorama",
            "--format", "json",
        ])
        assert result.exit_code == 1
        data = json.loads(result.output)
        detectors = [f["detector"] for f in data["findings"]]
        assert "dependency_confusion" in detectors

    def test_diff_policy_flag_changes_decision(self, tmp_path):
        # A permissive policy must downgrade the same findings from BLOCK.
        policy = tmp_path / "policy.yaml"
        policy.write_text("block_threshold: 50.0\n", encoding="utf-8")
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
            "--format", "json",
            "--policy", str(policy),
        ])
        assert result.exit_code == 0  # decision is REVIEW; default fail-on is block
        data = json.loads(result.output)
        assert data["decision"] == "review"

    def test_diff_fail_on_warn_fails_for_review(self, tmp_path):
        policy = tmp_path / "policy.yaml"
        policy.write_text("block_threshold: 50.0\n", encoding="utf-8")
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
            "--format", "json",
            "--policy", str(policy),
            "--fail-on", "warn",
        ])
        assert result.exit_code == 1

    def test_diff_invalid_policy_fails_cleanly(self, tmp_path):
        policy = tmp_path / "policy.yaml"
        policy.write_text("block_threshold: 1.0\nreview_threshold: 8.0\n", encoding="utf-8")
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
            "--policy", str(policy),
        ])
        assert result.exit_code != 0
        assert "Invalid policy file" in result.output
        assert "Traceback" not in result.output

    def test_diff_malformed_sbom_fails_cleanly(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(bad),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
        ])
        assert result.exit_code != 0
        assert "Cannot parse SBOM" in result.output
        assert "Traceback" not in result.output

    def test_diff_oversized_sbom_rejected(self, tmp_path, monkeypatch):
        import sbom_watch.cli as cli_module

        monkeypatch.setattr(cli_module, "MAX_SBOM_BYTES", 10)
        runner = CliRunner()
        result = runner.invoke(cli, [
            "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
        ])
        assert result.exit_code != 0
        assert "50 MB limit" in result.output or "limit" in result.output


class TestCiDiffCommand:
    def test_ci_diff_text(self):
        runner = CliRunner()
        result = runner.invoke(cli, [
            "ci", "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
        ])
        assert result.exit_code == 1

    def test_ci_diff_sarif_output(self, tmp_path):
        sarif_path = tmp_path / "out.sarif"
        runner = CliRunner()
        result = runner.invoke(cli, [
            "ci", "diff",
            str(FIXTURES / "sbom_v1.json"),
            str(FIXTURES / "sbom_v2.json"),
            "--skip-enrichment",
            "--format", "sarif",
            "--output", str(sarif_path),
        ])
        assert result.exit_code == 1
        assert sarif_path.exists()
        sarif = json.loads(sarif_path.read_text())
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) >= 1


class TestMonitorCommand:
    def test_monitor_start_prints_config_message(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["monitor", "start"])
        assert result.exit_code == 0
        assert "configure" in result.output.lower() or "yml" in result.output.lower()
