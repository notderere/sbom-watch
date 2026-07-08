"""Tests for REST API and dashboard delivery."""

from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

from sbom_watch.api.app import app
from sbom_watch.cli import cli

SCENARIOS = Path(__file__).parents[1] / "experiments" / "scenarios"


def test_dashboard_loads_script_allowed_by_csp() -> None:
    response = TestClient(app).get("/")

    assert response.status_code == 200
    assert response.headers["content-security-policy"] == (
        "default-src 'self'; script-src 'self'; style-src 'self'"
    )
    assert '<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">' in response.text
    assert '<link rel="stylesheet" href="/assets/dashboard.css">' in response.text
    assert "<style>" not in response.text
    assert '<script src="/assets/dashboard.js" defer></script>' in response.text
    assert "<script>" not in response.text

    style_response = TestClient(app).get("/assets/dashboard.css")
    assert style_response.status_code == 200
    assert style_response.headers["content-type"].startswith("text/css")
    assert ".block" in style_response.text

    icon_response = TestClient(app).get("/assets/favicon.svg")
    assert icon_response.status_code == 200
    assert icon_response.headers["content-type"].startswith("image/svg+xml")

    script_response = TestClient(app).get("/assets/dashboard.js")
    assert script_response.status_code == 200
    assert script_response.headers["content-type"].startswith("text/javascript")
    assert "td.textContent = cell;" in script_response.text
    assert "td.innerHTML" not in script_response.text
    assert "function esc" not in script_response.text
    assert "String(d.project_name)" in script_response.text


def test_api_rejects_out_of_range_limits() -> None:
    client = TestClient(app)
    assert client.get("/api/diffs", params={"limit": 0}).status_code == 422
    assert client.get("/api/sboms", params={"limit": 501}).status_code == 422
    assert client.get("/api/findings", params={"limit": -5}).status_code == 422


def test_api_findings_unknown_diff_id_returns_empty_list() -> None:
    client = TestClient(app)
    response = client.get("/api/findings", params={"diff_id": 99_999_999})
    assert response.status_code == 200
    assert response.json() == []


def test_cli_stored_diff_is_available_through_dashboard_api() -> None:
    scenario = SCENARIOS / "scenario_01_typosquatting"

    with CliRunner().isolated_filesystem():
        result = CliRunner().invoke(
            cli,
            [
                "diff",
                str(scenario / "before.json"),
                str(scenario / "after.json"),
                "--skip-enrichment",
                "--store",
                "--format",
                "json",
            ],
        )

        assert result.exit_code == 1
        client = TestClient(app)
        diffs = client.get("/api/diffs").json()
        assert diffs[0]["decision"] == "block"
        assert diffs[0]["aggregate_score"] == 15.0

        findings = client.get("/api/findings", params={"diff_id": diffs[0]["id"]}).json()
        assert findings[0]["detector_type"] == "typosquatting"
        assert findings[0]["component_name"] == "requets"
