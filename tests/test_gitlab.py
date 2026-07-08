"""Tests for optional GitLab helper functions."""

import json
from pathlib import Path

import httpx
import pytest

from sbom_watch.gitlab_integration import ci_stage, mr_commenter
from sbom_watch.models import Decision, DetectorType, Finding, SBOMDiff, Severity
from sbom_watch.scoring.risk import build_report


class _FakeClient:
    def __init__(self, response: httpx.Response) -> None:
        self.response = response
        self.last_url = ""
        self.last_headers: dict[str, str] = {}
        self.last_json: dict[str, str] = {}

    async def __aenter__(self) -> "_FakeClient":
        return self

    async def __aexit__(self, *args: object) -> None:
        del args

    async def get(self, url: str, headers: dict[str, str]) -> httpx.Response:
        self.last_url = url
        self.last_headers = headers
        return self.response

    async def post(
        self, url: str, headers: dict[str, str], json: dict[str, str]
    ) -> httpx.Response:
        self.last_url = url
        self.last_headers = headers
        self.last_json = json
        return self.response


def _blocked_report():
    return build_report(
        SBOMDiff(),
        (
            Finding(
                severity=Severity.CRITICAL,
                detector_type=DetectorType.TYPOSQUATTING,
                component_name="bad|name",
                ecosystem="npm",
                message="<risk>",
            ),
        ),
    )


@pytest.mark.asyncio
async def test_baseline_fetch_validates_location_and_returns_artifact(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _FakeClient(httpx.Response(200, text='{"bomFormat":"CycloneDX"}'))
    monkeypatch.setattr(ci_stage.httpx, "AsyncClient", lambda timeout: client)

    result = await ci_stage.get_baseline_sbom(
        "17", "main", "sbom.json", "https://gitlab.example/", "token"
    )

    assert result == '{"bomFormat":"CycloneDX"}'
    assert "/projects/17/jobs/artifacts/main/raw/sbom.json" in client.last_url
    assert client.last_headers == {"PRIVATE-TOKEN": "token"}
    with pytest.raises(ValueError):
        await ci_stage.get_baseline_sbom("x", "main", "sbom.json", "https://gitlab.example", "t")
    with pytest.raises(ValueError):
        await ci_stage.get_baseline_sbom("1", "main", "../sbom.json", "https://gitlab.example", "t")


def test_ci_environment_sarif_levels_and_decisions(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CI_PROJECT_ID", "8")
    monkeypatch.setenv("CI_DEFAULT_BRANCH", "trunk")
    monkeypatch.setenv("CI_JOB_TOKEN", "job-token")
    assert ci_stage.gitlab_env()["default_branch"] == "trunk"
    assert ci_stage.gitlab_env()["token"] == "job-token"

    target = tmp_path / "report.sarif"
    ci_stage.write_sarif(
        [{"detector_type": "typosquatting", "severity": "critical", "message": "risk"}],
        target,
    )
    sarif = json.loads(target.read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["level"] == "error"
    assert ci_stage._sarif_level("info") == "note"
    assert ci_stage._sarif_level("unlisted") == "warning"

    for decision in Decision:
        with pytest.raises(SystemExit) as exit_info:
            ci_stage.exit_with_decision(decision)
        assert exit_info.value.code == (1 if decision == Decision.BLOCK else 0)


def test_escape_md_neutralizes_backticks_and_newlines() -> None:
    # Backticks and newlines from attacker-influenced package names must not
    # break out of the markdown table cell.
    assert (
        mr_commenter._escape_md("evil`code`\r\nnext|row")
        == "evil\\`code\\`  next\\|row"
    )


@pytest.mark.asyncio
async def test_merge_request_comment_escapes_findings_and_posts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = _blocked_report()
    body = mr_commenter._format_comment(report)
    assert "bad\\|name" in body
    assert "&lt;risk&gt;" in body

    client = _FakeClient(httpx.Response(201))
    monkeypatch.setattr(mr_commenter.httpx, "AsyncClient", lambda timeout: client)
    posted = await mr_commenter.post_mr_comment(
        report, "17", "4", "https://gitlab.example", "secret"
    )

    assert posted is True
    assert "/projects/17/merge_requests/4/notes" in client.last_url
    assert "sbom-watch Report" in client.last_json["body"]
    with pytest.raises(ValueError):
        await mr_commenter.post_mr_comment(
            report, "not-numeric", "4", "https://gitlab.example", "secret"
        )
