"""Tests for CVSS v3.x base-score parsing."""

from sbom_watch.enrichers.cvss import cvss_base_score


def test_critical_vector():
    # CVSS:3.1 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H == 9.8 (CRITICAL)
    score = cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8


def test_lodash_command_injection_vector():
    # CVE-2021-23337 (lodash) official NVD vector == 7.2 (HIGH)
    score = cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H")
    assert score == 7.2


def test_scope_changed_vector():
    score = cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert score is not None
    assert 4.0 <= score < 7.0


def test_none_impact_returns_zero():
    score = cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
    assert score == 0.0


def test_cvss_30_supported():
    score = cvss_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert score == 9.8


def test_non_cvss3_returns_none():
    assert cvss_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H") is None
    assert cvss_base_score("not-a-vector") is None
    assert cvss_base_score("7.5") is None


def test_malformed_vector_returns_none():
    assert cvss_base_score("CVSS:3.1/AV:X/AC:L") is None
