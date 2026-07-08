"""Tests for policy configuration loading."""

import pytest

from sbom_watch.config import DEFAULT_POLICY, PolicyConfig, load_policy
from sbom_watch.models import DetectorType, Severity


def test_default_policy_weights():
    assert DEFAULT_POLICY.severity_weight(Severity.CRITICAL) == 10.0
    assert DEFAULT_POLICY.detector_weight(DetectorType.TYPOSQUATTING) == 1.5
    assert DEFAULT_POLICY.detector_weight(DetectorType.TRANSITIVE_BURST) == 0.8
    assert DEFAULT_POLICY.block_threshold == 15.0
    assert DEFAULT_POLICY.diminishing_coefficient == 0.3


def test_load_policy_none_returns_default():
    assert load_policy(None) is DEFAULT_POLICY


def test_load_policy_from_yaml(tmp_path):
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "block_threshold: 20.0\n"
        "internal_prefixes: ['@acme/']\n"
        "transitive_threshold: 5\n",
        encoding="utf-8",
    )
    config = load_policy(policy_file)
    assert config.block_threshold == 20.0
    assert config.internal_prefixes == ("@acme/",)
    assert config.transitive_threshold == 5
    # Unspecified keys keep their defaults.
    assert config.detector_weight(DetectorType.TYPOSQUATTING) == 1.5


def test_load_policy_rejects_unknown_keys(tmp_path):
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text("totally_unknown_key: 1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_policy(policy_file)


def test_load_policy_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_policy(tmp_path / "does-not-exist.yaml")


def test_load_policy_empty_file_returns_default(tmp_path):
    policy_file = tmp_path / "empty.yaml"
    policy_file.write_text("", encoding="utf-8")
    assert load_policy(policy_file) == DEFAULT_POLICY


def test_rejects_inverted_thresholds():
    # A policy.yaml with review above block would silently disable blocking;
    # it must fail fast at load time.
    with pytest.raises(ValueError, match="block >= review >= warn"):
        PolicyConfig(block_threshold=5.0, review_threshold=8.0, warn_threshold=3.0)


def test_rejects_negative_detector_params():
    with pytest.raises(ValueError, match="transitive_threshold"):
        PolicyConfig(transitive_threshold=0)


def test_rejects_invalid_internal_pattern_regex():
    with pytest.raises(ValueError, match="internal_patterns"):
        PolicyConfig(internal_patterns=("[unclosed",))


def test_repository_policy_yaml_is_valid():
    """The committed policy.yaml must load and match the documented defaults."""
    from pathlib import Path

    repo_policy = Path(__file__).parent.parent / "policy.yaml"
    config = load_policy(repo_policy)
    assert isinstance(config, PolicyConfig)
    assert config.block_threshold == DEFAULT_POLICY.block_threshold
    assert config.severity_weights == DEFAULT_POLICY.severity_weights
