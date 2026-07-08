"""Tests for storage engine management and datetime round-tripping."""

from pathlib import Path

import pytest

from sbom_watch.models import Decision, DiffReport, SBOMDiff
from sbom_watch.storage import db as db_module
from sbom_watch.storage.models import StoredDiff


def _empty_report() -> DiffReport:
    return DiffReport(
        diff=SBOMDiff(), findings=(), aggregate_score=0.0, decision=Decision.PASS
    )


def test_db_url_env_var_and_aware_datetime_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "watch.db"
    monkeypatch.setenv("SBOM_WATCH_DB", f"sqlite:///{db_file}")
    db_module.init_db()

    diff_id = db_module.store_diff_report(
        _empty_report(), project_name="proj", old_version="1", new_version="2"
    )

    # The env var must be honored (no sbom_watch.db in the cwd).
    assert db_file.exists()

    with db_module.get_session() as session:
        row = session.get(StoredDiff, diff_id)
        assert row is not None
        # SQLite drops tzinfo; UTCDateTime must re-attach UTC so API
        # isoformat() output carries the offset.
        assert row.created_at.tzinfo is not None
        assert row.created_at.isoformat().endswith("+00:00")


def test_in_memory_db_keeps_schema_across_sessions() -> None:
    db_module.init_db("sqlite:///:memory:")
    try:
        diff_id = db_module.store_diff_report(
            _empty_report(), project_name="mem", old_version="1", new_version="2"
        )
        with db_module.get_session() as session:
            assert session.get(StoredDiff, diff_id) is not None
    finally:
        # Repoint the module-global engine away from the shared in-memory DB
        # so later tests fall back to their own default.
        db_module.init_db()
