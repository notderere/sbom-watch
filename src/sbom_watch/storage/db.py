"""Database session and engine management."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from sbom_watch.models import DiffReport
from sbom_watch.storage.models import Base, StoredDiff, StoredFinding

_engine = None
_session_factory: sessionmaker[Session] | None = None


def init_db(url: str = "sqlite:///sbom_watch.db") -> None:
    global _engine, _session_factory
    _engine = create_engine(url)
    _session_factory = sessionmaker(bind=_engine)
    Base.metadata.create_all(_engine)


@contextmanager
def get_session() -> Generator[Session, None, None]:
    if _session_factory is None:
        init_db()
    if _session_factory is None:
        raise RuntimeError("Database not initialized: call init_db() first")
    session = _session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def store_diff_report(
    report: DiffReport,
    *,
    project_name: str,
    old_version: str,
    new_version: str,
) -> int:
    """Persist a completed analysis report for retrieval through the REST API."""
    with get_session() as session:
        stored_diff = StoredDiff(
            project_name=project_name,
            old_version=old_version,
            new_version=new_version,
            added_count=len(report.diff.added),
            removed_count=len(report.diff.removed),
            changed_count=len(report.diff.version_changes) + len(report.diff.metadata_changes),
            aggregate_score=report.aggregate_score,
            decision=report.decision.value,
        )
        session.add(stored_diff)
        session.flush()

        for finding in report.findings:
            session.add(
                StoredFinding(
                    diff_id=stored_diff.id,
                    severity=finding.severity.value,
                    detector_type=finding.detector_type.value,
                    component_name=finding.component_name,
                    ecosystem=finding.ecosystem,
                    message=finding.message,
                    score=finding.score,
                    evidence=dict(finding.evidence),
                )
            )

        session.commit()
        return stored_diff.id
