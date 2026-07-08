"""Database session and engine management."""

from __future__ import annotations

import os
import threading
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sbom_watch.models import DiffReport
from sbom_watch.storage.models import Base, StoredDiff, StoredFinding

DEFAULT_DB_URL = "sqlite:///sbom_watch.db"

_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None
_init_lock = threading.Lock()


def default_db_url() -> str:
    """Database URL from the SBOM_WATCH_DB environment variable, or the
    default SQLite file in the current working directory."""
    return os.environ.get("SBOM_WATCH_DB", DEFAULT_DB_URL)


def init_db(url: str | None = None) -> None:
    """(Re)configure the engine and create the schema.

    An explicit call always rebuilds the engine (disposing any previous
    connection pool) so CLI entry points can repoint storage safely.
    """
    with _init_lock:
        _configure(url or default_db_url())


def _configure(url: str) -> None:
    global _engine, _session_factory
    if _engine is not None:
        # Never leak the previous pool's connections on re-init.
        _engine.dispose()

    kwargs: dict[str, Any] = {}
    if url.startswith("sqlite"):
        # FastAPI serves requests from a threadpool; SQLite connections are
        # created on the main thread and must be usable from workers.
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url or url in ("sqlite://", "sqlite:///"):
            # Each new connection to :memory: is a fresh empty database;
            # a single shared connection keeps the schema visible.
            kwargs["poolclass"] = StaticPool

    engine = create_engine(url, **kwargs)
    _engine = engine
    _session_factory = sessionmaker(bind=engine)
    Base.metadata.create_all(engine)


def _ensure_session_factory() -> sessionmaker[Session]:
    factory = _session_factory
    if factory is not None:
        return factory
    with _init_lock:
        # Double-checked: another thread may have initialized while we waited.
        if _session_factory is None:
            _configure(default_db_url())
        factory = _session_factory
    if factory is None:  # pragma: no cover - _configure always sets it
        raise RuntimeError("Database not initialized: call init_db() first")
    return factory


@contextmanager
def get_session() -> Generator[Session, None, None]:
    session = _ensure_session_factory()()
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
