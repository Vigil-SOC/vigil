"""Fixtures for the findings-data tests: an optional real Postgres.

Tests that need SQL run against a Postgres named by ``VIGIL_TEST_PG_DSN``
(``postgresql+psycopg2://...``) and are skipped without it. The fixture builds
the schema from the models and empties the tables between tests.
"""

from __future__ import annotations

from contextlib import contextmanager

import pytest
from findings_synthetic import PG_DSN

# --- Postgres ---------------------------------------------------------------


class _Manager:
    def __init__(self, factory):
        self._factory = factory

    @contextmanager
    def session_scope(self):
        session = self._factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()


@pytest.fixture(scope="session")
def pg_engine():
    if not PG_DSN:
        pytest.skip("VIGIL_TEST_PG_DSN is not set")
    from sqlalchemy import create_engine, text

    from core.storage.models import Base

    engine = create_engine(PG_DSN)
    with engine.begin() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


_TABLES = (
    "finding_mitre_predictions",
    "case_findings",
    "case_closure_info",
    "cases",
    "teams",
    "findings",
    "ip_exclusions",
    "federation_sources",
    "user_preferences",
)


@pytest.fixture
def pg(pg_engine, monkeypatch):
    """A session factory on the test database, wired into the modules under test."""
    from sqlalchemy import text
    from sqlalchemy.orm import sessionmaker

    with pg_engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {', '.join(_TABLES)} CASCADE"))
    factory = sessionmaker(bind=pg_engine, expire_on_commit=False)
    manager = _Manager(factory)
    for module in (
        "core.findings.arrival_counts",
        "core.findings.source_profile",
        "core.reporting.exports",
    ):
        monkeypatch.setattr(f"{module}.get_db_manager", lambda: manager)
    return factory
