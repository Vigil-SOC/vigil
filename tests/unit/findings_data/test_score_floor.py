"""A score floor hides low scores, never findings no source scored."""

import pytest
from findings_synthetic import insert_findings, mixed, needs_pg
from sqlalchemy.dialects import postgresql

from core.storage.score_floor import anomaly_score_floor, passes_score_floor
from core.storage.service import _finding_filters


def _sql(clause) -> str:
    return str(
        clause.compile(
            dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}
        )
    )


def test_no_floor_is_no_clause():
    assert anomaly_score_floor(None) is None
    assert anomaly_score_floor(None, include_unscored=False) is None


def test_floor_keeps_unscored_by_default():
    sql = _sql(anomaly_score_floor(0.5))
    assert "anomaly_score IS NULL" in sql
    assert "anomaly_score >= 0.5" in sql


def test_floor_can_ask_for_scored_findings_only():
    sql = _sql(anomaly_score_floor(0.5, include_unscored=False))
    assert "IS NULL" not in sql
    assert "anomaly_score >= 0.5" in sql


@pytest.mark.parametrize(
    "score, floor, include, kept",
    [
        (None, 0.5, True, True),
        (None, 0.5, False, False),
        (0.49, 0.5, True, False),
        (0.5, 0.5, True, True),
        (0.0, None, False, True),
        (0.0, 0.0, False, True),
    ],
)
def test_python_floor_matches_the_sql_rule(score, floor, include, kept):
    assert passes_score_floor(score, floor, include) is kept


def test_every_findings_read_takes_the_same_floor():
    default = _sql(_finding_filters(min_anomaly_score=0.7)[0])
    strict = _sql(_finding_filters(min_anomaly_score=0.7, include_unscored=False)[0])
    assert "IS NULL" in default
    assert "IS NULL" not in strict


def test_routes_take_the_floor():
    """The summary, timeline, triage and overview routes all accept the floor."""
    import inspect

    from core.api.v1.findings_router import get_findings, get_findings_summary
    from services.api.routers.overview import get_overview
    from services.api.routers.timeline import get_timeline_range
    from services.api.routers.triage import get_triage

    for handler in (
        get_findings,
        get_findings_summary,
        get_overview,
        get_timeline_range,
        get_triage,
    ):
        params = inspect.signature(handler).parameters
        assert "min_anomaly_score" in params, handler.__name__
        assert params["include_unscored"].default.default is True, handler.__name__


def test_agent_tool_keeps_its_frozen_meaning(monkeypatch):
    """The MCP list_findings floor stays "scored at or above it"."""
    from core.agents import tool_registry

    seen = {}

    class _Data:
        def count_findings(self, **filters):
            seen.update(filters)
            return 0

        def get_findings(self, **kwargs):
            return []

    monkeypatch.setattr(tool_registry, "_data", lambda: _Data())
    tool_registry.list_findings(min_anomaly_score=0.8)
    assert seen["include_unscored"] is False


@needs_pg
def test_summary_counts_unscored_alerts_under_a_floor(pg, monkeypatch):
    from core.storage.service import DatabaseService

    insert_findings(pg, mixed())
    service = DatabaseService.__new__(DatabaseService)

    class _Manager:
        def session_scope(self):
            from contextlib import contextmanager

            @contextmanager
            def scope():
                session = pg()
                try:
                    yield session
                    session.commit()
                finally:
                    session.close()

            return scope()

    service.db_manager = _Manager()
    # loglm scores 0.0123…, 0.1123…, …, 0.4123…; three rule alerts are unscored
    kept = service.summarize_findings(min_anomaly_score=0.3)
    assert kept["total"] == 2 + 3
    assert kept["by_data_source"] == {"siem_a": 2, "loglm": 2, "edr_b": 1}
    scored_only = service.summarize_findings(
        min_anomaly_score=0.3, include_unscored=False
    )
    assert scored_only["total"] == 2
    assert service.count_findings(min_anomaly_score=0.3) == 5
    assert len(service.get_findings(min_anomaly_score=0.3, include_unscored=False)) == 2
