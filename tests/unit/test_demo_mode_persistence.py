"""Demo mode uses platform Postgres, independent of the state volume."""

import json
import os
import uuid
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool
from sqlalchemy.schema import CreateSchema, DropSchema

from core.config import get_settings, is_demo_mode
from core.storage import demo_mode
from core.storage.models import ConfigAuditLog, SystemConfig
from services.api.routers import config


@pytest.mark.parametrize("enabled", [True, False])
def test_explicit_demo_env_never_reads_postgres(monkeypatch, enabled):
    monkeypatch.setenv("DEMO_MODE", str(enabled).lower())
    get_settings.cache_clear()

    def unexpected_read():
        pytest.fail("an explicit DEMO_MODE must take precedence without a DB read")

    monkeypatch.setattr(demo_mode, "read_demo_mode", unexpected_read)
    assert is_demo_mode() is enabled


@pytest.fixture
def demo_database(monkeypatch):
    dsn = os.environ.get("VIGIL_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("set VIGIL_TEST_POSTGRES_DSN to a disposable test Postgres")
    schema = f"demo_test_{uuid.uuid4().hex}"
    engine = create_engine(
        make_url(dsn).set(drivername="postgresql+psycopg2"),
        poolclass=NullPool,
        execution_options={"schema_translate_map": {None: schema}},
    )
    with engine.begin() as connection:
        connection.execute(CreateSchema(schema))
        SystemConfig.__table__.create(connection)
        ConfigAuditLog.__table__.create(connection)

    @contextmanager
    def session_scope():
        with Session(engine) as session, session.begin():
            yield session

    monkeypatch.setattr(demo_mode, "get_session", session_scope)
    monkeypatch.setattr("core.storage.config_service._trail_ready", lambda _: False)
    try:
        yield session_scope
    finally:
        with engine.begin() as connection:
            connection.execute(DropSchema(schema, cascade=True))
        engine.dispose()


def test_demo_mode_survives_state_volume_replacement(
    monkeypatch, tmp_path, demo_database
):
    monkeypatch.delenv("DEMO_MODE", raising=False)
    get_settings.cache_clear()
    monkeypatch.setenv("VIGIL_DIR", str(tmp_path))
    assert not is_demo_mode()

    legacy = tmp_path / "general_config.json"
    legacy.write_text(json.dumps({"demo_mode": True, "enable_keyring": True}))
    assert is_demo_mode()  # imports legacy into Postgres

    replacement = tmp_path / "replacement"
    monkeypatch.setenv("VIGIL_DIR", str(replacement))
    assert is_demo_mode()  # the legacy import survived the old volume
    user = SimpleNamespace(user_id="demo-test")
    assert (
        config.set_demo_mode(config.DemoModeConfig(enabled=False), user)["enabled"]
        is False
    )
    assert not replacement.exists()
    assert not is_demo_mode()

    monkeypatch.setenv("VIGIL_DIR", str(tmp_path))
    assert not is_demo_mode()  # stale legacy true cannot override explicit DB false
    assert json.loads(legacy.read_text())["demo_mode"] is True
    with demo_database() as session:
        audit = session.scalars(select(ConfigAuditLog)).one()
        assert audit.changed_by == "demo-test"
        assert audit.old_value == {"enabled": True}
        assert audit.new_value == {"enabled": False}


def test_demo_write_rolls_back_when_audit_fails(monkeypatch, tmp_path, demo_database):
    monkeypatch.delenv("DEMO_MODE", raising=False)
    get_settings.cache_clear()
    monkeypatch.setenv("VIGIL_DIR", str(tmp_path))

    def refused(*args, **kwargs):
        raise RuntimeError("audit refused the write")

    monkeypatch.setattr("core.storage.config_service.write_config_audit", refused)
    with pytest.raises(HTTPException) as failure:
        config.set_demo_mode(
            config.DemoModeConfig(enabled=True), SimpleNamespace(user_id="demo-test")
        )
    assert failure.value.status_code == 503
    with demo_database() as session:
        assert session.scalars(select(SystemConfig)).all() == []
