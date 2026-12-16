"""The persisted demo toggle, shared by API replicas and workers."""

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from core.config import _load_json_config, vigil_path
from core.storage.config_service import ConfigService, get_session
from core.storage.models import SystemConfig

_KEY = "general.demo_mode"
_DESCRIPTION = "Use generated sample data instead of live data"


def _legacy_override() -> bool | None:
    value = _load_json_config(vigil_path("general_config.json")).get("demo_mode")
    return value if isinstance(value, bool) else None


def _seed(session: Session, enabled: bool) -> None:
    # Several replicas can discover the same legacy file, or one can save while
    # another is importing it. In either case the already stored value wins.
    session.execute(
        insert(SystemConfig)
        .values(
            key=_KEY,
            value={"enabled": enabled},
            config_type="general",
            description=_DESCRIPTION,
        )
        .on_conflict_do_nothing(index_elements=[SystemConfig.key])
    )


def read_demo_mode() -> bool:
    """Read Postgres; consult the old file only before a row exists."""
    with get_session() as session:
        row = session.get(SystemConfig, _KEY)
        if row is None:
            legacy = _legacy_override()
            if legacy is None:
                return False
            _seed(session, legacy)
            row = session.get_one(SystemConfig, _KEY)
        return row.value.get("enabled") is True


def write_demo_mode(enabled: bool, config_service: ConfigService) -> None:
    """Commit the setting with its audit entry, or raise without saving either."""
    with get_session() as session:
        row = session.get(SystemConfig, _KEY, with_for_update=True)
        if row is None:
            _seed(session, _legacy_override() is True)
            # A concurrent first write may have won the insert, so lock the row
            # before reading the old value for the audit entry.
            session.get_one(SystemConfig, _KEY, with_for_update=True)
        if not config_service.set_system_config(
            key=_KEY,
            value={"enabled": enabled},
            description=_DESCRIPTION,
            config_type="general",
            change_reason="Updated via Settings UI",
            session=session,
        ):
            raise RuntimeError("Could not save the demo mode setting")
