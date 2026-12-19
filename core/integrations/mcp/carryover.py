"""Keep on the bundled servers an existing install was already using (#6552).

security-detections and splunk-selfhosted used to be on whenever no switch was
saved. Revision ``0177_mcp_bundled_opt_in`` leaves a marker row; the API's
first start after it saves ``True`` for each of the two that has no saved
switch and is set up here (Splunk resolves a URL, username and password, env
included; detection rules are on disk), then deletes the marker. It runs here
and not in the revision: the upgrade one-shot has neither the app's env nor its
State Directory. A saved switch is never changed.
"""

import logging

from sqlalchemy import text

logger = logging.getLogger(__name__)

MARKER = "mcp.bundled_defaults_carryover"


def _splunk_configured() -> bool:
    from core.integrations._base.config import missing, resolve
    from core.integrations.splunk.descriptor import SPLUNK, SPLUNK_SELFHOSTED_REQUIRED

    return not missing(resolve(SPLUNK), *SPLUNK_SELFHOSTED_REQUIRED)


def _rules_fetched() -> bool:
    from core.detections.detection_rules_service import DetectionRulesService

    return bool(DetectionRulesService().saved_mcp_env_vars())


_CHECKS = {
    "splunk-selfhosted": _splunk_configured,
    "security-detections": _rules_fetched,
}


def carry_over() -> None:
    """Run the one-time step when its marker is there; raises on a failed read or save."""
    from core.audit import trail
    from core.integrations.mcp.service import MCPService
    from core.storage.config_service import ConfigService, get_session

    with get_session() as session:
        if not session.execute(
            text("SELECT 1 FROM system_config WHERE key = :k"), {"k": MARKER}
        ).scalar():
            return
    # Checked before any lock: they read on connections of their own.
    ready = [name for name, check in _CHECKS.items() if check()]
    # Imports a legacy switch file first, so a switch saved there counts.
    MCPService._load_enabled_state()
    with get_session() as session:
        # The trail lock before any row lock, as core.audit.trail requires.
        trail._lock(session)
        # Locked: one API worker or replica does it, the others find no marker.
        if not session.execute(
            text("SELECT 1 FROM system_config WHERE key = :k FOR UPDATE"),
            {"k": MARKER},
        ).scalar():
            return
        row = session.execute(
            text("SELECT value FROM system_config WHERE key = :k FOR UPDATE"),
            {"k": MCPService._STATE_KEY},
        ).scalar()
        state = dict((row or {}).get("enabled") or {})
        kept = [name for name in ready if name not in state]
        if kept:
            state.update({name: True for name in kept})
            if not ConfigService().set_system_config(
                MCPService._STATE_KEY,
                {"enabled": state},
                description="MCP server on/off switches",
                config_type="mcp",
                change_reason="bundled servers became opt-in (#6552); kept on as set up",
                session=session,
            ):
                raise OSError("MCP server switches were not saved")
        session.execute(
            text("DELETE FROM system_config WHERE key = :k"), {"k": MARKER}
        )
    logger.info(
        "Bundled MCP servers are opt-in; kept on as already set up: %s",
        ", ".join(kept) or "none",
    )
