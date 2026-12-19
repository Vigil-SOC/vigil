"""Regression tests for system_config key isolation between MCPService and MCP surface."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from core.integrations.mcp import surface
from core.integrations.mcp.service import MCPService


def test_mcp_client_switches_and_surface_use_distinct_config_keys():
    """Per-integration MCP switches must never share Vigil's /mcp surface toggle key."""
    assert MCPService._STATE_KEY != surface.CONFIG_KEY
    assert surface.CONFIG_KEY == "mcp.server_enabled"
    assert MCPService._STATE_KEY == "mcp.client_server_enabled"


def test_surface_stored_flag_ignores_dict_value_and_fails_closed():
    """A dict stranded in mcp.server_enabled must never evaluate truthy and open /mcp."""
    fake_cfg = MagicMock()
    fake_cfg.get_system_config.return_value = {
        "enabled": {"security-detections": False, "elastic": True}
    }

    with patch("core.storage.config_service.get_config_service", return_value=fake_cfg):
        assert surface._stored_flag(surface.CONFIG_KEY, False) is False
        assert surface._stored_flag(surface.CONFIG_KEY, True) is True


def test_surface_stored_flag_respects_boolean_values():
    """Valid boolean toggles in mcp.server_enabled continue to work as expected."""
    fake_cfg = MagicMock()
    fake_cfg.get_system_config.return_value = {"enabled": True}
    with patch("core.storage.config_service.get_config_service", return_value=fake_cfg):
        assert surface._stored_flag(surface.CONFIG_KEY, False) is True

    fake_cfg.get_system_config.return_value = {"enabled": False}
    with patch("core.storage.config_service.get_config_service", return_value=fake_cfg):
        assert surface._stored_flag(surface.CONFIG_KEY, True) is False


def test_legacy_import_migrates_dict_from_colliding_key(tmp_path: Path):
    """Switches written to mcp.server_enabled as a dict migrate to the new key."""
    fake_cfg = MagicMock()
    fake_cfg.read_system_config.return_value = {
        "enabled": {"elastic": True, "splunk-selfhosted": False}
    }
    legacy_file = tmp_path / "mcp_server_enabled.json"
    legacy_file.write_text(json.dumps({"enabled": {"elastic": False}}))

    with (
        patch("core.storage.config_service.ConfigService", return_value=fake_cfg),
        patch("core.integrations.mcp.service.vigil_path", return_value=legacy_file),
    ):
        imported = MCPService._legacy_enabled_state()

    assert imported == {"enabled": {"elastic": True, "splunk-selfhosted": False}}


def test_legacy_import_ignores_surface_boolean_and_reads_json_file(tmp_path: Path):
    """A boolean in mcp.server_enabled belongs to surface.py and must not block JSON import."""
    fake_cfg = MagicMock()
    fake_cfg.read_system_config.return_value = {"enabled": True}
    legacy_file = tmp_path / "mcp_server_enabled.json"
    legacy_file.write_text(
        json.dumps({"enabled": {"elastic": True, "virustotal": False}})
    )

    with (
        patch("core.storage.config_service.ConfigService", return_value=fake_cfg),
        patch("core.integrations.mcp.service.vigil_path", return_value=legacy_file),
    ):
        imported = MCPService._legacy_enabled_state()

    assert imported == {"enabled": {"elastic": True, "virustotal": False}}


def test_load_enabled_state_raises_oserror_on_malformed_row():
    """A non-dict enabled payload raises OSError rather than leaking a raw TypeError."""
    with patch(
        "core.storage.config_service.read_or_import_system_config",
        return_value={"enabled": True},
    ):
        with pytest.raises(OSError, match="malformed"):
            MCPService._load_enabled_state()
