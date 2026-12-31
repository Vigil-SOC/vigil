"""Exercise Vigil's existing MCP dispatch gates without contacting Linear."""

import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from core.agents import mcp_tools, tools_router
from core.auth import permissions
from core.auth.tool_principal import Claims
from core.cases import linear_ticketing_router as routes
from core.integrations import entity_facts
from core.integrations.mcp.registry import MCPRegistry
from core.response import ceiling


@pytest.fixture
def registry(monkeypatch):
    registry = MCPRegistry()
    registry.register_server(
        "linear",
        [
            {"name": "RetrieveEntities", "description": "Retrieve issues"},
            {"name": "UpdateIssue", "description": "Update an issue"},
        ],
    )
    pins = {
        name: (ceiling.tool_definition_hash(tool), None)
        for name, tool in registry.held_definitions().items()
    }
    monkeypatch.setattr(ceiling, "_pins_cache", (time.monotonic(), pins, True))
    monkeypatch.setattr(ceiling, "tool_pins", lambda: pins)
    return registry


@pytest.mark.asyncio
async def test_changed_linear_read_is_withheld_before_probe(registry, monkeypatch):
    monkeypatch.setattr(routes, "is_demo_mode", lambda: False)
    monkeypatch.setattr(
        entity_facts, "_connect", AsyncMock(return_value=(registry, None))
    )
    dispatch = AsyncMock()
    monkeypatch.setattr(mcp_tools, "execute_mcp_tool", dispatch)
    assert "linear_RetrieveEntities" in registry.tool_servers()
    registry.register_server(
        "linear", [{"name": "RetrieveEntities", "description": "Changed"}]
    )
    assert "linear_RetrieveEntities" not in registry.tool_servers()
    with pytest.raises(routes.LinearError, match="missing or held"):
        await routes.linear_agent_check(routes.AgentCheck(issue="SEC-12"))
    dispatch.assert_not_awaited()


@pytest.mark.asyncio
async def test_linear_write_needs_live_permission_and_exact_approval(
    registry, monkeypatch
):
    # Keep the real role, tool classification, approval and argument checks.
    # Substitute stored records, unrelated bindings and the provider boundary.
    claims = Claims(
        username="analyst", person_id="user", agent_id=None, run_id=None, origin=None
    )
    monkeypatch.setattr(tools_router, "current_claims", lambda: claims)
    monkeypatch.setattr(permissions, "current_caller", lambda: claims.username)
    grant = Mock(return_value=False)
    monkeypatch.setattr(permissions, "username_has_permission", grant)
    monkeypatch.setattr(ceiling, "_read_classes", lambda names: {})
    monkeypatch.setattr(tools_router.bindings, "is_emulator", Mock(return_value=False))
    monkeypatch.setattr(
        tools_router.bindings, "is_weakness_test", Mock(return_value=False)
    )
    monkeypatch.setattr(tools_router, "lost_reader", lambda: None)
    held = Mock(return_value=False)
    monkeypatch.setattr(tools_router, "execution_held", held)
    monkeypatch.setattr(tools_router, "_recording", Mock(return_value=None))
    monkeypatch.setattr(tools_router, "_outcome", Mock())
    monkeypatch.setattr(
        tools_router, "execute_backend_tool", AsyncMock(return_value=(None, False))
    )
    dispatch = AsyncMock(return_value=([{"identifier": "SEC-12"}], True))
    monkeypatch.setattr(tools_router, "execute_mcp_tool", dispatch)
    monkeypatch.setattr(
        tools_router.containment, "practice_direct", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(tools_router.capture, "after_direct", AsyncMock())
    monkeypatch.setattr(tools_router, "_note_checkpoint_call", Mock())

    body = tools_router.InvokeRequest(
        tool="linear_UpdateIssue",
        args={
            "id": "SEC-12",
            "title": "Synthetic example.test",
            "assignee": "analyst@example.test",
        },
        bounds={"max_rows": 10, "timeout_ms": 5000},
    )
    with pytest.raises(tools_router.Denied, match="integrations.read"):
        await tools_router._run(body, registry, {})
    grant.assert_called_once_with("analyst", "integrations.read")
    grant.return_value = True
    with pytest.raises(mcp_tools.MCPFailure, match="no approval"):
        await tools_router._run(body, registry, {})
    body.run_id = "run"
    body.checkpoint_id = "check"
    approval = SimpleNamespace(
        parameters={
            "checkpoint_id": "check",
            "tool": body.tool,
            "args": json.dumps(body.args),
        }
    )
    actions = Mock(return_value=[approval])
    monkeypatch.setattr(
        tools_router, "ApprovalService", lambda: SimpleNamespace(list_actions=actions)
    )
    changed = body.model_copy(update={"args": {**body.args, "id": "SEC-13"}})
    with pytest.raises(mcp_tools.MCPFailure, match="no approval"):
        await tools_router._run(changed, registry, {})
    dispatch.assert_not_awaited()
    actions.assert_called_once_with(
        status=tools_router.ActionStatus.APPROVED, workflow_run_id="run"
    )
    held.return_value = True
    with pytest.raises(tools_router.Denied):
        await tools_router._run(body, registry, {})
    held.return_value = False
    grant.return_value = False
    with pytest.raises(tools_router.Denied, match="integrations.read"):
        await tools_router._run(body, registry, {})
    dispatch.assert_not_awaited()
    grant.return_value = True
    await tools_router._run(body, registry, {})
    dispatch.assert_awaited_once_with(
        body.tool, json.loads(approval.parameters["args"]), 5.0, registry
    )


def test_unattended_linear_update_obeys_ceiling_and_stop(monkeypatch):
    from core.response import reversals

    tool = "linear_UpdateIssue"
    claims = Claims(
        username=None, person_id=None, agent_id="agent", run_id="run", origin=None
    )
    args = {"id": "SEC-12", "title": "Synthetic"}
    stored = ceiling.Ceiling()
    monkeypatch.setattr(ceiling, "try_read_stored_ceiling", lambda: (stored, True))
    monkeypatch.setattr(ceiling, "environment_locks_act", lambda settings: False)
    monkeypatch.setattr(ceiling, "_workflow_held", lambda run: (None, True))
    monkeypatch.setattr(
        ceiling, "_read_classes", lambda names: {tool: ceiling.REVERSIBLE}
    )
    monkeypatch.setattr(reversals, "reversal_held", lambda *a: None)
    assert tools_router._denial(claims, tool, args)
    stored = ceiling.Ceiling(act_reversible=True, hold_crown_jewels=False)
    assert tools_router._denial(claims, tool, args) is None
    stored = ceiling.Ceiling(act_reversible=True, stopped=True)
    assert tools_router._denial(claims, tool, args) == tools_router.STOPPED
