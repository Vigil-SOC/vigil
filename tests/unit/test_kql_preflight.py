import asyncio
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.integrations import bindings
from core.response import ceiling
from core.workflows import playbook_resolver as resolver


@pytest.fixture
def rows(monkeypatch):
    stored = {}
    monkeypatch.setattr(bindings, "stored", lambda: stored)
    monkeypatch.setattr(ceiling, "own_tool_names", lambda: set())
    return stored


def bind(rows, server, tool, capability="telemetry_search"):
    name = bindings.catalogue_name(server, tool)
    rows[name] = {"server": server, "capability": capability}
    return name


@pytest.mark.parametrize("needs", [resolver.INVESTIGATE_CAPABILITIES, resolver.HUNT_CAPABILITIES])
def test_optional_validator(rows, monkeypatch, needs):
    assert "kql_support" in needs
    assert not bindings.tools_for("kql_support")
    monkeypatch.setattr(resolver, "_tool_catalogue", lambda registry: {})
    monkeypatch.setattr(resolver, "enabled_sources", lambda missing: {})
    report = resolver.capability_report(needs=needs)
    assert "kql_support" in report["absent"]
    assert "kql_support" not in report["unbound"]
    name = bind(rows, "local", "validate_kql", "kql_support")
    monkeypatch.setattr(ceiling, "_read_classes", lambda names: {name: "read"})
    tool, = resolver._bound_capabilities(list(needs), {name: {}})
    assert tool["read_only"] is True
    assert tool["provides"] == "kql_support"
    assert "kql_environment" not in tool
    rows[name] = {}
    assert not resolver._bound_capabilities(list(needs), {name: {}})


def test_explicit_needs_and_exact_mapping(rows):
    definition = SimpleNamespace(metadata={"needs": ["telemetry_search"]})
    needs = resolver.lead_needs(definition)
    assert needs == ["telemetry_search"]
    bind(rows, "local", "validate_kql", "kql_support")
    mapped = {bind(rows, "azure-sentinel", t) for t in ("search", "run_query", "query")}
    others = {
        bind(rows, "other", "query"), bind(rows, "azure-sentinel", "advanced_query"),
        bind(rows, "azure-sentinel", "azure-sentinel_query"),
    }
    defender = "microsoft-defender_mde_isolate"
    catalogue = {name: {"kql_environment": "Sentinel"} for name in [*rows, defender]}
    tools = resolver._bound_capabilities(needs, catalogue)
    assert {t["id"] for t in tools if t.get("kql_environment") == "Sentinel"} == mapped
    assert {t["id"] for t in tools if "kql_environment" not in t} == others
    rows["azure-sentinel_query"]["capability"] = "indicator_lookup"
    rebound, = resolver._bound_capabilities(["indicator_lookup"], catalogue)
    assert "kql_environment" not in rebound


def test_validator_identity_and_batch_classification(rows, monkeypatch):
    effects = ["read", "read_unverified", "reversible", "irreversible", "unknown", None]
    names = [bind(rows, f"fixture{i}", "validate_kql", "kql_support") for i in range(len(effects))]
    bind(rows, "vigil", "validate_kql", "kql_support")
    bind(rows, "local", "other_validate_kql", "kql_support")
    rows["wrong_validate_kql"] = {"server": "local", "capability": "kql_support"}
    rows["bare_validate_kql"] = {"capability": "kql_support"}
    catalogue = {name: {"read_only": True} for name in rows}
    lookup = Mock(return_value=dict(zip(names, effects)))
    monkeypatch.setattr(ceiling, "_read_classes", lookup)

    def eligible():
        tools = resolver._bound_capabilities(["kql_support"], catalogue)
        assert {t["id"] for t in tools} == set(names)
        return {t["id"] for t in tools if t["read_only"]}

    assert eligible() == set(names[:2])
    lookup.assert_called_once_with(names)
    lookup.return_value = {}  # Missing or withdrawn definitions.
    assert not eligible()
    lookup.side_effect = RuntimeError("store offline")
    assert not eligible()


def test_trial_bridge_with_local_validator(rows, monkeypatch):
    from core.agents import mcp_tools, tools_router
    from core.integrations.mcp import client

    name = bind(rows, "fixture", "validate_kql", "kql_support")
    effects = {name: "read"}
    monkeypatch.setattr(ceiling, "_read_classes", lambda names: effects)
    registry = SimpleNamespace(get_active_servers=lambda: ["fixture"], get_tool_names=lambda: [name])
    query = 'datatable(Observed:string) ["example"]\n| project MissingColumn'
    args = {"query": query, "environment": "Sentinel", "profile": "Hunting", "lint": {"enabled": False}}
    body = tools_router.InvokeRequest(tool=name, args=args, bounds={"max_rows": 200, "timeout_ms": 30000})
    result = {"valid": False, "diagnostics": [{"severity": "Error", "message": "Unknown column: MissingColumn"}]}

    async def call_tool(server, tool, sent, timeout):
        assert (server, tool, sent) == ("fixture", "validate_kql", args)
        return {"content": [{"type": "text", "text": json.dumps(result)}]}

    monkeypatch.setattr(client, "process_mcp_client", lambda: SimpleNamespace(call_tool=call_tool))
    monkeypatch.setattr(mcp_tools, "_note_lookup", lambda *args: None)
    assert not tools_router._not_in_try(body, registry)
    answer, handled = asyncio.run(mcp_tools.execute_mcp_tool(name, args, 30, registry))
    assert handled and tools_router._rows(answer) == [result]
    effects.clear()
    assert tools_router._not_in_try(body, registry)
