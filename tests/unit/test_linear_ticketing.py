"""Offline contracts for the two independent Linear connections."""

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from core.cases import linear_ticketing as tickets
from core.integrations.integration_secrets import secret_fields_for
from core.integrations.linear import destinations as dest
from core.integrations.linear import outbound_text as text
from core.integrations.linear.client import (
    Client,
    LinearError,
    Missing,
    Rejected,
    decode,
    parse_ref,
)
from core.integrations.linear.descriptor import LINEAR
from core.llm.security import redact_credentials

URL = "https://vigil.example/cases?case=example"
TARGET = {"workspace_id": "org", "team_id": "team", "project_id": "project"}


def test_oauth_is_independent():
    assert LINEAR.mcp_servers == {
        "linear": {"url": "https://mcp.linear.app/mcp", "oauth": True}
    }
    assert secret_fields_for("linear") == {"api_key": "LINEAR_API_KEY"}
    assert not dest.enabled(TARGET)


@pytest.mark.parametrize(
    "value", ["SEC-12", "sec-12", "https://linear.app/team/issue/SEC-12/title"]
)
def test_parse_ref(value):
    assert parse_ref(value) == "SEC-12"


@pytest.mark.parametrize(
    "value",
    [
        "https://linear.app.evil.test/t/issue/SEC-1",
        "http://localhost/",
        "SEC-1/../other",
        "https://evil@linear.app/t/issue/SEC-1",
    ],
)
def test_bad_refs(value):
    with pytest.raises(LinearError):
        parse_ref(value)


def test_lookup_requires_exact_issue(monkeypatch):
    client = Client("test")
    uid = str(uuid4())
    item = {"id": uid, "identifier": "SEC-12"}
    monkeypatch.setattr(client, "call", Mock(return_value={"issue": item}))
    assert client.issue(uid) == item
    assert client.issue("https://linear.app/t/issue/sec-12/slug") == item
    for ref in (str(uuid4()), "SEC-1", "https://linear.app/t/issue/SEC-123"):
        with pytest.raises(LinearError):
            client.issue(ref)


def test_destination():
    uid = str(uuid4())
    item = dict(
        id=uid,
        identifier="SEC-2",
        url="https://linear.app/t/issue/SEC-2",
        team=dict(id="team", archivedAt=None),
        project=dict(id="project", archivedAt=None),
    )
    assert dest.verified(item, TARGET, uid)["uuid"] == uid
    unrestricted = {**TARGET, "project_id": None}
    assert dest.verified(item, unrestricted, uid)["uuid"] == uid
    for project in ({}, False, {"id": "", "archivedAt": None}):
        with pytest.raises(LinearError):
            dest.verified({**item, "project": project}, unrestricted, uid)
    with pytest.raises(LinearError):
        dest.verified(item, unrestricted, uid, created=True)
    for changes in (
        dict(id=str(uuid4())),
        dict(team={"id": "other"}),
        dict(project=None),
        dict(project=dict(id="project", archivedAt="yesterday")),
        dict(url="https://other.example"),
    ):
        with pytest.raises(LinearError):
            dest.verified({**item, **changes}, TARGET, uid)


@pytest.mark.parametrize(
    "status,code,path,expected",
    [
        (401, "UNAUTHENTICATED", None, Rejected),
        (403, "FORBIDDEN", None, Rejected),
        (400, "GRAPHQL_VALIDATION_FAILED", None, Rejected),
        (200, "FORBIDDEN", ["issueCreate"], LinearError),
        (200, "NOT_FOUND", ["issue"], Missing),
        (429, "NOT_FOUND", ["issue"], LinearError),
        (500, "FORBIDDEN", None, LinearError),
        (200, "UNKNOWN", None, LinearError),
    ],
)
def test_failure_categories(status, code, path, expected):
    with pytest.raises(LinearError) as err:
        decode(
            status,
            {
                "errors": [
                    {
                        "message": "secret marker",
                        "path": path,
                        "extensions": {"code": code},
                    }
                ]
            },
            True,
        )
    assert type(err.value) is expected
    assert "secret marker" not in str(err.value)


def test_ambiguous_partial_success():
    with pytest.raises(LinearError) as err:
        decode(
            200,
            {
                "data": {"issueCreate": {"success": True}},
                "errors": [{"extensions": {"code": "FORBIDDEN"}}],
            },
            False,
        )
    assert type(err.value) is LinearError


def test_slow_stream_stops_at_total_deadline(monkeypatch):
    import httpx

    class Drip(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(100):
                await asyncio.sleep(0.01)
                yield b" "

    real = httpx.AsyncClient
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, stream=Drip())

    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: real(transport=httpx.MockTransport(handler), **kw),
    )
    start = time.monotonic()
    with pytest.raises(LinearError):
        Client("fake").create({}, start + 0.15)
    assert time.monotonic() - start < 0.9
    assert len(calls) == 1


@pytest.fixture
def ready(monkeypatch):
    monkeypatch.setattr(text, "case_link", lambda _: URL)
    monkeypatch.setattr(text, "hide_shared", lambda v, _: v)


@pytest.mark.parametrize("key,field", [("subject", "title"), ("summary", "summary")])
@pytest.mark.parametrize(
    "value,category",
    [
        ("password=private", "credentials"),
        ("lin_api_" + "a" * 32, "credentials"),
        ("Bearer abc1234567890123456789", "credentials"),
        ("https://user:pass@intranet.example", "credentials"),
        ("MRN: 12345", "patient identifiers"),
        ("@everyone", "mentions"),
        ("<b>hello</b>", "HTML"),
        ("![x](y)", "images"),
        ("[bad](javascript:alert())", "unsafe links"),
        ("hidden\x01value", "control characters"),
    ],
)
def test_refuse(ready, value, category, key, field):
    draft = {"subject": "Review", "summary": "Example"}
    draft[key] = value
    with pytest.raises(LinearError) as err:
        text.prepare("example", **draft, case_url=URL)
    assert field in err.value.message
    assert category in err.value.message
    assert value not in str(err.value)
    assert not getattr(err.value, "body", None)


def test_preserve_analyst_prose(ready):
    subject = "Alerts -> ticket when CPU > 90%"
    summary = "> quoted **alert**\n\n- CVSS 9.8\tsee v2.1\n- Metadata: version 1.2.3"
    result = text.prepare("example", subject, summary, URL)
    assert result["title"] == "[Vigil example] " + subject
    assert result["description"] == summary + "\n\nVigil case example\n" + URL


def test_indicators_still_require_review(ready):
    summary = "CVSS 9.8 in report.pdf, see v2.1 at https://demo.example or 192.0.2.1"
    with pytest.raises(LinearError) as err:
        text.prepare("example", "Review", summary, URL)
    draft = err.value.body["draft"]
    assert draft["summary"] == (
        "CVSS 9.8 in report[.]pdf, see v2.1 at hxxps[:]∕∕demo[.]example or 192[.]0[.]2[.]1"
    )
    result = text.prepare("example", **draft, case_url=URL)
    assert result["description"].startswith(draft["summary"] + "\n\n")


def test_identity_masking_still_requires_review(ready, monkeypatch):
    def hide(draft, case):
        draft["summary"] = draft["summary"].replace("Example User", "USER-1")
        return draft

    monkeypatch.setattr(text, "hide_shared", hide)
    with pytest.raises(LinearError) as err:
        text.prepare("example", "Review", "Example User > 90%", URL)
    assert err.value.body["draft"]["summary"] == "USER-1 > 90%"


def test_defang_and_reconfirm(ready):
    with pytest.raises(LinearError) as err:
        text.prepare(
            "example", "Request", "Block login.evil.example for soc@corp.example", URL
        )
    draft = err.value.body["draft"]
    assert draft["summary"] == "Block login[.]evil[.]example for soc[at]corp[.]example"
    result = text.prepare("example", **draft, case_url=URL)
    assert result == {
        "title": "[Vigil example] Request",
        "description": draft["summary"] + "\n\nVigil case example\n" + URL,
    }


def test_linear_credential():
    value = {"nested": ["lin_api_" + "a" * 32]}
    assert redact_credentials(value, personal=False) != value
    assert redact_credentials("lin_api_docs", personal=False) == "lin_api_docs"


@pytest.mark.parametrize("closed,merged", [(True, None), (False, "other")])
def test_explicit_closed_guard(monkeypatch, closed, merged):
    case = SimpleNamespace(status="closed" if closed else "new")
    monkeypatch.setattr(tickets, "case_to_write", Mock(return_value=case))
    monkeypatch.setattr(tickets, "merged_home", Mock(return_value=merged))
    monkeypatch.setattr(tickets, "deny_unless", Mock())
    user = SimpleNamespace(user_id="token")
    with pytest.raises(LinearError):
        tickets.edit(None, "one", user)
    assert tickets.edit(None, "one", user, recover=True) is case


@pytest.mark.parametrize("status", [401, 403])
def test_auth_error_never_authorizes_release(status):
    error = {"extensions": {"code": "NOT_FOUND"}, "path": ["issue"]}
    with pytest.raises(LinearError) as failure:
        decode(status, {"errors": [error]}, True)
    assert not isinstance(failure.value, Missing)


def test_team_pagination(monkeypatch):
    client = Client("test")

    def page(cursor, archived):
        return {
            "teams": {
                "nodes": [{"id": "one", "name": "Team", "archivedAt": archived}],
                "pageInfo": {"hasNextPage": bool(cursor), "endCursor": cursor},
            }
        }

    call = Mock(side_effect=[page("next", "yesterday"), page(None, None)])
    monkeypatch.setattr(client, "call", call)
    assert client.connection() == [{"id": "one", "name": "Team"}]
    assert call.call_args.args[1] == {"after": "next"}


@pytest.mark.parametrize("status", [200, 400])
@pytest.mark.parametrize("path", [None, ["issue"]])
def test_linear_lookup_missing(status, path):
    error = {
        "message": "Entity not found: Issue",
        "extensions": {"code": "INPUT_ERROR", "type": "invalid input"},
    }
    if path:
        error["path"] = path
    with pytest.raises(Missing):
        decode(status, {"errors": [error], "data": None}, True)


@pytest.mark.parametrize(
    "status,lookup,change",
    [
        (401, True, {}),
        (403, True, {}),
        (400, False, {}),
        (200, True, {"message": "Entity not found: IssueLabel"}),
        (200, True, {"message": "Invalid input"}),
        (200, True, {"path": ["team"]}),
        (200, True, {"extensions": {"code": "INPUT_ERROR"}}),
    ],
)
def test_ambiguous_lookup_does_not_allow_release(status, lookup, change):
    error = {
        "message": "Entity not found: Issue",
        "extensions": {"code": "INPUT_ERROR", "type": "invalid input"},
        **change,
    }
    with pytest.raises(LinearError) as failure:
        decode(status, {"errors": [error]}, lookup)
    assert type(failure.value) is LinearError


def test_ticketing_check_mounted_with_generic_config_route(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from core.auth import permissions
    from core.cases import linear_ticketing_router as routes
    from services.api.discovery import mount_routers

    app = FastAPI()
    mounted = mount_routers(app)
    assert "config" in mounted and "linear_ticketing" in mounted
    app.dependency_overrides[routes.get_current_user] = lambda: SimpleNamespace(
        user_id="admin"
    )
    gate = Mock()
    monkeypatch.setattr(permissions, "deny_unless", gate)
    monkeypatch.setattr(routes, "is_demo_mode", lambda: False)
    monkeypatch.setattr(routes, "settings", lambda: TARGET)
    check = Mock()
    monkeypatch.setattr(routes, "checked_client", check)
    with TestClient(app) as client:
        response = client.post("/api/config/integrations/linear/ticketing-check")
    assert response.status_code == 200
    assert "read access verified" in response.json()["message"]
    gate.assert_any_call("admin", "integrations.write")
    check.assert_called_once_with(TARGET, test=True)


@pytest.mark.parametrize("modern", [True, False])
def test_agent_read_uses_one_discovered_tool(monkeypatch, modern):
    from unittest.mock import AsyncMock

    from core.agents import mcp_tools
    from core.cases import linear_ticketing_router as routes
    from core.integrations import entity_facts

    monkeypatch.setattr(routes, "is_demo_mode", lambda: False)
    from core.storage import source_health

    stamp = Mock()
    monkeypatch.setattr(source_health, "record_test", stamp)
    registry = Mock()
    available = {"linear_get_issue": "linear"}
    if modern:
        available["linear_RetrieveEntities"] = "linear"
    registry.tool_servers.return_value = available
    monkeypatch.setattr(
        entity_facts, "_connect", AsyncMock(return_value=(registry, None))
    )
    rows = (
        [{"text": "entities:\n  - entityName: Issue\n    identifier: SEC-12"}]
        if modern
        else [{"identifier": "SEC-12"}]
    )
    run = AsyncMock(return_value=(rows, True))
    monkeypatch.setattr(mcp_tools, "execute_mcp_tool", run)

    def probe():
        return asyncio.run(routes.linear_agent_check(routes.AgentCheck(issue="sec-12")))

    assert "succeeded" in probe()["message"]
    name, args, _, source = run.await_args.args
    assert source is registry
    if modern:
        assert name == "linear_RetrieveEntities"
        assert args == {"entities": [{"type": "Issue", "id": "SEC-12"}]}
    else:
        assert name == "linear_get_issue"
        assert args == {"id": "SEC-12"}
    run.return_value = ([{"text": "entities: []"}], True)
    with pytest.raises(LinearError):
        probe()
    run.return_value = (
        [{"entities": [{"entityName": "Project", "identifier": "SEC-12"}]}],
        True,
    )
    with pytest.raises(LinearError):
        probe()
    registry.tool_servers.return_value = {
        "linear_RetrieveEntities": "other",
        "linear_UpdateIssue": "linear",
    }
    with pytest.raises(LinearError):
        probe()
    assert run.await_count == 3
    stamp.assert_called_once_with("linear", success=True, error=None, check=(True, ""))


@pytest.fixture
def destination_check(monkeypatch):
    cfg = {**TARGET, "ticketing": True, "api_key": "test"}
    result = {
        "viewer": {"id": "viewer"},
        "organization": {"id": "org"},
        "team": {
            "id": "team",
            "archivedAt": None,
            "projects": {"nodes": [{"id": "project", "archivedAt": None}]},
        },
    }
    call = Mock(return_value=result)
    monkeypatch.setattr(dest, "settings", lambda: cfg)
    monkeypatch.setattr(Client, "call", call)
    return cfg, result, call


@pytest.mark.parametrize("project", [None, "project"])
def test_one_targeted_destination_read(destination_check, project):
    cfg, result, call = destination_check
    cfg["project_id"] = project
    if not project:
        del result["team"]["projects"]
    assert isinstance(dest.checked_client(dest.destination(cfg)), Client)
    call.assert_called_once()
    query, variables = call.call_args.args
    assert "team(id: $team)" in query
    assert "teams(" not in query
    if project:
        assert variables == {"team": "team", "project": project}
        assert "includeSubTeams: false" in query
        assert "filter: {id: {eq: $project}}" in query
    else:
        assert variables == {"team": "team"}
        assert "projects" not in query


@pytest.mark.parametrize(
    "change",
    [
        {"viewer": None},
        {"organization": {"id": "other"}},
        {"team": None},
        {"team": {"id": "other", "archivedAt": None}},
        {"team": {"id": "team", "archivedAt": "yesterday"}},
        {"team": {"id": "team"}},
    ],
)
def test_destination_rejects_unverified_team(destination_check, change):
    cfg, result, call = destination_check
    cfg["project_id"] = None
    result.update(change)
    with pytest.raises(LinearError):
        dest.checked_client(dest.destination(cfg))
    call.assert_called_once()


@pytest.mark.parametrize(
    "nodes",
    [
        None,
        [],
        [{"id": "other", "archivedAt": None}],
        [{"id": "project", "archivedAt": "yesterday"}],
        [{"id": "project"}],
    ],
)
def test_destination_rejects_unverified_project(destination_check, nodes):
    _, result, call = destination_check
    result["team"]["projects"]["nodes"] = nodes
    with pytest.raises(LinearError):
        dest.checked_client(TARGET)
    call.assert_called_once()


def test_recovery_checks_original_team_in_same_workspace_only(destination_check):
    cfg, _, call = destination_check
    cfg.update(team_id="new", project_id=None)
    with pytest.raises(LinearError):
        dest.checked_client(TARGET)
    call.assert_not_called()
    dest.checked_client(TARGET, recovery=True)
    call.assert_called_once()
    assert call.call_args.args[1] == {"team": "team", "project": "project"}
    cfg["workspace_id"] = "different"
    with pytest.raises(LinearError):
        dest.checked_client(TARGET, recovery=True)
    call.assert_called_once()


def test_admin_picker_still_pages_through_projects(monkeypatch):
    def page(cursor, project):
        return {
            "team": {
                "id": "team",
                "archivedAt": None,
                "projects": {
                    "nodes": [{"id": project, "name": project, "archivedAt": None}],
                    "pageInfo": {"hasNextPage": bool(cursor), "endCursor": cursor},
                },
            }
        }

    client = Client("test")
    call = Mock(
        side_effect=[
            {"organization": {"id": "org", "name": "Org"}},
            {
                "teams": {
                    "nodes": [{"id": "team", "name": "Team", "archivedAt": None}],
                    "pageInfo": {"hasNextPage": False},
                }
            },
            page("next", "one"),
            page(None, "two"),
        ]
    )
    monkeypatch.setattr(client, "call", call)
    found = dest.discover(client, "team")
    assert [p["id"] for p in found["projects"]] == ["one", "two"]
    assert call.call_args.args[1] == {"id": "team", "after": "next"}
    assert "includeSubTeams: false" in call.call_args.args[0]


def test_hosted_issue_summary_matches_only_the_issue_header():
    from core.cases.linear_ticketing_router import _matches_issue

    uid = "12345678-1234-4234-8234-123456789abc"
    summary = (
        f"entities:\n -\n  id: {uid}\n  type: Issue\n"
        "  updatedAt: 2026-01-01T10:00:00.000Z\n"
        "  title: Test: related to SEC-123\n  identifier: SEC-12\n"
        "  description: |\n    identifier: SEC-123\n"
    )
    assert _matches_issue({"text": summary}, "SEC-12")
    assert _matches_issue({"text": summary}, uid)
    assert not _matches_issue({"text": summary}, "SEC-123")
    assert not _matches_issue({"text": summary}, "SEC-1")
    assert not _matches_issue({"text": summary.replace("Issue", "Project")}, "SEC-12")
    assert not _matches_issue({"text": "error: " + summary}, "SEC-12")


@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:14687",
        "http://127.0.0.1",
        "http://[::1]:8080",
        "https://vigil.example:443/vigil",
    ],
)
def test_canonical_case_backlink(monkeypatch, origin):
    url = origin + "/cases?case=example"
    monkeypatch.setattr(text, "case_link", lambda _: url)
    assert text.fixed("example")["footer"] == "Vigil case example\n" + url


@pytest.mark.parametrize(
    "origin",
    [
        "http://vigil.example",
        "http://localhost.example",
        "http://127.0.0.1.example",
        "http://localhost@external.example",
        "http://192.168.1.1",
        "http://[::2]",
        "http://localhost:65536",
        "http://localhost:0",
        "http://localhost?x=1",
        "http://localhost#fragment",
        "http://127.1",
        "http://localhost\\@example.org",
    ],
)
def test_invalid_case_backlink(monkeypatch, origin):
    monkeypatch.setattr(text, "case_link", lambda _: origin + "/cases?case=example")
    with pytest.raises(LinearError):
        text.fixed("example")


@pytest.mark.parametrize("project", [None, "project"])
def test_case_destination_names(destination_check, project):
    cfg, result, call = destination_check
    cfg["project_id"] = project
    result["organization"]["name"] = "Example"
    team = result["team"]
    team.update(name="Security", key="SEC")
    if project:
        team["projects"]["nodes"][0]["name"] = "Response"
    else:
        del team["projects"]
    assert dest.destination_names(dest.destination(cfg)) == {
        "workspace": "Example",
        "team": "Security",
        "team_key": "SEC",
        "project": "Response" if project else None,
    }
    call.assert_called_once()
    query = call.call_args.args[0]
    assert "organization { id name }" in query
    assert "id name key archivedAt" in query
    assert ("nodes { id name archivedAt }" in query) == bool(project)


def test_case_destination_names_require_eligible_view(monkeypatch):
    from core.cases import linear_ticketing_router as router

    names = Mock(return_value={"team": "Security"})
    monkeypatch.setattr(router, "destination_names", names)
    view = Mock(return_value={"links": []})
    monkeypatch.setattr(tickets, "view", view)
    user = object()
    router.linear_links("example", user, include_names=True)
    view.return_value = {"destination": TARGET}
    router.linear_links("example", user)
    names.assert_not_called()
    data = router.linear_links("example", user, include_names=True)
    names.assert_called_once_with(TARGET)
    assert data["destination_names"] == {"team": "Security"}
    assert data["destination"] == TARGET
