"""Only a disposable PostgreSQL instance. Isolate all records in a unique schema."""

import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.schema import CreateSchema, CreateTable, DropSchema

from core.cases import linear_ticketing as t
from core.integrations.linear.client import LinearError, Missing, Rejected
from core.storage import service
from core.storage.models import Case, CaseExternalLink
from core.storage.models.team import Team

TARGET = dict(workspace_id="w", team_id="t", project_id=None)
USER = SimpleNamespace(user_id="1", username="test")
URL = "https://console.example/cases?case=one"


def remote(uid):
    return dict(
        id=uid,
        team={"id": "t", "archivedAt": None},
        project=None,
        identifier="SEC-1",
        url="https://linear.app/example/issue/SEC-1/test",
    )


@pytest.fixture
def db(monkeypatch):
    dsn = os.environ.get("LINEAR_TEST_POSTGRES")
    if not dsn:
        pytest.skip("Set LINEAR_TEST_POSTGRES to a disposable database")
    schema = "test_" + uuid4().hex
    engine = create_engine(dsn, connect_args={"options": "-csearch_path=" + schema})
    with engine.begin() as conn:
        conn.execute(CreateSchema(schema))
        for table in (Team, Case, CaseExternalLink):
            conn.execute(CreateTable(table.__table__))
    try:
        sessions = sessionmaker(engine)
        with sessions.begin() as s:
            s.add(Team(team_id="test", name="test"))
            s.flush()
            s.add(Case(case_id="one", title="not exported", team_id="test"))
        monkeypatch.setattr(t, "unit_of_work", sessions.begin)
        monkeypatch.setattr(service, "is_demo_mode", lambda: False)
        monkeypatch.setattr(service.case_read_hook, "may_read", lambda case: True)
        monkeypatch.setattr(t, "merged_home", lambda *a: None)
        monkeypatch.setattr(t, "deny_unless", lambda *a: None)
        monkeypatch.setattr(
            t, "settings", lambda: dict(TARGET, ticketing=True, api_key="test")
        )
        monkeypatch.setattr(
            t, "prepare", lambda *a: {"title": "Test", "description": "Example"}
        )
        monkeypatch.setattr(t.case_trail, "_actor", lambda *a: ("id", "test", None))
        monkeypatch.setattr(t.case_trail, "append_case", Mock())
        monkeypatch.setattr(t.outside, "commit_intent", Mock(return_value=None))
        client = Mock()
        client.create.side_effect = lambda payload, deadline: remote(payload["id"])
        monkeypatch.setattr(t, "checked_client", lambda *a, **k: client)
        yield sessions, client
    finally:
        with engine.begin() as conn:
            conn.execute(DropSchema(schema, cascade=True))
        engine.dispose()


def create():
    return t.create("one", USER, TARGET, "subject", "summary", URL)


def test_two_winners_impossible(db, monkeypatch):
    sessions, client = db
    barrier = Barrier(2, timeout=10)

    def checked(*a):
        barrier.wait()
        return client

    monkeypatch.setattr(t, "checked_client", checked)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: create(), range(2)))
    assert 201 in results and (200 in results or 202 in results)
    assert client.create.call_count == 1
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        assert t.metadata(row)["state"] == "linked"
        assert client.create.call_args.args[0]["id"] == row.external_ref
        link_id = row.link_id
    t.unlink("one", USER, link_id)
    with pytest.raises(LinearError):
        t.unlink("one", USER, link_id)


@pytest.mark.parametrize("found", [True, False])
def test_timeout_release_looks_again(db, monkeypatch, found):
    sessions, client = db
    client.create.side_effect = LinearError()
    assert create() == 202
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        with pytest.raises(LinearError):
            t.guard_pending(s, "one")
        uid, link_id = row.external_ref, row.link_id
        reserved = t.metadata(row)["reserved"]
    monkeypatch.setattr(t, "time", SimpleNamespace(time=lambda: reserved + 59))
    with pytest.raises(LinearError):
        t.recover("one", USER, link_id, "Checked")
    assert not client.issue.called
    client.issue.side_effect = Missing("unavailable")
    with pytest.raises(Missing):
        t.recover("one", USER, link_id)
    monkeypatch.setattr(t, "time", SimpleNamespace(time=lambda: reserved + 600))
    if found:
        client.issue.side_effect = None
        client.issue.return_value = remote(uid)
    t.recover("one", USER, link_id, "Checked")
    with sessions.begin() as s:
        links = t.rows(s, "one")
        if found:
            assert t.metadata(links[0])["state"] == "linked"
        else:
            assert not links
            activity = s.query(Case.activities).scalar()[-1]
            assert activity["details"]["issue_uuid"] == uid
            assert activity["details"]["reason"] == "Checked"
    with pytest.raises(LinearError):
        t.finish("one", USER, link_id, uid, issue={"uuid": uid})
    assert client.create.call_count == 1


def test_intent_failure_and_definitive_rejection(db):
    sessions, client = db
    t.outside.commit_intent.side_effect = RuntimeError()
    with pytest.raises(LinearError):
        create()
    assert not client.create.called
    t.outside.commit_intent.side_effect = None
    client.create.side_effect = Rejected("refused")
    with pytest.raises(Rejected):
        create()
    with sessions.begin() as s:
        assert not t.rows(s, "one")


def test_create_vs_link(db, monkeypatch):
    sessions, client = db
    uid = str(uuid4())
    client.issue.return_value = remote(uid)
    barrier = Barrier(2, timeout=10)

    def checked(*a):
        barrier.wait()
        return client

    monkeypatch.setattr(t, "checked_client", checked)

    def link():
        try:
            t.link_existing("one", USER, TARGET, uid)
        except LinearError as exc:
            assert "already" in str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(create)
        b = pool.submit(link)
        a.result()
        b.result()
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        assert client.create.call_count == int(row.external_ref != uid)
        assert t.metadata(row)["state"] == "linked"


def test_release_fails_closed(db, monkeypatch):
    sessions, client = db
    client.create.side_effect = LinearError()
    assert create() == 202
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        uid, link_id = row.external_ref, row.link_id
        after = t.metadata(row)["reserved"] + 61
    monkeypatch.setattr(t, "time", SimpleNamespace(time=lambda: after))
    client.issue.side_effect = LinearError("Access lost")
    with pytest.raises(LinearError):
        t.recover("one", USER, link_id, "Checked")
    client.issue.side_effect = Missing("not found")
    t.case_trail.append_case.side_effect = RuntimeError()
    with pytest.raises(RuntimeError):
        t.recover("one", USER, link_id, "Checked")
    with sessions.begin() as s:
        assert t.pending(s, "one", link_id).external_ref == uid
    t.case_trail.append_case.side_effect = None
    t.recover("one", USER, link_id, "Checked")
    client.issue.side_effect = None
    client.issue.return_value = remote(uid)
    t.link_existing("one", USER, TARGET, uid)
    t.link_existing("one", USER, TARGET, uid)
    assert client.create.call_count == 1
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        assert t.metadata(row)["state"] == "linked"


def test_interrupted_finalization_recovers_after_close(db):
    from sqlalchemy import update

    sessions, client = db
    t.case_trail.append_case.side_effect = RuntimeError()
    with pytest.raises(RuntimeError):
        create()
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        uid, link_id = row.external_ref, row.link_id
        assert t.metadata(row)["state"] == "pending"
        s.execute(update(Case).where(Case.case_id == "one").values(status="closed"))
    t.case_trail.append_case.side_effect = None
    client.issue.return_value = remote(uid)
    t.recover("one", USER, link_id)
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        assert t.metadata(row)["state"] == "linked"
        assert s.query(Case.status).scalar() == "closed"
    assert client.create.call_count == 1


def test_merge_keeps_jira_and_deduplicates(db):
    from core.cases.slack_thread import move_links

    sessions, _ = db
    shared = str(uuid4())
    with sessions.begin() as s:
        s.add(Case(case_id="two", title="target", team_id="test"))
        s.flush()
        for case_id in ("one", "two"):
            t.insert(
                s, case_id, USER, TARGET, shared, t.verified(remote(shared), TARGET)
            )
        other = str(uuid4())
        t.insert(s, "one", USER, TARGET, other, t.verified(remote(other), TARGET))
        s.add(CaseExternalLink(case_id="one", system="jira", external_ref="VIGIL-42"))
        s.flush()
        move_links(s, "one", "two", "linear")
    with sessions.begin() as s:
        assert not t.rows(s, "one")
        assert {x.external_ref for x in t.rows(s, "two")} == {other, shared}
        assert (
            s.query(CaseExternalLink).filter_by(case_id="one", system="jira").count()
            == 1
        )


def test_storage_failure_leaves_reservation(db, monkeypatch):
    sessions, client = db
    with monkeypatch.context() as patch:
        patch.setattr(t, "event", Mock(side_effect=RuntimeError("storage failure")))
        with pytest.raises(RuntimeError):
            create()
    assert create() == 202
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        link_id, uid = row.link_id, row.external_ref
        assert t.metadata(row)["state"] == "pending"
    assert t.link_existing("one", USER, TARGET, uid) == 202
    client.issue.return_value = remote(uid)
    t.recover("one", USER, link_id)
    assert create() == 200
    assert client.create.call_count == 1
    client.issue.assert_called_once_with(uid)


def test_wrong_uuid_blocks_resend(db):
    sessions, client = db
    client.create.side_effect = lambda *args: remote(str(uuid4()))
    with pytest.raises(LinearError, match="different UUID"):
        create()
    assert create() == 202
    assert client.create.call_count == 1


def test_recovery_through_graphql_decoder(db, monkeypatch):
    from unittest.mock import AsyncMock

    from core.integrations.linear.client import Client

    sessions, _ = db
    client = Client("test")
    monkeypatch.setattr(t, "checked_client", lambda *a, **k: client)
    # A refused create clears its reservation. An uncertain one must survive
    # until a fresh lookup inside release, even after a previous missing result.
    denied = (401, {"errors": [{"extensions": {"code": "AUTHENTICATION_ERROR"}}]})
    missing = (
        200,
        {
            "data": None,
            "errors": [
                {
                    "message": "Entity not found: Issue",
                    "extensions": {"code": "INPUT_ERROR", "type": "invalid input"},
                }
            ],
        },
    )
    request = AsyncMock(side_effect=[denied, TimeoutError(), missing, denied, missing])
    monkeypatch.setattr(client, "_request", request)
    with pytest.raises(Rejected):
        create()
    assert create() == 202
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        uid, link_id = row.external_ref, row.link_id
        after = t.metadata(row)["reserved"] + 61
    monkeypatch.setattr(t, "time", SimpleNamespace(time=lambda: after))
    with pytest.raises(Missing):
        t.recover("one", USER, link_id)
    with pytest.raises(Rejected):
        t.recover("one", USER, link_id, "Checked")
    with sessions.begin() as s:
        assert t.rows(s, "one")[0].external_ref == uid
    t.recover("one", USER, link_id, "Checked")
    with sessions.begin() as s:
        assert not t.rows(s, "one")
        assert s.query(Case.activities).scalar()[-1]["details"]["issue_uuid"] == uid
    assert [call.args[1] for call in request.await_args_list[2:]] == [{"id": uid}] * 3


def add_related_tables(s):
    from core.storage.models import Base
    from core.storage.models.finding import _REVISION_SQL

    # The real workflow touches related case tables. Create tables only,
    # without the production search indexes and their PostgreSQL extensions.
    # Install the generated-column function in our temporary schema only.
    sql = _REVISION_SQL.read_text().split(
        "-- create_all runs everything above this line"
    )[0]
    s.connection().exec_driver_sql(sql.replace("public.finding_ips", "finding_ips"))
    for table in Base.metadata.sorted_tables:
        if table not in (
            Team.__table__,
            Case.__table__,
            CaseExternalLink.__table__,
        ):
            s.execute(CreateTable(table))


def test_workflow_merge_and_delete_preserve_both_providers(db, monkeypatch):
    from core.cases import case_records_service as records
    from core.cases import case_workflow_service as workflow
    from core.cases import jira_readback

    sessions, client = db
    monkeypatch.setattr(workflow, "unit_of_work", sessions.begin)
    monkeypatch.setattr(workflow, "_tell_moved_runs", Mock())
    monkeypatch.setattr(records, "may_read_case", lambda case: True)
    monkeypatch.setattr(t.case_trail, "append_or_legacy", Mock())
    uid = str(uuid4())
    with sessions.begin() as s:
        add_related_tables(s)
        s.add(Case(case_id="two", title="target", team_id="test"))
        s.flush()
        t.insert(s, "one", USER, TARGET, uid, t.verified(remote(uid), TARGET))
        s.add(
            CaseExternalLink(
                case_id="one", system=jira_readback.SYSTEM, external_ref="VIGIL-42"
            )
        )
        s.get(Case, "one").status = "closed"

    assert workflow.CaseWorkflowService().merge_cases("two", "one") == 0
    with sessions.begin() as s:
        assert not s.query(CaseExternalLink).filter_by(case_id="one").count()
        assert records.delete_case(s, "one") == []
    with sessions.begin() as s:
        links = {
            x.system: x for x in s.query(CaseExternalLink).filter_by(case_id="two")
        }
        assert set(links) == {"jira", "linear"}
        assert links["linear"].external_ref == uid
        assert t.metadata(links["linear"])["source"] == "one"
        assert links["jira"].external_ref == "VIGIL-42"
        assert jira_readback.cursor_of(links["jira"].cursor)["from_case_id"] == "one"
        assert records.delete_case(s, "two") == []
    with sessions.begin() as s:
        assert not s.query(CaseExternalLink).count()
    assert not client.mock_calls


def test_pending_linear_blocks_merge_and_delete_without_disturbing_jira(
    db, monkeypatch
):
    from core.cases import case_records_service as records
    from core.cases import case_workflow_service as workflow

    sessions, client = db
    monkeypatch.setattr(workflow, "unit_of_work", sessions.begin)
    monkeypatch.setattr(records, "may_read_case", lambda case: True)
    with sessions.begin() as s:
        s.add(Case(case_id="two", title="target", team_id="test"))
        s.flush()
        t.insert(s, "one", USER, TARGET, str(uuid4()))
        s.add(CaseExternalLink(case_id="one", system="jira", external_ref="VIGIL-42"))
    for target, source in [("one", "two"), ("two", "one")]:
        with pytest.raises(LinearError, match="pending"):
            workflow.CaseWorkflowService().merge_cases(target, source)
    with pytest.raises(LinearError, match="pending"), sessions.begin() as s:
        records.delete_case(s, "one")
    with sessions.begin() as s:
        assert s.query(Case).count() == 2
        assert {(r.case_id, r.system) for r in s.query(CaseExternalLink)} == {
            ("one", "jira"),
            ("one", "linear"),
        }
    assert not client.mock_calls


def test_linear_restricted_role(db, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from sqlalchemy import event
    from sqlalchemy.orm import lazyload

    from core.auth import auth_service, permissions
    from core.cases import case_records_service
    from core.cases import linear_ticketing_router as routes
    from core.exceptions import SOCError
    from core.storage.models.auth import Role, User
    from services.api.errors import soc_error_handler

    sessions, provider = db

    # This schema has no findings. Avoid loading that unrelated relationship.
    @event.listens_for(sessions, "do_orm_execute")
    def skip_findings(state):
        if state.is_select and state.bind_mapper is Case.__mapper__:
            state.statement = state.statement.options(lazyload(Case.findings))

    with sessions.begin() as s:
        for model in (Role, User):
            s.execute(CreateTable(model.__table__, include_foreign_key_constraints=[]))
        s.add(
            Role(
                role_id="reader",
                name="reader",
                description="Test",
                permissions={"cases.read": True},
            )
        )
        s.flush()
        s.add(
            User(
                user_id="1",
                principal_id="1",
                username="test",
                email="reader@example.test",
                full_name="Reader",
                role_id="reader",
            )
        )
    monkeypatch.setattr(auth_service, "_is_dev_mode", lambda: False)
    monkeypatch.setattr(permissions, "unit_of_work", sessions.begin)
    monkeypatch.setattr(t, "deny_unless", permissions.deny_unless)
    monkeypatch.setattr(t, "is_demo_mode", lambda: False)
    monkeypatch.setattr(routes, "is_demo_mode", lambda: False)
    config = Mock(side_effect=AssertionError("unexpected configuration read"))
    monkeypatch.setattr(t, "settings", config)
    monkeypatch.setattr(routes, "destination_names", config)
    app = FastAPI()
    app.add_exception_handler(SOCError, soc_error_handler)
    app.include_router(routes.router, prefix="/api")
    app.dependency_overrides[routes.get_current_user] = lambda: USER
    path = "/api/cases/one/linear"
    with TestClient(app) as client:
        response = client.get(path + "?include_names=true")
        assert response.status_code == 200
        assert response.json() == {"links": [], "editable": False, "exporter": False}
        with sessions.begin() as s:
            uid = str(uuid4())
            row = t.insert(
                s, "one", USER, TARGET, uid, t.verified(remote(uid), TARGET, uid)
            )
            lid = row.link_id
        linked = client.get(path).json()
        assert linked["links"][0]["identifier"] == "SEC-1"
        assert not linked["editable"] and not linked["exporter"]
        for action, payload in {
            "create": dict(
                destination=TARGET, subject="test", summary="test", case_url=URL
            ),
            "resolve": dict(destination=TARGET, ref="SEC-1"),
            "link": dict(destination=TARGET, uuid=uid),
            "unlink": dict(link_id=lid),
            "reconcile": dict(link_id=lid),
            "release": dict(link_id=lid, reason="test", acknowledge=True),
        }.items():
            denied = client.post(path + "/" + action, json=payload)
            assert denied.status_code == 403 and "cases.export" in denied.text, action
        assert client.get(path).json() == linked
        with sessions.begin() as s:
            s.get(Role, "reader").permissions = {
                "cases.read": True,
                "cases.export": True,
            }
        assert client.get(path).json()["editable"]
        monkeypatch.setattr(case_records_service, "may_read_case", lambda case: False)
        monkeypatch.setattr(service.case_read_hook, "may_read", lambda case: False)
        assert client.get(path + "?include_names=true").status_code == 404
        # The locked write path already suppresses the findings relationship.
        event.remove(sessions, "do_orm_execute", skip_findings)
        hidden = client.post(
            path + "/resolve", json={"destination": TARGET, "ref": "SEC-1"}
        )
        assert hidden.status_code == 404
        with sessions.begin() as s:
            s.get(Role, "reader").permissions = {}
        assert client.get(path).status_code == 403
        assert (
            client.post(
                path + "/resolve", json={"destination": TARGET, "ref": "SEC-1"}
            ).status_code
            == 403
        )
    config.assert_not_called()
    assert not provider.mock_calls


@pytest.mark.parametrize("approve", [False, True])
def test_linear_checkpoint_decision(db, monkeypatch, approve):
    import json

    from core.agents import tools_router
    from core.response import approval_service as approval
    from core.storage.models.workflow import ApprovalAction

    sessions, _ = db
    tool = "linear_UpdateIssue"
    args = {
        "id": "SEC-1",
        "title": "Synthetic example.test",
        "assignee": "test@example.test",
    }
    body = tools_router.InvokeRequest(
        tool=tool,
        args=args,
        run_id="run",
        checkpoint_id="check",
        bounds={"max_rows": 10, "timeout_ms": 5000},
    )
    with sessions.begin() as s:
        s.execute(
            CreateTable(ApprovalAction.__table__, include_foreign_key_constraints=[])
        )
        s.add(
            ApprovalAction(
                action_id="test",
                action_type="custom",
                title="Test",
                description="Test",
                target="SEC-1",
                reason="Test",
                created_by="agent",
                status="pending",
                workflow_run_id="run",
                parameters={
                    "checkpoint_id": "check",
                    "tool": tool,
                    "args": json.dumps(args),
                },
            )
        )
    monkeypatch.setattr(
        approval,
        "get_db_manager",
        lambda: SimpleNamespace(session_scope=sessions.begin),
    )
    monkeypatch.setattr(approval, "locked_flags", lambda s: (False, False))
    monkeypatch.setattr(approval, "may_decide", lambda action: True)
    monkeypatch.setattr(approval, "practice_action", lambda *a: False)
    monkeypatch.setattr(approval, "attach_reviews", Mock())
    trail = Mock()
    monkeypatch.setattr(approval.case_trail, "append_approval", trail)
    service = approval.ApprovalService()
    match = tools_router._checkpoint_action
    assert match(body, tool, args) is None
    if approve:
        service.approve_action("test", approved_by="reviewer")
        assert match(body, tool, args).action_id == "test"
        assert match(body, tool, {**args, "assignee": "other@example.test"}) is None
        assert (
            match(body.model_copy(update={"checkpoint_id": "other"}), tool, args)
            is None
        )
    else:
        service.reject_action(
            "test", "Declined synthetic update", rejected_by="reviewer"
        )
        assert match(body, tool, args) is None
        with pytest.raises(approval.AlreadyDecided):
            service.approve_action("test", approved_by="reviewer")
    with sessions.begin() as s:
        row = s.get(ApprovalAction, "test")
        assert row.status == ("approved" if approve else "rejected")
        assert row.approved_by == "reviewer"
        assert row.approved_at
    trail.assert_called_once()
    assert trail.call_args.kwargs["action"] == (
        approval.case_trail.APPROVE if approve else approval.case_trail.REJECT
    )


def test_project_pending_survives_disable_and_key_rotation(db, monkeypatch):
    from core.integrations.linear import destinations as dest
    from core.integrations.linear.client import CREATE, LOOKUP, Client

    sessions, _ = db
    project = {"id": "p", "archivedAt": None}
    target = dict(TARGET, project_id="p")
    cfg = dict(target, ticketing=True, api_key="original")
    saved = []
    calls = []

    def answer(client, query, variables, **kwargs):
        calls.append((client._key, query))
        if query == CREATE:
            payload = variables["input"]
            assert payload["teamId"] == "t" and payload["projectId"] == "p"
            saved.append(dict(remote(payload["id"]), project=project))
            raise LinearError("Lost response")
        if query == LOOKUP:
            assert variables == {"id": saved[0]["id"]}
            return {"issue": saved[0]}
        assert variables == {"team": "t", "project": "p"}
        return {
            "viewer": {"id": "viewer"},
            "organization": {"id": "w"},
            "team": {"id": "t", "archivedAt": None, "projects": {"nodes": [project]}},
        }

    monkeypatch.setattr(Client, "call", answer)
    monkeypatch.setattr(dest, "settings", lambda: cfg)
    monkeypatch.setattr(t, "settings", lambda: cfg)
    monkeypatch.setattr(t, "checked_client", dest.checked_client)
    assert t.create("one", USER, target, "Test", "Details", URL) == 202
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        lid = row.link_id
        assert t.metadata(row)["state"] == "pending"
    cfg["ticketing"] = False
    snapshot = calls.copy()
    with pytest.raises(LinearError, match="unavailable"):
        t.recover("one", USER, lid)
    assert calls == snapshot
    cfg.update(ticketing=True, api_key="rotated")
    t.recover("one", USER, lid)
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        assert row.external_ref == saved[0]["id"]
        assert t.metadata(row)["state"] == "linked"
    assert len(saved) == 1
    assert calls[-1] == ("rotated", LOOKUP)


@pytest.mark.parametrize(
    "change",
    [
        {"ticketing": False},
        {"workspace_id": "new"},
        {"team_id": "new"},
        {"project_id": "new"},
    ],
)
def test_stale_destination_blocks_create_and_link(db, monkeypatch, change):
    from core.integrations.linear import destinations as dest
    from core.integrations.linear.client import Client

    sessions, _ = db
    cfg = dict(TARGET, ticketing=True, api_key="test")
    cfg.update(change)
    monkeypatch.setattr(dest, "settings", lambda: cfg)
    monkeypatch.setattr(t, "checked_client", dest.checked_client)
    call = Mock(side_effect=AssertionError("unexpected provider call"))
    monkeypatch.setattr(Client, "call", call)
    with pytest.raises(LinearError):
        create()
    with pytest.raises(LinearError):
        t.link_existing("one", USER, TARGET, str(uuid4()))
    call.assert_not_called()
    with sessions.begin() as s:
        assert not t.rows(s, "one")


@pytest.mark.parametrize("by_source", [False, True])
@pytest.mark.parametrize("success", [False, True])
def test_bulk_purge_during_create(db, monkeypatch, by_source, success):
    from sqlalchemy import true

    from core.cases import case_records_service as records

    sessions, client = db
    with sessions.begin() as s:
        add_related_tables(s)
        s.add(service.Finding(finding_id="sample", data_source="synthetic"))
        s.flush()
        s.execute(
            service.case_findings.insert().values(case_id="one", finding_id="sample")
        )
    monkeypatch.setattr(records, "case_read_clause", true)
    monkeypatch.setattr(service.case_read_hook, "read_clause", true)
    monkeypatch.setattr(
        service, "get_db_manager", lambda: SimpleNamespace(session_scope=sessions.begin)
    )
    t.outside.commit_intent.return_value = 7
    report = Mock()
    monkeypatch.setattr(t.outside, "commit_outcome", report)

    def during_send(payload, deadline):
        if by_source:
            result = service.DatabaseService().delete_findings_from_source("synthetic")
            assert result["cases"] == 1
        else:
            with sessions.begin() as s:
                assert records.purge_all_cases(s).cases == 1
        if not success:
            raise LinearError("Unknown outcome")
        return remote(payload["id"])

    client.create.side_effect = during_send
    assert create() == 202
    client.create.assert_called_once()
    assert len(client.mock_calls) == 1
    report.assert_called_once()
    assert (
        report.call_args.kwargs["issue_uuid"] == client.create.call_args.args[0]["id"]
    )
    assert report.call_args.kwargs["outcome"] == ("done" if success else "unknown")
    with sessions.begin() as s:
        assert not s.query(Case).count()
        assert not s.query(CaseExternalLink).count()


@pytest.mark.parametrize("delay", [29, 30, 31])
def test_creation_send_window(db, monkeypatch, delay):
    sessions, client = db
    clock = SimpleNamespace(now=0)
    monkeypatch.setattr(
        t, "time", SimpleNamespace(monotonic=lambda: clock.now, time=lambda: clock.now)
    )

    def commit(*args, **kwargs):
        clock.now = delay

    t.outside.commit_intent.side_effect = commit

    def slow(payload, deadline):
        assert deadline == delay + 20
        clock.now = deadline
        return remote(payload["id"])

    client.create.side_effect = slow
    if delay > 30:
        with pytest.raises(Rejected):
            create()
        client.create.assert_not_called()
        with sessions.begin() as s:
            assert not t.rows(s, "one")
        return
    assert create() == 202
    with sessions.begin() as s:
        (row,) = t.rows(s, "one")
        assert t.metadata(row)["state"] == "pending"
        lid, uid = row.link_id, row.external_ref
    clock.now = 51
    client.issue.side_effect = Missing("not visible")
    with pytest.raises(Missing):
        t.recover("one", USER, lid)
    clock.now = 53
    client.issue.side_effect = None
    client.issue.return_value = remote(uid)
    clock.now = 600
    t.recover("one", USER, lid, "Checked")
    client.create.assert_called_once()
    assert [c.args for c in client.issue.call_args_list] == [(uid,), (uid,)]
    with sessions.begin() as s:
        assert t.metadata(t.rows(s, "one")[0])["state"] == "linked"


@pytest.mark.parametrize("caller", ["person", "outside"])
@pytest.mark.parametrize("merged", [False, True])
def test_closed_or_merged_refuses_new_work(db, monkeypatch, caller, merged):
    from sqlalchemy import update

    from core.exceptions import SOCError

    sessions, client = db
    uid = str(uuid4())
    with sessions.begin() as s:
        row = t.insert(s, "one", USER, TARGET, uid, t.verified(remote(uid), TARGET))
        lid = row.link_id
        if not merged:
            s.execute(update(Case).where(Case.case_id == "one").values(status="closed"))
    monkeypatch.setattr(service.case_seal_hook, "seal_caller", lambda: caller)
    monkeypatch.setattr(service.case_seal_hook, "standing_close", lambda *a: {})
    monkeypatch.setattr(service, "merged_home", lambda *a: None)
    monkeypatch.setattr(t, "merged_home", lambda *a: "two" if merged else None)
    for operation in (
        create,
        lambda: t.link_existing("one", USER, TARGET, uid),
        lambda: t.unlink("one", USER, lid),
    ):
        with pytest.raises(SOCError) as err:
            operation()
        assert err.value.status_code == 409
    with sessions.begin() as s:
        assert [x.external_ref for x in t.rows(s, "one")] == [uid]
    assert not client.mock_calls


@pytest.mark.parametrize("change", ["close", "merge", "revoke"])
def test_access_change_while_lookup_is_in_flight(db, monkeypatch, change):
    from sqlalchemy import update

    from core.exceptions import SOCError

    sessions, client = db
    uid = str(uuid4())
    monkeypatch.setattr(service, "merged_home", lambda *a: None)
    monkeypatch.setattr(service.case_seal_hook, "standing_close", lambda *a: {})

    def lookup(ref):
        if change == "close":
            with sessions.begin() as s:
                s.execute(
                    update(Case).where(Case.case_id == "one").values(status="closed")
                )
        elif change == "merge":
            monkeypatch.setattr(t, "merged_home", lambda *a: "two")
        else:
            monkeypatch.setattr(service.case_read_hook, "may_read", lambda case: False)
        return remote(ref)

    client.issue.side_effect = lookup
    with pytest.raises(SOCError) as err:
        t.link_existing("one", USER, TARGET, uid)
    assert err.value.status_code == (404 if change == "revoke" else 409)
    client.issue.assert_called_once_with(uid)
    client.create.assert_not_called()
    with sessions.begin() as s:
        assert not t.rows(s, "one")


@pytest.mark.parametrize("outcome", ["success", "release"])
def test_close_during_create_does_not_reopen(db, monkeypatch, outcome):
    from sqlalchemy import update

    sessions, client = db

    def close(payload, deadline):
        with sessions.begin() as s:
            s.execute(update(Case).where(Case.case_id == "one").values(status="closed"))
        if outcome == "release":
            raise LinearError("Uncertain")
        return remote(payload["id"])

    client.create.side_effect = close
    if outcome == "success":
        assert create() == 201
    else:
        assert create() == 202
        with sessions.begin() as s:
            (row,) = t.rows(s, "one")
            lid, uid = row.link_id, row.external_ref
            due = t.metadata(row)["reserved"] + 60
        monkeypatch.setattr(t, "time", SimpleNamespace(time=lambda: due))
        client.issue.side_effect = Missing("not found")
        t.recover("one", USER, lid, "Verified")
        client.issue.assert_called_once_with(uid)
    client.create.assert_called_once()
    with sessions.begin() as s:
        assert s.query(Case.status).scalar() == "closed"
        assert [t.metadata(row)["state"] for row in t.rows(s, "one")] == (
            ["linked"] if outcome == "success" else []
        )
