"""The bell's notices about a run (investigation completed, approval required,
run paused, agent stuck) carry an Open link, as a case's notices do."""

from unittest.mock import MagicMock, patch

import pytest

from core.agents.projections import run_id_for
from core.platform import notices

INV = "inv-20261223-36904e6d"


def test_run_on_a_case_opens_the_case_checked_tab_narrowed_to_the_run():
    link = notices.run_link("case-2026-12-23-69825bd5", INV)
    assert link == (
        f"/cases?case=case-2026-12-23-69825bd5&tab=Checked&run={run_id_for(INV)}"
    )


def test_run_without_a_case_opens_the_run():
    assert notices.run_link(None, INV) == f"/workflows?run={run_id_for(INV)}"


def test_case_only_opens_the_case():
    assert notices.run_link("case 1", None) == "/cases?case=case%201"


def test_nothing_to_link_to():
    assert notices.run_link(None, None) is None


def test_stored_link_wins():
    assert notices._link_of({"link": "/cases?case=x", "investigation_id": INV}) == (
        "/cases?case=x"
    )


def test_older_run_notice_without_a_link_gets_one():
    # rows written before this change: investigation_complete with ids only
    meta = {"investigation_id": INV, "case_id": "c1", "mail": "failed"}
    assert notices._link_of(meta) == f"/cases?case=c1&tab=Checked&run={run_id_for(INV)}"


def test_notice_with_no_ids_stays_without_a_link():
    assert notices._link_of({"mail": "failed"}) is None


@pytest.mark.parametrize(
    "case_id, expected",
    [
        ("c1", f"/cases?case=c1&tab=Checked&run={run_id_for(INV)}"),
        (None, f"/workflows?run={run_id_for(INV)}"),
    ],
)
async def test_investigation_completed_notice_is_written_with_its_link(
    case_id, expected
):
    from services.daemon import orchestrator

    session = MagicMock()
    session.query.return_value.filter_by.return_value.first.return_value = MagicMock(
        case_id=case_id
    )
    db = MagicMock()
    db.session_scope.return_value.__enter__.return_value = session
    with (
        patch.object(orchestrator, "get_db_manager", return_value=db),
        patch.object(orchestrator, "_notify_holders") as holders,
    ):
        await orchestrator.Orchestrator._send_notification(
            MagicMock(),
            INV,
            "investigation_complete",
            f"Investigation {INV} completed",
            "Investigation completed.",
            "automation.read",
        )
    assert holders.call_args.kwargs["link"] == expected
