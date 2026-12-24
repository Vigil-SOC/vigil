"""The case a person's start runs on, for both doors: HTTP execute and /mcp start_run.

- A named case the caller can't read is not found, as one that isn't there.
- ``restricted``: a named case must already be restricted; with none, a new case
  is opened restricted to the starter and the lead readers of the kind the
  finding's list entry is, insider when on none (#4778, #5872), and a finding on
  an entry gets the ``lead`` activity entry. The open case already holding the finding
  is never used, so a restricted run's notes don't land where anyone can read them.
- Otherwise, with none: the newest not-closed case holding the finding, else a new one.

A case opened for a start that made no run is deleted again.
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple

from core.audit import trail
from core.storage.intake_queue import intake_severity_band

logger = logging.getLogger(__name__)

NOT_RESTRICTED = (
    "Case {case_id} is open to everyone, and a restricted start runs only on a "
    "restricted case: restrict it first, or start with no case to open a new one"
)


class StartRefused(Exception):
    """A start refused before any run: ``status`` is the HTTP code it answers with."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def _data() -> Any:
    from core.storage.database_data_service import get_database_data_service

    return get_database_data_service()


# A try's run is bound to no case, so its case's readers could not hide it (#5674).
TRY_RESTRICTED = (
    "Case {case_id} is restricted, and a try can't run on a restricted case: its "
    "run is bound to no case, so people who can't read the case could read it"
)


def check_named(case_id: str, restricted: bool, open_only: bool = False) -> None:
    """``open_only`` refuses a restricted case, for a try."""
    from core.auth.permissions import case_restricted, may_read_case
    from core.storage.models import Case
    from core.storage.unit_of_work import unit_of_work

    if not _data().is_using_database():
        # Demo cases are not rows and are never restricted.
        if restricted:
            raise StartRefused(409, "Demo cases can't be restricted")
        return
    with unit_of_work() as session:
        case = session.get(Case, case_id)
        if case is None or not may_read_case(case):
            raise StartRefused(404, f"Case {case_id} not found")
        if restricted and not case_restricted(case):
            raise StartRefused(400, NOT_RESTRICTED.format(case_id=case_id))
        if open_only and case_restricted(case):
            raise StartRefused(409, TRY_RESTRICTED.format(case_id=case_id))
        if case.status == "closed" and _from_console_or_agent():
            raise StartRefused(409, _closed_detail(session, case_id))


def _from_console_or_agent() -> bool:
    """A person in the console (the cookie, or the dev-mode bypass) or a Vigil
    agent or chat turn (signed tool claims). An API token or /mcp credential
    still starts on a closed case, and its delivery leaves one note (#6966)."""
    from core.auth.current_user import dev_principal
    from core.auth.tool_principal import current_claims
    from core.cases.agent_closure import CHANNEL_COOKIE, close_channel

    return (
        close_channel() == CHANNEL_COOKIE
        or dev_principal.get() is not None
        or current_claims() is not None
    )


def _closed_detail(session: Any, case_id: str) -> str:
    from core.storage.models import CaseClosureInfo

    info = session.get(CaseClosureInfo, case_id)
    who = info and (info.closed_by_text or info.closed_by)
    when = info and info.closed_at and info.closed_at.strftime("%Y-%m-%d %H:%M UTC")
    by = f" by {who}" if who else ""
    at = f" on {when}" if when else ""
    return f"Case {case_id} was closed{by}{at}. Reopen it to run an investigation on it"


def check_finding_open(finding_id: str) -> None:
    """A try names a finding only when no restricted case holds it: the finding's
    text and what the run reads of its case would sit on a run no case hides."""
    from sqlalchemy import select

    from core.auth.permissions import case_restricted
    from core.storage.models import Case, case_findings
    from core.storage.unit_of_work import unit_of_work

    if not _data().is_using_database():
        return
    with unit_of_work() as session:
        cases = session.scalars(
            select(Case)
            .join(case_findings, case_findings.c.case_id == Case.case_id)
            .where(case_findings.c.finding_id == finding_id)
        )
        if any(case_restricted(case) for case in cases):
            raise StartRefused(
                409,
                f"Finding {finding_id} is on a restricted case, and a try can't "
                "run on one: its run is bound to no case, so people who can't "
                "read the case could read it",
            )


def _readers(
    restricter: Callable[[Any], Any], finding: Dict[str, Any]
) -> Tuple[list, list, Optional[Dict[str, str]]]:
    """The new case's lists: the starter, plus the lead readers and teams of the
    kind the finding's list entry is, insider when it is on none (#4778, #5863
    decision 10), and that entry. A reader or team gone since the list was
    written is left off."""
    from sqlalchemy import select

    from core.cases import case_readers
    from core.storage.models import Team
    from core.storage.unit_of_work import unit_of_work
    from core.workflows.insider_lead import configured_readers, lead_entry

    if _data().is_demo_mode():
        raise StartRefused(409, "Demo cases can't be restricted")
    entry = lead_entry(finding) if finding else None
    configured, team_ids = configured_readers(entry["kind"] if entry else "insider")
    try:
        with unit_of_work() as session:
            actor = restricter(session)
            if not configured and not team_ids:
                return (*case_readers.readers_for_new_case(session, None, actor), entry)
            names = case_readers._checked(
                session,
                [*case_readers.default_readers(session, None, actor), *configured],
                actor,
                drop=True,
            )
            teams = [
                t.team_id
                for t in session.scalars(
                    select(Team).where(
                        Team.team_id.in_(team_ids),
                        Team.archived_at.is_(None),
                        Team.is_default.is_(False),
                    )
                )
            ]
            teams = [t for t in team_ids if t in teams]
            case_readers.require_person(session, names, teams)
            return names, teams, entry
    except case_readers.ReadersRefused as exc:
        raise StartRefused(exc.status_code, exc.message) from None


def case_for_start(
    workflow_id: str,
    parameters: Dict[str, Any],
    restricter: Callable[[Any], Any],
    restricted: bool = False,
) -> Tuple[str, Optional[str]]:
    """The case this start runs on, and its id again if it was opened for it.

    ``restricter`` maps a session to the door's ``case_readers.Restricter``; it is
    asked only when a restricted case is opened.
    """
    from core.cases.case_sla_service import case_title, open_case, open_case_holding

    if case_id := parameters.get("case_id"):
        check_named(case_id, restricted)
        return case_id, None

    readers = reader_teams = entry = None
    finding_id = parameters.get("finding_id")
    if restricted:
        try:
            finding = (_data().get_finding(finding_id) if finding_id else None) or {}
        except Exception:
            logger.exception(
                "could not read finding %s for a restricted start", finding_id
            )
            raise StartRefused(500, "Could not open a case for this run") from None
        readers, reader_teams, entry = _readers(restricter, finding)
    try:
        if not restricted and finding_id and (holding := open_case_holding(finding_id)):
            return holding, None
        data = _data()
        if not restricted:
            finding = (data.get_finding(finding_id) if finding_id else None) or {}
        text = (
            parameters.get("hypothesis")
            or parameters.get("context")
            or finding.get("description")
        )
        opened = open_case(
            data,
            # The first line only: a lead proposal states one hypothesis per line.
            title=case_title(
                (text or finding.get("title") or workflow_id).splitlines()[0], 60
            ),
            finding_ids=[finding_id] if finding_id else [],
            # At the finding's band, as intake rates it (#5770); medium with none.
            priority=(
                intake_severity_band(
                    "detection", finding_severity=finding.get("severity")
                )
                if finding_id
                else "medium"
            ),
            description=parameters.get("hypothesis") or parameters.get("context") or "",
            readers=readers,
            reader_teams=reader_teams,
        )
    except trail.Paused:
        raise  # a 503 with Retry-After, as a comment is
    except Exception:
        logger.exception("could not open a case for a %s start", workflow_id)
        opened = None
    if not opened:
        raise StartRefused(500, "Could not open a case for this run")
    if entry:
        _record_lead(opened["case_id"], finding_id, entry)
    return opened["case_id"], opened["case_id"]


def _record_lead(case_id: str, finding_id: str, entry: Dict[str, str]) -> None:
    """The ``lead`` activity entry on a case a person opened restricted for a
    finding on the list (#5863 decision 7). The case stands if it isn't written."""
    from core.cases.case_journal_service import append_activity

    by = entry["by"].replace("_", " ")
    try:
        append_activity(
            _data(),
            case_id,
            "lead",
            f"Opened as a {entry['kind']} lead: {by} {entry['value']}",
            {**entry, "finding_id": finding_id, "joined": False},
        )
    except Exception:  # noqa: BLE001
        logger.exception("could not record the lead entry on case %s", case_id)


def drop_case(case_id: Optional[str]) -> None:
    """Delete the case opened for a start that never made a run."""
    if not case_id:
        return
    # A refused or paused trail append raises; the caller's own error stands.
    try:
        dropped = _data().delete_case(case_id)
    except Exception:  # noqa: BLE001
        dropped = False
    if not dropped:
        logger.error("could not delete case %s opened for a refused start", case_id)


async def start_on_case(
    workflow_id: str,
    parameters: Dict[str, Any],
    restricter: Callable[[Any], Any],
    execute: Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]],
) -> Dict[str, Any]:
    """Pick the case, run ``execute`` on the parameters, and drop the case again
    when it was opened here and no run row was made. ``restricted`` is read off
    ``parameters`` and never reaches the run. Returns the result with ``case_id``."""
    restricted = bool(parameters.pop("restricted", None))
    parameters["case_id"], opened = case_for_start(
        workflow_id, parameters, restricter, restricted
    )
    try:
        result = await execute(parameters)
    except Exception:
        drop_case(opened)
        raise
    # Once a run row exists the case stays: the failed run lives on it.
    if not result.get("run_id"):
        drop_case(opened)
    return {**result, "case_id": parameters["case_id"]}
