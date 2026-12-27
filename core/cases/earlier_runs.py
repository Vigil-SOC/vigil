"""The brief's account of a case's earlier finished runs (#7523).

Every run opened on a case is told which runs already concluded on it, so it
weighs their answers instead of starting blind. Only the facts of each run go
in the brief; its report stays on the case (``agent_run_report`` in case.json),
where run content is withheld from a reader without the right to it.
"""

from __future__ import annotations

import logging
from typing import Dict, List

from core.agents.projections import run_id_for

logger = logging.getLogger(__name__)

# The newest this many go in a brief; the rest stay on the case's record.
BRIEF_MAX = 5


def _concluded(run) -> bool:
    # The same test as open_disagreements.has_agent_conclusion.
    return (
        (run.outcome or run.status) == "completed"
        and isinstance(run.ending, dict)
        and bool(run.ending.get("disposition"))
    )


def brief_section(case_id: str) -> str:
    """The brief's section on the case's finished runs with a disposition, newest
    started first (``case_runs``' order). Empty when none, or on any failure."""
    try:
        from core.cases.case_records_service import case_runs
        from core.storage.database_data_service import DatabaseDataService
        from core.storage.unit_of_work import unit_of_work

        with unit_of_work() as session:
            found = case_runs(session, case_id)
            triggers = {
                run_id_for(i.investigation_id): i.trigger_type
                for i in found.investigations
            }
            runs = [
                {
                    "run_id": r.run_id,
                    "finished": r.finished_at,
                    "trigger": triggers.get(r.run_id),
                    "ending": dict(r.ending),
                }
                for r in found.runs
                if _concluded(r)
            ]
        if not runs:
            return ""
        activities = (DatabaseDataService().get_case(case_id) or {}).get(
            "activities"
        ) or []
        proposed: Dict[str, int] = {}
        reported = set()
        for a in activities:
            run_id = (a.get("details") or {}).get("run_id")
            if a.get("activity_type") == "actions_proposed":
                ids = (a.get("details") or {}).get("action_ids") or []
                proposed[run_id] = proposed.get(run_id, 0) + len(ids)
            elif a.get("activity_type") == "agent_run_report":
                reported.add(run_id)
        lines: List[str] = []
        for r in runs[:BRIEF_MAX]:
            ending, run_id = r["ending"], r["run_id"]
            finished = r["finished"].isoformat() + "Z" if r["finished"] else "unknown"
            # Ending words are Vigil's own fields, not the run's free text.
            facts = [
                f"finished: {finished}",
                f"trigger: {r['trigger'] or 'unknown'}",
                f"disposition: {ending.get('disposition')}",
            ]
            # A held answer: what the run asked for before its review held it.
            if ending.get("asked") and ending["asked"] != ending.get("disposition"):
                facts.append(f"asked: {ending['asked']} (held by its review)")
            if ending.get("review"):
                facts.append(f"review: {ending['review']}")
            facts.append(f"proposed actions: {proposed.get(run_id, 0)}")
            lines.extend([f"### Run {run_id}", *facts])
            lines.append(
                "Its full account is the agent_run_report activity in case.json "
                f"whose details.run_id is {run_id}."
                if run_id in reported
                else "Its report is not on this case."
            )
            lines.append("")
        if len(runs) > BRIEF_MAX:
            lines.append(
                f"{len(runs) - BRIEF_MAX} older runs concluded on this case; their "
                "reports are in case.json too."
            )
    except Exception:  # noqa: BLE001 — the brief goes without the section
        logger.warning("earlier runs on %s not read", case_id, exc_info=True)
        return ""
    return "\n".join(
        [
            "## Earlier Runs on This Case",
            "",
            "Vigil already concluded on this case. Each answer is a lead to test, "
            "not a settled one: read its report with read_case_shell before you "
            "conclude.",
            "",
            *lines,
        ]
    ).rstrip()
