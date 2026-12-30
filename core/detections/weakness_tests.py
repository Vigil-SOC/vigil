"""A person's Test on a listed target (#7382): one threat hunt, offered on the
orchestrator's intake as KEV hunts are (``services/daemon/kev_hunts.py``).

The row is ``kind="schedule"``, ``trigger_type="weakness_test"``, and carries the
person's signed principal, so the run starts as theirs (origin person). The hunt
holds ``weakness_test`` when a tool is bound to it; its objective (the threat-hunt
WORKFLOW.md) says what to do with it. Every call and act it makes goes through the
ceiling, as any run's do.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

from core.integrations import bindings
from core.reporting.kev_hunts import host_key
from core.response import emulation
from core.storage.intake_queue import insert_intake_trigger
from core.workflows.enablement import is_enabled
from core.workflows.hypothesis_subjects import subject_refusal
from core.workflows.routing import SCHEDULED_WORKFLOW

logger = logging.getLogger(__name__)

TRIGGER = "weakness_test"


class TestRefused(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code, self.detail = status_code, detail


def bound_tools() -> List[str]:
    """Every tool bound to ``weakness_test`` now, by catalogue name."""
    return sorted(
        {b.tool for b in bindings.tools_for(bindings.WEAKNESS_TEST, fresh=True)}
    )


def _subject(target: str) -> Optional[str]:
    """The target's Entity Key as a hunt subject, or None when it is not one."""
    if target.lower().startswith("agent:"):
        return None if subject_refusal(target.lower()) else target.lower()
    return host_key(target) or None


def build_payload(
    listed: str, tool: str, claim: str, document: str, extra: Dict[str, Any]
) -> Dict[str, Any]:
    """A ``weakness_test`` intake row's payload: the hunt, its one claim keyed to
    the target's subject, the document it reads, and ``extra`` (who asked, or the
    weakness a retest names)."""
    subject = _subject(listed)
    return {
        "workflow_id": SCHEDULED_WORKFLOW,
        "trigger_type": TRIGGER,
        "finding_ids": [],
        "hypothesis": claim,
        **({"hypothesis_subjects": {claim: [subject]}} if subject else {}),
        "document": document,
        "target": listed,
        "tool": tool,
        **extra,
    }


def queue(
    target: str,
    tool: Optional[str],
    person: Dict[str, str],
    weakness: Optional[str] = None,
) -> Dict[str, Any]:
    """Offer the hunt that tests ``target`` with ``tool`` (the one bound tool when
    None), or with ``weakness`` the retest of that stored weakness. ``person`` is
    who clicked, as a Human Ask carries it. Raises ``TestRefused`` with the
    reason a person reads."""
    if weakness:
        return _queue_retest(weakness, target, tool, person)
    tools = bound_tools()
    if not tools:
        raise TestRefused(
            409,
            "No tool is bound to weakness_test: bind one under Settings → "
            "Limits & autonomy → Outside tools first",
        )
    listed = emulation.read_stored().listed_target(target or "")
    if listed is not None and listed.lower().startswith(emulation.WORKLOAD_KEY):
        raise TestRefused(
            422,
            f"{listed} is a workload listed for emulators; no weakness test takes it",
        )
    if listed is None:
        raise TestRefused(422, f"{target!r} is not a listed test target")
    if tool and tool not in tools:
        raise TestRefused(422, f"{tool} is not bound to weakness_test")
    if not tool and len(tools) > 1:
        raise TestRefused(
            422, "More than one tool is bound to weakness_test: choose one"
        )
    if not is_enabled(SCHEDULED_WORKFLOW):
        raise TestRefused(409, "The threat hunt workflow is off")
    tool = tool or tools[0]
    payload = build_payload(
        listed,
        tool,
        # One line, as a KEV hunt's: the claim and its subject are keyed by it.
        f"{listed} has weaknesses that {tool} can prove, and the steps of each "
        "one proven were used here before.",
        f"A person asked Vigil to test the listed test target {listed} with "
        f"{tool}, the tool bound to weakness_test, and to hunt the steps of "
        "each weakness it proves. Its answer's vigil_stored names each "
        "weakness Vigil stored, by the id a proposal names it with.",
        person,
    )
    trigger_id = insert_intake_trigger(
        kind="schedule", priority="medium", payload=payload
    )
    logger.info("weakness test of %s with %s offered to intake", listed, tool)
    return {"trigger_id": trigger_id, "target": listed, "tool": tool}


def _queue_retest(
    weakness: str, target: str, tool: Optional[str], person: Dict[str, str]
) -> Dict[str, Any]:
    """A person's Test again: the row the retest pass queues, carrying them."""
    from sqlalchemy import text

    from core.detections import weakness_retests
    from core.storage.connection import get_db_manager

    with get_db_manager().session_scope() as session:
        row = (
            session.execute(
                text("""
                SELECT id, tool, weakness_id, target, title, state, case_id
                FROM public.weaknesses WHERE id = :id
            """),
                {"id": weakness},
            )
            .mappings()
            .first()
        )
    if row is None:
        raise TestRefused(404, f"No weakness {weakness} is stored")
    row = dict(row)
    if emulation.target_key(target or "") != row["target"].lower() or (
        tool and tool != row["tool"]
    ):
        raise TestRefused(
            422,
            f"Weakness {row['weakness_id']} is on {row['target']} with "
            f"{row['tool']}: test it there, with that tool",
        )
    if row["tool"] not in bound_tools():
        raise TestRefused(
            409, f"{row['tool']} is no longer bound to weakness_test: bind it again"
        )
    listed = emulation.read_stored().listed_target(row["target"])
    if listed is None:
        raise TestRefused(
            409, f"{row['target']} is no longer a listed test target: list it again"
        )
    if not is_enabled(SCHEDULED_WORKFLOW):
        raise TestRefused(409, "The threat hunt workflow is off")
    payload = build_payload(
        listed,
        row["tool"],
        *weakness_retests.retest_text(row, listed),
        {**weakness_retests.retest_extra(row), **person},
    )
    trigger_id = insert_intake_trigger(
        kind="schedule", priority="medium", payload=payload
    )
    logger.info("weakness %s on %s offered for a retest by a person", weakness, listed)
    return {"trigger_id": trigger_id, "target": listed, "tool": row["tool"]}
