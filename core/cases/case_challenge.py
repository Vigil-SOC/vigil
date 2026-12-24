"""An agent's challenge to a person's standing conclusion (#7005).

One JSONB on the case's closure row, ``case_closure_info.challenge``, written
under the case's row lock with the reopen and its ``case.challenge`` trail
entry, in one transaction:

- ``state``: ``open`` (answering one is #7006);
- ``raised_at``, ``run_id`` (the run that raised it) and ``conclusion`` (the
  closure category the agent would reach);
- ``stood``: the person's conclusion as it stood, ``{category, closed_by,
  closed_by_text, channel}``;
- ``evidence``: one ``{text, finding_ids, run_id, from_case, conclusion, at}``
  per call, the first the raise's own; ``from_case`` is the run's own case. A
  later call adds to it rather than raising another, while the conclusion it
  disputes still stands as it was; one that has changed since gets a fresh one.

While it is open no agent closes the case (``ChallengeOpen`` in ``close_case``),
and Needs you lists the case.
"""

from __future__ import annotations

from typing import Iterable, Optional

from sqlalchemy.orm import Session

from core.cases import case_trail
from core.cases.closure import (
    CHALLENGE_TOOL,
    ClosureCategory,
    conclusion_author,
    person_concluded,
)
from core.storage.models import Case, CaseClosureInfo, Finding
from core.storage.service import OPEN, case_for_write, write_case
from core.time import utcnow

ACTION = case_trail.CHALLENGE
OPEN_STATE = "open"
# What an agent may conclude instead: any determination but none.
CONCLUSIONS = tuple(
    c.value for c in ClosureCategory if c is not ClosureCategory.UNSPECIFIED
)
# Bounds on what one call stores; the text sits beside the hash on its entry.
EVIDENCE_CHARS = 4000
MAX_FINDINGS = 50


class ChallengeRefused(Exception):
    """The challenge was not raised; the message says why. Nothing was changed."""


def challenge_of(closure: Optional[CaseClosureInfo]) -> Optional[dict]:
    """The open challenge on a closure row, else None."""
    challenge = getattr(closure, "challenge", None)
    if isinstance(challenge, dict) and challenge.get("state") == OPEN_STATE:
        return challenge
    return None


def challenge_stood(challenge: dict) -> tuple[str, str]:
    """(category, author) of the person's conclusion the challenge disputes."""
    stood = challenge.get("stood") or {}
    author = stood.get("closed_by_text") or stood.get("closed_by") or "a person"
    return str(stood.get("category") or "unspecified"), str(author)


def missing(conclusion: object, evidence: object) -> list[str]:
    """What a call left out, in words the agent can act on."""
    said = []
    if not str(conclusion or "").strip():
        said.append(f"conclusion (one of {', '.join(CONCLUSIONS)})")
    if not str(evidence or "").strip():
        said.append(
            "evidence (what you found that the person's conclusion does not account for)"
        )
    return said


def _finding_ids(session: Session, ids: Iterable[object]) -> list[str]:
    """The cited alert ids, deduplicated; an id Vigil does not hold is refused."""
    wanted = list(dict.fromkeys(str(i).strip() for i in ids or () if str(i).strip()))
    if len(wanted) > MAX_FINDINGS:
        raise ChallengeRefused(
            f"Cite at most {MAX_FINDINGS} alerts. Nothing was changed."
        )
    if not wanted:
        return []
    held = {
        one
        for (one,) in session.query(Finding.finding_id).filter(
            Finding.finding_id.in_(wanted)
        )
    }
    unknown = [one for one in wanted if one not in held]
    if unknown:
        raise ChallengeRefused(
            f"No such alert: {', '.join(unknown)}. Cite the finding ids your "
            "evidence rests on. Nothing was changed."
        )
    return wanted


def raise_challenge(
    session: Session,
    case_id: str,
    *,
    conclusion: str,
    evidence: str,
    finding_ids: Iterable[object] = (),
    run_id: Optional[str] = None,
) -> Optional[dict]:
    """Raise a challenge on ``case_id``, or add this evidence to its open one.

    Reopens a closed case, keeping the person's conclusion. The challenge, the
    reopen and the ``case.challenge`` entry share the caller's transaction, so a
    failed entry leaves nothing changed. None when the caller can't read the case.
    Raises ``ChallengeRefused`` before anything is written.
    """
    from core.cases.case_workflow_service import CaseWorkflowService

    case = case_for_write(session, case_id, write=OPEN)
    if not isinstance(case, Case):
        return None
    closure = session.get(CaseClosureInfo, case_id, populate_existing=True)
    if not person_concluded(session, closure):
        raise ChallengeRefused(
            f"No person's conclusion stands on {case_id}, so there is nothing to "
            f"challenge. {CHALLENGE_TOOL} is only for a person's conclusion; to "
            "reopen the case, reopen it with a reason. Nothing was changed."
        )
    if conclusion == closure.closure_category:
        raise ChallengeRefused(
            f"{conclusion} is the conclusion that stands on {case_id}; a "
            "challenge names a different one. Nothing was changed."
        )
    ids = _finding_ids(session, finding_ids)
    now = utcnow().isoformat()
    from core.cases.case_access import run_case_id

    entry = {
        "text": evidence.strip()[:EVIDENCE_CHARS],
        "finding_ids": ids,
        "run_id": run_id,
        # Needs you withholds the text from whoever can't read this case.
        "from_case": run_case_id(session, run_id),
        "conclusion": conclusion,
        "at": now,
    }
    standing = challenge_of(closure)
    # A person changed their conclusion since: the open one disputes what no
    # longer stands, so this call raises afresh (its entries stay on the trail).
    if standing is not None:
        was = standing.get("stood") or {}
        if (was.get("category"), was.get("closed_by")) != (
            closure.closure_category,
            closure.closed_by,
        ):
            standing = None
    if standing is not None:
        # A new dict: an in-place change to a JSON column is not flushed.
        challenge = {**standing, "evidence": [*standing.get("evidence", []), entry]}
        event = "evidence"
    else:
        challenge = {
            "state": OPEN_STATE,
            "raised_at": now,
            "run_id": run_id,
            "conclusion": conclusion,
            "stood": {
                "category": closure.closure_category,
                "closed_by": closure.closed_by,
                "closed_by_text": conclusion_author(closure),
                "channel": closure.close_channel,
            },
            "evidence": [entry],
        }
        event = "raised"
    reopened = case.status == "closed"
    if reopened:
        write_case(session, case, {"status": "open"})
        CaseWorkflowService().reopen_case(
            session,
            case_id,
            f"An agent challenged a person's "
            f"{closure.closure_category.replace('_', ' ')}: it would conclude "
            f"{conclusion.replace('_', ' ')}",
            challenge=True,
        )
    closure.challenge = challenge
    session.flush()
    # The evidence beside the hash; the ids it cites in it, for #7006 to compare.
    case_trail.append_case(
        session,
        ACTION,
        case_id,
        operator_text=entry["text"],
        event=event,
        conclusion=conclusion,
        stood=challenge["stood"]["category"],
        finding_ids=ids,
        run_id=run_id,
        reopened=reopened,
    )
    return {
        "event": event,
        "reopened": reopened,
        "conclusion": challenge["conclusion"],
        "stood": {
            "closure_category": challenge["stood"]["category"],
            "closed_by": challenge["stood"]["closed_by_text"],
        },
        "evidence_count": len(challenge["evidence"]),
    }


def open_challenges(session: Session, wanted: Optional[str]) -> dict[str, dict]:
    """Open cases with an open challenge, by case id: the challenge and title."""
    query = (
        session.query(CaseClosureInfo.case_id, CaseClosureInfo.challenge, Case.title)
        .join(Case, Case.case_id == CaseClosureInfo.case_id)
        .filter(CaseClosureInfo.challenge.isnot(None), Case.status != "closed")
    )
    if wanted:
        query = query.filter(CaseClosureInfo.case_id == wanted)
    found = {}
    for case_id, challenge, title in query:
        if isinstance(challenge, dict) and challenge.get("state") == OPEN_STATE:
            found[case_id] = {"challenge": challenge, "title": title or case_id}
    return found
