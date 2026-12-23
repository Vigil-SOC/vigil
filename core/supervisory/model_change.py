"""A model card applied or undone: by a person from the page, or by Vigil itself.

:func:`change_model` is the one write both use. It checks the setting still has
the value the change starts from, then saves through AI models' own write
(:func:`core.model_assignment.assign_value`), which runs the Act judgement and
writes the audit entry.

:func:`step` is the supervisory tick's automatic model changes (#6062), off
unless the autonomy ceiling's ``auto_model_changes`` is on. Each tick it first
undoes any change it made whose follow-up read worse (not "no clear change"),
then applies each open model card that holds to all of:

- a card resting on comparison results names none marked old (another Vigil
  version, or a newer result with another digest); live evidence needs no
  such check, and a person can still apply an old-evidence card;
- the candidate's provider class is the current one's or nearer;
- the candidate's provider still passes the model processing check;
- the preview drops no Act workflow;
- the environment and INTENT.md do not set the model;
- Vigil changed nothing for that function within the follow-up's span
  (``WINDOW + LABEL_LAG``), so each change is judged before the next and can
  still be undone.

Nothing happens while autonomy is stopped or the ceiling can't be read, checked
again before each change; nothing is applied in a tick that could not read
Medic, since a card it would hold may look open. Its history entries name Vigil
as the actor, with no principal. An undo holds the same change back, as a
person's does.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from core.audit.trail import SYSTEM
from core.model_assignment import (
    AssignmentRefused,
    assign_value,
    split_effort,
    split_model,
)
from core.response.ceiling import (
    ModelJudgeError,
    preview_model_change,
    try_read_stored_ceiling,
)
from core.storage.models.supervisory import SupervisoryHistory, SupervisorySuggestion
from core.storage.unit_of_work import unit_of_work
from core.supervisory import store
from core.supervisory.followup import LABEL_LAG, NO_CLEAR_CHANGE, WINDOW
from core.supervisory.settings import settings

logger = logging.getLogger(__name__)

MODEL_KEYS = ("model.investigation", "model.triage")
# Sources a person set the value in; Vigil leaves those alone.
_SET_ELSEWHERE = ("env", "INTENT.md")
# One automatic change per function until its follow-up is due.
SPAN = WINDOW + LABEL_LAG


class ModelChangeRefused(Exception):
    """The change can't be written: the setting moved, or the write refuses it."""


def change_model(
    session: Session, key: str, expected: str, value: str, actor: str
) -> None:
    """Write ``value`` (``<provider_id>/<model_id>``, with an effort part on an
    effort card) to ``key`` in ``session``, as ``actor``, if it is ``expected``
    now. Raises ModelChangeRefused."""
    if key not in MODEL_KEYS:
        raise ModelChangeRefused(f"Vigil can't change {key}")
    now = store.now_as(
        {r["key"]: r for r in settings(may_change_models=True)}, key, expected
    )
    if now is None or not store.same_value(now, expected):
        shown = now or "unknown"
        raise ModelChangeRefused(
            f"{key} is {shown} now, not {expected}: it changed since"
        )
    try:
        assign_value(session, key.removeprefix("model."), value, actor)
    except AssignmentRefused as exc:
        raise ModelChangeRefused(str(exc)) from None


def step(apply: bool = True) -> dict[str, int] | None:
    """Undo Vigil's worse changes, then, when ``apply``, apply the cards that
    qualify. None when switched off, stopped, or the ceiling can't be read. One
    change failing is counted and logged; the rest still run."""
    if not _allowed():
        return None
    done = {"applied": 0, "undone": 0, "left": 0, "failed": 0}
    for history_id in _worse():
        _count(done, "undone", lambda: _undo(history_id))
    if not apply:
        return done
    rows = {r["key"]: r for r in settings(may_change_models=True)}
    read = _gateway()
    for suggestion_id, key, to_value, card in _open():
        _count(
            done,
            "applied",
            lambda: _apply(suggestion_id, key, to_value, card, rows, read),
        )
    return done


def _allowed() -> bool:
    """The switch is on and autonomy is not stopped, read now."""
    loaded = try_read_stored_ceiling()
    return loaded is not None and loaded[0].auto_model_changes and not loaded[0].stopped


def _count(done: dict[str, int], word: str, run) -> None:
    try:
        done[word if run() else "left"] += 1
    except Exception:  # noqa: BLE001 - one change must not stop the rest
        logger.exception("automatic model change failed")
        done["failed"] += 1


def _apply(
    suggestion_id: str,
    key: str,
    to_value: str,
    card: dict[str, Any] | None,
    rows: dict[str, dict[str, Any]],
    read: tuple,
) -> bool:
    """Apply one card if it qualifies; False, with the reason logged, if not."""
    why = _old((card or {}).get("evidence_results") or []) or _blocked(
        key, to_value, rows.get(key), read
    )
    if why:
        logger.info("automatic model change left for a person: %s: %s", key, why)
        return False
    try:
        with unit_of_work() as session:
            row = store.locked_live(session, suggestion_id)
            if not _allowed():
                raise ModelChangeRefused("switched off or stopped since the tick began")
            if _changed_lately(session, key):
                raise ModelChangeRefused("Vigil changed it within the follow-up's span")
            change_model(session, key, row.from_value, row.to_value, SYSTEM)
            store.record(session, row, "applied", store.VIGIL, None)
    except (store.StoreRefusal, ModelChangeRefused) as exc:
        logger.info("automatic model change left for a person: %s: %s", key, exc)
        return False
    logger.info("Vigil applied %s → %s", key, to_value)
    return True


def _old(result_ids: list[int]) -> str | None:
    """Why the comparison results a card rests on no longer stand, or None.
    A card on live evidence names none, and needs no such check."""
    if not result_ids:
        return None
    from core.reporting.investigation_replay import _mark_old, payload_of
    from core.storage.models import InvestigationReplay

    with unit_of_work() as session:
        rows = session.scalars(
            select(InvestigationReplay).where(InvestigationReplay.id.in_(result_ids))
        ).all()
        if len(rows) < len(set(result_ids)):
            return "a comparison result it rests on is gone"
        payloads = [payload_of(r) for r in rows]
        _mark_old(session, payloads)
    reasons = [f"result {p['id']} {w}" for p in payloads for w in p["old"]]
    return "its comparison evidence is old: " + "; ".join(reasons) if reasons else None


def _blocked(
    key: str, to_value: str, row: dict[str, Any] | None, read: tuple
) -> str | None:
    """Why Vigil won't apply ``key`` → ``to_value`` itself, or None."""
    if row is None:
        return "the setting can't be read"
    if row["source"] in _SET_ELSEWHERE:
        return f"set in {row['source']}"
    with unit_of_work() as session:
        if _changed_lately(session, key):
            return "Vigil changed it within the follow-up's span"
    to_value = split_effort(to_value)[0]
    now = _provider(split_model(row["value"])[0], read[0])
    to = _provider(split_model(to_value)[0], read[0])
    # An unknown class is nothing to compare against, as the model check reads it.
    if now is None or to is None or now[1] == "unknown":
        return "the provider class can't be told"
    # Here: model_record imports the checks, which register with the worker.
    from core.reporting.day1 import provider_processing
    from core.supervisory.model_record import class_rank

    if class_rank(to[1]) > class_rank(now[1]):
        return f"{to[1]} is farther than {now[1]}"
    # The rules may have changed since the card was made.
    refused = provider_processing(to[0], read)
    if refused:
        return f"the model processing check refuses it: {refused}"
    provider_id, model_id = split_model(to_value)
    try:
        preview = preview_model_change(
            key.removeprefix("model."), provider_id, model_id
        )
    except (ModelJudgeError, ValueError) as exc:
        return f"the preview can't be made: {exc}"
    dropped = [w["workflow_id"] for w in preview["workflows"] if w["outcome"] == "drop"]
    if dropped:
        return "drops Act workflows: " + ", ".join(dropped)
    return None


def _undo(history_id: int) -> bool:
    """Put back one of Vigil's changes whose follow-up read worse."""
    try:
        with unit_of_work() as session:
            entry, row = store.locked_applied(session, str(history_id))
            if not _allowed():
                raise ModelChangeRefused("switched off or stopped since the tick began")
            change_model(session, row.setting_key, row.to_value, row.from_value, SYSTEM)
            note = f"The follow-up read worse. {entry.note}".strip()
            store.record(session, row, "undone", store.VIGIL, None, note)
    except (store.StoreRefusal, ModelChangeRefused) as exc:
        logger.info("automatic undo of history %s left: %s", history_id, exc)
        return False
    logger.info("Vigil undid history %s", history_id)
    return True


def _worse() -> list[int]:
    """Vigil's model changes still applied whose follow-up read worse."""
    with unit_of_work() as session:
        return list(
            session.execute(
                select(SupervisoryHistory.id)
                .join(
                    SupervisorySuggestion,
                    SupervisorySuggestion.suggestion_id
                    == SupervisoryHistory.suggestion_id,
                )
                .where(
                    SupervisoryHistory.outcome == "applied",
                    SupervisoryHistory.actor == store.VIGIL,
                    or_(
                        SupervisoryHistory.result["verdict"].astext == "worse",
                        # Judged before results were stored: read from the note.
                        # Level results are not worse: the change stays.
                        and_(
                            SupervisoryHistory.result.is_(None),
                            SupervisoryHistory.improved.is_(False),
                            SupervisoryHistory.note.notlike(f"{NO_CLEAR_CHANGE}%"),
                        ),
                    ),
                    SupervisoryHistory.setting_key.in_(MODEL_KEYS),
                    SupervisorySuggestion.state == "applied",
                )
                .order_by(SupervisoryHistory.at)
            ).scalars()
        )


def _open() -> list[tuple[str, str, str, dict | None]]:
    """Open (not held) model cards: id, key, target value and card."""
    with unit_of_work() as session:
        return [
            tuple(r)
            for r in session.execute(
                select(
                    SupervisorySuggestion.suggestion_id,
                    SupervisorySuggestion.setting_key,
                    SupervisorySuggestion.to_value,
                    SupervisorySuggestion.card,
                )
                .where(
                    SupervisorySuggestion.state == "open",
                    SupervisorySuggestion.setting_key.in_(MODEL_KEYS),
                )
                .order_by(SupervisorySuggestion.created_at)
            )
        ]


def _changed_lately(session: Session, key: str) -> bool:
    """Vigil applied or undid ``key`` within the follow-up's span."""
    since = datetime.now(UTC) - SPAN
    return (
        session.execute(
            select(SupervisoryHistory.id)
            .where(
                SupervisoryHistory.setting_key == key,
                SupervisoryHistory.actor == store.VIGIL,
                SupervisoryHistory.outcome.in_(("applied", "undone")),
                SupervisoryHistory.at >= since,
            )
            .limit(1)
        ).first()
        is not None
    )


def _gateway() -> tuple:
    """Gateway residency and the Vertex region hash, read on a loop of this
    thread's own, as the model check reads them; (None, None) when unreadable."""
    from core.reporting.day1 import read_gateway

    try:
        return asyncio.run(read_gateway())
    except RuntimeError:  # a loop already runs here: gateway rows read as unknown
        return None, None


def _provider(provider_id: str, gateway: Any) -> tuple[str, str] | None:
    """The provider's type and class, or None when there is no such provider."""
    from core.llm.residency import row_residency
    from core.storage.models import LLMProviderConfig

    with unit_of_work() as session:
        row = session.get(LLMProviderConfig, provider_id)
        return (
            None
            if row is None
            else (row.provider_type, row_residency(row, gateway).cls)
        )
