"""Where suggestions live, and what people did with them.

A check makes a suggestion with :func:`propose`; the page reads them with
:func:`read`; a person dismisses one with :func:`dismiss`. History is
append-only, one row per apply, undo or dismissal; an apply records its
context (Vigil version, the function's model) and the follow-up its result.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import Any

from sqlalchemy import and_, func, or_, select, text, update
from sqlalchemy.orm import Session, aliased

from core.intent import FIELDS_BY_KEY, label
from core.response.config import applied_intent, managed_widening
from core.storage.models.supervisory import SupervisoryHistory, SupervisorySuggestion
from core.storage.unit_of_work import unit_of_work
from core.supervisory.settings import (
    ACT_LOCKED,
    CEILING_UNREAD,
    STOPPED,
    model_in_force,
)
from core.version import __version__

logger = logging.getLogger(__name__)

# The reasons the page offers. Anything else is refused.
DISMISS_REASONS = ("Too risky", "Evidence looks wrong", "Not now", "Already handled")
FUNCTIONS = ("triage", "investigation", "response")
COLUMN_KINDS = ("text", "mono", "case", "action")
EFFECTS = ("better", "worse", "same")
# A dismissal, whatever its reason, or an undo holds the same change back this
# long; an undo of an apply that read worse holds it by context instead.
RESUGGEST_AFTER = timedelta(days=30)
LIVE = ("open", "held")
# The same change read worse and was undone: shown, never applied or dismissed,
# until the Vigil version or the function's model differs from that apply's.
HELD_BACK = "held_back"
# What propose replaces or refreshes: one per setting (uq_supervisory_suggestions_live).
REPLACEABLE = (*LIVE, HELD_BACK)
# What a prediction may name: the measures the follow-up counts.
MEASURES = ("missed_attacks", "false_alarms", "cost_per_run", "time_per_run")
HISTORY_LIMIT = 100
# The history actor of a change Vigil made itself (core.supervisory.model_change).
VIGIL = "Vigil"

# Settings one click can change: the autonomy ceiling, the orchestrator settings,
# the investigation and triage models (which also need platform.write), and a
# need in an operator agent's manifest (APPLICABLE_PREFIXES, automation.write).
APPLICABLE = frozenset(
    {
        "model.investigation",
        "model.triage",
        "act.reversible",
        "act.irreversible",
        "act.four_eyes",
        "investigate.enabled",
        "investigate.max_cost_per_investigation",
        "investigate.max_total_hourly_cost",
        "investigate.max_runtime_per_investigation",
        "investigate.max_iterations_per_agent",
        "investigate.max_concurrent_agents",
    }
)
# agent_need.<agent_id>.<need>: core.supervisory.checks.agent_needs.
AGENT_NEED = "agent_need."
# A tool's fact read (#6227): ``facts.<tool>``, written through the class-row
# binding save. Its values are the stored binding as JSON (core.supervisory.fact_binding).
FACTS = "facts."
# A Compose Phase's procedure (#7754): ``procedure.<workflow_id>.<phase_id>``, an
# entry in the ``workflow.procedures`` row. Its values are the Phase's calls as
# JSON (core.supervisory.procedure).
PROCEDURE = "procedure."
APPLICABLE_PREFIXES = (AGENT_NEED, FACTS, PROCEDURE)
# The keys set_orchestrator_config checks against INTENT.md on every write.
_MANAGED_ORCHESTRATOR_KEYS = frozenset(
    {
        "investigate.enabled",
        "investigate.max_cost_per_investigation",
        "investigate.max_total_hourly_cost",
        "investigate.max_runtime_per_investigation",
    }
)
_NOT_APPLICABLE = "Vigil can't change this setting in one click"

_CARD_FIELDS = (
    "why",
    "evidence",
    "replay",
    "check",
    "plain_words",
    "table",
    "replay_title",
    "replay_rows",
    "prediction",
    "no_prediction",
    # The model id a check that counts a model's work counted under (#6956).
    "model",
)
# The checks that count a model's work, by the keys they suggest: an apply on
# one of these is judged again under the model in force (#6956).
COVERED = (
    ("respond.review_threshold", "review_threshold"),
    ("investigate.max_", "investigation_limits"),
    (AGENT_NEED, "agent_needs"),
    (FACTS, "run_start"),
    (PROCEDURE, "procedures"),
)


# (setting key, target value) -> why the write path refuses that value itself, or None.
Validate = Callable[[str, str], "str | None"]
# (tool, binding it should hold now, binding to write) -> why the binding save
# refuses, or None: core.supervisory.fact_binding.checker.
BindingCheck = Callable[[str, str, str], "str | None"]


@dataclass(frozen=True)
class _Ctx:
    """What a page read checks cards and undos against."""

    current: dict[str, dict[str, Any]]
    applied: dict[str, Any]
    validate: Validate | None
    binding: BindingCheck | None = None
    # Per function, the model id in force, read once per page read.
    models: dict[str, str | None] = field(default_factory=dict)

    def model(self, fn: str) -> str | None:
        if fn not in self.models:
            self.models[fn] = _in_force(fn)
        return self.models[fn]


def _in_force(fn: str) -> str | None:
    from core.supervisory.run_model import in_force

    return in_force(fn)


def rests_on_earlier(card: dict[str, Any] | None, now: str | None) -> str | None:
    """Why a card a check made under an earlier model can't be applied, or None.
    A card with no model applies as before."""
    earlier = (card or {}).get("model")
    if not earlier or earlier == now:
        return None
    return (
        f"Rests on {earlier}'s results; waits for the check to suggest it again "
        f"under {now or 'the current model'}"
    )


def applicable(key: str) -> bool:
    """Whether one click can change ``key``."""
    return key in APPLICABLE or key.startswith(APPLICABLE_PREFIXES)


def _held_value(key: str, value: str) -> str:
    """The value a dismissal or undo holds back. An agent_need key names the
    whole change, taking that need out of that agent: its values move with
    every save of the agent, an undo's included, so they are not compared."""
    return "" if key.startswith(AGENT_NEED) else value


def keys_with(prefix: str) -> list[str]:
    """Every key with ``prefix`` on a live suggestion or in the history the page reads."""
    with unit_of_work() as session:
        live = session.execute(
            select(SupervisorySuggestion.setting_key).where(
                SupervisorySuggestion.state.in_(LIVE),
                SupervisorySuggestion.setting_key.startswith(prefix),
            )
        ).scalars()
        recent = (
            select(SupervisoryHistory.setting_key)
            .order_by(SupervisoryHistory.at.desc(), SupervisoryHistory.id.desc())
            .limit(HISTORY_LIMIT)
            .subquery()
        )
        past = session.execute(
            select(recent.c.setting_key).where(recent.c.setting_key.startswith(prefix))
        ).scalars()
        return sorted(set(live) | set(past))


class StoreRefusal(Exception):
    """A request the store will not carry out, with the HTTP status that says why."""

    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status = status
        self.detail = detail


def propose(
    *,
    fn: str,
    key: str,
    verb: str,
    from_value: str,
    to_value: str,
    card: dict[str, Any],
    widens_autonomy: bool = False,
    held_incident: dict[str, Any] | None = None,
    medic_unread: bool = False,
    check_name: str | None = None,
) -> str | None:
    """Store a suggestion, replacing the live one for the same setting.

    When the live one already proposes this same change it is updated in place
    and keeps its id; otherwise it is superseded and a new row stored.

    ``medic_unread``: Medic could not be read, so nothing is known about its
    incidents. A held suggestion this replaces passes its hold on, rather than
    the new one coming in open.

    Returns None, storing nothing, when a person dismissed or undid this same
    change (same setting, same from and to values, see ``same_value``) within
    ``RESUGGEST_AFTER``; after that the change can be suggested again if the
    data still supports it. An undo of an apply whose follow-up read worse is
    not counted there: while the Vigil version and the function's model are
    the ones that apply was made under, the change is stored ``held_back``.
    A malformed card or incident raises ``TypeError``.
    """
    _check_card(card)
    _check_incident(held_incident)
    if not isinstance(key, str) or not key.strip():
        raise TypeError("key must be text")
    if not isinstance(widens_autonomy, bool):
        raise TypeError("widens_autonomy must be true or false")
    if fn not in FUNCTIONS:
        raise TypeError(f"fn must be one of {', '.join(FUNCTIONS)}")
    if not isinstance(verb, str) or not verb:
        raise TypeError("verb must be text")
    from_value, to_value = str(from_value).strip(), str(to_value).strip()
    with unit_of_work() as session:
        _lock(session, key)
        if _held_back(session, key, from_value, to_value):
            return None
        holding = _holding_attempt(
            session, fn, key, from_value, to_value, card.get("workflow_version")
        )
        # The comparison results the card rests on stay with it, not on the page.
        card = {
            k: card.get(k)
            for k in (*_CARD_FIELDS, "evidence_results", "workflow_version")
        }
        if card.get("check") is None:
            card["check"] = _kept_check(session, key, from_value, to_value)
        if holding is not None:
            card["held_back"] = holding
            held_incident = None
        elif held_incident is None and medic_unread:
            held_incident = _kept_hold(session, key)
        state = HELD_BACK if holding else "held" if held_incident else "open"
        found_at = datetime.now(UTC)
        live = session.execute(
            select(SupervisorySuggestion)
            .where(
                SupervisorySuggestion.setting_key == key,
                SupervisorySuggestion.state.in_(REPLACEABLE),
            )
            .with_for_update()
        ).scalar_one_or_none()
        if (
            live is not None
            and same_value(live.from_value, from_value)
            and same_value(live.to_value, to_value)
        ):
            # Same change: refresh the row and keep its id, so a page loaded
            # before this check can still apply or dismiss it.
            live.fn, live.verb, live.widens_autonomy = fn, verb, widens_autonomy
            live.card = card  # a new dict, so the JSONB column is written
            live.state, live.held_incident = state, held_incident
            live.check_name, live.found_at = check_name, found_at
            return live.suggestion_id
        session.execute(
            update(SupervisorySuggestion)
            .where(
                SupervisorySuggestion.setting_key == key,
                SupervisorySuggestion.state.in_(REPLACEABLE),
            )
            .values(state="superseded")
        )
        suggestion_id = str(uuid.uuid4())
        session.add(
            SupervisorySuggestion(
                suggestion_id=suggestion_id,
                fn=fn,
                setting_key=key,
                verb=verb,
                from_value=from_value,
                to_value=to_value,
                widens_autonomy=widens_autonomy,
                card=card,
                state=state,
                held_incident=held_incident,
                check_name=check_name,
                found_at=found_at,
            )
        )
    return suggestion_id


def _kept_hold(session: Session, key: str) -> dict[str, Any] | None:
    """The incident holding the live suggestion for ``key``; None when it is open."""
    return session.execute(
        select(SupervisorySuggestion.held_incident).where(
            SupervisorySuggestion.setting_key == key,
            SupervisorySuggestion.state == "held",
        )
    ).scalar_one_or_none()


def _kept_check(
    session: Session, key: str, from_value: str, to_value: str
) -> dict[str, Any] | None:
    """The 30-case check a person recorded on the live suggestion for this same
    change, so proposing it again does not drop it; None when there is none."""
    for live in session.execute(
        select(SupervisorySuggestion).where(
            SupervisorySuggestion.setting_key == key,
            SupervisorySuggestion.state.in_(REPLACEABLE),
        )
    ).scalars():
        check = (live.card or {}).get("check")
        if (
            check is not None
            and same_value(live.from_value, from_value)
            and same_value(live.to_value, to_value)
        ):
            return check
    return None


def live_change(key: str) -> tuple[str, str] | None:
    """The from and to values of the live suggestion for ``key``, or None."""
    with unit_of_work() as session:
        row = session.execute(
            select(
                SupervisorySuggestion.from_value, SupervisorySuggestion.to_value
            ).where(
                SupervisorySuggestion.setting_key == key,
                SupervisorySuggestion.state.in_(LIVE),
            )
        ).first()
    return (row[0], row[1]) if row else None


def record_check(
    key: str, check: dict[str, Any], from_value: str, to_value: str
) -> str:
    """Put a 30-case check on the live suggestion for ``key``, which must still
    propose ``from_value`` to ``to_value``. Returns its id; refuses otherwise."""
    if not (
        isinstance(check, dict)
        and isinstance(check.get("passed"), bool)
        and isinstance(check.get("text"), str)
    ):
        raise TypeError("check needs passed and text")
    with unit_of_work() as session:
        _lock(session, key)
        row = session.execute(
            select(SupervisorySuggestion)
            .where(
                SupervisorySuggestion.setting_key == key,
                SupervisorySuggestion.state.in_(LIVE),
            )
            .with_for_update()
        ).scalar_one_or_none()
        if row is None:
            raise StoreRefusal(404, f"No live suggestion for {key}")
        if row.fn != "investigation":
            raise StoreRefusal(
                409, "The 30-case check is for investigation suggestions only"
            )
        if not (
            same_value(row.from_value, from_value)
            and same_value(row.to_value, to_value)
        ):
            raise StoreRefusal(
                409,
                f"The suggestion is {row.from_value} → {row.to_value}, "
                f"not {from_value} → {to_value}",
            )
        # A new dict, so the JSONB column is written rather than mutated in place.
        row.card = {**(row.card or {}), "check": check}
        return row.suggestion_id


def now_as(current: dict[str, dict[str, Any]], key: str, like: str) -> str | None:
    """``key``'s value now, spelled as ``like`` is: on a model key, with the
    effort in force when ``like`` is an effort card's value. None when unread."""
    from core.model_assignment import split_effort, with_effort

    now = current.get(key)
    if now is None or not key.startswith("model.") or split_effort(like)[1] is None:
        return None if now is None else now["value"]
    effort = current.get("effort." + key.removeprefix("model."))
    if effort is None:
        return None
    return with_effort(
        now["value"], None if effort["value"] == "not set" else effort["value"]
    )


def same_value(a: str, b: str) -> bool:
    """Whether two spellings name one value: "8", "8.0" and "8.00" do; "8" and "9" don't.

    Finite numbers compare exactly by value; anything else as stripped text.
    """
    try:
        x, y = Decimal(a.strip()), Decimal(b.strip())
    except (InvalidOperation, AttributeError):
        return str(a).strip() == str(b).strip()
    if not (x.is_finite() and y.is_finite()):
        return str(a).strip() == str(b).strip()
    return x == y


def _lock(session: Session, key: str) -> None:
    """Serialise writes to one setting's suggestions for this transaction."""
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:k))"),
        {"k": f"supervisory:{key}"},
    )


def lock_orchestrator_row(session: Session) -> None:
    """Serialise one-click writes to the orchestrator settings row for this transaction.

    Applying any investigate.* key rewrites the whole row from the values read
    just before, so two applies on different keys must not overlap. Taken after
    the setting's own lock, by every caller, so the order never inverts.
    """
    _lock(session, "orchestrator.settings")


def _held_back(session: Session, key: str, from_value: str, to_value: str) -> bool:
    """A person dismissed this same change, or it was undone, within
    ``RESUGGEST_AFTER``; an undo of an apply that read worse is left to
    :func:`_holding_attempt`, and a procedure Vigil ended holds nothing."""
    since = datetime.now(UTC) - RESUGGEST_AFTER
    standing = session.execute(
        select(SupervisoryHistory.from_value, SupervisoryHistory.to_value).where(
            SupervisoryHistory.setting_key == key,
            SupervisoryHistory.at >= since,
            or_(
                SupervisoryHistory.outcome == "dismissed",
                and_(
                    SupervisoryHistory.outcome == "undone",
                    SupervisoryHistory.suggestion_id.notin_(
                        select(_read_worse().c.suggestion_id)
                    ),
                    # A procedure Vigil ended holds nothing back (#7755).
                    SupervisoryHistory.context["ended"].astext.is_(None),
                ),
            ),
        )
    )
    return any(_same_change(key, f, t, from_value, to_value) for f, t in standing)


def _same_change(key: str, f: str, t: str, from_value: str, to_value: str) -> bool:
    """Whether ``f`` → ``t`` is the change ``from_value`` → ``to_value``, as a hold reads it."""
    return same_value(_held_value(key, f), _held_value(key, from_value)) and same_value(
        _held_value(key, t), _held_value(key, to_value)
    )


def _read_worse():
    """Applies whose follow-up read worse and that were later undone."""
    undo = aliased(SupervisoryHistory)
    return (
        select(SupervisoryHistory)
        .where(
            SupervisoryHistory.outcome == "applied",
            SupervisoryHistory.result["verdict"].astext == "worse",
            select(undo.id)
            .where(
                undo.suggestion_id == SupervisoryHistory.suggestion_id,
                undo.outcome == "undone",
                undo.id > SupervisoryHistory.id,
            )
            .exists(),
        )
        .subquery("read_worse")
    )


def _holding_attempt(
    session: Session,
    fn: str,
    key: str,
    from_value: str,
    to_value: str,
    workflow_version: Any = None,
) -> dict[str, Any] | None:
    """The newest apply of this same change that read worse, was undone, and was
    made under the Vigil version and ``fn`` model in force now, and for a
    procedure at the ``workflow_version`` the card was drafted at: its history
    id and that context. None when there is none."""
    worse = _read_worse()
    attempts = [
        (h.id, h.context or {})
        for h in session.execute(
            select(worse).where(worse.c.setting_key == key).order_by(worse.c.id.desc())
        ).all()
        if _same_change(key, h.from_value, h.to_value, from_value, to_value)
    ]
    if not attempts:
        return None
    now = {"version": __version__, "model": _model_now(fn, key, from_value)}
    procedure = key.startswith(PROCEDURE)
    if procedure:
        now["workflow_version"] = workflow_version
    for history_id, context in attempts:
        # A function with no model setting has null on both sides: the same. A
        # model unread at the apply is not evidence it changed: only the version.
        if (
            context.get("version") == now["version"]
            and (context.get("model_unread") or context.get("model") == now["model"])
            and (
                not procedure
                or context.get("workflow_version") == now["workflow_version"]
            )
        ):
            return {"history_id": history_id, **now}
    return None


def _model_now(fn: str, key: str, from_value: str) -> str | None:
    """The ``fn`` model in force for a change that starts at ``from_value``. On
    a model key that is ``from_value`` itself, so no read is needed."""
    if key.startswith("model."):
        from core.model_assignment import split_effort

        return split_effort(from_value)[0]
    return model_in_force(fn)


def _check_card(card: dict[str, Any]) -> None:
    if not isinstance(card, dict):
        raise TypeError("card must be an object")
    for name in ("why", "evidence", "replay", "plain_words", "replay_title"):
        if not isinstance(card.get(name), str):
            raise TypeError(f"card.{name} must be text")
    table = card.get("table")
    if not isinstance(table, dict) or not all(
        isinstance(table.get(k), t)
        for k, t in (("title", str), ("columns", list), ("rows", list), ("foot", str))
    ):
        raise TypeError("card.table needs title, columns, rows and foot")
    if not all(
        isinstance(c, dict)
        and isinstance(c.get("label"), str)
        and c.get("kind") in COLUMN_KINDS
        for c in table["columns"]
    ):
        raise TypeError("card.table.columns need label and a known kind")
    if not all(
        isinstance(r, list)
        and all(
            isinstance(c, dict)
            and isinstance(c.get("text"), str)
            and isinstance(c.get("attack", False), bool)
            for c in r
        )
        for r in table["rows"]
    ):
        raise TypeError("card.table.rows are lists of cells with text")
    rows = card.get("replay_rows")
    if not isinstance(rows, list) or not all(
        isinstance(r, dict)
        and all(isinstance(r.get(k), str) for k in ("label", "now", "next"))
        and r.get("effect") in EFFECTS
        for r in rows
    ):
        raise TypeError("card.replay_rows need label, now, next and a known effect")
    check = card.get("check")
    if check is not None and not (
        isinstance(check, dict)
        and isinstance(check.get("passed"), bool)
        and isinstance(check.get("text"), str)
    ):
        raise TypeError("card.check needs passed and text, or is null")
    if not isinstance(card.get("model"), (str, type(None))):
        raise TypeError("card.model must be text or null")
    prediction = card.get("prediction")
    if prediction is None:
        if not isinstance(card.get("no_prediction"), str) or not card["no_prediction"]:
            raise TypeError("card.no_prediction must say why there is no prediction")
    elif not (
        isinstance(prediction, list)
        and prediction
        and all(
            isinstance(m, dict)
            and m.get("measure") in MEASURES
            and all(_number(m.get(k)) for k in ("now", "predicted"))
            and all(
                isinstance(m.get(k), int) and not isinstance(m.get(k), bool)
                for k in ("examples", "examples_now")
            )
            for m in prediction
        )
    ):
        raise TypeError(
            "card.prediction is a list of measure, now, predicted, examples_now "
            "and examples, or null"
        )


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _check_incident(incident: dict[str, Any] | None) -> None:
    if incident is None:
        return
    if not isinstance(incident, dict) or not all(
        isinstance(incident.get(k), str) for k in ("id", "title", "firing_since")
    ):
        raise TypeError("held_incident needs id, title and firing_since")


def read(
    current: dict[str, dict[str, Any]] | None = None,
    applied: dict[str, Any] | None = None,
    validate: Validate | None = None,
    binding: BindingCheck | None = None,
    coverage: dict[str, dict[str, Any]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Open suggestions, held ones, and the latest history, as the page reads them.

    ``current`` is the settings list keyed by setting (value and change): it
    decides whether a card can be applied and whether an apply can be undone.
    Without it, nothing can. ``applied`` is the applied INTENT.md row the
    settings list was built from, read here when not given. ``validate`` says
    why the write path would refuse a value on its own terms (bounds, type),
    or None. ``binding`` says the same for a ``facts.<tool>`` card; without
    it none can be applied or undone. ``coverage`` is the worker's coverage
    record, which says how far each covered check is from its floor under the
    model in force (:func:`_calibration`).
    """
    current = current or {}
    if applied is None:
        applied = applied_intent(fresh=True) if current else {}
    ctx = _Ctx(current, applied, validate, binding)
    with unit_of_work() as session:
        live = (
            session.execute(
                select(SupervisorySuggestion)
                .where(SupervisorySuggestion.state.in_(REPLACEABLE))
                .order_by(SupervisorySuggestion.created_at.desc())
            )
            .scalars()
            .all()
        )
        history = (
            session.execute(
                select(SupervisoryHistory)
                .order_by(SupervisoryHistory.at.desc(), SupervisoryHistory.id.desc())
                .limit(HISTORY_LIMIT)
            )
            .scalars()
            .all()
        )
        applied_ids = {h.suggestion_id for h in history if h.outcome == "applied"}
        made = (
            {
                sid: (state, fn, name)
                for sid, state, fn, name in session.execute(
                    select(
                        SupervisorySuggestion.suggestion_id,
                        SupervisorySuggestion.state,
                        SupervisorySuggestion.fn,
                        SupervisorySuggestion.check_name,
                    ).where(SupervisorySuggestion.suggestion_id.in_(applied_ids))
                )
            }
            if applied_ids
            else {}
        )
        states = {sid: m[0] for sid, m in made.items()}
        latest = _latest_per_suggestion(session, applied_ids)
        whys = _whys(session, {h.suggestion_id for h in history if h.actor == VIGIL})
        attempts = _attempts(session, {s.setting_key for s in live})
        return {
            "suggestions": [
                {**_suggestion(s, ctx), "attempts": attempts.get(s.setting_key, [])}
                for s in live
                if s.state == "open"
            ],
            "held": [
                {**_held(s), "attempts": attempts.get(s.setting_key, [])}
                for s in live
                if s.state == "held"
            ],
            "held_back": [
                _held_back_card(s, attempts.get(s.setting_key, []))
                for s in live
                if s.state == HELD_BACK
            ],
            "history": [
                {
                    **_entry(
                        h, _undoable(h, states, latest, ctx), whys.get(h.suggestion_id)
                    ),
                    **_calibration(h, made, latest, live, coverage or {}, ctx),
                }
                for h in history
            ],
            "track_record": _track_record(session),
        }


def covered_check(key: str, check_name: str | None) -> str | None:
    """The check that counts a model's work behind ``key``: the one that made the
    suggestion, else the one that suggests keys like it; None when not covered."""
    by_key = next((name for prefix, name in COVERED if key.startswith(prefix)), None)
    if by_key is None:
        return None
    return check_name if check_name in {name for _, name in COVERED} else by_key


def _calibration(
    h: SupervisoryHistory,
    made: dict[str, tuple[str, str, str | None]],
    latest: dict[str, int],
    live: list[SupervisorySuggestion],
    coverage: dict[str, dict[str, Any]],
    ctx: _Ctx,
) -> dict[str, Any]:
    """For an apply still in force on a covered key: the model it was judged
    under, and its status under the model in force now (#6956). Worked out on
    read; nothing is stored.

    - current: the model in force is the one it was applied under;
    - not_yet: its check has not counted the floor under the model in force;
    - new_suggestion: it has, and suggests another value on this key;
    - holds: it has, and suggests nothing else here.
    """
    if h.outcome != "applied" or latest.get(h.suggestion_id) != h.id:
        return {}
    state, fn, check_name = made.get(h.suggestion_id, (None, None, None))
    check = covered_check(h.setting_key, check_name)
    if state != "applied" or check is None:
        return {}
    from core.supervisory.run_model import model_id

    context = h.context or {}
    was = model_id(context.get("model"))
    now = ctx.model(fn)
    judged = {"model": was, "verdict": (h.result or {}).get("verdict")}
    status: dict[str, Any] = {"check": check, "model": now}
    if was is not None and was == now:
        return {"judged_under": judged, "under_current": {**status, "state": "current"}}
    seen = coverage.get(check) or {}
    floor, subjects = seen.get("floor"), seen.get("subjects")
    # Where the floor is per workflow or agent: this key's agent, else the
    # subject with the most counted.
    if subjects is None:
        counted = seen.get("counted", 0)
    elif _subject(h.setting_key) in subjects:
        counted = subjects[_subject(h.setting_key)]["counted"]
    else:
        counted = max((x["counted"] for x in subjects.values()), default=0)
    if now is None or seen.get("model") != now:
        counted = 0
    if floor is None or counted < floor:
        status.update(state="not_yet", counted=counted, floor=floor)
        return {"judged_under": judged, "under_current": status}
    card = next(
        (
            s
            for s in live
            if s.setting_key == h.setting_key
            and s.state in LIVE
            and (s.card or {}).get("model") == now
        ),
        None,
    )
    if card is not None:
        status.update(state="new_suggestion", suggestion_id=card.suggestion_id)
        status.update(**{"from": card.from_value, "to": card.to_value})
    else:
        status["state"] = "holds"
    return {"judged_under": judged, "under_current": status}


def _subject(key: str) -> str | None:
    """The agent or workflow a per-subject floor is counted for, for an
    ``agent_need.`` or ``procedure.`` key."""
    for prefix in (AGENT_NEED, PROCEDURE):
        if key.startswith(prefix):
            return key.removeprefix(prefix).partition(".")[0]
    return None


def _attempts(session: Session, keys: set[str]) -> dict[str, list[dict[str, Any]]]:
    """Every history row of each key, newest first, with who acted and what the
    suggestion predicted: the earlier attempts at that change."""
    if not keys:
        return {}
    rows = session.execute(
        select(SupervisoryHistory, SupervisorySuggestion.card)
        .join(
            SupervisorySuggestion,
            SupervisorySuggestion.suggestion_id == SupervisoryHistory.suggestion_id,
        )
        .where(SupervisoryHistory.setting_key.in_(keys))
        .order_by(SupervisoryHistory.at.desc(), SupervisoryHistory.id.desc())
    ).all()
    out: dict[str, list[dict[str, Any]]] = {}
    for h, card in rows:
        card = card or {}
        out.setdefault(h.setting_key, []).append(
            {
                **_entry(h),
                "actor": h.actor,
                "prediction": card.get("prediction"),
                "no_prediction": card.get("no_prediction"),
            }
        )
    return out


def _track_record(session: Session) -> dict[str, dict[str, int]]:
    """Per check that has made a prediction: how many followed-up predictions
    held, missed, or had not enough to tell. Counted on read."""
    predicted = session.execute(
        select(SupervisorySuggestion.check_name)
        .where(
            SupervisorySuggestion.check_name.isnot(None),
            func.jsonb_typeof(SupervisorySuggestion.card["prediction"]) == "array",
        )
        .distinct()
    ).scalars()
    record = {name: {"held": 0, "missed": 0, "not_enough": 0} for name in predicted}
    word = SupervisoryHistory.result["held"].astext
    for name, held, n in session.execute(
        select(SupervisorySuggestion.check_name, word, func.count())
        .join(
            SupervisorySuggestion,
            SupervisorySuggestion.suggestion_id == SupervisoryHistory.suggestion_id,
        )
        .where(
            SupervisoryHistory.outcome == "applied",
            SupervisorySuggestion.check_name.isnot(None),
            word.in_(("held", "missed", "not_enough")),
        )
        .group_by(SupervisorySuggestion.check_name, word)
    ):
        record.setdefault(name, {"held": 0, "missed": 0, "not_enough": 0})[held] = n
    return record


def can_undo(
    key: str,
    applied_value: str,
    before: str,
    current: dict[str, dict[str, Any]],
    applied: dict[str, Any],
    validate: Validate | None = None,
    binding: BindingCheck | None = None,
) -> bool:
    """Whether an apply that set ``key`` to ``applied_value`` can be put back to
    ``before`` now: the setting still has the applied value and the write path
    would take the old one."""
    if key.startswith(FACTS):
        return (
            binding is not None and binding(_tool(key), applied_value, before) is None
        )
    if key.startswith(PROCEDURE):
        return _procedure_refusal(key, applied_value) is None
    now = now_as(current, key, applied_value)
    if now is None or not same_value(now, applied_value):
        return False
    ctx = _Ctx(current, applied, validate)
    return _write_refusal(key, applied_value, before, ctx) is None


def locked_live(session: Session, suggestion_id: str) -> SupervisorySuggestion:
    """The open suggestion, locked with its setting for this transaction."""
    row = _locked(session, suggestion_id)
    if row.state != "open":
        raise StoreRefusal(409, f"Suggestion {suggestion_id} is {row.state}")
    if (row.card or {}).get("model"):
        refused = rests_on_earlier(row.card, _in_force(row.fn))
        if refused:
            raise StoreRefusal(409, refused)
    return row


def locked_applied(
    session: Session, history_id: str
) -> tuple[SupervisoryHistory, SupervisorySuggestion]:
    """The apply to undo and its suggestion, locked with its setting.

    Only the latest record of a suggestion that is still applied can be undone.
    """
    try:
        entry_id = int(history_id)
    except ValueError:
        raise StoreRefusal(404, f"No history entry {history_id}") from None
    entry = session.get(SupervisoryHistory, entry_id)
    if entry is None:
        raise StoreRefusal(404, f"No history entry {history_id}")
    if entry.outcome != "applied":
        raise StoreRefusal(409, f"History entry {history_id} is not an apply")
    row = _locked(session, entry.suggestion_id)
    if row.state != "applied":
        raise StoreRefusal(409, f"That change is {row.state}, not applied")
    newest = _latest_per_suggestion(session, {row.suggestion_id}).get(row.suggestion_id)
    if newest != entry.id:
        raise StoreRefusal(409, "A later record replaced that apply")
    return entry, row


def record(
    session: Session,
    row: SupervisorySuggestion,
    outcome: str,
    actor: str,
    principal_id: str | None,
    note: str = "",
    replaced: dict[str, Any] | None = None,
    context: dict[str, Any] | None = None,
    at: datetime | None = None,
) -> dict[str, Any]:
    """Write one history row and move the suggestion to the matching state. An
    apply records the context it was made under: the Vigil version and the
    function's model; for a procedure, the workflow version and the entry it
    ``replaced``, which its undo puts back. Any other outcome records
    ``context`` as given: Vigil marks a procedure it ended or demoted (#7755).
    ``at`` is now unless given: a declared procedure's apply is its entry's."""
    row.state = outcome
    if outcome == "applied":
        try:
            model = _model_now(row.fn, row.setting_key, row.from_value)
        except Exception:  # noqa: BLE001 - the apply must not fail on this read
            logger.warning("model in force not read for %s", row.setting_key)
            context = {"version": __version__, "model": None, "model_unread": True}
        else:
            context = {"version": __version__, "model": model}
        if row.setting_key.startswith(PROCEDURE):
            # What releases a hold on a procedure: the workflow's version moving.
            context["workflow_version"] = (row.card or {}).get("workflow_version")
            context["replaced"] = replaced
    entry = SupervisoryHistory(
        suggestion_id=row.suggestion_id,
        at=at or datetime.now(UTC),
        setting_key=row.setting_key,
        from_value=row.from_value,
        to_value=row.to_value,
        outcome=outcome,
        note=note,
        actor=actor,
        actor_principal_id=principal_id,
        context=context,
    )
    session.add(entry)
    session.flush()
    return _entry(entry, outcome == "applied")


def _locked(session: Session, suggestion_id: str) -> SupervisorySuggestion:
    """The suggestion, its setting's lock taken first, then its row, as propose does."""
    key = session.execute(
        select(SupervisorySuggestion.setting_key).where(
            SupervisorySuggestion.suggestion_id == suggestion_id
        )
    ).scalar_one_or_none()
    if key is None:
        raise StoreRefusal(404, f"No suggestion {suggestion_id}")
    _lock(session, key)
    return session.execute(
        select(SupervisorySuggestion)
        .where(SupervisorySuggestion.suggestion_id == suggestion_id)
        .with_for_update()
    ).scalar_one()


def _latest_per_suggestion(session: Session, ids: set[str]) -> dict[str, int]:
    if not ids:
        return {}
    return dict(
        session.execute(
            select(SupervisoryHistory.suggestion_id, func.max(SupervisoryHistory.id))
            .where(SupervisoryHistory.suggestion_id.in_(ids))
            .group_by(SupervisoryHistory.suggestion_id)
        ).all()
    )


def _undoable(
    h: SupervisoryHistory,
    states: dict[str, str],
    latest: dict[str, int],
    ctx: _Ctx,
) -> bool:
    """An apply can be put back while it is the suggestion's last record, still
    applied, and the setting still has the applied value."""
    if h.outcome != "applied" or states.get(h.suggestion_id) != "applied":
        return False
    if latest.get(h.suggestion_id) != h.id:
        return False
    if h.setting_key.startswith(FACTS):
        return ctx.binding is not None and (
            ctx.binding(_tool(h.setting_key), h.to_value, h.from_value) is None
        )
    if h.setting_key.startswith(PROCEDURE):
        return _procedure_refusal(h.setting_key, h.to_value) is None
    now = now_as(ctx.current, h.setting_key, h.to_value)
    if now is None or not same_value(now, h.to_value):
        return False
    refused = _write_refusal(h.setting_key, h.to_value, h.from_value, ctx)
    return refused is None


def dismiss(
    suggestion_id: str, reason: str, actor: str, principal_id: str | None
) -> dict[str, Any]:
    """Record a person dismissing a live suggestion, and why."""
    if reason not in DISMISS_REASONS:
        raise StoreRefusal(422, f"reason must be one of: {', '.join(DISMISS_REASONS)}")
    with unit_of_work() as session:
        row = _locked(session, suggestion_id)
        if row.state not in LIVE:
            raise StoreRefusal(409, f"Suggestion {suggestion_id} is {row.state}")
        return record(session, row, "dismissed", actor, principal_id, reason)


def _suggestion(s: SupervisorySuggestion, ctx: _Ctx) -> dict[str, Any]:
    card = s.card or {}
    return {
        "id": s.suggestion_id,
        "fn": s.fn,
        "verb": s.verb,
        "key": s.setting_key,
        "from": s.from_value,
        "to": s.to_value,
        "widens_autonomy": s.widens_autonomy,
        "suggested_at": _iso(s.created_at),
        "found_at": _iso(s.found_at),
        "check_name": s.check_name,
        **{k: card.get(k) for k in _CARD_FIELDS},
        # The 30-case check is for investigation suggestions only.
        "check": card.get("check") if s.fn == "investigation" else None,
        "apply": _apply_state(s, ctx),
    }


def _apply_state(s: SupervisorySuggestion, ctx: _Ctx) -> dict[str, Any]:
    if (s.card or {}).get("model"):
        refused = rests_on_earlier(s.card, ctx.model(s.fn))
        if refused:
            return {"possible": False, "reason": refused}
    if s.setting_key.startswith(FACTS):
        # Not a setting: the binding save itself says whether it would take it.
        if ctx.binding is None:
            return {"possible": False, "reason": _NOT_APPLICABLE}
        refused = ctx.binding(_tool(s.setting_key), s.from_value, s.to_value)
        return {"possible": False, "reason": refused} if refused else {"possible": True}
    if s.setting_key.startswith(PROCEDURE):
        # Not a setting either: the Phase's entry in workflow.procedures.
        refused = _write_refusal(s.setting_key, s.from_value, s.to_value, ctx)
        return {"possible": False, "reason": refused} if refused else {"possible": True}
    setting = ctx.current.get(s.setting_key)
    if not applicable(s.setting_key) or setting is None:
        return {"possible": False, "reason": _NOT_APPLICABLE}
    change = setting.get("change") or {}
    if not change.get("possible"):
        return {"possible": False, "reason": change.get("reason") or _NOT_APPLICABLE}
    now = now_as(ctx.current, s.setting_key, s.from_value)
    if now is None or not same_value(now, s.from_value):
        return {
            "possible": False,
            "reason": f"The setting is {now or setting['value']} now, not {s.from_value}",
        }
    refused = _write_refusal(s.setting_key, s.from_value, s.to_value, ctx)
    return {"possible": False, "reason": refused} if refused else {"possible": True}


def _write_refusal(key: str, from_value: str, to_value: str, ctx: _Ctx) -> str | None:
    """Why the write path would refuse changing ``key`` from ``from_value`` to
    ``to_value``, when the settings list can tell; None otherwise.

    The same checks the write paths make: a target wider than INTENT.md
    declares; an act flag loosened while autonomy is stopped; and, because an
    orchestrator write sends every managed investigate.* key, another of those
    keys already wider than declared.
    """
    if key.startswith(PROCEDURE):
        return _procedure_refusal(key, from_value)
    row = ctx.current.get(key) or {}
    change = row.get("change") or {}
    # A model write needs platform.write, and an agent's save automation.write
    # and the agent, either way, so an undo is refused too.
    if key.startswith(("model.", AGENT_NEED)) and not change.get("possible"):
        return change.get("reason") or _NOT_APPLICABLE
    if ctx.validate is not None:
        refused = ctx.validate(key, to_value)
        if refused:
            return refused
    refused = _past_declared(key, to_value, ctx.applied)
    if refused:
        return refused
    reason = change.get("reason")
    # The ceiling write refuses while the ceiling can't be read, and any raise
    # of an act flag while the environment forces them off.
    if key.startswith("act.") and reason == CEILING_UNREAD:
        return reason
    if reason == ACT_LOCKED and _loosens(key, from_value, to_value):
        return reason
    if (
        key.startswith("act.")
        and (row.get("change") or {}).get("reason") == STOPPED
        and _loosens(key, from_value, to_value)
    ):
        return STOPPED
    if key.startswith("investigate."):
        for other in _MANAGED_ORCHESTRATOR_KEYS - {key}:
            now = ctx.current.get(other)
            refused = now and _past_declared(other, now["value"], ctx.applied)
            if refused:
                return refused
    return None


def _tool(key: str) -> str:
    return key.removeprefix(FACTS)


def _procedure_refusal(key: str, expected: str) -> str | None:
    """Why a write over a Phase's procedure would be refused: its entry in
    force is no longer ``expected``, or the row can't be read."""
    from core.supervisory import procedure

    try:
        with unit_of_work() as session:
            return procedure.refusal(session, key, expected)
    except Exception:  # noqa: BLE001 - the page says why rather than failing
        logger.warning("workflow procedures not read for %s", key)
        return "Could not read the workflow's procedures"


def _loosens(key: str, from_value: str, to_value: str) -> bool:
    """Whether going from ``from_value`` to ``to_value`` loosens ``key``, by its
    INTENT.md tightening rule. False for a key without one."""
    field = FIELDS_BY_KEY.get(key)
    if field is None:
        return False

    try:
        # label(rule, new, old) reads as what moving from old to new does.
        return label(field.rule, _typed(to_value), _typed(from_value)) == "loosen"
    except (TypeError, ValueError):
        return False


def _past_declared(key: str, to_value: str, applied: dict[str, Any]) -> str | None:
    """Why a write of ``to_value`` would be refused as wider than INTENT.md
    declares for ``key``, or None. The same check the write paths make."""
    if key not in FIELDS_BY_KEY:
        return None
    try:
        return managed_widening(key, _typed(to_value), applied)
    except (TypeError, ValueError):
        return None


def _typed(value: str) -> Any:
    if value in ("on", "true"):
        return True
    if value in ("off", "false"):
        return False
    return float(value)


def _held_back_card(
    s: SupervisorySuggestion, attempts: list[dict[str, Any]]
) -> dict[str, Any]:
    """A held-back change, the apply that holds it, why, and what releases it."""
    card = s.card or {}
    holding = card.get("held_back") or {}
    attempt = next(
        (a for a in attempts if a["id"] == str(holding.get("history_id"))), None
    )
    version, model = holding.get("version"), holding.get("model")
    when = f" on {attempt['at'][:10]} by {attempt['actor']}" if attempt else ""
    under = f"Vigil {version}" + (f", {s.fn} model {model}" if model else "")
    releases = f"A Vigil version other than {version}" + (
        f", or another {s.fn} model than {model}" if model else ""
    )
    worse = "the follow-up read it worse"
    tail = " The setting itself can still be changed in Settings."
    if s.setting_key.startswith(PROCEDURE):
        wv = holding.get("workflow_version")
        under += f", workflow version {wv}"
        releases += f", or a workflow version other than {wv}"
        backs = ((attempt or {}).get("result") or {}).get("hand_backs")
        if backs:
            worse = (
                f"Vigil demoted it at {backs['handed_back']} hand-backs in its "
                f"last {backs['runs']} promoted runs"
            )
        tail = ""
    return {
        "id": s.suggestion_id,
        "fn": s.fn,
        "verb": s.verb,
        "key": s.setting_key,
        "from": s.from_value,
        "to": s.to_value,
        "check_name": s.check_name,
        "found_at": _iso(s.found_at),
        **{k: card.get(k) for k in _CARD_FIELDS},
        "attempt": attempt,
        "held_because": (
            f"Applied{when} under {under}: {worse} and it was undone. It is "
            "not suggested again while these are the same."
        ),
        "releases": f"{releases}.{tail}",
        "attempts": attempts,
    }


def _held(s: SupervisorySuggestion) -> dict[str, Any]:
    return {
        "id": s.suggestion_id,
        "fn": s.fn,
        "verb": s.verb,
        "key": s.setting_key,
        "from": s.from_value,
        "to": s.to_value,
        "incident": s.held_incident or {},
    }


def _whys(session: Session, ids: set[str]) -> dict[str, str]:
    """The card's why for each suggestion, so Vigil's own entries say why it acted."""
    if not ids:
        return {}
    rows = session.execute(
        select(SupervisorySuggestion.suggestion_id, SupervisorySuggestion.card).where(
            SupervisorySuggestion.suggestion_id.in_(ids)
        )
    )
    return {sid: (card or {}).get("why") or "" for sid, card in rows}


def _entry(
    h: SupervisoryHistory, undoable: bool = False, why: str | None = None
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": str(h.id),
        "at": _iso(h.at),
        "key": h.setting_key,
        "from": h.from_value,
        "to": h.to_value,
        "outcome": h.outcome,
        "note": h.note or "",
    }
    if h.outcome == "applied":
        entry["improved"] = h.improved
        entry["undoable"] = undoable
        # Null on rows from before the record (#6936), and result until followed up.
        entry["context"] = h.context
        entry["result"] = h.result
    if h.actor == VIGIL:
        entry["by_vigil"] = True
        entry["why"] = why or ""
    return entry


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None
