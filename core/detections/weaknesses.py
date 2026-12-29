"""Weaknesses a ``weakness_test`` tool proved, kept with their state history (#7381).

``store_answer`` is called where ``core.agents.tools_router`` reads a test
tool's answer, after its unlisted-target check. For each weakness on a listed
target with ``proven: true`` it inserts a row keyed on (tool, weakness id,
listed target), or updates its steps and ``last_tested_at``; one proven again
after blocked, fixed or closed reads ``reopened``. ``proven: false`` entries are
counted and never stored. Every stored text is redacted of ``SECRET_SHAPES``
(a whole PEM block, BEGIN to END) and replaced with a note; a weakness is
never refused for holding one.

The steps of every listed weakness, proven or not, go into one engagement per
test (``core.detections.engagements``), recorded by the system principal and
named "<tool> test of <target>": each read of one ``handle`` adds to the same
engagement, so the steps of an earlier ``done: false`` read are scored too.
The engagement's own import, scoring and episodes feed do the rest.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from core.auth.principals import SYSTEM_PRINCIPAL_ID
from core.storage.connection import get_db_manager
from core.telemetry_sanitizer import SECRET_SHAPES

logger = logging.getLogger(__name__)

STATES = ("proven", "blocked", "fixed", "closed", "reopened", "unknown")
# Proven again after one of these: reopened.
SETTLED = ("blocked", "fixed", "closed")
ACTION_RECORDED = "weakness.recorded"
SYSTEM_WHO = ("system", SYSTEM_PRINCIPAL_ID)
MAX_TEXT = 4000
MAX_STEPS = 2000
PAGE_DEFAULT, PAGE_MAX = 100, 500

# The whole block, BEGIN through its END (or the end of the text when cut off):
# SECRET_SHAPES matches only the BEGIN line, which would leave the key's body.
_PEM = re.compile(
    r"-----BEGIN ([A-Z ]*PRIVATE KEY(?: BLOCK)?)-----.*?(?:-----END \1-----|\Z)",
    re.DOTALL,
)
# A shape that matches a prefix (sk-ant-) takes the rest of its token with it.
_SHAPES = [
    (label, re.compile(f"(?:{p.pattern})\\S*", p.flags))
    for label, p in SECRET_SHAPES.items()
]


def redact(value: Any) -> Any:
    """``value`` with every secret shape in every string replaced by a note."""
    if isinstance(value, str):
        value = _PEM.sub("[redacted: a private key]", value)
        for label, pattern in _SHAPES:
            value = pattern.sub(f"[redacted: {label}]", value)
        return value
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def _text(value: Any) -> Optional[str]:
    value = str(value).strip() if isinstance(value, (str, int, float)) else ""
    return redact(value)[:MAX_TEXT] or None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _answers(answer: Any) -> List[Dict[str, Any]]:
    return [
        a
        for a in (answer if isinstance(answer, list) else [answer])
        if isinstance(a, dict)
    ]


def store_answer(
    emulation: Any, tool: str, args: Dict[str, Any], answer: Any, run_id: Optional[str]
) -> Optional[Dict[str, Any]]:
    """Store what one answer proved and feed its steps to the test's engagement.
    Answers what was done, for the agent, or None when the answer holds no
    weaknesses. Never raises: the answer stands either way."""
    try:
        return _store_answer(emulation, tool, args, answer, run_id)
    except Exception:  # noqa: BLE001
        logger.exception("%s answer: weaknesses not read", tool)
        return None


def _store_answer(
    emulation: Any, tool: str, args: Dict[str, Any], answer: Any, run_id: Optional[str]
) -> Optional[Dict[str, Any]]:
    weaknesses = [
        w
        for a in _answers(answer)
        for w in (a.get("weaknesses") if isinstance(a.get("weaknesses"), list) else [])
        if isinstance(w, dict)
    ]
    if not weaknesses:
        return None
    handle = next(
        (str(a["handle"]).strip() for a in _answers(answer) if a.get("handle")),
        str(args.get("handle") or "").strip(),
    )
    summary: Dict[str, Any] = {"stored": 0, "reopened": 0, "not_proven": 0}
    by_target: Dict[str, List[Dict[str, Any]]] = {}
    for w in weaknesses:
        if w.get("proven") is not True:
            summary["not_proven"] += 1
        listed = emulation.listed_target(str(w.get("target") or ""))
        # An unlisted target has its trail entry already; nothing is stored.
        if listed is not None:
            by_target.setdefault(listed, []).append(redact(w))
    engagements: List[str] = []
    for target, found in by_target.items():
        engagement_id = None
        try:
            engagement_id = _engage(tool, handle, target, found)
        except Exception:  # noqa: BLE001 — the weaknesses are stored regardless
            logger.exception("%s test of %s: steps not recorded", tool, target)
        if engagement_id:
            engagements.append(engagement_id)
        proven = [w for w in found if w.get("proven") is True]
        try:
            stored, reopened, refs = _store(tool, target, proven, engagement_id, run_id)
            summary["stored"] += stored
            summary["reopened"] += reopened
            # The id a proposal names in ``weakness`` (#7382).
            summary.setdefault("weaknesses", []).extend(refs)
        except Exception:  # noqa: BLE001
            logger.exception("%s test of %s: weaknesses not stored", tool, target)
            summary.setdefault("not_stored", 0)
            summary["not_stored"] += len(proven)
    if engagements:
        summary["engagement_ids"] = engagements
    return summary


def _store(
    tool: str,
    target: str,
    proven: List[Dict[str, Any]],
    engagement_id: Optional[str],
    run_id: Optional[str],
) -> Tuple[int, int, List[Dict[str, Any]]]:
    """Insert or update each proven weakness; (stored, reopened, each one's
    {id, weakness_id, state}). A run's call files each on the run's Case (#7382)."""
    if not proven:
        return 0, 0, []
    now = _now()
    at = now.isoformat().replace("+00:00", "Z")
    source = run_id or f"{tool} call"
    stored = reopened = 0
    changes: List[Dict[str, Any]] = []
    refs: List[Dict[str, Any]] = []
    with get_db_manager().session_scope() as session:
        case_id = None
        if run_id:
            from core.cases.case_access import run_case_id

            case_id = run_case_id(session, run_id)
        for w in proven:
            weakness_id = _text(w.get("id"))
            if not weakness_id:
                continue
            steps = [s for s in w.get("steps") or [] if isinstance(s, dict)][:MAX_STEPS]
            fields = {
                "tool": tool,
                "wid": weakness_id,
                "target": target,
                "title": _text(w.get("title")),
                "change": _text(w.get("change")),
                "steps": json.dumps(steps),
                "eid": engagement_id,
                "case_id": case_id,
                "now": now,
            }
            new_id = str(uuid.uuid4())
            # Insert first: a concurrent first proof of the same key then waits
            # on the row lock below instead of being dropped.
            inserted = session.execute(
                text("""
                    INSERT INTO public.weaknesses
                        (id, tool, weakness_id, target, title, change, steps,
                         state, history, engagement_id, case_id,
                         first_proven_at, last_tested_at)
                    VALUES (:id, :tool, :wid, :target, :title, :change,
                            CAST(:steps AS jsonb), 'proven',
                            CAST(:history AS jsonb), :eid, :case_id, :now, :now)
                    ON CONFLICT (tool, weakness_id, target) DO NOTHING
                    RETURNING id
                """),
                {
                    **fields,
                    "id": new_id,
                    "history": json.dumps(
                        [{"state": "proven", "at": at, "source": source}]
                    ),
                },
            ).scalar()
            if inserted:
                changes.append(
                    {"id": new_id, "weakness_id": weakness_id, "state": "proven"}
                )
                refs.append(changes[-1])
                stored += 1
                continue
            row = (
                session.execute(
                    text("""
                        SELECT id, state, history FROM public.weaknesses
                        WHERE tool = :tool AND weakness_id = :wid
                          AND target = :target
                        FOR UPDATE
                    """),
                    fields,
                )
                .mappings()
                .one()
            )
            state, history = row["state"], list(row["history"] or [])
            after = (
                "reopened"
                if state in SETTLED
                else "proven" if state == "unknown" else state
            )
            if after != state:
                history.append({"state": after, "at": at, "source": source})
                changes.append(
                    {"id": row["id"], "weakness_id": weakness_id, "state": after}
                )
                reopened += after == "reopened"
            session.execute(
                text("""
                    UPDATE public.weaknesses SET title = COALESCE(:title, title),
                        change = COALESCE(:change, change), steps = CAST(:steps AS jsonb),
                        state = :state, history = CAST(:history AS jsonb),
                        engagement_id = COALESCE(:eid, engagement_id),
                        case_id = COALESCE(:case_id, case_id),
                        last_tested_at = :now, updated_at = :now
                    WHERE id = :id
                """),
                {
                    **fields,
                    "id": row["id"],
                    "state": after,
                    "history": json.dumps(history),
                },
            )
            refs.append({"id": row["id"], "weakness_id": weakness_id, "state": after})
            stored += 1
        if stored:
            from core.auth import trail_events

            trail_events.record(
                session,
                ACTION_RECORDED,
                actor=SYSTEM_PRINCIPAL_ID,
                tool=tool,
                target=target,
                run_id=run_id,
                engagement_id=engagement_id,
                proven=stored,
                changed=changes or None,
            )
    return stored, reopened, refs


# --- A proposal that names a weakness (#7382) ---------------------------------

# A block that names a weakness and states no end time ends this far ahead; the
# approver may change it (the approvals' end-time edit).
BLOCK_DAYS = 14


def resolve(ref: Any) -> Optional[str]:
    """The stored weakness ``ref`` names, by its id, or by the tool's weakness id
    when one row alone holds it (a row is per tool and target); else None."""
    ref = str(ref).strip() if isinstance(ref, (str, int)) else ""
    if not ref:
        return None
    with get_db_manager().session_scope() as session:
        ids = (
            session.execute(
                text("""
                SELECT id FROM public.weaknesses WHERE id = :ref
                UNION ALL
                (SELECT id FROM public.weaknesses WHERE weakness_id = :ref LIMIT 2)
            """),
                {"ref": ref[:MAX_TEXT]},
            )
            .scalars()
            .all()
        )
    # Its own id first; a weakness id on two rows names neither.
    return ids[0] if ids and (ids[0] == ref or len(ids) == 1) else None


def get_weakness(weakness: str) -> Optional[Dict[str, Any]]:
    """The stored weakness by its id: id, tool, weakness_id, target, title,
    state, case_id; None when there is none."""
    with get_db_manager().session_scope() as session:
        row = (
            session.execute(
                text("""
                SELECT id, tool, weakness_id, target, title, state, case_id
                FROM public.weaknesses WHERE id = :id
            """),
                {"id": str(weakness or "")[:MAX_TEXT]},
            )
            .mappings()
            .first()
        )
    return dict(row) if row else None


def default_until(action_type: str) -> Optional[str]:
    """BLOCK_DAYS ahead as ``check_until`` writes it; None for a kind with no undo,
    or one with its own default end time (a mark's 24 hours, #7597)."""
    from core.response.proposal_targets import DEFAULT_HOURS, check_until

    if action_type in DEFAULT_HOURS:
        return None

    ends, why = check_until(
        action_type, (_now() + timedelta(days=BLOCK_DAYS)).isoformat()
    )
    return None if why else ends


def link_act(weakness: str, action_id: str) -> None:
    """Add ``action_id`` to the weakness's ``act_ids``, once. Never raises: the
    action stands either way."""
    try:
        with get_db_manager().session_scope() as session:
            session.execute(
                text("""
                    UPDATE public.weaknesses
                    SET act_ids = act_ids || CAST(:ids AS jsonb), updated_at = now()
                    WHERE id = :id AND NOT act_ids @> CAST(:ids AS jsonb)
                """),
                {"id": weakness, "ids": json.dumps([action_id])},
            )
    except Exception:  # noqa: BLE001
        logger.exception("act %s not linked to weakness %s", action_id, weakness)


def _step_window(steps: List[Dict[str, Any]]) -> Optional[Tuple[datetime, datetime]]:
    """The earliest start and latest end the steps name, or None for no time."""
    from core.detections.reconstruction import _window

    windows = [w for w in (_window(s) for s in steps) if w is not None]
    if not windows:
        return None
    start = min(w[0] for w in windows)
    end = max(w[1] for w in windows)
    return start, max(end, start + timedelta(seconds=1))


def _engage(
    tool: str, handle: str, target: str, found: List[Dict[str, Any]]
) -> Optional[str]:
    """The engagement this test's steps are in, recorded or widened as needed,
    with ``found``'s steps imported (replaced by step id). None when no step
    names a time and the test has no engagement yet."""
    from core.detections import engagements

    steps = [s for w in found for s in (w.get("steps") or []) if isinstance(s, dict)]
    window = _step_window(steps)
    key = f"{tool}\n{handle}\n{target.lower()}" if handle else None
    engagement_id = _by_test_key(key) if key else None
    widen = engagement_id is not None and window is not None
    if engagement_id is None:
        if window is None:
            return None
        recorded = engagements.record(
            SYSTEM_WHO,
            f"{tool} test of {target}"[: engagements.MAX_NAME],
            engagements._iso(window[0]),
            engagements._iso(window[1]),
            test_targets=[target],
        )
        engagement_id = recorded["engagement"]["engagement_id"]
        if key and not _claim(engagement_id, key):
            # Another read of the same handle recorded it first: use that one.
            _drop(engagement_id)
            engagement_id = _by_test_key(key)
            if engagement_id is None:
                raise LookupError(f"no engagement holds the test {key!r}")
            widen = True
    if widen:
        # A later read's steps may run past the window the first read set.
        current = _window_of(engagement_id)
        start, end = min(current[0], window[0]), max(current[1], window[1])
        if (start, end) != current:
            engagements.change(
                SYSTEM_WHO,
                engagement_id,
                start=engagements._iso(start),
                end=engagements._iso(end),
            )
    for i in range(0, len(steps), engagements.MAX_STEPS_PER_POST):
        chunk = steps[i : i + engagements.MAX_STEPS_PER_POST]
        engagements.import_steps(SYSTEM_WHO, engagement_id, chunk)
    return engagement_id


def _window_of(engagement_id: str) -> Tuple[datetime, datetime]:
    """The engagement's window, in naive UTC as the steps' times are."""
    from core.detections.engagements import _utc

    with get_db_manager().session_scope() as session:
        row = session.execute(
            text(
                "SELECT starts_at, ends_at FROM public.engagements "
                "WHERE engagement_id = :id"
            ),
            {"id": engagement_id},
        ).one()
    return _utc(row[0]), _utc(row[1])


def _by_test_key(key: str) -> Optional[str]:
    with get_db_manager().session_scope() as session:
        return session.execute(
            text("SELECT engagement_id FROM public.engagements WHERE test_key = :k"),
            {"k": key},
        ).scalar()


def _claim(engagement_id: str, key: str) -> bool:
    """Mark the engagement as this test's; False when another already is."""
    try:
        with get_db_manager().session_scope() as session:
            return bool(
                session.execute(
                    text("""
                        UPDATE public.engagements SET test_key = :k
                        WHERE engagement_id = :id AND NOT EXISTS (
                            SELECT 1 FROM public.engagements WHERE test_key = :k)
                    """),
                    {"k": key, "id": engagement_id},
                ).rowcount
            )
    except IntegrityError:  # a concurrent read claimed it between the two
        return False


def _drop(engagement_id: str) -> None:
    """An engagement recorded for a test another read already holds, unused."""
    with get_db_manager().session_scope() as session:
        session.execute(
            text("DELETE FROM public.engagements WHERE engagement_id = :id"),
            {"id": engagement_id},
        )


# --- The read ----------------------------------------------------------------


def _iso(value: Optional[datetime]) -> Optional[str]:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def list_weaknesses(
    target: Optional[str] = None, state: Optional[str] = None, limit: int = PAGE_DEFAULT
) -> Dict[str, Any]:
    """Stored weaknesses, the most recently tested first. ``target`` matches the
    listed target ignoring case (a URL by its host); ``state`` one of STATES."""
    from core.response.emulation import target_key

    if state is not None and state not in STATES:
        raise ValueError(f"state {state!r} is not one of {', '.join(STATES)}")
    limit = max(1, min(int(limit or PAGE_DEFAULT), PAGE_MAX))
    where, params = [], {"limit": limit}
    if target:
        where.append("lower(target) = :target")
        params["target"] = target_key(str(target))
    if state:
        where.append("state = :state")
        params["state"] = state
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    with get_db_manager().session_scope() as session:
        rows = (
            session.execute(
                text(f"""
                SELECT id, tool, weakness_id, target, title, change, steps, state,
                       history, case_id, act_ids, engagement_id, first_proven_at,
                       last_tested_at
                FROM public.weaknesses {clause}
                ORDER BY last_tested_at DESC, id LIMIT :limit
            """),
                params,
            )
            .mappings()
            .all()
        )
    return {
        "weaknesses": [
            {
                **{k: r[k] for k in r.keys() if not k.endswith("_at")},
                "first_proven_at": _iso(r["first_proven_at"]),
                "last_tested_at": _iso(r["last_tested_at"]),
            }
            for r in rows
        ],
        "count": len(rows),
    }
