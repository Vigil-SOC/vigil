"""Phase procedures applied, ended and demoted by Vigil itself (#7755).

Each supervisory tick, after the follow-up, :func:`step`:

1. **Ends** a promotion, with no hold, when the evidence it rested on was for
   another workflow, tool or model: a declared tool is no longer among the
   Phase's tools or is no longer a read (for every entry, declared ones
   included), or—for an entry with a version (applied from a card)—the
   workflow's current version (the newest counted run's, as the ``procedures``
   check reads it) is not the entry's or the investigation model in force is
   not the one the apply was made under. It is the card's undo, as Vigil,
   marked ``ended`` so the same calls can be suggested again at once; a
   declared entry has no apply, so its entry leaves the row and a history of
   the declared apply and its ``ended`` undo is written with no hold.
2. **Demotes** a Phase at ``HAND_BACKS`` hand-backs among the last ``LAST``
   Compose ``procedure`` events written for it since its entry's ``at``. The
   apply's result reads worse with the counts and it is undone, so the store's
   hold keeps the same card back until the Vigil version, the model or the
   workflow version moves. A declared entry has no apply: its entry leaves the
   row and a history of the declared apply and its undo is written for the hold
   to read. No file is edited.
3. With the autonomy ceiling's ``auto_procedures`` on (it ships on) and not
   stopped, **applies** each open ``procedure.*`` card. Held-back cards are
   never applied, and nothing is applied in a tick that could not read Medic.

Ends and demotions run whatever the switch says: they only take a promotion
away. Every write goes through :func:`core.supervisory.procedure.write` and
:func:`core.supervisory.store.record` in one transaction.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Integer, String, column, select, table
from sqlalchemy.dialects.postgresql import JSONB, TIMESTAMP, UUID

from core.audit.trail import SYSTEM
from core.response.ceiling import try_read_stored_ceiling
from core.storage.models.supervisory import SupervisoryHistory, SupervisorySuggestion
from core.storage.models.workflow import WorkflowRun
from core.storage.unit_of_work import unit_of_work
from core.supervisory import procedure, store
from core.supervisory.run_model import ledger_of, model_id

logger = logging.getLogger(__name__)

# Demoted at this many hand-backs among a promotion's last LAST runs.
HAND_BACKS = 5
LAST = 20
DECLARED = "INTENT.md"

# The Compose ledger's procedure events, with when they were written.
timed_events = table(
    "agent_events",
    column("run_id", UUID(as_uuid=False)),
    column("seq", Integer),
    column("ts", TIMESTAMP(timezone=True)),
    column("kind", String),
    column("payload", JSONB),
)


def step(apply: bool = True) -> dict[str, int]:
    """End, demote, then (when ``apply`` and switched on) apply. One write failing
    is counted and logged; the rest still run."""
    done = {"applied": 0, "ended": 0, "demoted": 0, "left": 0, "failed": 0}
    entries = _entries()
    if entries:
        from core.supervisory.checks.procedures import _workflows
        from core.supervisory.feedback import _naive
        from core.supervisory.run_model import in_force

        versions = {
            wid: w["version"]
            for wid, w in _workflows(
                _naive(datetime.now(UTC)), in_force("investigation")
            ).items()
        }
        tools = _phase_tools({wid for wid, _p, _e in entries})
        for wid, phase, entry in entries:
            _count(done, "", lambda: _judge(wid, phase, entry, versions, tools, done))
    if apply and allowed():
        cards = _open()
        tools = _phase_tools({procedure.parts(k)[0] for _i, k, _v in cards})
        for suggestion_id, key, to_value in cards:
            _count(done, "applied", lambda: _apply(suggestion_id, key, to_value, tools))
    return done


def _judge(
    wid: str,
    phase: str,
    entry: dict[str, Any],
    versions: dict[str, int | None],
    tools: dict[str, dict[str, set[str]] | None],
    done: dict[str, int],
) -> None:
    """End or demote one entry, counting what happened in ``done``."""
    key = f"{store.PROCEDURE}{wid}.{phase}"
    why = _ended(key, wid, phase, entry, versions, tools)
    if why:
        done["ended" if _end(key, entry, why, versions.get(wid)) else "left"] += 1
        return
    since = _at(entry.get("at"))
    if since is None:  # no window to count in: never demoted on older runs
        logger.info("procedure %s has no readable at; not judged for demotion", key)
        return
    counts = hand_backs(wid, phase, since)
    if counts["handed_back"] >= HAND_BACKS:
        demoted = _demote(key, entry, counts, versions.get(wid))
        done["demoted" if demoted else "left"] += 1


def allowed() -> bool:
    """The switch is on and autonomy is not stopped, read now."""
    loaded = try_read_stored_ceiling()
    return loaded is not None and loaded[0].auto_procedures and not loaded[0].stopped


def _count(done: dict[str, int], word: str, run) -> None:
    """Run one write; ``word`` (or "left" when it returns False) is counted.
    An empty ``word`` counts nothing: the run counts for itself."""
    try:
        result = run()
        if word:
            done[word if result else "left"] += 1
    except Exception:  # noqa: BLE001 - one write must not stop the rest
        logger.exception("automatic procedure %s failed", word or "step")
        done["failed"] += 1


def _entries() -> list[tuple[str, str, dict[str, Any]]]:
    """Every Phase's entry in ``workflow.procedures``."""
    with unit_of_work() as session:
        row = procedure.stored(session)
        value = row.value if row is not None else None
    if not isinstance(value, dict):
        return []
    return [
        (wid, phase, entry)
        for wid, phases in value.items()
        if isinstance(phases, dict)
        for phase, entry in phases.items()
        if isinstance(entry, dict) and entry.get("calls")
    ]


def _phase_tools(wids: set[str]) -> dict[str, dict[str, set[str]] | None]:
    """Per workflow, each Phase's tools as a run would resolve them now; None
    when they could not be read, so nothing ends on them."""
    from core.config import REPO_ROOT
    from core.integrations.mcp import in_process
    from core.integrations.mcp.client import process_mcp_client
    from core.integrations.mcp.registry import (
        CACHE_FILE,
        MCPRegistry,
        _register,
        eager_connect_enabled,
        refresh_from_client,
    )
    from core.integrations.mcp.surface import VIGIL_SERVER
    from core.workflows.playbook_resolver import _phases_of, _tool_catalogue
    from core.workflows.workflows_service import WorkflowsService

    out: dict[str, dict[str, set[str]] | None] = {}
    try:
        service = WorkflowsService()
        registry = MCPRegistry()
        mcp_client = process_mcp_client()
        if mcp_client is not None:
            refresh_from_client(registry)
        else:
            in_process.register(registry)
        if VIGIL_SERVER not in registry.get_active_servers():
            raise RuntimeError("Vigil in-process tools were not registered")
        # In the daemon, process_mcp_client() does not dial servers, so its
        # tools_cache is empty and get_connection_status() is all False. Read
        # the disk cache strictly so an unreadable/corrupt cache raises here.
        cache_path = REPO_ROOT.joinpath(*CACHE_FILE)
        if cache_path.exists():
            cached = json.loads(cache_path.read_text())
            if not isinstance(cached, dict):
                raise ValueError("MCP tools cache is not a JSON object")
            catalog = getattr(getattr(mcp_client, "mcp_service", None), "servers", None)
            connected = (
                mcp_client.get_connection_status() or {}
                if eager_connect_enabled() and mcp_client is not None
                else {}
            )
            gate_live = any(connected.values())
            active = set(registry.get_active_servers())
            for name, server_tools in cached.items():
                if name in active:
                    continue
                if gate_live and not connected.get(name, False):
                    continue
                if catalog is not None and name not in catalog:
                    continue
                _register(registry, name, server_tools)
        catalogue = _tool_catalogue(None)
        for tool in registry.get_all_tools():
            catalogue.setdefault(tool["name"], tool)
    except Exception:  # noqa: BLE001 - nothing ends on an unread catalogue
        logger.warning("tool catalogue not read; no procedure ends on its tools")
        return {wid: None for wid in wids}
    for wid in wids:
        try:
            definition = service.get_workflow(wid)
            out[wid] = (
                None
                if definition is None
                else {
                    p["id"]: set(p["tools"]) for p in _phases_of(definition, catalogue)
                }
            )
        except Exception:  # noqa: BLE001 - one workflow must not stop the rest
            logger.warning("phases of %s not read; none ends on its tools", wid)
            out[wid] = None
    return out


def _apply_row(session, key: str, calls: Any) -> SupervisoryHistory | None:
    """The newest apply of ``key``, still applied, that set ``calls``: the apply
    behind the entry in force. None for an entry no card applied."""
    wanted = procedure.canonical(calls)
    for h in session.execute(
        select(SupervisoryHistory)
        .join(
            SupervisorySuggestion,
            SupervisorySuggestion.suggestion_id == SupervisoryHistory.suggestion_id,
        )
        .where(
            SupervisoryHistory.setting_key == key,
            SupervisoryHistory.outcome == "applied",
            SupervisorySuggestion.state == "applied",
        )
        .order_by(SupervisoryHistory.id.desc())
    ).scalars():
        if procedure.refusal_of(h.to_value, wanted) is None:
            return h
    return None


def _tool_refusal(calls: Any, held: set[str] | None) -> str | None:
    """Why the declared tools no longer stand: one the Phase does not hold
    (``held``; None when unread, so nothing is said), or one that is not a read."""
    if held is None:
        return None
    declared = sorted({str(c.get("tool")) for c in calls if isinstance(c, dict)})
    gone = [t for t in declared if t not in held]
    if gone:
        return f"The Phase no longer holds {', '.join(gone)}"
    reads = procedure.reads(set(declared))
    acts = [t for t in declared if not reads.get(t, False)]
    return f"{', '.join(acts)} is no longer a read" if acts else None


def _held(
    tools: dict[str, dict[str, set[str]] | None], wid: str, phase: str
) -> set[str] | None:
    phases = tools.get(wid)
    return None if phases is None else phases.get(phase, set())


def _ended(
    key: str,
    wid: str,
    phase: str,
    entry: dict[str, Any],
    versions: dict[str, int | None],
    tools: dict[str, dict[str, set[str]] | None],
) -> str | None:
    """Which condition ends this promotion, in words; None when none holds."""
    version = entry.get("version")
    if version is not None:
        now = versions.get(wid)
        if now is not None and now != version:
            return f"The workflow is at version {now}, not {version}"
    refused = _tool_refusal(entry["calls"], _held(tools, wid, phase))
    if refused:
        return refused
    if version is None:  # declared: workflow version and model do not end it
        return None
    with unit_of_work() as session:
        applied = _apply_row(session, key, entry["calls"])
        context = (applied.context or {}) if applied is not None else {}
    if not context or context.get("model_unread"):
        return None
    # Read as the apply's context was: the stored model, not one a fallback serves.
    from core.supervisory.settings import model_in_force

    try:
        model = model_id(model_in_force("investigation"))
    except Exception:  # noqa: BLE001 - an unread model ends nothing
        return None
    was = model_id(context.get("model"))
    if model is not None and was != model:
        return f"The investigation model is {model}, not {was or 'none'}"
    return None


def _end(key: str, entry: dict[str, Any], why: str, version: int | None) -> bool:
    """Undo the card that applied this entry, as Vigil, with no hold."""
    with unit_of_work() as session:
        applied = _apply_row(session, key, entry["calls"])
        try:
            if applied is not None:
                found, row = store.locked_applied(session, str(applied.id))
                procedure.write(
                    session,
                    key,
                    row.to_value,
                    row.from_value,
                    store.VIGIL,
                    None,
                    SYSTEM,
                    (found.context or {}).get("replaced"),
                )
            else:
                # A declared entry (or one written outside a card) has no apply:
                # remove it and record the declared apply so the ended undo stands.
                calls = procedure.canonical(entry["calls"])
                procedure.write(session, key, calls, "null", store.VIGIL, None, SYSTEM)
                row = _declared_suggestion(session, key, calls, version)
                store.record(
                    session,
                    row,
                    "applied",
                    str(entry.get("by") or DECLARED),
                    None,
                    at=_at(entry.get("at")),
                )
        except (store.StoreRefusal, procedure.Refused) as exc:
            logger.info("procedure %s not ended: %s", key, exc)
            return False
        note = f"Ended: {why}. Not held: it can be suggested again."
        store.record(
            session, row, "undone", store.VIGIL, None, note, context={"ended": why}
        )
    logger.info("Vigil ended %s: %s", key, why)
    return True


def hand_backs(
    wid: str, phase: str, since: datetime | None, until: datetime | None = None
) -> dict[str, int]:
    """Among the last ``LAST`` procedure events for the Phase written after
    ``since`` (and up to ``until``), how many runs and how many handed back."""
    e = timed_events.alias("e")
    p = e.c.payload
    q = (
        select(p["handed_back"].astext)
        .select_from(e)
        .join(WorkflowRun, ledger_of(WorkflowRun.run_id) == e.c.run_id)
        .where(
            e.c.kind == "procedure",
            WorkflowRun.workflow_id == wid,
            p["phase_id"].astext == phase,
        )
        .order_by(e.c.ts.desc())
        .limit(LAST)
    )
    if since is not None:
        q = q.where(e.c.ts > since)
    if until is not None:
        q = q.where(e.c.ts <= until)
    with unit_of_work() as session:
        rows = session.execute(q).scalars().all()
    return {"runs": len(rows), "handed_back": sum(1 for r in rows if r)}


def _at(value: Any) -> datetime | None:
    """An entry's ``at`` as a time; None when it is missing or not one."""
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None


def _demote(
    key: str, entry: dict[str, Any], counts: dict[str, int], version: int | None
) -> bool:
    """Read the promotion worse on its hand-backs and take it away, held."""
    n, runs = counts["handed_back"], counts["runs"]
    words = f"{n} of the last {runs} promoted runs handed back"
    demoted = {"handed_back": n, "runs": runs}
    with unit_of_work() as session:
        applied = _apply_row(session, key, entry["calls"])
        try:
            if applied is not None:
                found, row = store.locked_applied(session, str(applied.id))
                procedure.write(
                    session,
                    key,
                    row.to_value,
                    row.from_value,
                    store.VIGIL,
                    None,
                    SYSTEM,
                    (found.context or {}).get("replaced"),
                )
            else:
                # A declared entry (or one written by hand) has no apply: take it
                # out of the row and record its apply, so the hold can read it.
                calls = procedure.canonical(entry["calls"])
                procedure.write(session, key, calls, "null", store.VIGIL, None, SYSTEM)
                row = _declared_suggestion(session, key, calls, version)
                store.record(
                    session,
                    row,
                    "applied",
                    str(entry.get("by") or DECLARED),
                    None,
                    at=_at(entry.get("at")),
                )
                recorded = _apply_row(session, key, entry["calls"])
                if recorded is None:
                    raise store.StoreRefusal(500, "the declared apply was not recorded")
                found = recorded
        except (store.StoreRefusal, procedure.Refused) as exc:
            logger.info("procedure %s not demoted: %s", key, exc)
            return False
        found.result = {
            **(found.result or {"measures": {}}),
            "verdict": "worse",
            "hand_backs": demoted,
        }
        found.improved, found.note = False, f"Demoted: {words}."
        store.record(
            session,
            row,
            "undone",
            store.VIGIL,
            None,
            f"Demoted: {words}. Held until the workflow, the model or Vigil changes.",
            context={"demoted": demoted},
        )
    logger.info("Vigil demoted %s: %s", key, words)
    return True


def _declared_suggestion(
    session, key: str, calls: str, version: int | None
) -> SupervisorySuggestion:
    """A suggestion standing for a declared procedure, so its demotion or
    ending has a history: from none to its calls, at the workflow's version."""
    row = SupervisorySuggestion(
        suggestion_id=str(uuid.uuid4()),
        fn="investigation",
        setting_key=key,
        verb="Make the Phase's repeated reads first",
        from_value="null",
        to_value=calls,
        widens_autonomy=False,
        card={
            "why": "Declared in INTENT.md",
            "workflow_version": version,
            "prediction": None,
            "no_prediction": "A declared procedure carries no prediction",
        },
        state="applied",
        found_at=datetime.now(UTC),
    )
    session.add(row)
    session.flush()
    return row


def _open() -> list[tuple[str, str, str]]:
    """Open (not held, not held back) procedure cards, oldest first: id, key
    and the calls it applies."""
    with unit_of_work() as session:
        return [
            (r[0], r[1], r[2])
            for r in session.execute(
                select(
                    SupervisorySuggestion.suggestion_id,
                    SupervisorySuggestion.setting_key,
                    SupervisorySuggestion.to_value,
                )
                .where(
                    SupervisorySuggestion.state == "open",
                    SupervisorySuggestion.setting_key.startswith(store.PROCEDURE),
                )
                .order_by(SupervisorySuggestion.created_at)
            )
        ]


def _apply(
    suggestion_id: str,
    key: str,
    to_value: str,
    tools: dict[str, dict[str, set[str]] | None],
) -> bool:
    """Apply one open card as Vigil, as a person's apply from the page does;
    not one whose tools would end it on the next tick."""
    try:
        refused = _tool_refusal(
            json.loads(to_value) or [], _held(tools, *procedure.parts(key))
        )
    except ValueError:
        refused = f"{to_value} is not a procedure"
    if refused:
        logger.info("automatic procedure %s left for a person: %s", key, refused)
        return False
    try:
        with unit_of_work() as session:
            row = store.locked_live(session, suggestion_id)
            if not allowed():
                raise procedure.Refused(
                    409, "switched off or stopped since the tick began"
                )
            replaced = procedure.entry_now(session, row.setting_key)
            procedure.write(
                session,
                row.setting_key,
                row.from_value,
                row.to_value,
                store.VIGIL,
                (row.card or {}).get("workflow_version"),
                SYSTEM,
            )
            store.record(session, row, "applied", store.VIGIL, None, replaced=replaced)
            key = row.setting_key
    except (store.StoreRefusal, procedure.Refused) as exc:
        logger.info("automatic procedure %s left for a person: %s", suggestion_id, exc)
        return False
    logger.info("Vigil applied %s", key)
    return True
