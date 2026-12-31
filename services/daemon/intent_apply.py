"""Enforced intent: apply a declared directory's INTENT.md (#5068).

With ``VIGIL_INTENT_DIR`` set, the daemon (a singleton, the only applier)
polls ``<dir>/INTENT.md`` and ``<dir>/REVISION`` on a fixed interval. When
their content hash changes it applies the revision:

- a parse failure, unknown key or wrong-typed value rejects it whole;
- only keys whose declared value changed since the last applied revision
  are considered, each labeled against the current effective value;
  ``tighten``/``same`` are written, ``loosen`` is recorded as pending;
- ``act.*``, ``confidence.*``, ``agent.*`` and ``workflows.<id>`` go to ``autonomy.ceiling``, ``investigate.*`` to
  ``orchestrator.settings``, ``compare.window`` to ``model_comparison.schedule``, the rest to the ``intent.applied`` row, which
  also records revision, per-key file/line, pending keys and state;
- a ``workflows.<id>`` this install lacks, or that is not investigate-kind,
  is listed in ``skipped`` and kept out of ``keys``; the rest applies;
- ``tools.<server>.<tool>`` goes to the tool's class row (#5811); one of a
  source not yet accepted is listed in ``skipped``;
- ``procedures.<wid>.<phase_id>`` goes to that Phase's entry in
  ``workflow.procedures`` (#7756), ``by`` naming the revision and ``version``
  null; one that cannot be in force here is listed in ``skipped``. A procedure
  lowers no protection, so it is never pending.

A poll with an unchanged hash writes nothing, so a local narrowing survives
until a commit changes that key. Its one exception: a skipped tool entry whose
source has since been accepted is applied then. A missing directory keeps the last applied
revision with state ``degraded``.

The same poll applies ``<dir>/site/*.md`` (:mod:`core.site`) to its own
``site.applied`` row, in its own ``try``, with or without INTENT.md, and
``<dir>/sources/*.md`` (:mod:`core.sources`) to ``sources.applied`` in a third,
and ``<dir>/integrations/*.md`` (:mod:`core.integrations.declared`) to
``integrations.applied`` in a fourth, and ``<dir>/decoys/*.md``
(:mod:`core.decoys`) to ``decoys.applied`` in a fifth, after ``site/``.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Dict, List, Optional, Set

from core.daemon_config import DaemonConfig
from core.decoys import (
    DECOYS_APPLIED_KEY,
    DECOYS_DIR_NAME,
)
from core.decoys import NOTHING_DECLARED as DECOYS_NOTHING
from core.decoys import DecoyRejected, applied_decoys, check_places, parse_decoys
from core.integrations import declared as declared_integrations
from core.integrations.bindings import InvalidBinding, catalogue_name, refuse_clashes
from core.integrations.declared import (
    INTEGRATIONS_APPLIED_KEY,
    INTEGRATIONS_DIR_NAME,
    IntegrationRejected,
    parse_integrations,
)
from core.intent import (
    COMPARE_STORE,
    FIELDS_BY_KEY,
    INTENT_FILE_NAME,
    RETIRED_KEYS,
    IntentRejected,
    declared_dir,
    effective_values,
    is_procedure_key,
    is_tool_key,
    is_workflow_key,
    label,
    parse_intent_strict,
    procedure_of_key,
    read_revision,
    tool_of_key,
    workflow_label,
)
from core.intent_report import effective_daemon_config
from core.intent_tools import tool_label, tools_parser
from core.response.ceiling import (
    ACT,
    ASSIST,
    ON_TIGHTER_SWITCHES,
    Ceiling,
    CeilingRefusal,
    _locked_update,
    delete_tool_classes,
    environment_locks_act,
    investigation_model,
    own_tool_names,
    store_tool_binding,
    store_tool_class,
    tool_definition_hash,
    tool_row_state,
    workflow_entry,
    workflow_evidence,
)
from core.response.config import INTENT_APPLIED_KEY, applied_intent
from core.response.emulation import ATOMIC_TOOLS
from core.site import (
    NOTHING_DECLARED,
    SITE_APPLIED_KEY,
    SITE_DIR_NAME,
    SiteRejected,
    applied_site,
    parse_site,
)
from core.sources import NOTHING_DECLARED as SOURCES_NOTHING
from core.sources import (
    SOURCES_APPLIED_KEY,
    SOURCES_DIR_NAME,
    SourceRejected,
    applied_sources,
    is_accepted,
    parse_sources,
    update_applied,
)
from core.storage.config_service import get_config_service
from core.storage.models import ToolEffectClass
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow
from core.workflows.custom_workflow_service import CustomWorkflowService
from core.workflows.workflows_service import (
    COMPOSE_RUN_KIND,
    INVESTIGATE_RUN_KIND,
    WorkflowsService,
)

logger = logging.getLogger(__name__)

POLL_SECONDS = 30
ACTOR = "system"
ORCHESTRATOR_KEY = "orchestrator.settings"
_CEILING_ATTR = {
    "act.reversible": "act_reversible",
    "act.irreversible": "act_irreversible",
    "act.four_eyes": "four_eyes",
    "act.hold_crown_jewels": "hold_crown_jewels",
    "act.auto_model_changes": "auto_model_changes",
    "act.auto_procedures": "auto_procedures",
    **{key: attr for attr, key in ON_TIGHTER_SWITCHES.items()},
}
# The environment lock does not force these off: it is about outside actions.
_UNLOCKED = (
    "four_eyes",
    "hold_crown_jewels",
    "auto_model_changes",
    "auto_procedures",
    *ON_TIGHTER_SWITCHES,
)


class StoreWriteFailed(Exception):
    """A store was not written; the revision is retried on the next poll."""


intent_dir = declared_dir


def _snapshot(directory: Path) -> tuple[str, str, str]:
    """``(hash, revision, INTENT.md text)``; raises ``OSError`` when unreadable."""
    content = (directory / INTENT_FILE_NAME).read_bytes()
    marker, revision = read_revision(directory)
    digest = hashlib.sha256(content + b"\0" + marker).hexdigest()
    return digest, revision, content.decode("utf-8", "replace")


def _write_row(row: Dict[str, Any], reason: str, actor: str = ACTOR) -> None:
    ok = get_config_service(actor).set_system_config(
        key=INTENT_APPLIED_KEY,
        value=row,
        description="Declared INTENT.md revision applied by the daemon",
        config_type="intent",
        change_reason=reason,
    )
    if not ok:
        raise StoreWriteFailed(INTENT_APPLIED_KEY)
    applied_intent(fresh=True)


def _effective() -> Dict[str, Any]:
    return effective_values(effective_daemon_config(DaemonConfig.from_env()))


def _apply_act(wants: Dict[str, Any], revision: str, pending: Set[str]) -> None:
    """Write the act and confidence keys that do not loosen, decided under the row lock."""
    locked = environment_locks_act()

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        edits: Dict[str, Any] = {}
        for key, want in wants.items():
            attr = _CEILING_ATTR[key]
            have = getattr(current, attr)
            if locked and attr not in _UNLOCKED:
                have = False  # the effective flag; the lock still wins
            if label(FIELDS_BY_KEY[key].rule, want, have) == "loosen":
                pending.add(key)
            else:
                pending.discard(key)
                edits[attr] = want
        summary = ", ".join(f"{k}={v}" for k, v in sorted(edits.items()))
        return (
            replace(current, **edits),
            f"INTENT.md revision {revision}: {summary or 'no change'}",
        )

    # Only ever lowers autonomy, so it lands during a restore's write pause.
    _locked_update(change, ACTOR, gated=False)


def _skip_reason(
    service: WorkflowsService, custom: CustomWorkflowService, wid: str
) -> Optional[str]:
    """Why ``workflows.<wid>`` cannot apply here, or None. A store error raises."""
    workflow = service.get_workflow(wid)
    if workflow is None:
        custom.get(wid)  # get_workflow swallows a database error; this raises it
        return "no workflow by that id on this install"
    if workflow.run_kind != INVESTIGATE_RUN_KIND:
        return f"not an investigate workflow (run kind {workflow.run_kind})"
    return None


# A custom workflow's id (``wf-…``) is minted per install.
MINTED = (
    "no workflow by that id on this install: a custom workflow's id is minted "
    "per install and its definition does not travel yet"
)


def _procedure_skips(keys: List[str], wants: Dict[str, Any]) -> Dict[str, str]:
    """Why each ``procedures.<wid>.<phase_id>`` in ``keys`` cannot be in force
    here, by key; one that can is absent. A store error raises."""
    from core.integrations.mcp.registry import MCPRegistry, populate_from_cache
    from core.supervisory.procedure import reads
    from core.workflows.playbook_resolver import (
        UnknownPlaybook,
        _phases_of,
        _tool_catalogue,
    )

    custom = CustomWorkflowService()
    service = WorkflowsService(custom_workflows=custom)
    # The resolver's catalogue, but an unreadable registry fails the poll rather
    # than reading as no outside tool, which would skip what a run would hold.
    registry = MCPRegistry()
    outside = registry.get_all_tools()
    if not outside and populate_from_cache(registry):
        outside = registry.get_all_tools()
    catalogue = _tool_catalogue(None)
    for tool in outside:
        catalogue.setdefault(tool["name"], tool)
    phases: Dict[str, Any] = {}
    out: Dict[str, str] = {}
    for key in keys:
        wid, phase_id = procedure_of_key(key)
        if wid not in phases:
            workflow = service.get_workflow(wid)
            if workflow is None:
                custom.get(
                    wid
                )  # get_workflow swallows a database error; this raises it
                phases[wid] = (
                    MINTED
                    if wid.startswith("wf-")
                    else ("no workflow by that id on this install")
                )
            elif workflow.run_kind != COMPOSE_RUN_KIND:
                phases[wid] = f"not a Compose workflow (run kind {workflow.run_kind})"
            else:
                try:
                    phases[wid] = {p["id"]: p for p in _phases_of(workflow, catalogue)}
                except UnknownPlaybook as exc:
                    phases[wid] = f"its Phases do not resolve: {exc}"
        found = phases[wid]
        if isinstance(found, str):
            out[key] = found
            continue
        phase = found.get(phase_id)
        if phase is None:
            out[key] = f"no Phase {phase_id} in {wid}"
            continue
        tools = [c["tool"] for c in wants[key]]
        held = [t for t in tools if t not in phase["tools"]]
        if held:
            out[key] = f"the Phase does not hold {', '.join(dict.fromkeys(held))}"
            continue
        acts = [t for t, read in reads(set(tools)).items() if not read]
        if acts:
            out[key] = f"not a read: {', '.join(sorted(acts))} (a tool that acts)"
    return out


def _apply_procedures(wants: Dict[str, Any], revision: str) -> None:
    """Write each Phase's declared calls to its entry, in one transaction, through
    the procedure write and its lock. One already in force as declared stays."""
    from core.supervisory import procedure

    with unit_of_work() as session:
        for key, calls in wants.items():
            wid, phase_id = procedure_of_key(key)
            card = f"{procedure.PROCEDURE}{wid}.{phase_id}"
            have = procedure.entry_now(session, card)
            want = procedure.canonical(calls)
            if (
                have
                and have.get("version") is None
                and procedure.canonical(have.get("calls")) == want
            ):
                continue
            try:
                procedure.write(
                    session,
                    card,
                    procedure.in_force(session, card),
                    want,
                    by=f"INTENT.md {revision}",
                    version=None,
                    actor_id=ACTOR,
                )
            except procedure.Refused as exc:  # moved under us: the next poll retries
                raise StoreWriteFailed(f"{procedure.KEY} ({key}): {exc}") from exc


def _apply_workflows(wants: Dict[str, Any], revision: str, pending: Set[str]) -> None:
    """Write the workflow entries that do not loosen, decided under the row lock."""

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        workflows = dict(current.workflows)
        done: List[str] = []
        for key, want in wants.items():
            wid = key.split(".", 1)[1]
            have = current.workflows.get(wid)
            verdict = workflow_label(want, have)
            if verdict == "loosen":
                pending.add(key)
                continue
            pending.discard(key)
            if verdict == "same":
                continue
            # The declared bar and cap, or none, replace the stored ones.
            bar, cap = want.get("bar"), want.get("max_priority")
            at_bar = (f" bar {bar}" if bar is not None else "") + (
                f" cap {cap}" if cap is not None else ""
            )
            if want["tier"] == ASSIST:
                workflows[wid] = workflow_entry(
                    ASSIST, None, None, ACTOR, bar=bar, max_priority=cap
                )
                done.append(f"{wid}=assist{at_bar}")
            else:  # a higher floor or bar, or a lower cap: the record and model stay
                workflows[wid] = {
                    **have,
                    "floor": want["floor"],
                    "bar": bar,
                    "max_priority": cap,
                    "by": ACTOR,
                    "at": utcnow().isoformat(),
                }
                done.append(f"{wid}=act floor {want['floor']}{at_bar}")
        return (
            replace(current, workflows=MappingProxyType(workflows)),
            f"INTENT.md revision {revision}: workflows {', '.join(done) or 'no change'}",
        )

    _locked_update(change, ACTOR, gated=False)


def _seed_orchestrator(effective: Dict[str, Any]) -> Dict[str, Any]:
    # No row yet: seed it with what runs now, or a row holding only a budget
    # would read as enabled=False to every reader.
    return {
        key.split(".", 1)[1]: effective[key]
        for key in FIELDS_BY_KEY
        if key.startswith("investigate.")
    }


def _apply_investigate(
    wants: Dict[str, Any],
    revision: str,
    effective: Dict[str, Any],
    pending: Set[str],
) -> None:
    service = get_config_service(ACTOR)
    stored = service.read_system_config(ORCHESTRATOR_KEY)
    current = stored or _seed_orchestrator(effective)
    names: Dict[str, Any] = {}
    for key, want in wants.items():
        name = key.split(".", 1)[1]
        # Re-decided on the row as read now: a narrowing since the label holds.
        have = current.get(name, effective[key])
        if label(FIELDS_BY_KEY[key].rule, want, have) == "loosen":
            pending.add(key)
        else:
            names[name] = want
    if not names or all(
        stored is not None and current.get(n) == v for n, v in names.items()
    ):
        return
    summary = ", ".join(f"{n}={v}" for n, v in sorted(names.items()))
    if not service.set_system_config(
        key=ORCHESTRATOR_KEY,
        value={**current, **names},
        description="Autonomous orchestrator settings",
        config_type="orchestrator",
        change_reason=f"INTENT.md revision {revision}: {summary}",
    ):
        raise StoreWriteFailed(ORCHESTRATOR_KEY)


def _apply_compare(window: str, revision: str) -> None:
    """The comparison window, written where the console writes it. Neither
    tighter nor looser, so it never waits for a person."""
    service = get_config_service(ACTOR)
    if (service.read_system_config(COMPARE_STORE) or {}).get("window") == window:
        return
    if not service.set_system_config(
        key=COMPARE_STORE,
        value={"window": window},
        description="Scheduled model comparisons' daily UTC window",
        config_type="model_comparison",
        change_reason=f"INTENT.md revision {revision}: compare.window={window or 'none'}",
    ):
        raise StoreWriteFailed(COMPARE_STORE)


def _tool_name(key: str) -> str:
    return catalogue_name(*tool_of_key(key))


def _write_tool(
    session, key: str, want: Dict[str, Any], actor: str, held: Optional[dict] = None
) -> None:
    """Write one declared tool entry to its class row, each part with the trail
    entry its store function records. A changed ``definition_hash`` is pinned
    as is, beside a definition held for it (``held``, or one the row has)."""
    name = _tool_name(key)
    row = session.get(ToolEffectClass, name)
    have = tool_row_state(row)
    digest = want.get("definition_hash")
    repin = digest is not None and digest != have["definition_hash"]
    if want["class"] != have["class"] or repin:
        known = [held] + (
            [row.pinned_definition, row.changed_definition] if row else []
        )
        # Only a new pin carries a definition; otherwise the pin stays as it is.
        pin = (
            next((d for d in known if d and tool_definition_hash(d) == digest), None)
            if repin
            else None
        )
        store_tool_class(
            session,
            name,
            have["class"],
            want["class"],
            actor,
            pin=pin,
            pin_hash=digest if repin else None,
        )
    if "binding" in want and want["binding"] != have["binding"]:
        store_tool_binding(session, name, have["binding"], want["binding"], actor)


def _apply_tools(wants: Dict[str, Any], pending: Set[str]) -> None:
    """Write the tool entries that do not loosen, each labelled against its
    class row as read now under a row lock, in one transaction."""
    with unit_of_work() as session:
        for key, want in wants.items():
            row = session.get(ToolEffectClass, _tool_name(key), with_for_update=True)
            verdict = tool_label(key, want, tool_row_state(row))
            if verdict == "loosen":
                pending.add(key)
                continue
            pending.discard(key)
            if verdict == "tighten":
                _write_tool(session, key, want, ACTOR)


def _source_names(directory: Path) -> tuple[Set[str], Dict[str, Any]]:
    """Declared sources: this revision's ``sources/`` stems and the applied
    row's, with the row ``is_accepted`` reads."""
    row = applied_sources(fresh=True)
    names = set(row.get("sources") or {})
    try:
        names |= {
            p.stem
            for p in (directory / SOURCES_DIR_NAME).iterdir()
            if p.suffix == ".md"
        }
    except OSError:
        pass  # no sources/, or unreadable: its own poll says so
    return names, row


def _remote_servers() -> Set[str]:
    """As ``remote_servers()``, but a catalogue that cannot be read fails the
    poll rather than reading as no remote server, which would reject the file."""
    from core.integrations.mcp.client import process_mcp_client
    from core.integrations.mcp.service import MCPService

    service = getattr(process_mcp_client(), "mcp_service", None) or MCPService()
    return {
        name
        for name, server in service.servers.items()
        if getattr(server, "url", None) or getattr(server, "remote", False)
    }


def _tool_skip(key: str, sources: Set[str], row: Dict[str, Any]) -> Optional[str]:
    server, _ = tool_of_key(key)
    if server in sources and not is_accepted(server, row):
        return f"source {server} is not accepted yet"
    return None


def apply_once(directory: Path) -> None:
    """One poll. Writes only when the directory's content hash changed."""
    row: Dict[str, Any] = (
        get_config_service(ACTOR).read_system_config(INTENT_APPLIED_KEY) or {}
    )
    base = {**row, "directory": str(directory)}
    try:
        digest, revision, content = _snapshot(directory)
    except OSError as exc:
        reason = f"{directory} not readable ({exc.strerror or exc}); kept revision {row.get('revision') or 'none'}"
        if row.get("state") != "degraded" or row.get("reason") != reason:
            logger.warning("intent: %s", reason)
            _write_row({**base, "state": "degraded", "reason": reason}, reason)
        return

    sources, sources_row = _source_names(directory)
    retry: Set[str] = set()
    if digest == row.get("hash"):
        if row.get("state") == "degraded":  # back, unchanged: nothing to apply
            rejected = row.get("rejected")
            state = "rejected" if rejected else "ok"
            reason = (
                rejected["reason"]
                if rejected
                else f"revision {row.get('revision')} applied"
            )
            _write_row({**base, "state": state, "reason": reason}, reason)
            return
        # Only a skipped tool entry whose source a person has since accepted.
        retry = {
            s["key"]
            for s in row.get("skipped") or []
            if is_tool_key(s.get("key") or "")
            and not _tool_skip(s["key"], sources, sources_row)
        }
        if not retry or row.get("state") != "ok":
            return

    try:
        declared, lines = parse_intent_strict(
            content,
            parse_tools=tools_parser(sources | _remote_servers(), own_tool_names()),
        )
    except IntentRejected as exc:
        if retry:  # the revision applied before; what makes it parse now is not its own
            logger.warning("intent: retry of skipped tools not parsed: %s", exc)
            return
        reason = f"revision {revision} rejected: {exc}"
        logger.warning("intent: %s", reason)
        rejected = {
            "revision": revision,
            "file": exc.file,
            "line": exc.line,
            "reason": reason,
        }
        _write_row(
            {
                **base,
                "hash": digest,
                "state": "rejected",
                "reason": reason,
                "rejected": rejected,
            },
            reason,
        )
        return

    previous: Dict[str, Any] = row.get("keys") or {}
    pending: Set[str] = set(row.get("pending") or []) & set(declared)
    # A retired key an earlier revision applied is dropped from the row (#5279).
    values: Dict[str, Any] = {
        k: v for k, v in (row.get("values") or {}).items() if k not in RETIRED_KEYS
    }
    changed = {
        key: value
        for key, value in declared.items()
        if key not in previous or previous[key].get("declared") != value
    }
    # A retry keeps every other skipped entry and considers only its own keys.
    skipped: List[Dict[str, Any]] = []
    if retry:
        changed = {k: v for k, v in changed.items() if k in retry}
        skipped = [s for s in row.get("skipped") or [] if s.get("key") not in retry]

    # Resolved before anything is written: a store error fails the poll whole.
    flows = [k for k in changed if is_workflow_key(k)]
    if flows:
        custom = CustomWorkflowService()
        service = WorkflowsService(custom_workflows=custom)
        for key in flows:
            why = _skip_reason(service, custom, key.split(".", 1)[1])
            if why:
                skipped.append(
                    {"id": key.split(".", 1)[1], "line": lines[key], "reason": why}
                )
    for key in changed:
        if is_tool_key(key) and (why := _tool_skip(key, sources, sources_row)):
            skipped.append({"id": key, "key": key, "line": lines[key], "reason": why})
    procs = [k for k in changed if is_procedure_key(k)]
    for key, why in (_procedure_skips(procs, changed) if procs else {}).items():
        skipped.append({"id": key, "key": key, "line": lines[key], "reason": why})
    gone = {s.get("key") or f"workflows.{s['id']}" for s in skipped}
    pending -= gone

    applied_intent(fresh=True)
    effective = _effective()
    act: Dict[str, Any] = {}
    investigate: Dict[str, Any] = {}
    compare: Dict[str, Any] = {}
    flow_wants: Dict[str, Any] = {}
    tool_wants: Dict[str, Any] = {}
    proc_wants: Dict[str, Any] = {}
    for key, want in changed.items():
        group = key.split(".", 1)[0]
        if key in gone:
            continue
        if is_procedure_key(key):
            proc_wants[key] = want  # never a loosening: written as declared
            continue
        if is_tool_key(key):
            tool_wants[key] = want  # decided under the class row's lock
            continue
        if is_workflow_key(key):
            flow_wants[key] = want  # decided under the ceiling's row lock
            continue
        if key in _CEILING_ATTR:
            act[key] = want  # decided under the ceiling's row lock
            continue
        if label(FIELDS_BY_KEY[key].rule, want, effective[key]) == "loosen":
            pending.add(key)
            continue
        pending.discard(key)
        if group == "investigate":
            investigate[key] = want
        elif group == "compare":
            compare[key] = want
        else:
            values[key] = want

    if act:
        _apply_act(act, revision, pending)
    if investigate:
        _apply_investigate(investigate, revision, effective, pending)
    for want in compare.values():
        _apply_compare(want, revision)
    if flow_wants:
        _apply_workflows(flow_wants, revision, pending)
    if tool_wants:
        _apply_tools(tool_wants, pending)
    if proc_wants:
        _apply_procedures(proc_wants, revision)

    now = utcnow().isoformat()
    keys = {
        key: {
            "declared": value,
            "file": INTENT_FILE_NAME,
            "line": lines[key],
            # The revision that last changed this key's declared value.
            "revision": revision if key in changed else previous[key].get("revision"),
            # A procedure's write time: the report reads no suggestion before it.
            **(
                {"at": now if key in changed else previous[key].get("at")}
                if is_procedure_key(key)
                else {}
            ),
        }
        for key, value in declared.items()
        if key not in gone
    }
    # A key removed from the file is unmanaged; its value stays where it is.
    reason = f"revision {revision} applied"
    if pending:
        reason += f", {len(pending)} key(s) pending: {', '.join(sorted(pending))}"
    if skipped:
        reason += "; skipped " + ", ".join(
            f"{s.get('key') or 'workflows.' + s['id']} (line {s['line']}: {s['reason']})"
            for s in skipped
        )
    logger.info("intent: %s (%d key(s) changed)", reason, len(changed))
    _write_row(
        {
            **base,
            "revision": revision,
            "hash": digest,
            "state": "ok",
            "reason": reason,
            "applied_at": utcnow().isoformat(),
            "keys": keys,
            "values": values,
            "pending": sorted(pending),
            "skipped": skipped,
            "rejected": None,
        },
        f"INTENT.md {reason}",
    )


def accept_pending(
    keys: List[str],
    revision: str,
    digest: Optional[str],
    user_id: str,
    who: str,
    held: Optional[Dict[str, dict]] = None,
    principal: Optional[str] = None,
) -> None:
    """A person's accept of pending loosenings (#5069).

    Writes each key's declared value into its store as ``user_id``, so every
    ``config.change`` entry names the person and the revision, then clears
    them from the row's pending list. The caller has checked the person and
    the stop; the revision is checked again on the row read here. ``held`` is
    the registry's definition by tool name, pinned beside a declared hash it
    matches; tool rows name ``principal`` as the route's writes do.
    """
    row = get_config_service(ACTOR).read_system_config(INTENT_APPLIED_KEY) or {}
    if row.get("revision") != revision or (digest and row.get("hash") != digest):
        raise CeilingRefusal(
            409, f"The applied revision is now {row.get('revision')}; review it again"
        )
    declared = {
        key: row["keys"][key]["declared"]
        for key in keys
        if key in (row.get("keys") or {})
    }
    if not declared:
        return
    if environment_locks_act() and any(
        k in ("act.reversible", "act.irreversible") and v is True
        for k, v in declared.items()
    ):
        raise CeilingRefusal(409, "The environment wins; Act was not saved.")
    reason = f"INTENT.md revision {revision}: pending accepted by {who}"
    groups: Dict[str, Dict[str, Any]] = {}
    for key, value in declared.items():
        # act.* and confidence.* both store on the ceiling row.
        group = "act" if key in _CEILING_ATTR else key.split(".", 1)[0]
        groups.setdefault(group, {})[key] = value

    # A binding that would make a second carrier refuses the accept before any write.
    try:
        refuse_clashes(
            {
                _tool_name(k): w["binding"]
                for k, w in (groups.get("tools") or {}).items()
                if "binding" in w
            }
        )
    except InvalidBinding as exc:
        raise CeilingRefusal(409, str(exc)) from exc

    def summary(items: Dict[str, Any]) -> str:
        return ", ".join(f"{k}={v}" for k, v in sorted(items.items()))

    if "act" in groups:
        act = groups["act"]

        def change(current: Ceiling) -> tuple[Ceiling, str]:
            if current.stopped:
                raise CeilingRefusal(409, "Stopped: resume first")
            edits = {_CEILING_ATTR[k]: v for k, v in act.items()}
            return replace(current, **edits), f"{reason}: {summary(act)}"

        _locked_update(change, user_id)

    if "workflows" in groups:
        flows = groups["workflows"]
        # As a console raise stores it: the model in force and its record.
        model = investigation_model()
        entries = {}
        for key, want in flows.items():
            wid = key.split(".", 1)[1]
            entries[wid] = (
                workflow_entry(
                    ACT,
                    want["floor"],
                    workflow_evidence(wid, model),
                    user_id,
                    model,
                    want.get("bar"),
                    want.get("max_priority"),
                )
                if want.get("tier") == ACT
                else workflow_entry(
                    ASSIST,
                    None,
                    None,
                    user_id,
                    bar=want.get("bar"),
                    max_priority=want.get("max_priority"),
                )
            )

        def change_flows(current: Ceiling) -> tuple[Ceiling, str]:
            if current.stopped:
                raise CeilingRefusal(409, "Stopped: resume first")
            workflows = {**current.workflows, **entries}
            return (
                replace(current, workflows=MappingProxyType(workflows)),
                f"{reason}: {summary(flows)}",
            )

        _locked_update(change_flows, user_id)

    if "tools" in groups:
        with unit_of_work() as session:
            for key, want in groups["tools"].items():
                name = _tool_name(key)
                session.get(ToolEffectClass, name, with_for_update=True)
                _write_tool(
                    session, key, want, principal or user_id, (held or {}).get(name)
                )

    if "investigate" in groups:
        service = get_config_service(user_id)
        current = service.read_system_config(ORCHESTRATOR_KEY) or _seed_orchestrator(
            _effective()
        )
        names = {k.split(".", 1)[1]: v for k, v in groups["investigate"].items()}
        if not service.set_system_config(
            key=ORCHESTRATOR_KEY,
            value={**current, **names},
            description="Autonomous orchestrator settings",
            config_type="orchestrator",
            change_reason=f"{reason}: {summary(groups['investigate'])}",
        ):
            raise StoreWriteFailed(ORCHESTRATOR_KEY)

    others = {
        k: v
        for k, v in declared.items()
        if k not in _CEILING_ATTR
        and k.split(".", 1)[0]
        not in ("investigate", "workflows", "tools", "procedures")
    }
    # Re-read just before writing, so a poll since the first read is kept.
    row = get_config_service(ACTOR).read_system_config(INTENT_APPLIED_KEY) or row
    pending = [k for k in row.get("pending") or [] if k not in declared]
    note = f"{reason}: {summary(declared)}"
    _write_row(
        {
            **row,
            "values": {**(row.get("values") or {}), **others},
            "pending": pending,
            "reason": f"revision {row.get('revision')} applied; {note}",
        },
        note,
        actor=user_id,
    )


def _write_site(row: Dict[str, Any], reason: str) -> None:
    ok = get_config_service(ACTOR).set_system_config(
        key=SITE_APPLIED_KEY,
        value=row,
        description="Declared site/ revision applied by the daemon",
        config_type="intent",
        change_reason=reason,
    )
    if not ok:
        raise StoreWriteFailed(SITE_APPLIED_KEY)
    applied_site(fresh=True)


def _site_snapshot(
    directory: Path, sub: str = SITE_DIR_NAME
) -> tuple[str, str, List[tuple[str, str]]]:
    """``(hash, revision, [(<sub>/<name>, text)])`` in name order.

    Raises ``OSError`` when the directory cannot be read. A readable directory
    with no ``<sub>/`` is an empty declaration. INTENT.md plays no part.
    """
    next(directory.iterdir(), None)  # listable, not just present
    marker, revision = read_revision(directory)
    site = directory / sub
    paths = (
        sorted(p for p in site.iterdir() if p.suffix == ".md" and p.is_file())
        if site.is_dir()
        else []
    )
    digest = hashlib.sha256()
    files: List[tuple[str, str]] = []
    for path in paths:
        content = path.read_bytes()
        name = f"{sub}/{path.name}"
        digest.update(name.encode() + b"\0" + content + b"\0")
        files.append((name, content.decode("utf-8-sig", "replace")))
    digest.update(b"\0" + marker)
    return digest.hexdigest(), revision, files


def site_apply_once(directory: Path) -> None:
    """One poll of ``site/``. Never reads or writes ``intent.applied``.

    A refused revision keeps the last good items; an unreadable directory
    keeps them too and reads ``degraded``. An unchanged hash writes nothing.
    """
    row: Dict[str, Any] = (
        get_config_service(ACTOR).read_system_config(SITE_APPLIED_KEY) or {}
    )
    base = {**row, "directory": str(directory)}
    try:
        digest, revision, files = _site_snapshot(directory)
    except OSError as exc:
        reason = f"{directory} not readable ({exc.strerror or exc}); kept site revision {row.get('revision') or 'none'}"
        if row.get("state") != "degraded" or row.get("reason") != reason:
            logger.warning("site: %s", reason)
            _write_site({**base, "state": "degraded", "reason": reason}, reason)
        return

    if digest == row.get("hash") and row.get("directory") == str(directory):
        if row.get("state") == "degraded":
            rejected = row.get("rejected")
            state = "rejected" if rejected else "ok"
            reason = (
                rejected["reason"]
                if rejected
                else f"site revision {row.get('revision')} applied"
            )
            _write_site({**base, "state": state, "reason": reason}, reason)
        return

    try:
        items = parse_site(files)
    except SiteRejected as exc:
        reason = f"site revision {revision} rejected: {exc}"
        logger.warning("site: %s", reason)
        rejected = {
            "revision": revision,
            "file": exc.file,
            "line": exc.line,
            "reason": reason,
        }
        _write_site(
            {
                **base,
                "hash": digest,
                "state": "rejected",
                "reason": reason,
                "rejected": rejected,
            },
            reason,
        )
        return

    count = sum(len(v) for v in items.values())
    reason = (
        f"site revision {revision} applied ({count} item(s) from {len(files)} file(s))"
    )
    logger.info("site: %s", reason)
    _write_site(
        {
            "directory": str(directory),
            "revision": revision,
            "hash": digest,
            "state": "ok",
            "reason": reason,
            "applied_at": utcnow().isoformat(),
            "items": items,
            "files": [{"file": name, "text": text} for name, text in files],
            "rejected": None,
        },
        reason,
    )


def clear_site() -> None:
    """With no declared directory: clear ``site.applied`` once, at daemon start.

    ``intent.applied`` is left as it is.
    """
    row = get_config_service(ACTOR).read_system_config(SITE_APPLIED_KEY)
    if row and row.get("directory"):
        logger.info("site: VIGIL_INTENT_DIR is unset; clearing the declared site")
        _write_site(
            {"directory": None, "state": "none", "reason": NOTHING_DECLARED},
            NOTHING_DECLARED,
        )


def _write_decoys(row: Dict[str, Any], reason: str) -> None:
    ok = get_config_service(ACTOR).set_system_config(
        key=DECOYS_APPLIED_KEY,
        value=row,
        description="Declared decoys/ revision applied by the daemon",
        config_type="intent",
        change_reason=reason,
    )
    if not ok:
        raise StoreWriteFailed(DECOYS_APPLIED_KEY)
    applied_decoys(fresh=True)


def decoys_apply_once(directory: Path) -> None:
    """One poll of ``decoys/`` (#6353), to ``decoys.applied`` alone, after ``site/``.

    The hash folds in the applied site's revision, so a site change re-checks
    the places decoys name. A refused revision keeps the last good decoys.
    """
    row: Dict[str, Any] = (
        get_config_service(ACTOR).read_system_config(DECOYS_APPLIED_KEY) or {}
    )
    base = {**row, "directory": str(directory)}
    try:
        digest, revision, files = _site_snapshot(directory, DECOYS_DIR_NAME)
    except OSError as exc:
        reason = f"{directory} not readable ({exc.strerror or exc}); kept decoys revision {row.get('revision') or 'none'}"
        if row.get("state") != "degraded" or row.get("reason") != reason:
            logger.warning("decoys: %s", reason)
            _write_decoys({**base, "state": "degraded", "reason": reason}, reason)
        return
    site = applied_site(fresh=True)
    digest = hashlib.sha256(
        f"{digest}\0{site.get('revision')}\0{site.get('hash')}".encode()
    ).hexdigest()
    if digest == row.get("hash") and row.get("directory") == str(directory):
        if row.get("state") == "degraded":
            rejected = row.get("rejected")
            reason = (
                rejected["reason"]
                if rejected
                else f"decoys revision {row.get('revision')} applied"
            )
            _write_decoys(
                {**base, "state": "rejected" if rejected else "ok", "reason": reason},
                reason,
            )
        return
    try:
        decoys = parse_decoys(files)
        check_places(decoys, site)
    except DecoyRejected as exc:
        reason = f"decoys revision {revision} rejected: {exc}"
        logger.warning("decoys: %s", reason)
        rejected = {
            "revision": revision,
            "file": exc.file,
            "line": exc.line,
            "reason": reason,
        }
        _write_decoys(
            {
                **base,
                "hash": digest,
                "state": "rejected",
                "reason": reason,
                "rejected": rejected,
            },
            reason,
        )
        return
    reason = f"decoys revision {revision} applied ({len(decoys)} decoy(s) from {len(files)} file(s))"
    logger.info("decoys: %s", reason)
    _write_decoys(
        {
            "directory": str(directory),
            "revision": revision,
            "hash": digest,
            "state": "ok",
            "reason": reason,
            "applied_at": utcnow().isoformat(),
            "decoys": decoys,
            "rejected": None,
        },
        reason,
    )


def clear_decoys() -> None:
    """With no declared directory: clear ``decoys.applied`` once, at daemon start."""
    row = get_config_service(ACTOR).read_system_config(DECOYS_APPLIED_KEY)
    if row and row.get("directory"):
        logger.info("decoys: VIGIL_INTENT_DIR is unset; clearing declared decoys")
        _write_decoys(
            {"directory": None, "state": "none", "reason": DECOYS_NOTHING},
            DECOYS_NOTHING,
        )


def sources_apply_once(directory: Path) -> None:
    """One poll of ``sources/`` (#5302), to ``sources.applied`` alone.

    Every write goes through :func:`core.sources.update_applied`, under the row
    lock, carrying ``accepted`` forward from the row as it is then, so a poll
    never drops a person's accept. A refused or unreadable revision keeps the
    last entries and their acceptances. A removed source's class rows go at
    once, each with a trail entry. An unchanged hash writes nothing.
    """
    row: Dict[str, Any] = (
        get_config_service(ACTOR).read_system_config(SOURCES_APPLIED_KEY) or {}
    )
    try:
        digest, revision, files = _site_snapshot(directory, SOURCES_DIR_NAME)
    except OSError as exc:
        reason = f"{directory} not readable ({exc.strerror or exc}); kept sources revision {row.get('revision') or 'none'}"
        if row.get("state") != "degraded" or row.get("reason") != reason:
            logger.warning("sources: %s", reason)
            update_applied(
                lambda cur, _s: (
                    {
                        **cur,
                        "directory": str(directory),
                        "state": "degraded",
                        "reason": reason,
                    },
                    reason,
                ),
                ACTOR,
            )
        return

    if digest == row.get("hash") and row.get("directory") == str(directory):
        if row.get("state") == "degraded":
            rejected = row.get("rejected")
            reason = (
                rejected["reason"]
                if rejected
                else f"sources revision {row.get('revision')} applied"
            )
            state = "rejected" if rejected else "ok"
            update_applied(
                lambda cur, _s: ({**cur, "state": state, "reason": reason}, reason),
                ACTOR,
            )
        return

    try:
        sources = parse_sources(files, (*own_tool_names(), *ATOMIC_TOOLS))
    except SourceRejected as exc:
        reason = f"sources revision {revision} rejected: {exc}"
        logger.warning("sources: %s", reason)
        rejected = {
            "revision": revision,
            "file": exc.file,
            "line": exc.line,
            "reason": reason,
        }
        update_applied(
            lambda cur, _s: (
                {
                    **cur,
                    "directory": str(directory),
                    "hash": digest,
                    "state": "rejected",
                    "reason": reason,
                    "rejected": rejected,
                },
                reason,
            ),
            ACTOR,
        )
        return

    def change(current: Dict[str, Any], session) -> tuple[Dict[str, Any], str]:
        before = current.get("sources") or {}
        removed = sorted(set(before) - set(sources))
        cleared = [
            tool
            for name in removed
            for tool in delete_tool_classes(session, f"{name}_", ACTOR)
        ]
        accepted = {
            n: a for n, a in (current.get("accepted") or {}).items() if n in sources
        }
        updated = {
            "directory": str(directory),
            "revision": revision,
            "hash": digest,
            "state": "ok",
            "applied_at": utcnow().isoformat(),
            "sources": sources,
            "accepted": accepted,
            "rejected": None,
        }
        pending = sorted(n for n in sources if not is_accepted(n, updated))
        reason = f"sources revision {revision} applied ({len(sources)} source(s)"
        reason += f", {len(pending)} pending: {', '.join(pending)})" if pending else ")"
        if removed:
            reason += f"; removed {', '.join(removed)} and {len(cleared)} class row(s)"
        return {**updated, "reason": reason}, reason

    written = update_applied(change, ACTOR)
    logger.info("sources: %s", written.get("reason"))


def clear_sources() -> None:
    """With no declared directory: clear ``sources.applied`` once, at daemon start."""
    row = get_config_service(ACTOR).read_system_config(SOURCES_APPLIED_KEY)
    if row and row.get("directory"):
        logger.info("sources: VIGIL_INTENT_DIR is unset; clearing declared sources")
        update_applied(
            lambda _c, _s: (
                {"directory": None, "state": "none", "reason": SOURCES_NOTHING},
                SOURCES_NOTHING,
            ),
            ACTOR,
        )


def _settle(
    decls: Dict[str, Dict[str, Any]], ids: List[str], revision: str, row: Dict[str, Any]
) -> tuple[
    Dict[str, str], Dict[str, Dict[str, Any]], Dict[str, str], Dict[str, Any], List[str]
]:
    """Plan and apply each of ``ids``: ``(applied, pending, skipped, created, notes)``."""
    applied: Dict[str, str] = {}
    pending: Dict[str, Dict[str, Any]] = {}
    skipped: Dict[str, str] = {}
    created: Dict[str, Any] = {}
    notes: List[str] = []
    for integration_id in ids:
        decl = decls[integration_id]
        try:
            verdict, why = declared_integrations.plan(
                decl, declared_integrations.accepted_hash(row, integration_id)
            )
        except Exception as exc:  # noqa: BLE001 - one file never holds up the rest
            logger.exception("integrations: %s not planned", integration_id)
            verdict, why = "skipped", f"not applied ({type(exc).__name__}); retried"
        if verdict == "pending":
            pending[integration_id] = {"hash": decl["hash"], "why": why}
            notes.append(f"{integration_id} pending")
            continue
        if verdict == "skipped":
            skipped[integration_id] = why or "skipped"
            notes.append(f"{integration_id} skipped: {why}")
            continue
        is_new = bool(decl.get("instance_of")) and not get_config_service(
            ACTOR
        ).get_integration_config(integration_id)
        reason = f"integrations revision {revision}: {decl['file']}"
        try:
            with unit_of_work() as session:
                switched = declared_integrations.apply(decl, ACTOR, reason, session)
        except Exception as exc:  # noqa: BLE001
            logger.exception("integrations: %s not applied", integration_id)
            skipped[integration_id] = f"not applied ({type(exc).__name__}); retried"
            continue
        applied[integration_id] = decl["hash"]
        if is_new:
            created[integration_id] = {
                "not_copied": declared_integrations.NOT_COPIED,
                "at": utcnow().isoformat(),
            }
        note = f"{integration_id} {'on' if decl['enabled'] else 'off'}"
        if switched:
            note += f" (switched {', '.join(switched)})"
        if is_new:
            note += (
                f" (created; classes not copied: {declared_integrations.NOT_COPIED})"
            )
        notes.append(note)
    return applied, pending, skipped, created, notes


def integrations_apply_once(directory: Path) -> None:
    """One poll of ``integrations/`` (#5812), to ``integrations.applied``.

    Only files whose hash changed since the last revision are considered;
    each applies, waits for a person (a move of a set credential), or is
    skipped and retried each poll (an instance that cannot be created yet).
    A removed file leaves its integration as it is, unmanaged. A refused or
    unreadable revision keeps the last one. Every row write goes through the
    row lock, carrying a person's accept forward.
    """
    update = declared_integrations.update_applied
    row: Dict[str, Any] = (
        get_config_service(ACTOR).read_system_config(INTEGRATIONS_APPLIED_KEY) or {}
    )
    try:
        digest, revision, files = _site_snapshot(directory, INTEGRATIONS_DIR_NAME)
    except OSError as exc:
        reason = f"{directory} not readable ({exc.strerror or exc}); kept integrations revision {row.get('revision') or 'none'}"
        if row.get("state") != "degraded" or row.get("reason") != reason:
            logger.warning("integrations: %s", reason)
            update(
                lambda cur, _s: (
                    {
                        **cur,
                        "directory": str(directory),
                        "state": "degraded",
                        "reason": reason,
                    },
                    reason,
                ),
                ACTOR,
            )
        return

    if digest == row.get("hash") and row.get("directory") == str(directory):
        retry = sorted(row.get("skipped") or {})
        if row.get("state") == "degraded" or retry:
            decls = row.get("integrations") or {}
            applied, pending, skipped, created, notes = _settle(
                decls, retry, row.get("revision") or "unknown", row
            )

            def settle(cur: Dict[str, Any], _s) -> tuple[Dict[str, Any], str]:
                still = {
                    i: w
                    for i, w in (cur.get("skipped") or {}).items()
                    if i not in retry
                }
                out = {
                    **cur,
                    "applied": {**(cur.get("applied") or {}), **applied},
                    "pending": {**(cur.get("pending") or {}), **pending},
                    "skipped": {**still, **skipped},
                    "created": {**(cur.get("created") or {}), **created},
                }
                if cur.get("state") == "degraded":
                    rejected = cur.get("rejected")
                    out["state"] = "rejected" if rejected else "ok"
                    out["reason"] = (
                        rejected["reason"]
                        if rejected
                        else f"integrations revision {cur.get('revision')} applied"
                    )
                if applied or pending:
                    out["reason"] = (
                        f"integrations revision {cur.get('revision')} retried: "
                        + "; ".join(notes)
                    )
                return out, out.get("reason") or "retried"

            update(settle, ACTOR)
        return

    try:
        decls = parse_integrations(files)
    except IntegrationRejected as exc:
        reason = f"integrations revision {revision} rejected: {exc}"
        logger.warning("integrations: %s", reason)
        rejected = {
            "revision": revision,
            "file": exc.file,
            "line": exc.line,
            "reason": reason,
        }
        update(
            lambda cur, _s: (
                {
                    **cur,
                    "directory": str(directory),
                    "hash": digest,
                    "state": "rejected",
                    "reason": reason,
                    "rejected": rejected,
                },
                reason,
            ),
            ACTOR,
        )
        return

    before = (
        (row.get("integrations") or {})
        if row.get("directory") == str(directory)
        else {}
    )
    # A changed file, a new one, and one still skipped are considered.
    considered = sorted(
        i
        for i, d in decls.items()
        if (before.get(i) or {}).get("hash") != d["hash"]
        or i in (row.get("skipped") or {})
    )
    applied, pending, skipped, created, notes = _settle(
        decls, considered, revision, row
    )

    def change(current: Dict[str, Any], _s) -> tuple[Dict[str, Any], str]:
        keep = [i for i in decls if i not in considered]
        was_pending = current.get("pending") or {}
        updated = {
            "directory": str(directory),
            "revision": revision,
            "hash": digest,
            "state": "ok",
            "applied_at": utcnow().isoformat(),
            "integrations": decls,
            "applied": {
                **{
                    i: h for i, h in (current.get("applied") or {}).items() if i in keep
                },
                **applied,
            },
            "pending": {
                **{i: p for i, p in was_pending.items() if i in keep},
                **pending,
            },
            # One a person's accept marked since the read above is kept.
            "skipped": {
                **{
                    i: w for i, w in (current.get("skipped") or {}).items() if i in keep
                },
                **skipped,
            },
            "accepted": {
                i: a for i, a in (current.get("accepted") or {}).items() if i in decls
            },
            "created": {
                **{
                    i: c
                    for i, c in (current.get("created") or {}).items()
                    if i in decls
                },
                **created,
            },
            "rejected": None,
        }
        reason = f"integrations revision {revision} applied ({len(decls)} file(s)"
        reason += f"; {'; '.join(notes)})" if notes else ")"
        if gone := sorted(set(before) - set(decls)):
            reason += f"; no longer managed: {', '.join(gone)}"
        return {**updated, "reason": reason}, reason

    written = update(change, ACTOR)
    logger.info("integrations: %s", written.get("reason"))


def clear_integrations() -> None:
    """With no declared directory: clear ``integrations.applied`` once, at
    daemon start, leaving every integration as it is and unmanaged."""
    row = get_config_service(ACTOR).read_system_config(INTEGRATIONS_APPLIED_KEY)
    if row and row.get("directory"):
        logger.info(
            "integrations: VIGIL_INTENT_DIR is unset; clearing declared integrations"
        )
        nothing = declared_integrations.NOTHING_DECLARED
        declared_integrations.update_applied(
            lambda _c, _s: (
                {"directory": None, "state": "none", "reason": nothing},
                nothing,
            ),
            ACTOR,
        )


async def run_applier(directory: Path, shutdown_event: asyncio.Event) -> None:
    """Poll until shutdown. A failed poll is logged and retried next time."""
    logger.info("intent: applying %s every %ds", directory, POLL_SECONDS)
    while not shutdown_event.is_set():
        try:
            await asyncio.to_thread(apply_once, directory)
        except Exception:  # noqa: BLE001 - never stops the daemon
            logger.exception("intent: poll of %s failed; retrying", directory)
        try:  # its own try: a site failure never holds up INTENT.md, nor the reverse
            await asyncio.to_thread(site_apply_once, directory)
        except Exception:  # noqa: BLE001 - never stops the daemon
            logger.exception("site: poll of %s failed; retrying", directory)
        try:  # decoys/ in its own, after site/: its places are the site's names
            await asyncio.to_thread(decoys_apply_once, directory)
        except Exception:  # noqa: BLE001 - never stops the daemon
            logger.exception("decoys: poll of %s failed; retrying", directory)
        try:  # and sources/ in a third, after site/
            await asyncio.to_thread(sources_apply_once, directory)
        except Exception:  # noqa: BLE001 - never stops the daemon
            logger.exception("sources: poll of %s failed; retrying", directory)
        try:  # and integrations/ in a fourth, after sources/ (an instance needs its names)
            await asyncio.to_thread(integrations_apply_once, directory)
        except Exception:  # noqa: BLE001 - never stops the daemon
            logger.exception("integrations: poll of %s failed; retrying", directory)
        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=POLL_SECONDS)
        except asyncio.TimeoutError:
            pass
