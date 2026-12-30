"""An approved containment, carried out on the vendor's own ID (#5059, #5234).

A pending row of a kind in ``CONTAINMENT_TYPES`` is resolved when it is read:
each connected server with a carrier of that kind (``bindings.carriers``,
docs/acts.md) looks the target up, and what it finds is stored on
``parameters.containment`` as candidates. A keyless entry (the target is the
vendor's key: an address, a domain, an email) needs no lookup, only a target it
takes. The row's ``reversibility`` becomes the strictest stored class of the
candidates' acts. Approving names one;
its tool and arguments become ``parameters.tool``/``args`` and the call runs at
once through ``_run``, as the approver. The row records what the vendor answered
in ``execution_result.state``; a ``requested`` state is read again on read.

The way back (#5060): Release or Enable on an executed one inserts a row linked
by ``parameters.undoes``, approved by the person, carrying the carrier's undo tool
on the same vendor ID, or on a field of the act's answer (a Cloudflare rule id).
A carrier with no undo (an Access revoke) has no way back. It runs through ``carry_out`` like any approval; once the
vendor reports it, the original records ``released`` or ``enabled`` too.
"""

from __future__ import annotations

import asyncio
import contextvars
import ipaddress
import json
import logging
import time
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.integrations import bindings
from core.response.approval_service import (
    CONTAINMENT_TYPES,
    FOUND_IN_PLACE,
    PRACTICE,
    PRACTICE_WORDS,
    TIMED_OUT,
    ActionStatus,
    ApprovalService,
    PendingAction,
    _at,
    _when,
    case_ids_for,
    practice_action,
    read_ready,
    runs_here,
    screen_actions,
    stored_reversibility,
)
from core.response.ceiling import IRREVERSIBLE, REVERSIBLE, STOPPED, tool_classes
from core.response.proposal_targets import (
    DONE_STATE,
    REASON_SENTENCES,
    UNDO_VERBS,
    UNDONE_LOOKUP,
    UNDONE_STATE,
    _is_ip,
    reason_sentence,
    request_target,
    rule_hosts,
    tool_target,
    unlisted_rule_hosts,
    workload_target,
)
from core.time import utcnow

logger = logging.getLogger(__name__)

REQUESTED = "requested"
FAILED = "failed"
# What an agentgateway read answers for a hold the policy no longer has (#7014).
GONE = "gone"
# A confirmed containment is read again when someone opens its case after this long
# since its last check, and by the daemon's pass after this long (just under its hour).
OPEN_RECHECK = timedelta(minutes=5)
DAEMON_RECHECK = timedelta(minutes=55)
OUTSIDE_VIGIL = "outside Vigil"
# A target no server found is looked up again at most this often, not on every read.
_RETRY = timedelta(seconds=60)
_MAX_ROWS = 50
_ACT_TIMEOUT_MS = 30_000
# Lookups and state reads run inside a read of the queue: kept short.
_READ_TIMEOUT_MS = 10_000
# A requested row's state is read from the vendor at most this often per process.
_REREAD_SECONDS = 10.0
_last_read: Dict[str, float] = {}


class TimedOut(str):
    """An error that is a call with no answer in time: the tool may have acted."""


# An enabled vendor server this process has not connected is dialled at most this often.
_DIAL_SECONDS = 60.0
_DIAL_TIMEOUT_S = 10.0
_dialled: Dict[str, float] = {}
# Who approves and runs a row the ceiling released: the trail names it, not a person.
CEILING_APPROVER = "autonomy ceiling"
# The ceiling's hourly cap counts its releases over this window (#5274).
CAP_WINDOW = timedelta(minutes=60)
AUTONOMY_SCREEN = "/settings?section=autoinvestigate"


class Unapprovable(ValueError):
    """The approval cannot name a call: nothing resolved, or the pick is wrong."""


def _flat(entry: Dict[str, Any], key: str) -> str:
    return bindings.catalogue_name(entry["server"], entry[key])


def _entry(kind: str, vendor: Any) -> Optional[Dict[str, Any]]:
    # A server carries at most one carrier per kind, so the row's vendor finds it.
    return next((e for e in bindings.carriers(kind) if e["server"] == vendor), None)


def _undoes(action: PendingAction) -> Optional[str]:
    return (action.parameters or {}).get("undoes") or None


def _as_state(action: PendingAction, state: str) -> str:
    """A vendor's state word, as this row records it: an undo row's act reads
    as done when its vendor reports the original's state gone."""
    if _undoes(action) and state == DONE_STATE.get(action.action_type):
        return UNDONE_STATE[action.action_type]
    return state


def _lookup_done(action: PendingAction) -> str:
    """The lookup's state word once this row's act holds."""
    if _undoes(action):
        kind = action.action_type
        return UNDONE_LOOKUP.get(kind) or UNDONE_STATE[kind]
    return DONE_STATE[action.action_type]


async def _dial_vendors() -> None:
    """Connect the containment servers this process has not, and the servers of
    the read-only state lookups: a server enabled in
    another API worker is otherwise not seen here until a restart.
    ``connect_to_server`` skips one that is disabled or has no credentials."""
    from core.integrations.mcp.client import process_mcp_client

    client = process_mcp_client()
    if client is None:
        return
    connected = getattr(client, "tools_cache", None) or {}
    now = time.monotonic()
    servers = {e["server"] for e in bindings.carriers()}
    servers |= {e["server"] for e in bindings.state_reads()}
    for vendor in servers:
        if vendor in connected or now - _dialled.get(vendor, -_DIAL_SECONDS) < (
            _DIAL_SECONDS
        ):
            continue
        _dialled[vendor] = now
        try:
            await asyncio.wait_for(
                client.connect_to_server(vendor, persistent=True), _DIAL_TIMEOUT_S
            )
        except Exception:  # noqa: BLE001 — resolution says the tool is missing
            logger.info("containment server %s not connected", vendor)


async def live_registry(registry=None):
    """The registry, refreshed from the running MCP client."""
    from core.integrations.mcp.registry import MCPRegistry, refresh_from_client

    registry = registry or MCPRegistry()
    await _dial_vendors()
    try:
        refresh_from_client(registry)  # in-memory: reads the client's cache
    except Exception:  # noqa: BLE001 — a stale registry still answers
        logger.warning("MCP registry not refreshed", exc_info=True)
    return registry


async def _call(
    registry,
    tool: str,
    args: Dict[str, Any],
    action_id: Optional[str] = None,
    timeout_ms: int = _READ_TIMEOUT_MS,
    every_row: bool = False,
    as_data: bool = False,
) -> Tuple[Any, Optional[str]]:
    """(the tool's answer, None) or (None, why it failed), through ``_run``. The
    answer is its first row, or with ``every_row`` the list of its rows. An MCP
    tool's envelope (``{"results": [...]}``) may arrive as one of those rows, or
    already unwrapped to one row per record (``_state_records`` reads both).
    ``as_data`` reads an answer's own ``error`` field as data, for a reading to
    map (a capture the tool reports failed); a failed call is still an error."""
    from core.agents.attribution import TrailWriteError
    from core.agents.mcp_tools import MCPFailure, row_error
    from core.agents.tools_router import (
        Bounds,
        Denied,
        InvokeRequest,
        _errored,
        _rows,
        _run,
    )

    body = InvokeRequest(
        tool=tool,
        args=args,
        bounds=Bounds(max_rows=_MAX_ROWS, timeout_ms=timeout_ms),
        action_id=action_id,
    )
    try:
        result, handled, _source, _definition = await _run(body, registry, {})
    except Denied as exc:
        return None, str(exc)
    except MCPFailure as exc:
        return None, exc.detail
    except asyncio.TimeoutError:
        return None, TimedOut(f"{tool} timed out")
    except TrailWriteError:
        return None, "the action could not be recorded"
    except Exception as exc:  # noqa: BLE001 — the row records what went wrong
        logger.exception("%s failed", tool)
        return None, str(exc) or type(exc).__name__
    if not handled:
        return None, f"no such tool: {tool}"
    rows = _rows(result)
    error = _errored(result) or (None if as_data else row_error(rows))
    if error:
        return None, error
    if every_row:
        return [r for r in rows if isinstance(r, dict)], None
    answer = next((r for r in rows if isinstance(r, dict)), {})
    return answer, None


# ---- Resolution -----------------------------------------------------------


def _offered(kind: str, registry) -> List[Dict[str, Any]]:
    """Carriers whose tools are connected: a keyless one needs only its act."""
    names = set(registry.get_tool_names())
    return [
        e
        for e in bindings.carriers(kind)
        if (not e["lookup"] or _flat(e, "lookup") in names)
        and _flat(e, "tool") in names
    ]


def _candidate(
    entry: Dict[str, Any],
    action: PendingAction,
    vendor_id: Any,
    name: Any,
    state,
    scope: Optional[str] = None,
) -> Dict[str, Any]:
    args = {entry["id_arg"]: vendor_id, entry["note_arg"]: _note(action)}
    if scope is not None:
        # A scoped block_tool (#6229): the identity goes beside the tool's key,
        # and the vendor ID names both so each identity is its own candidate;
        # contain_workload's policy likewise (#7554).
        args[entry["scope_arg"]] = scope
        vendor_id = f"{vendor_id}@{scope}"
    return {
        "id": f"{entry['server']}:{vendor_id}",
        "vendor": entry["server"],
        "carrier": entry["carrier"],
        "tool": _flat(entry, "tool"),
        "args": args,
        "vendor_id": vendor_id,
        "name": name,
        "state": state,
        # Whether Vigil can undo the act: the carrier has an undo (#5234).
        "undoable": bool(entry["undo"]),
    }


def _reversibility(candidates: List[Dict[str, Any]]) -> Optional[str]:
    """The strictest stored class of the candidates' acts; unclassified counts
    as irreversible. None when nothing resolved."""
    tools = {c["tool"] for c in candidates}
    if not tools:
        return None
    classes = tool_classes(tools)
    return (
        IRREVERSIBLE
        if any(stored_reversibility(classes.get(t)) == IRREVERSIBLE for t in tools)
        else REVERSIBLE
    )


def _due(action: PendingAction, offered: List[Dict[str, Any]]) -> bool:
    """No candidates yet (looked up again after _RETRY), or a server joined."""
    stored = (action.parameters or {}).get("containment")
    if not isinstance(stored, dict):
        return True
    if {e["server"] for e in offered} - set(stored.get("servers") or []):
        return True
    # A candidate whose carrier is no longer offered is resolved again; an undo
    # row's candidate is the undo tool, never re-resolved.
    tools = {_flat(e, "tool") for e in offered}
    candidates = stored.get("candidates") or []
    if not _undoes(action) and any(c.get("tool") not in tools for c in candidates):
        return True
    if stored.get("candidates"):
        return False
    if not offered:
        return False
    try:
        last = datetime.fromisoformat(stored.get("resolved_at") or "")
    except ValueError:
        return True
    return utcnow() - last.replace(tzinfo=None) >= _RETRY


def _records(entry: Dict[str, Any], answer: Dict[str, Any]) -> List[Dict[str, Any]]:
    if entry["rows"]:
        listed = answer.get(entry["rows"])
        return (
            [r for r in listed if isinstance(r, dict)]
            if isinstance(listed, list)
            else []
        )
    return [] if answer.get("found") is False else [answer]


_AGENT_EXITS = (
    "declare the agent with a literal user: identity in site/*.md, or use "
    "disable_user or revoke_session on its account"
)


_TOOL_EXITS = (
    "declare the agent with a literal user: identity in site/*.md, use "
    "disable_user or revoke_session on its account, or block_tool without the agent"
)


def agent_identities(
    target: str, exits: str = _AGENT_EXITS
) -> Tuple[List[Tuple[str, str]], Optional[str]]:
    """The declared agent's literal identities as (identity, name) for
    ``block_agent`` (#5815), ``slow_agent`` (#6359) and a scoped ``block_tool`` (#6229), or ([], the
    sentence saying why there are none, ending in ``exits``). The identity
    drops ``user:``; the name says which agents share it."""
    from core import site

    row = site.applied_site()
    if not site.declared(row):
        return [], f"No site is declared, so {target} has no identities: {exits}"
    agents = [m for m in site.match([target], row) if m["kind"] == "agents"]
    if not agents:
        return [], f"{target} is not a declared agent: {exits}"
    names = ", ".join(dict.fromkeys(a["name"] for a in agents))
    declared = list(dict.fromkeys(i for a in agents for i in a.get("identities") or []))
    literal = [i for i in declared if "*" not in i]
    if not literal:
        why = (
            f"only identity patterns ({', '.join(declared)}), which name no one identity"
            if declared
            else "no identities"
        )
        return [], f"{names} declares {why}: {exits}"
    mine = {a["name"] for a in agents}
    every = (row.get("items") or {}).get("agents") or []
    out = []
    for identity in literal:
        shared = [
            a["name"]
            for a in every
            if a["name"] not in mine and identity in (a.get("identities") or [])
        ]
        also = f" (also {', '.join(shared)})" if shared else ""
        out.append((identity.partition(":")[2], f"{names} as {identity}{also}"))
    return out, None


def _rule_refusal(target: str) -> Optional[str]:
    """Why a ``block_request`` rule may not be carried now, or None: the test
    targets are read again, so a host taken off them since the ask stops it;
    for ``<host>@<rule id>`` too (#7680)."""
    found = request_target(target)
    hosts, code = ([found[0]], None) if found else rule_hosts(target)
    if not code and unlisted_rule_hosts(hosts)[0]:
        code = "rule_host_not_listed"
    why = reason_sentence(code) if code else None
    return why[0].upper() + why[1:] if why else None


def _ran_on(action: PendingAction, vendor_id: Any = None) -> str:
    """What to look an executed row's machine up by: its target, or for an
    address the candidate's name, as an address is never looked up. An act with
    no answer gives the vendor ID it was sent with."""
    if not _is_ip(action.target):
        return action.target
    result = action.execution_result or {}
    vendor_id = vendor_id or result.get("vendor_id")
    stored = (action.parameters or {}).get("containment") or {}
    return next(
        (
            c["name"]
            for c in stored.get("candidates") or []
            if c.get("vendor_id") == vendor_id and c.get("name")
        ),
        action.target,
    )


def _note(action: PendingAction) -> str:
    return f"Vigil {action.action_id}: {action.title}"[:500]


async def resolve(action: PendingAction, registry) -> PendingAction:
    """Look the target up on every connected server that can act on it, and
    store what was found. A row that is not a pending containment is returned
    as it is."""
    if action.status != ActionStatus.PENDING.value:
        return action
    if action.action_type not in CONTAINMENT_TYPES:
        return action
    offered = _offered(action.action_type, registry)
    if not _due(action, offered):
        return action
    candidates: List[Dict[str, Any]] = []
    problems: List[str] = []
    refusals: List[str] = []
    for entry in offered:
        if not entry["lookup"]:
            # The target is the vendor's key: one candidate, if the act takes it.
            refusal = bindings.refusal(entry, action.target)
            if refusal:
                refusals.append(refusal)
            elif action.action_type in ("block_agent", "slow_agent"):
                # The key is not the vendor's: each declared identity is one.
                found, why = await asyncio.to_thread(agent_identities, action.target)
                refusals += [why] if why else []
                candidates += [
                    _candidate(entry, action, identity, name, None)
                    for identity, name in found
                ]
            elif action.action_type == "block_tool":
                parts = tool_target(action.target)
                if parts is None:
                    refusals.append(f"{action.target} is not a tool's key")
                    continue
                server, tool, agent = parts
                key = f"{server}/{tool}"
                if agent is None:
                    # Every caller: no scope argument at all.
                    candidates.append(
                        _candidate(entry, action, key, action.target, None)
                    )
                    continue
                found, why = await asyncio.to_thread(
                    agent_identities, agent, _TOOL_EXITS
                )
                refusals += [why] if why else []
                candidates += [
                    _candidate(entry, action, key, f"{key} for {name}", None, identity)
                    for identity, name in found
                ]
            elif action.action_type == "contain_workload":
                # The workload is the key, its policy the scope (#7554).
                parts = workload_target(action.target)
                if parts is None or parts[1] is None:
                    refusals.append(REASON_SENTENCES["target_not_a_workload"])
                    continue
                candidates.append(
                    _candidate(entry, action, parts[0], action.target, None, parts[1])
                )
            elif action.action_type == "block_request" and (
                why := await asyncio.to_thread(_rule_refusal, action.target)
            ):
                refusals.append(why)
            elif action.action_type == "block_request" and (
                parts := request_target(action.target)
            ):
                # One rule on one host (#7680): the host is the key, the id the scope.
                candidates.append(
                    _candidate(entry, action, parts[0], action.target, None, parts[1])
                )
            else:
                candidates.append(
                    _candidate(entry, action, action.target, action.target, None)
                )
            continue
        if _is_ip(action.target):
            # A vendor knows only the last machine to hold an address.
            refusals.append(REASON_SENTENCES["target_is_an_address"])
            continue
        lookup = _flat(entry, "lookup")
        answer, error = await _call(
            registry, lookup, bindings.lookup_args(entry, action.target)
        )
        if error:
            problems.append(f"{lookup}: {error}")
            continue
        for record in _records(entry, answer or {}):
            # Carbon Black's device ID is a number: kept as the vendor sent it.
            vendor_id = record.get(entry["id"])
            if isinstance(vendor_id, bool) or vendor_id in (None, ""):
                continue
            if not isinstance(vendor_id, (str, int)):
                continue
            candidates.append(
                _candidate(
                    entry,
                    action,
                    vendor_id,
                    record.get(entry["name"]) or action.target,
                    bindings.read(entry["state"], record),
                )
            )
    if action.action_type == "mark_ip" and candidates:
        note = await asyncio.to_thread(_mark_note, action.target)
        for c in candidates:
            c["note"] = note
    missing = None
    if not offered:
        tools = [
            _flat(e, "lookup" if e["lookup"] else "tool")
            for e in bindings.carriers(action.action_type)
        ]
        missing = (
            "No connected integration can carry this: none offers "
            f"{' or '.join(tools)}"
            if tools
            else f"No integration carries {action.action_type}: none is bound"
        )
    elif not candidates:
        found_nothing = " or ".join(_flat(e, "lookup") for e in offered if e["lookup"])
        missing = "; ".join(refusals + problems) or (
            f"{found_nothing} found no match for {action.target}"
        )
    stored = {
        "candidates": candidates,
        "servers": [e["server"] for e in offered],
        "missing": missing,
        "resolved_at": utcnow().isoformat(),
    }
    reversibility = await asyncio.to_thread(_reversibility, candidates)
    updated = await asyncio.to_thread(
        ApprovalService().update_row,
        action.action_id,
        ActionStatus.PENDING.value,
        {"containment": stored},
        reversibility=reversibility,
    )
    return updated or action


_PRIVATE = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
)


def _mark_note(target: str) -> str:
    """The line a ``mark_ip`` candidate carries (#7597): who an address may be."""
    from core import site

    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return ""
    try:
        role = site.shared_exit_role([target])
    except Exception:  # noqa: BLE001 — unread: the plain line
        logger.exception("site roles not read for %s", target)
        role = None
    if role:
        return (
            f"The declared {role['name']} role covers it ({role.get('matched_by')}):"
            " a shared exit, where a mark reaches everyone behind it."
        )
    # RFC 1918, ULA, link-local, loopback: not ipaddress's is_private, which
    # counts documentation and other reserved ranges in.
    if any(net.subnet_of(p) for p in _PRIVATE if p.version == net.version):
        return "A private address can move to another machine before the end time."
    return (
        "A public address can be a shared exit; Vigil does not know who is behind it."
    )


def _state_records(
    entry: Dict[str, Any], answer: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """The records in one row of a lookup's answer. An MCP answer arrives as its
    envelope (``{"results": [...]}``, named by ``rows``) or, where the tool layer
    has already unwrapped it, as one record per row: both read the same."""
    listed = answer.get(entry["rows"]) if entry["rows"] else None
    if isinstance(listed, list):
        return [one for one in listed if isinstance(one, dict)]
    return [] if answer.get("found") is False else [answer]


def _stated(reading: Dict[str, Any], record: Dict[str, Any]) -> bool:
    """Whether ``record`` carries any field its state reading reads: a record that
    carries none reads as the reading's default, which says nothing about it."""
    for entry in reading["read"]:
        value: Any = record
        for step in entry["field"].split("."):
            value = value.get(step) if isinstance(value, dict) else None
        if value is not None:
            return True
    return False


def _state_lookups(action_type: str, registry) -> List[Dict[str, Any]]:
    """The connected lookups that read this act's state: each carrier's that has
    one, then each read-only state lookup (``bindings.state_reads``) on a server
    that carries none of this act."""
    names = set(registry.get_tool_names())
    carried = [
        e for e in _offered(action_type, registry) if e["lookup"] and e.get("state")
    ]
    servers = {e["server"] for e in bindings.carriers(action_type)}
    reads = [
        e
        for e in bindings.state_reads()
        if e["act"] == action_type
        and e["server"] not in servers
        and _flat(e, "lookup") in names
    ]
    return carried + reads


async def in_force(action_type: str, target: str, registry) -> Optional[Dict[str, Any]]:
    """What the connected vendors' lookups say about ``target`` for this act,
    done outside Vigil or in it: ``holds`` True when every record found reads as
    the state the act puts it in (a host contained, an account disabled), False
    when every record states its state and one is not that, with the vendor,
    the name it found and the state word of the first record that decided it.

    None when nothing can be told: no connected lookup reads this act's state (a
    carrier's, or a read-only one in ``state_reads.yaml``; a keyless carrier has
    none), a lookup failed or found nothing, or a record carries none of the
    fields its state is read from."""
    done = DONE_STATE.get(action_type)
    if done is None or action_type not in CONTAINMENT_TYPES:
        return None
    # The machine that holds an address now may not be the one that acted.
    if _is_ip(target):
        return None
    seen: List[Dict[str, Any]] = []
    for entry in _state_lookups(action_type, registry):
        answers, error = await _call(
            registry,
            _flat(entry, "lookup"),
            bindings.lookup_args(entry, target),
            every_row=True,
        )
        if error:
            return None
        records = [one for answer in answers for one in _state_records(entry, answer)]
        for record in records:
            if not _stated(entry["state"], record):
                return None
            seen.append(
                {
                    "vendor": entry["server"],
                    "name": record.get(entry["name"]) or target,
                    "state": bindings.read(entry["state"], record),
                }
            )
    if not seen:
        return None
    not_done = next((one for one in seen if one["state"] != done), None)
    return {**(not_done or seen[0]), "holds": not_done is None}


def choose(action: PendingAction, candidate: Optional[str]) -> Tuple[str, str]:
    """The tool and JSON arguments approving ``action`` runs, or ``Unapprovable``."""
    params = action.parameters or {}
    # An act whose end time (#6359) passed while it waited would be undone at once.
    until = params.get("until")
    if until and str(until).replace("Z", "") <= utcnow().isoformat():
        raise Unapprovable(f"Its end time, {until}, has passed: propose it again")
    stored = params.get("containment") or {}
    candidates = stored.get("candidates") or []
    if action.status == ActionStatus.APPROVED.value and params.get("tool"):
        # An interrupted act is run again as approved, whichever match was picked.
        sent = next(
            (
                c
                for c in candidates
                if c.get("tool") == params["tool"] and c.get("args") == _args_of(params)
            ),
            None,
        )
        if candidate and sent and candidate != sent.get("id"):
            raise Unapprovable(
                f"This was approved for {sent['id']}, not {candidate}: "
                "the approval was for one target"
            )
        return params["tool"], json.dumps(_args_of(params), sort_keys=True)
    if not candidates:
        raise Unapprovable(
            stored.get("missing") or "The target has not been resolved to a vendor ID"
        )
    if candidate is None:
        if len(candidates) > 1:
            ids = ", ".join(c["id"] for c in candidates)
            raise Unapprovable(f"{len(candidates)} matches; name one candidate: {ids}")
        chosen = candidates[0]
    else:
        chosen = next((c for c in candidates if c.get("id") == candidate), None)
        if chosen is None:
            raise Unapprovable(f"{candidate} is not one of this action's candidates")
    return chosen["tool"], json.dumps(chosen["args"], sort_keys=True)


# ---- Running the act and reading its state ---------------------------------


def _vendor_of(params: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """The candidate the row's tool came from: (vendor, vendor_id)."""
    tool = params.get("tool")
    for candidate in (params.get("containment") or {}).get("candidates") or []:
        if candidate.get("tool") == tool and _args_of(params) == candidate.get("args"):
            return candidate.get("vendor"), candidate.get("vendor_id")
    return None, None


def _args_of(params: Dict[str, Any]) -> Dict[str, Any]:
    try:
        parsed = json.loads(params.get("args") or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


async def carry_out(action: PendingAction, claims, registry) -> PendingAction:
    """Run an approved, unheld containment's call as ``claims``' person and record
    what the vendor answered. Anything else is returned as it is.

    The row is claimed first, so a release racing an approval runs it once.
    """
    params = action.parameters or {}
    if action.action_type not in CONTAINMENT_TYPES or not runs_here(params):
        return action
    service = ApprovalService()
    claimed = await asyncio.to_thread(
        service.claim_run, action.action_id, claims.username or CEILING_APPROVER
    )
    if claimed is None:
        return action
    try:
        return await _carry_out(claimed, claims, registry, service)
    except Exception as exc:  # noqa: BLE001 — never leave the claim standing
        logger.exception("containment %s not carried out", action.action_id)
        failed = await asyncio.to_thread(
            service.mark_failed,
            action.action_id,
            str(exc) or type(exc).__name__,
            dict(
                zip(("vendor", "vendor_id"), _vendor_of(params)),
                state=FAILED,
                tool=params.get("tool"),
            ),
        )
        return failed or action


async def _carry_out(
    action: PendingAction, claims, registry, service: ApprovalService
) -> PendingAction:
    from core.auth.tool_principal import bound_claims
    from core.integrations.mcp.surface import acting_as
    from core.response import capture
    from core.response.approval_decisions import record_execution

    params = action.parameters or {}
    tool, args = params["tool"], _args_of(params)
    vendor, vendor_id = _vendor_of(params)
    if not _undoes(action) and await asyncio.to_thread(practice_action, action):
        # Practice data is never acted on: what Vigil would have run is recorded.
        by = claims.username or CEILING_APPROVER
        base = {"tool": tool, "args": args, "vendor": vendor, "vendor_id": vendor_id}
        base.update(run_by=by, permitted=await _permitted(action, claims))
        return await _practised(action, base, service) or action
    with bound_claims(claims), acting_as(claims.username):
        answer, error = await _call(
            registry, tool, args, action.action_id, _ACT_TIMEOUT_MS
        )
    # A run no person started acts under the ceiling, and the trail says so.
    by = claims.username or CEILING_APPROVER
    base = {
        "tool": tool,
        "vendor": vendor,
        "vendor_id": vendor_id,
        "run_by": by,
        "permitted": await _permitted(action, claims),
    }
    if error == STOPPED:
        # Stopped after the approval: held until a person releases it.
        held = await asyncio.to_thread(service.unclaim_run, action.action_id, True)
        return held or action
    updated = await _record_result(action, answer, error, base, service)
    if updated is None or updated.status not in ("executed", "failed"):
        if updated is not None and isinstance(error, TimedOut):
            record_execution(updated, by)  # the case says it timed out
        return updated or action
    record_execution(updated, by)
    await _settle(updated)
    # The capture asks under the act's claims, and never changes the act (#7656).
    await capture.after_act(updated, claims, registry)
    # Read back: the capture's note is on the row now, not on ``updated``.
    try:
        fresh = await asyncio.to_thread(service.get_action, updated.action_id)
    except Exception:  # noqa: BLE001 — the act is recorded either way
        logger.exception("containment %s not read back", updated.action_id)
        fresh = None
    return await read_state(fresh or updated, registry)


async def _practised(
    action: PendingAction, base: Dict[str, Any], service: ApprovalService
) -> Optional[PendingAction]:
    """End an act on practice data recorded and not run (#7216), said on its cases."""
    from core.response import capture
    from core.response.approval_decisions import record_execution

    try:  # what it would have asked (#7656); never holds the act up
        noted = await asyncio.to_thread(capture.practice, action)
    except Exception:  # noqa: BLE001
        logger.exception("capture of practice act %s not noted", action.action_id)
        noted = None
    base = {**base, **({"capture": noted} if noted else {})}
    done = await asyncio.to_thread(
        service.mark_practice, action.action_id, {**base, "outcome": PRACTICE_WORDS}
    )
    if done is not None:
        await asyncio.to_thread(record_execution, done, base["run_by"])
    return done


async def _record_result(
    action: PendingAction,
    answer: Any,
    error: Optional[str],
    base: Dict[str, Any],
    service: ApprovalService,
) -> Optional[PendingAction]:
    """What the tool answered, recorded on its running row: failed, or executed in
    the state the carrier reads off the answer. ``base`` is the result's fixed part."""
    tool = base["tool"]
    if isinstance(error, TimedOut) and not _undoes(action):
        # No answer is no outcome: the act stays approved and running, so it
        # reads started, then interrupted, as a lost answer does (#7169). An
        # undo is never repeated, so one that times out is failed as before.
        return await asyncio.to_thread(
            service.mark_unanswered, action.action_id, TIMED_OUT
        )
    if error:
        return await asyncio.to_thread(
            service.mark_failed, action.action_id, error, {**base, "state": FAILED}
        )
    entry = _entry(action.action_type, base["vendor"])
    state = bindings.read(entry["act_state"], answer or {}) if entry else REQUESTED
    # A vendor that answers the act at once (Defender's machine action).
    state = _as_state(action, state) if entry else state
    result = {**base, "state": state, "answer": answer}
    if state == REQUESTED:
        # When it went unconfirmed: Needs you lists it after a day (#7013).
        result["requested_at"] = utcnow().isoformat()
    if state == FAILED:
        return await asyncio.to_thread(
            service.mark_failed,
            action.action_id,
            f"{tool} answered {json.dumps(answer)[:500]}",
            result,
        )
    if _confirms_undo(action, state):
        return await asyncio.to_thread(
            service.confirm_undo, action.action_id, result, ActionStatus.APPROVED.value
        )
    return await asyncio.to_thread(service.mark_executed, action.action_id, result)


async def _permitted(action: PendingAction, claims) -> Dict[str, Any]:
    """What lets this act go, kept on its result beside ``run_by`` (#7012): what its
    approval recorded, else the person's acceptance, else the ceiling as it reads now.
    """
    from core.response.approval_service import accepted_by
    from core.response.ceiling import autonomy_permit, read_ceiling

    recorded = (action.parameters or {}).get("permitted")
    if isinstance(recorded, dict) and recorded.get("text"):
        return recorded
    if claims.username:
        return accepted_by(action.approved_by or claims.username)
    try:
        ceiling = await asyncio.to_thread(read_ceiling)
        return await asyncio.to_thread(autonomy_permit, ceiling, claims.run_id)
    except Exception:  # noqa: BLE001 — the act goes on; the row reads not recorded
        logger.exception("ceiling not read for %s", action.action_id)
        return {}


def _confirms_undo(action: PendingAction, state: Optional[str]) -> bool:
    """An undo row whose act the tool reports done: the original, and the note,
    are recorded with it (#6884)."""
    return bool(_undoes(action)) and state == UNDONE_STATE.get(action.action_type)


# Whether an act holds now (#7012), as ``standing_of`` answers it.
IN_FORCE, NO_LONGER_IN_FORCE, CANT_TELL, DOESNT_APPLY = (
    "in_force",
    "no_longer_in_force",
    "cant_tell",
    "not_applicable",
)


def _utc(value: Any) -> str:
    when = _at(value)
    return when.strftime("%Y-%m-%d %H:%M UTC") if when else "an unknown time"


def _standing(state: str, words: str, at: Any = None, by: Optional[str] = None):
    return {"state": state, "words": words, "at": at, "by": by}


def standing_of(action: PendingAction) -> Dict[str, Any]:
    """Whether the act holds now, from its own row and last reading alone: nothing is
    stored and no vendor is asked. ``state`` is in force (``at``: when Vigil last
    confirmed it), no longer in force (``at`` and ``by``: when and who undid it),
    can't tell, or doesn't apply, with ``words`` the console and agents both show.
    Not ``in_force``, the lookup made before an act is proposed."""
    kind, params = action.action_type, action.parameters or {}
    result, attempt = action.execution_result or {}, action.attempt or {}
    status = action.status
    if result.get("state") == PRACTICE:
        return _standing(DOESNT_APPLY, "Doesn't apply: not carried out (practice data)")
    if kind not in DONE_STATE or params.get("undoes"):
        return _standing(
            DOESNT_APPLY, "Doesn't apply: this step leaves nothing in force"
        )
    if kind not in UNDONE_STATE:
        return _standing(
            DOESNT_APPLY, "Doesn't apply: a session revoke leaves nothing lasting"
        )
    if status == ActionStatus.PENDING.value:
        return _standing(DOESNT_APPLY, "Doesn't apply yet: it has not been accepted")
    if status in (ActionStatus.REJECTED.value, ActionStatus.NOT_TAKEN.value):
        return _standing(DOESNT_APPLY, "Doesn't apply: it was not carried out")
    if (
        status == ActionStatus.ACCEPTED.value
        or not action.can_carry_out
        or attempt.get("carried_by", "vigil") != "vigil"
    ):
        return _standing(
            DOESNT_APPLY,
            "Vigil doesn't know: it doesn't carry this step out, so it can't see whether it holds",
        )
    state = result.get("state")
    settled = status == ActionStatus.EXECUTED.value and state in (
        DONE_STATE[kind],
        UNDONE_STATE[kind],
    )
    if attempt.get("started") and not settled:
        words = (
            f"Can't tell: the attempt set going {_utc(attempt.get('unanswered_at'))} has "
            "no recorded answer, so Vigil can't tell whether it took effect"
        )
        if result.get("unreachable_since"):
            words += (
                f". It couldn't be checked since {_utc(result['unreachable_since'])}: "
                f"{result.get('unreachable_why') or 'no reason recorded'}"
            )
        return _standing(CANT_TELL, words)
    if status == ActionStatus.APPROVED.value:
        if action.held:
            return _standing(CANT_TELL, "Can't tell yet: a stop is holding it")
        if attempt.get("interrupted"):
            return _standing(
                DOESNT_APPLY, "Doesn't apply: it was approved and never sent"
            )
        return _standing(CANT_TELL, "Can't tell yet: the act is still in progress")
    if status == ActionStatus.FAILED.value:
        return _standing(DOESNT_APPLY, "Doesn't apply: the act failed")
    out = result.get("released_outside")
    if state == UNDONE_STATE[kind] and isinstance(out, dict):
        words = (
            f"No longer in force since {_utc(out.get('at'))}: released outside Vigil, "
            "which noticed it then"
        )
        if out.get("back_at"):
            words += (
                f". A check found it contained again {_utc(out['back_at'])}; "
                "that does not put this act back in force"
            )
        return _standing(NO_LONGER_IN_FORCE, words, out.get("at"), OUTSIDE_VIGIL)
    if state == UNDONE_STATE[kind]:
        at, by = result.get("undone_at"), result.get("undone_who")
        return _standing(
            NO_LONGER_IN_FORCE,
            f"No longer in force since {_utc(at)}: {state} by {by or 'someone not recorded'}",
            at,
            by,
        )
    if state == REQUESTED:
        return _standing(
            CANT_TELL,
            "Can't tell yet: the tool took the request and Vigil has not read it done",
        )
    if state != DONE_STATE[kind]:
        return _standing(
            CANT_TELL, f"Can't tell: the tool's last answer was {state or 'none'}"
        )
    entry = _entry(kind, result.get("vendor"))
    if entry is None or not (entry["state_read"] or entry["lookup"]):
        vendor = result.get("vendor")
        why = (
            f"{vendor} has no way to read it back"
            if vendor
            else "the row does not say which tool ran it"
        )
        return _standing(
            CANT_TELL,
            f"Can't tell: {why}. Vigil recorded the act {_utc(result.get('read_at') or action.executed_at)}",
        )
    at = result.get("read_at") or action.executed_at
    if result.get("gone_since"):
        return _standing(
            CANT_TELL,
            f"Can't tell: {result.get('vendor')} no longer has what Vigil placed, asked by its "
            f"own ID, since {_utc(result['gone_since'])}. Vigil last confirmed it {_utc(at)}",
            at,
        )
    words = f"In force: Vigil last confirmed it {_utc(at)}"
    found = result.get(FOUND_IN_PLACE)
    if isinstance(found, dict):
        words = (
            f"In force: found in place by a reading {_utc(found.get('at'))}, after the "
            "call set going got no recorded answer. Vigil can't tell whose call did it"
        )
        if at != found.get("at"):
            words += f". Vigil last confirmed it {_utc(at)}"
    if result.get("unreachable_since"):
        words += (
            f". It couldn't be checked since {_utc(result['unreachable_since'])}: "
            f"{result.get('unreachable_why') or 'no reason recorded'}"
        )
    return _standing(IN_FORCE, words, at)


def _confirmed(action: PendingAction) -> bool:
    """A containment Vigil confirmed in place (#7014), or one found released outside
    that no check has since found held: the tool is asked about it again."""
    result, kind = action.execution_result or {}, action.action_type
    out = result.get("released_outside")
    return (
        action.status == ActionStatus.EXECUTED.value
        and kind in UNDONE_STATE
        and not _undoes(action)
        and not result.get("undone_by")
        and (
            result.get("state") == DONE_STATE.get(kind)
            or (isinstance(out, dict) and not out.get("back_at"))
        )
    )


def _waiting(action: PendingAction) -> bool:
    """An approved, unheld act of Vigil's whose start has no recorded answer and is
    past a running call: it timed out, or is interrupted (#7355). A fresh running
    mark with no reason is never read: that call may still be out."""
    return (
        action.status == ActionStatus.APPROVED.value
        and not action.held
        and (action.attempt or {}).get("carried_by") == "vigil"
        and not _undoes(action)
        and read_ready(action.execution_result, action.attempt)
    )


def _lookup_entry(action: PendingAction) -> Optional[Dict[str, Any]]:
    """The carrier that can state an unanswered act's target by its vendor ID: a
    lookup that reads a state. Not agentgateway (its hold comes only in an answer),
    nor the keyless carriers."""
    entry = _entry(action.action_type, _vendor_of(action.parameters or {})[0])
    return entry if entry and entry["lookup"] and entry.get("state") else None


def reads_back(kind: str, params: Dict[str, Any]) -> bool:
    """Whether the tool can be asked if an act with no answer took effect."""
    entry = _entry(kind, _vendor_of(params)[0])
    return bool(entry and entry["lookup"] and entry.get("state"))


def _checkable(action: PendingAction, max_age: timedelta) -> bool:
    """A confirmed act, or one with no answer, with a way to read it back whose last
    check is ``max_age`` old."""
    result = action.execution_result or {}
    if _waiting(action):
        if _lookup_entry(action) is None:
            return False
        last = _when(result.get("checked_at"))
        return last is None or utcnow() - last >= max_age
    entry = _entry(action.action_type, result.get("vendor"))
    if not _confirmed(action) or entry is None:
        return False
    if not (entry["lookup"] and entry.get("state") or entry["state_read"]):
        return False
    last = _when(
        result.get("checked_at") or result.get("read_at") or action.executed_at
    )
    return last is None or utcnow() - last >= max_age


async def _look(
    action: PendingAction, entry: Dict[str, Any], registry, vendor_id: Any = None
) -> Tuple[str, Any, Optional[str]]:
    """(verdict, what the tool answered, why it is unreachable). Only an answer that
    states the target's state now, matched by the vendor's own ID, decides: a lookup's
    record whose ``id`` is the stored vendor ID, or an agentgateway read of the hold.
    A found record not in the done state is the only ``released``; anything else the
    tool answers that does not decide is ``cant_tell``. The Defender act's own status
    stays Succeeded after a release, so a lookup is read before a state read. An act
    with no answer is read by the vendor ID it was sent with (``vendor_id``)."""
    result, done = action.execution_result or {}, DONE_STATE[action.action_type]
    if entry["lookup"] and entry.get("state"):
        vendor_id = vendor_id or result.get("vendor_id")
        answer, error = await _call(
            registry,
            _flat(entry, "lookup"),
            bindings.lookup_args(entry, _ran_on(action, vendor_id)),
        )
        if error:
            return "unreachable", None, error
        record = next(
            (
                r
                for r in _records(entry, answer or {})
                if vendor_id not in (None, "") and r.get(entry["id"]) == vendor_id
            ),
            None,
        )
        # No record, or one that states nothing it is read from, says nothing about it.
        if record is None or not _stated(entry["state"], record):
            return "cant_tell", answer, None
        word = bindings.read(entry["state"], record)
        if word == done:
            return "held", word, None
        return ("cant_tell" if word == REQUESTED else "released"), word, None
    reading = entry["state_read"]
    key = (result.get("answer") or {}).get(reading["arg"])
    if not key:
        return "cant_tell", None, None
    answer, error = await _call(
        registry,
        bindings.catalogue_name(entry["server"], reading["tool"]),
        {reading["arg"]: key},
    )
    if error:
        return "unreachable", None, error
    word = bindings.read(entry["read_state"], answer or {})
    if word == GONE:
        return "gone", word, None
    return ("held" if word == done else "cant_tell"), word, None


async def _recheck(
    action: PendingAction, registry, max_age: timedelta
) -> PendingAction:
    """Read a confirmed containment from its tool again if its last check is
    ``max_age`` old, and record what changed (#7014). Reads only: nothing is
    contained again, and a stop does not stop it. An unreachable tool leaves the last
    answer and its time standing, with when it stopped answering and why."""
    if not _checkable(action, max_age):
        return action
    if _waiting(action):
        return await _read_unanswered(action, registry)
    entry = _entry(action.action_type, (action.execution_result or {}).get("vendor"))
    verdict, seen, error = await _look(action, entry, registry)
    updated, events = await asyncio.to_thread(
        ApprovalService().record_check, action.action_id, verdict, error, seen
    )
    if updated is None:
        return action
    if events:
        await asyncio.to_thread(_note_events, updated, events)
    return updated


async def _read_unanswered(action: PendingAction, registry) -> PendingAction:
    """Ask the tool about an act with no recorded answer by the vendor ID it was sent
    with (#7355). Reads only: the target shown in place records the act as found in
    place; nothing else changes it, and nothing is ever contained again."""
    entry = _lookup_entry(action)
    verdict, seen, error = await _look(
        action, entry, registry, _vendor_of(action.parameters or {})[1]
    )
    updated, events = await asyncio.to_thread(
        ApprovalService().record_unanswered_check,
        action.action_id,
        verdict,
        error,
        seen,
    )
    if updated is None:
        return action
    if events:
        await asyncio.to_thread(_note_events, updated, events)
    return updated


# What each change says on the case's activity history, which its Record tab shows.
_EVENT_TYPES = {
    "released_outside": "containment_released_outside",
    "gone": "containment_gone",
    "in_force_again": "containment_in_force_again",
    "checks_failing": "containment_checks_failing",
    "checks_working": "containment_checks_working",
    "found_in_place": "containment_found_in_place",
}


def _event_words(action: PendingAction, event: str) -> str:
    result = action.execution_result or {}
    what = f"{action.title} ({action.action_id})"
    vendor = result.get("vendor") or "The tool"
    if event == "released_outside":
        return (
            f"{what} is no longer in force: {vendor} shows it released, and Vigil did "
            "not release it"
        )
    if event == "gone":
        return (
            f"{vendor} no longer has what {what} placed, asked by its own ID: Vigil "
            "can't tell whether it was released"
        )
    if event == "in_force_again":
        return (
            f"{vendor} shows {action.target} contained again. {what} stays recorded as "
            "no longer in force"
            if result.get("released_outside")
            else f"{vendor} has what {what} placed again"
        )
    if event == "found_in_place":
        return (
            f"{vendor} shows {action.target} contained, and the call for {what} got no "
            "recorded answer: found in place by a reading. Vigil can't tell whose call "
            "did it, so it will not release it"
        )
    if event == "checks_failing":
        return (
            f"Checks of {what} are failing: {result.get('unreachable_why')}. The last "
            "answer stands"
        )
    return f"Checks of {what} are working again"


def _note_events(action: PendingAction, events: List[str]) -> None:
    """One activity per change on each case the act is on, written as Vigil's own
    bookkeeping, which a closed case's seal lets through. Never raises."""
    from core.storage.database_data_service import get_database_data_service
    from core.storage.service import OPEN

    try:
        cases = case_ids_for(action)
        data = get_database_data_service()
        for event in events:
            for case_id in cases:
                data.append_to_case(
                    case_id,
                    {
                        "activities": {
                            "timestamp": utcnow().isoformat() + "Z",
                            "activity_type": _EVENT_TYPES[event],
                            "description": _event_words(action, event),
                            "details": {"action_id": action.action_id},
                        }
                    },
                    write=OPEN,
                )
    except Exception:  # noqa: BLE001 — the record stands without its entry
        logger.exception("timeline entry for %s not written", action.action_id)


async def read_state(
    action: PendingAction, registry, max_age: Optional[timedelta] = None
) -> PendingAction:
    """Read a ``requested`` containment's state from the vendor again, and record
    it when it changed. A confirmed one is read again only when ``max_age`` is given
    and its last check is that old (``_recheck``). Anything else is returned as it is.
    """
    from core.response.approval_decisions import record_execution

    result = action.execution_result or {}
    if _waiting(action):
        return await _recheck(action, registry, max_age) if max_age else action
    if action.status != ActionStatus.EXECUTED.value:
        return action
    if result.get("state") != REQUESTED:
        return await _recheck(action, registry, max_age) if max_age else action
    entry = _entry(action.action_type, result.get("vendor"))
    # A keyless act with no state read has nothing to read again: its answer is final.
    if entry is None or not (entry["state_read"] or entry["lookup"]):
        return action
    now = time.monotonic()
    if now - _last_read.get(action.action_id, 0.0) < _REREAD_SECONDS:
        return action
    _last_read[action.action_id] = now
    state: Optional[str] = None
    if entry["state_read"]:
        tool, arg = entry["state_read"]["tool"], entry["state_read"]["arg"]
        key = (result.get("answer") or {}).get(arg)
        if not key:
            return action
        answer, error = await _call(
            registry, bindings.catalogue_name(entry["server"], tool), {arg: key}
        )
        if error:
            logger.info("state of %s not read: %s", action.action_id, error)
            return action
        state = _as_state(action, bindings.read(entry["read_state"], answer or {}))
    else:
        answer, error = await _call(
            registry,
            _flat(entry, "lookup"),
            bindings.lookup_args(entry, _ran_on(action)),
        )
        if error:
            logger.info("state of %s not read: %s", action.action_id, error)
            return action
        record = next(
            (
                r
                for r in _records(entry, answer or {})
                if r.get(entry["id"]) == result.get("vendor_id")
            ),
            None,
        )
        if record is not None and bindings.read(entry["state"], record) == _lookup_done(
            action
        ):
            state = _as_state(action, DONE_STATE[action.action_type])
    if state is None or state in (REQUESTED, GONE):
        return action
    service = ApprovalService()
    if state == FAILED:
        updated = await asyncio.to_thread(
            service.mark_failed,
            action.action_id,
            f"{entry['server']} reports the act failed: {json.dumps(answer)[:500]}",
            {**result, "state": FAILED, "read": answer},
        )
    else:
        read = {"state": state, "read": answer, "read_at": utcnow().isoformat()}
        if state == DONE_STATE.get(action.action_type):
            read["unanswered"] = None  # a later attempt confirmed done (#6977)
        if _confirms_undo(action, state):
            updated = await asyncio.to_thread(
                service.confirm_undo,
                action.action_id,
                read,
                ActionStatus.EXECUTED.value,
            )
        else:
            updated = await asyncio.to_thread(
                service.update_row,
                action.action_id,
                ActionStatus.EXECUTED.value,
                None,
                read,
            )
    if updated is None:
        return action
    record_execution(updated, result.get("run_by"))
    await _settle(updated)
    return updated


async def _settle(action: PendingAction) -> None:
    """An act confirmed done may let a held blocked attempt close (#6153). Never
    changes the receipt: any failure is logged and left."""
    result = action.execution_result or {}
    if (
        action.status != ActionStatus.EXECUTED.value
        or _undoes(action)
        or result.get("state") != DONE_STATE.get(action.action_type)
    ):
        return
    try:
        from core.workflows.run_bridge_router import settle_on_receipt

        # In a fresh context: the close is the run's, never the approving person's
        # (close_channel reads the request's actor).
        await asyncio.to_thread(contextvars.Context().run, settle_on_receipt, action)
    except Exception:  # noqa: BLE001 — the receipt stands either way
        logger.exception("held cases of %s not looked at again", action.action_id)


async def _refresh(
    action: PendingAction, registry, max_age: Optional[timedelta] = None
) -> PendingAction:
    try:
        action = await resolve(action, registry)
        return await read_state(action, registry, max_age)
    except Exception:  # noqa: BLE001 — the read stands without the refresh
        logger.exception("containment %s not refreshed", action.action_id)
        return action


def _readable(actions: List[PendingAction]) -> List[PendingAction]:
    """Of ``actions``, the containments the caller may read: no lookup runs for
    a row on a restricted case they can't."""
    actions = [a for a in actions if a.action_type in CONTAINMENT_TYPES]
    if not actions:
        return []
    shown = screen_actions([*actions])
    return [a for a, s in zip(actions, shown) if not s.restricted]


async def on_read(action: Optional[PendingAction], registry) -> Optional[PendingAction]:
    """Resolve a pending containment, or re-read a requested one, as it is read."""
    if action is None or action.action_type not in CONTAINMENT_TYPES:
        return action
    try:
        readable = await asyncio.to_thread(_readable, [action])
    except Exception:  # noqa: BLE001 — the read stands without the refresh
        logger.exception("containment %s not screened", action.action_id)
        return action
    return await _refresh(action, registry, OPEN_RECHECK) if readable else action


async def refresh_open(registry) -> None:
    """Resolve pending containments and re-read requested ones, for a list read.
    The rows are refreshed side by side, each read bounded by _READ_TIMEOUT_MS."""
    service = ApprovalService()
    try:
        pending = await asyncio.to_thread(service.list_actions, ActionStatus.PENDING)
        executed = await asyncio.to_thread(service.list_actions, ActionStatus.EXECUTED)
        rows = await asyncio.to_thread(
            _readable,
            [
                a
                for a in pending + executed
                if a.status == ActionStatus.PENDING.value
                or (a.execution_result or {}).get("state") == REQUESTED
            ],
        )
    except Exception:  # noqa: BLE001 — the queue is read without the refresh
        logger.exception("containments not refreshed")
        return
    await asyncio.gather(*(_refresh(action, registry) for action in rows))


async def check_confirmed(registry=None) -> int:
    """The daemon's pass (#7014): read each confirmed containment with a read binding
    once, about hourly for the install. Reads only, and a stop does not stop it. The
    rows go through ``_readable`` as any read of a case does, so no lookup runs for
    a restricted case the daemon is not a reader of. One failing never stops the
    rest. Returns how many were read."""
    confirmed = await asyncio.to_thread(ApprovalService().confirmed_containments)
    due = [a for a in confirmed if _checkable(a, DAEMON_RECHECK)]
    if not due:
        return 0
    due = await asyncio.to_thread(_readable, due)
    if not due:
        return 0
    registry = await live_registry(registry)
    done = await asyncio.gather(
        *(_recheck_safe(a, registry) for a in due), return_exceptions=True
    )
    return sum(1 for one in done if one is True)


async def _recheck_safe(action: PendingAction, registry) -> bool:
    try:
        await _recheck(action, registry, DAEMON_RECHECK)
        return True
    except Exception:  # noqa: BLE001 — one act never stops the rest
        logger.exception("containment %s not checked", action.action_id)
        return False


# How long a case read waits on the vendor check. Under the console's 15 s limit
# with room for the two reads of Vigil's own records around it.
_CASE_CHECK_WAIT_S = 8.0
_case_checks: Dict[str, "asyncio.Task[None]"] = {}


async def _check_open(
    actions: List[PendingAction], registry, case_id: Optional[str] = None
) -> None:
    from core.response import capture

    registry = await live_registry(registry)
    await asyncio.gather(
        *(_refresh(action, registry, OPEN_RECHECK) for action in actions),
        *([capture.poll(registry, case_id)] if case_id else []),
    )


def _check_done(case_id: str, task: "asyncio.Task[None]") -> None:
    if _case_checks.get(case_id) is task:
        del _case_checks[case_id]
    if not task.cancelled() and task.exception():
        logger.error(
            "containments of %s not refreshed", case_id, exc_info=task.exception()
        )


async def refresh_case(case_id: str, actions: List[PendingAction], registry) -> None:
    """Resolve the case's pending containments and re-read its requested ones.

    Waits at most ``_CASE_CHECK_WAIT_S``. The check is not cancelled when the wait
    ends: a late vendor answer is still recorded, for the next read to show. One
    check per case runs at a time; a read that finds it running waits on it."""
    from core.response import capture

    try:
        open_ = await asyncio.to_thread(
            _readable,
            [
                a
                for a in actions
                if a.status == ActionStatus.PENDING.value
                or (
                    a.status == ActionStatus.EXECUTED.value
                    and (a.execution_result or {}).get("state") == REQUESTED
                )
                # A confirmed one last checked over five minutes ago (#7014).
                or _checkable(a, OPEN_RECHECK)
            ],
        )
        # The case's captures still asked for, read again beside them (#7656).
        captures = bool(await asyncio.to_thread(capture._waiting, case_id))
    except Exception:  # noqa: BLE001 — the list stands without the refresh
        logger.exception("containments of %s not screened", case_id)
        return
    if not open_ and not captures:
        return
    task = _case_checks.get(case_id)
    if task is None or task.done():
        task = _case_checks[case_id] = asyncio.create_task(
            _check_open(open_, registry, case_id if captures else None)
        )
        task.add_done_callback(lambda t: _check_done(case_id, t))
    await asyncio.wait({task}, timeout=_CASE_CHECK_WAIT_S)


# ---- The way back (#5060) --------------------------------------------------


def _lift(original: PendingAction, offered: set) -> Any:
    """The undo row's title and parameters for ``original``, or why there is none."""
    result = original.execution_result or {}
    vendor, vendor_id = result.get("vendor"), result.get("vendor_id")
    entry = _entry(original.action_type, vendor)
    if entry is None or vendor_id in (None, ""):
        return f"{original.action_id} records no vendor ID to undo"
    if not entry["undo"]:
        return f"{entry['carrier'] or vendor} has no undo: Vigil cannot undo this"
    tool = _flat(entry, "undo")
    if tool not in offered:
        return f"No connected server offers {tool}"
    verb = UNDO_VERBS[original.action_type]
    if entry.get("undo_from"):
        # The undo acts on what the act returned (Cloudflare's rule id).
        field = entry["undo_from"]
        key = (result.get("answer") or {}).get(field)
        if key in (None, ""):
            return f"{original.action_id} records no {field} to undo"
        args = {field: key}
    else:
        args = {
            entry["id_arg"]: vendor_id,
            entry["note_arg"]: f"Vigil: {verb} {original.target}, undoing "
            f"{original.action_id}"[:500],
        }
        # A scoped block_tool's undo takes the tool's key and identity it ran
        # with; contain_workload's the workload and its policy.
        ran = _args_of(original.parameters or {})
        scope = ran.get(entry["scope_arg"]) if entry.get("scope_arg") else None
        if scope not in (None, ""):
            args.update(
                {entry["id_arg"]: ran.get(entry["id_arg"]), entry["scope_arg"]: scope}
            )
    stored = (original.parameters or {}).get("containment") or {}
    name = next(
        (
            c.get("name")
            for c in stored.get("candidates") or []
            if c.get("vendor") == vendor and c.get("vendor_id") == vendor_id
        ),
        original.target,
    )
    candidate = {
        "id": f"{vendor}:{vendor_id}",
        "vendor": vendor,
        "tool": tool,
        "args": args,
        "vendor_id": vendor_id,
        "name": name,
        "carrier": entry["carrier"],
        "state": DONE_STATE[original.action_type],
    }
    return f"{verb} {name}", {
        "tool": tool,
        "args": json.dumps(args, sort_keys=True),
        "containment": {"candidates": [candidate], "servers": [vendor]},
    }


async def undo(
    action_id: str,
    claims,
    registry,
    reason: Optional[str] = None,
    before: Optional[Callable[[Any], None]] = None,
) -> PendingAction:
    """Release, enable or unblock what ``action_id`` contained, as ``claims``' person: the
    approved undo row, run at once (held when stopped), with their ``reason``.
    ``before(session)`` runs in the row's transaction, once nothing refuses it.
    Raises ``NotUndoable``."""
    registry = await live_registry(registry)
    offered = set(registry.get_tool_names())
    person = getattr(claims, "person_id", None)
    row = await asyncio.to_thread(
        ApprovalService().create_undo,
        action_id,
        lambda original: _lift(original, offered),
        claims.username,
        person,
        reason,
        before,
    )
    if row.held:
        return row
    return await carry_out(row, claims, registry)


async def end_due(registry=None) -> int:
    """Undo, as ``system``, each act whose end time has passed or whose cases
    closed (#6359), through ``undo``'s path. A ``system`` undo places no
    reversal hold. One refused, or failed on the vendor, stays due and is tried
    again on the next call. Returns how many undo rows were made."""
    from core.auth.permissions import builtin_reader
    from core.auth.principals import SYSTEM_PRINCIPAL_ID
    from core.auth.tool_principal import SYSTEM_UNDO, bound_claims
    from core.response.approval_service import (
        ActionNotFound,
        NotUndoable,
        OpenLift,
        ended_acts,
    )

    due = await asyncio.to_thread(ended_acts)
    if not due:
        return 0
    registry = await live_registry(registry)
    offered = set(registry.get_tool_names())
    made = 0
    # Vigil's own work: it reads every case, as a run no person started does.
    with builtin_reader(), bound_claims(SYSTEM_UNDO):
        for action_id, why in due:
            try:
                row = await asyncio.to_thread(
                    ApprovalService().create_undo,
                    action_id,
                    lambda original: _lift(original, offered),
                    SYSTEM_UNDO.username,
                    SYSTEM_PRINCIPAL_ID,
                    why,
                )
            except OpenLift as exc:
                logger.info("%s not ended yet: %s", action_id, exc)
                continue
            except (NotUndoable, ActionNotFound) as exc:
                logger.info("%s not ended yet: %s", action_id, exc)
                # A tool that is gone or has no undo: a person hears of it (#7013).
                await asyncio.to_thread(
                    ApprovalService().note_release_blocked, action_id
                )
                continue
            except Exception:  # noqa: BLE001 — one act never stops the rest
                logger.exception("%s not ended", action_id)
                continue
            made += 1
            if not row.held:
                done = await carry_out(row, SYSTEM_UNDO, registry)
                if done.status == ActionStatus.FAILED.value:
                    await asyncio.to_thread(
                        ApprovalService().note_release_blocked, action_id
                    )
    return made


# ---- Under the autonomy ceiling (#5235) ------------------------------------


def unattended(claims) -> Optional[Any]:
    """The run's own claims with no person on them, when ``claims`` are a run's
    that no person started; None otherwise (a chat turn, a person's run, none)."""
    from core.auth.tool_principal import Claims

    if claims is None or not claims.run_id:
        return None
    if claims.username or claims.person_id or claims.origin == "person":
        return None
    return Claims(
        username=None,
        person_id=None,
        agent_id=claims.agent_id,
        run_id=claims.run_id,
        origin=claims.origin,
    )


async def release_under_ceiling(
    action: PendingAction, claims, registry=None, *, score: Any = ..., join=None
) -> PendingAction:
    """Carry out a containment newly proposed by a run no person started, when
    its row resolves to one candidate, four-eyes is off and the ceiling lets that
    run take the act. Otherwise, or on any failure, the row stays pending. A
    drafted fix (``open_fix``, #6587) has no carrier: :func:`_release_fix`.
    ``score`` is the joining run's step score when that run is judged instead of
    the row; omitted, the row's own score is read. ``join`` is noted on release."""
    from core.response.approval_service import OPEN_FIX

    if (
        claims is None
        or claims.username
        or action.status != ActionStatus.PENDING.value
        or action.action_type not in (*CONTAINMENT_TYPES, OPEN_FIX)
    ):
        return action
    try:
        if action.action_type == OPEN_FIX:
            return await _release_fix(action, claims)
        return await _release(action, claims, registry, score=score, join=join)
    except Exception:  # noqa: BLE001 — the proposal stands for a person
        logger.exception("%s not released under the ceiling", action.action_id)
        return action


async def _release(
    action: PendingAction, claims, registry, *, score: Any = ..., join=None
) -> PendingAction:
    from core.auth.principals import SYSTEM_PRINCIPAL_ID
    from core.auth.tool_principal import bound_claims
    from core.response.ceiling import (
        autonomy_permit,
        read_ceiling,
        unattended_refusal,
    )
    from core.response.reversals import PersonHold

    registry = await live_registry(registry)
    action = await resolve(action, registry)
    candidates = ((action.parameters or {}).get("containment") or {}).get(
        "candidates"
    ) or []
    ceiling = await asyncio.to_thread(read_ceiling)
    why = None
    if len(candidates) != 1:
        why = f"{len(candidates)} candidates"
    elif ceiling.four_eyes:
        why = "four-eyes is on"
    if why:
        logger.info("%s waits for a person: %s", action.action_id, why)
        return action
    call = choose(action, None)
    # The vendor's ID alone names no crown jewel: the target and name go too.
    args = {
        **candidates[0]["args"],
        "target": action.target,
        "name": candidates[0].get("name"),
    }
    with bound_claims(claims):
        # The rule _run applies to the act, asked first so a refused row stays pending.
        why = await asyncio.to_thread(
            unattended_refusal, call[0], writes=True, run_id=claims.run_id, args=args
        )
        if why:
            logger.info("%s waits for a person: %s", action.action_id, why)
            if isinstance(why, PersonHold):
                await asyncio.to_thread(_note_held, action, why, claims.run_id)
            return action
        if await _held_by_limits(action, ceiling, claims.run_id, score=score):
            return action
        approved = await asyncio.to_thread(
            ApprovalService().approve_action,
            action.action_id,
            CEILING_APPROVER,
            SYSTEM_PRINCIPAL_ID,
            call,
            permitted=await asyncio.to_thread(autonomy_permit, ceiling, claims.run_id),
        )
    if approved is None:
        return action
    await asyncio.to_thread(_note_released, approved, claims.run_id, join)
    return await carry_out(approved, claims, registry)


async def _held_by_limits(
    action: PendingAction, ceiling, run_id: str, *, score: Any = ...
) -> bool:
    """Whether the workflow's cap, its bar or the hourly cap holds the row, said
    on its case. Asked after the act itself may pass. ``score`` omitted reads
    the row's own; a joining run passes the score to judge instead."""
    from core.response.ceiling import bar_held, cap_held, workflow_of

    workflow_id = await asyncio.to_thread(workflow_of, run_id)
    # The workflow's cap (#5770): the highest priority among the action's
    # cases; no case, or none rated, is unrated.
    why = await asyncio.to_thread(
        cap_held, ceiling, workflow_id, lambda: _highest_case_priority(action)
    )
    # Then its bar, after every other reason (#5276). A row filed with no
    # score (the create_approval_action door) holds as unknown.
    if not why:
        judged = (
            ((action.parameters or {}).get("step_score") or {}).get("value")
            if score is ...
            else score
        )
        why = bar_held(ceiling, workflow_id, judged)
    if why:
        logger.info("%s waits for a person: %s", action.action_id, why)
        await asyncio.to_thread(_note_bar_hold, action, why, run_id)
        return True
    # Last, so the case names the cap only when nothing else held the act.
    released = await asyncio.to_thread(released_last_hour)
    if released >= ceiling.released_per_hour:
        logger.info(
            "%s waits for a person: hourly cap: %d of %d released",
            action.action_id,
            released,
            ceiling.released_per_hour,
        )
        await asyncio.to_thread(
            _note_capped, action, released, ceiling.released_per_hour
        )
        return True
    return False


def _fix_refusal(action: PendingAction, run_id: str):
    """Why a run no person started may not open this fix itself, or None: the
    act's own rule for a reversible act, as ``unattended_refusal`` reads it for
    a tool, with the crown-jewel hold on the ARN and a person's reversal."""
    from core.response.approval_service import OPEN_FIX
    from core.response.ceiling import (
        _workflow_held,
        crown_jewel_held,
        effective_act,
        try_read_stored_ceiling,
    )
    from core.response.reversals import reversal_held

    held = try_read_stored_ceiling()
    if held is None:
        return "the autonomy ceiling could not be read"
    stored = held[0]
    workflow, read = _workflow_held(run_id)
    if not read:
        return "the run's workflow could not be read"
    if not effective_act(stored, REVERSIBLE, workflow):
        return (
            f"{OPEN_FIX} is reversible and the autonomy ceiling does not let a "
            "run no person started take it"
        )
    return crown_jewel_held([action.target], stored) or reversal_held(
        OPEN_FIX, [action.target], kind=OPEN_FIX
    )


async def _release_fix(action: PendingAction, claims) -> PendingAction:
    """Open a drafted fix a run no person started proposed, when the ceiling
    lets that run take a reversible act; otherwise it waits for a person."""
    from core.auth.principals import SYSTEM_PRINCIPAL_ID
    from core.response import open_fix
    from core.response.ceiling import autonomy_permit, read_ceiling

    ceiling = await asyncio.to_thread(read_ceiling)
    why = "four-eyes is on" if ceiling.four_eyes else None
    why = why or await asyncio.to_thread(_fix_refusal, action, claims.run_id)
    if why:
        logger.info("%s waits for a person: %s", action.action_id, why)
        await asyncio.to_thread(_note_held, action, why, claims.run_id)
        return action
    if await _held_by_limits(action, ceiling, claims.run_id):
        return action
    approved = await asyncio.to_thread(
        ApprovalService().approve_action,
        action.action_id,
        CEILING_APPROVER,
        SYSTEM_PRINCIPAL_ID,
        permitted=await asyncio.to_thread(autonomy_permit, ceiling, claims.run_id),
    )
    if approved is None:
        return action
    await asyncio.to_thread(_note_released, approved, claims.run_id)
    return await asyncio.to_thread(open_fix.carry_out, approved, CEILING_APPROVER)


def _note_held(action: PendingAction, why: str, run_id: str) -> None:
    """Say on the case which person's decision keeps the row pending (#5273).
    Never raises: the row waits for a person either way."""
    from core.response.approval_service import case_ids_for
    from core.storage.service import OPEN
    from core.workflows.run_bridge_router import _add_activity

    try:
        for case_id in case_ids_for(action):
            _add_activity(
                case_id,
                "approval_held",
                f"{action.title} waits for a person: {why}",
                {"action_id": action.action_id, "run_id": run_id, "held_by": why},
                write=OPEN,  # an action's own result or decision: lands marked (#6967)
            )
    except Exception:  # noqa: BLE001 — the row waits either way
        logger.exception("hold of %s not noted on its case", action.action_id)


def _highest_case_priority(action: PendingAction) -> Optional[str]:
    """The highest priority among the action's cases; None (unrated) when it has
    none, or any of them is unrated, since unrated ranks above every cap."""
    from core.response.approval_service import case_ids_for
    from core.response.ceiling import highest_priority, priority_band
    from core.storage.models import Case
    from core.storage.unit_of_work import unit_of_work

    ids = case_ids_for(action)
    if not ids:
        return None
    with unit_of_work() as session:
        rows = [
            r[0] for r in session.query(Case.priority).filter(Case.case_id.in_(ids))
        ]
    if len(rows) < len(set(ids)) or not all(map(priority_band, rows)):
        return None
    return highest_priority(rows)


def _note_bar_hold(action: PendingAction, why: str, run_id: str) -> None:
    """One trail entry and a case activity for a row the bar (#5276) or cap (#5770) holds."""
    from core.response.approval_service import case_ids_for
    from core.response.ceiling import record_hold
    from core.response.step_confidence import CONTAINMENT

    try:
        case_id = next(iter(case_ids_for(action)), None)
    except Exception:  # noqa: BLE001 — the row waits either way
        logger.exception("cases of %s not read", action.action_id)
        case_id = None
    record_hold(why, CONTAINMENT, case_id, run_id)
    _note_held(action, why, run_id)


def _note_released(action: PendingAction, run_id: str, join=None) -> None:
    """Never raises: the row is approved, and carry_out must still run it."""
    from core.response.approval_service import case_ids_for
    from core.storage.service import OPEN
    from core.workflows.run_bridge_router import _add_activity

    details = {
        "action_id": action.action_id,
        "decided_by": CEILING_APPROVER,
        "run_id": run_id,
        "status": action.status,
    }
    if isinstance(join, dict):
        details["row_step_score"] = join.get("row_step_score")
        details["joining_step_score"] = join.get("joining_step_score")
        if join.get("until"):
            details["until"] = join["until"]
    try:
        for case_id in case_ids_for(action):
            _add_activity(
                case_id,
                "approval_approved",
                f"{action.title} released by the autonomy ceiling for run {run_id},"
                " which no person started",
                details,
                write=OPEN,  # an action's own result or decision: lands marked (#6967)
            )
    except Exception:  # noqa: BLE001 — the act runs either way
        logger.exception("release of %s not noted on its case", action.action_id)


def released_last_hour() -> int:
    """Rows the ceiling approved in the last CAP_WINDOW, whatever happened to them since."""
    from sqlalchemy import func, select

    from core.storage.connection import get_db_manager
    from core.storage.models import ApprovalAction

    with get_db_manager().session_scope() as session:
        return (
            session.scalar(
                select(func.count())
                .select_from(ApprovalAction)
                .where(
                    ApprovalAction.approved_by == CEILING_APPROVER,
                    ApprovalAction.approved_at >= utcnow() - CAP_WINDOW,
                )
            )
            or 0
        )


def _note_capped(action: PendingAction, released: int, cap: int) -> None:
    """Never raises: the row waits for a person either way."""
    from core.response.approval_service import case_ids_for
    from core.storage.service import OPEN
    from core.workflows.run_bridge_router import _add_activity

    try:
        for case_id in case_ids_for(action):
            _add_activity(
                case_id,
                "approval_held",
                f"{action.title} waits for a person: "
                + (
                    f"the autonomy ceiling released {released} in the last hour,"
                    f" at its hourly cap of {cap}"
                    if cap
                    else "the autonomy ceiling's hourly cap is 0, so it releases none"
                ),
                {
                    "action_id": action.action_id,
                    "released": released,
                    "released_per_hour": cap,
                    "status": action.status,
                },
                write=OPEN,  # an action's own result or decision: lands marked (#6967)
            )
    except Exception:  # noqa: BLE001 — the row stays pending either way
        logger.exception("hold of %s not noted on its case", action.action_id)


def cap_reached(user) -> list[dict[str, str]]:
    """The bell's warning while the hourly cap is reached, for whoever may raise it.
    A cap of 0 is a choice, not a warning."""
    from core.auth.permissions import missing_permission
    from core.response.ceiling import read_ceiling

    if missing_permission(user.user_id, "ai_autonomy.write") is not None:
        return []
    cap = read_ceiling().released_per_hour
    released = released_last_hour() if cap else 0
    if not cap or released < cap:
        return []
    return [
        {
            "message": f"The autonomy ceiling has released {released} "
            f"action{'' if released == 1 else 's'} in the last hour, at its cap of "
            f"{cap}. New proposals from runs no person "
            "started wait for a person until the count falls.",
            "link": AUTONOMY_SCREEN,
        }
    ]


# ---- A call a run makes straight to a tool (#7016) -------------------------


def _direct_by(run_id: str) -> str:
    """Who approves and runs a direct call: the run, never ``CEILING_APPROVER``,
    which ``released_last_hour`` counts and a direct call must not use up."""
    return f"run {run_id}"


def _direct_carrier(tool: str) -> Optional[Tuple[Dict[str, Any], bool]]:
    """The carrier ``tool`` is the act of, or (True) the undo of, as bound now."""
    for entry in bindings.carriers():
        if _flat(entry, "tool") == tool:
            return entry, False
        if entry["undo"] and _flat(entry, "undo") == tool:
            return entry, True
    return None


def _executed_act(entry: Dict[str, Any], vendor_id: str, field: Optional[str], key):
    """The executed act of ``entry``'s kind a direct undo call lifts: still in
    force on that vendor ID (or, with ``field``, the answer field that names it)."""
    from sqlalchemy import select

    from core.storage.connection import get_db_manager
    from core.storage.models import ApprovalAction

    kind = entry["act"]
    with get_db_manager().session_scope() as session:
        rows = session.scalars(
            select(ApprovalAction)
            .where(
                ApprovalAction.action_type == kind,
                ApprovalAction.status == ActionStatus.EXECUTED.value,
            )
            .order_by(ApprovalAction.executed_at.desc())
            .limit(200)
        )
        for row in rows:
            result = row.execution_result or {}
            named = (
                (result.get("answer") or {}).get(field)
                if field
                else result.get("vendor_id")
            )
            if (
                result.get("vendor") == entry["server"]
                and result.get("state") == DONE_STATE[kind]
                and not (row.parameters or {}).get("undoes")
                and str(named) == str(key if field else vendor_id)
            ):
                return row.action_id
    return None


def _direct_target(tool: str, args: Dict[str, Any], claims):
    """``(entry, lifting, case_id, vendor_id, original, target)`` for a direct
    call, or None when it leaves no row: no carrier, no case, no key, or nothing
    of Vigil's to lift."""
    from core.cases.case_access import run_case_id
    from core.storage.unit_of_work import unit_of_work

    found = _direct_carrier(tool)
    if found is None:
        return None
    entry, lifting = found
    with unit_of_work() as session:
        case_id = run_case_id(session, claims.run_id)
    field = entry.get("undo_from") if lifting else None
    key = args.get(field or entry["id_arg"])
    if not case_id or key in (None, ""):
        return None
    scope = args.get(entry["scope_arg"]) if entry.get("scope_arg") else None
    vendor_id = str(key) if scope in (None, "") else f"{key}@{scope}"
    original = None
    if lifting:
        found_id = _executed_act(entry, vendor_id, field, key)
        original = ApprovalService().get_action(found_id) if found_id else None
        if original is None:  # nothing Vigil did to lift: the run's record only
            return None
    target = original.target if original else str(args.get("target") or vendor_id)
    return entry, lifting, case_id, vendor_id, original, target


def direct_cases(
    tool: str, args: Dict[str, Any], claims
) -> Optional[Tuple[List[str], str]]:
    """``(cases, target)`` a direct call's row would be written on, as
    ``_direct_row`` writes it, or None when it writes none."""
    from core.response.approval_service import case_ids_for

    found = _direct_target(tool, args, claims)
    if found is None:
        return None
    _, _, case_id, _, original, target = found
    cases = [case_id, *(case_ids_for(original) if original else [])]
    return list(dict.fromkeys(cases)), target


def _direct_row(tool: str, args: Dict[str, Any], claims) -> Optional[PendingAction]:
    from core.response.approval_service import case_ids_for
    from core.response.ceiling import autonomy_permit, read_ceiling
    from core.response.checkpoints import proposer_principal_id

    found = _direct_target(tool, args, claims)
    if found is None:
        return None
    entry, lifting, case_id, vendor_id, original, target = found
    kind = entry["act"]
    service = ApprovalService()
    verb = UNDO_VERBS[kind] if lifting else kind.replace("_", " ").capitalize()
    candidate = {
        "id": f"{entry['server']}:{vendor_id}",
        "vendor": entry["server"],
        "carrier": entry["carrier"],
        "tool": tool,
        "args": args,
        "vendor_id": vendor_id,
        "name": target,
        "state": DONE_STATE[kind] if lifting else None,
        **({} if lifting else {"undoable": bool(entry["undo"])}),
    }
    stored_class = tool_classes([tool]).get(tool)
    by = _direct_by(claims.run_id)
    return service.create_direct(
        kind,
        f"{verb} {target}",
        target,
        f"{by}, which no person started, called {tool} directly",
        claims.run_id,
        list(dict.fromkeys([case_id, *(case_ids_for(original) if original else [])])),
        {
            "tool": tool,
            "args": json.dumps(args, sort_keys=True),
            "containment": {"candidates": [candidate], "servers": [entry["server"]]},
            "permitted": autonomy_permit(read_ceiling(), claims.run_id),
            **({"undoes": original.action_id} if original else {}),
        },
        by,
        proposer_principal_id(claims.run_id, {"agent_id": claims.agent_id}) or "system",
        original.reversibility if original else stored_reversibility(stored_class),
    )


async def begin_direct(
    tool: str, args: Dict[str, Any], claims
) -> Optional[PendingAction]:
    """The action a run no person started leaves on its case by calling a carrier's
    act or undo tool itself, approved by the run and marked running before the
    call (#7016). None when it leaves none: no case, or no act of this kind to
    record. Raises when the row cannot be written, and the call is not made."""
    run = unattended(claims)
    if run is None:
        return None
    return await asyncio.to_thread(_direct_row, tool, args, run)


async def finish_direct(
    action: PendingAction,
    claims,
    result: Any = None,
    handled: bool = True,
    exc: Optional[BaseException] = None,
) -> None:
    """Record what the direct call answered, or why it did not, on its row, as
    ``_carry_out`` does. A row left running reads as started with no answer."""
    from core.agents.mcp_tools import row_error
    from core.agents.tools_router import _errored, _rows
    from core.response import capture
    from core.response.approval_decisions import record_execution

    params = action.parameters or {}
    tool, by = params["tool"], _direct_by(claims.run_id)
    vendor, vendor_id = _vendor_of(params)
    base = {
        "tool": tool,
        "vendor": vendor,
        "vendor_id": vendor_id,
        "run_by": by,
        "permitted": params.get("permitted") or {},
    }
    answer = None
    if exc is not None:
        error = (
            TimedOut(f"{tool} timed out")
            if isinstance(exc, asyncio.TimeoutError)
            else str(exc) or type(exc).__name__
        )
    elif not handled:
        error = f"no such tool: {tool}"
    else:
        rows = _rows(result)
        error = _errored(result) or row_error(rows)
        answer = next((r for r in rows if isinstance(r, dict)), {})
    try:
        updated = await _record_result(action, answer, error, base, ApprovalService())
        if updated is not None and updated.status in ("executed", "failed"):
            await asyncio.to_thread(record_execution, updated, by)
            await _settle(updated)
            await capture.after_act(updated, claims, None)
        elif updated is not None and isinstance(error, TimedOut):
            await asyncio.to_thread(record_execution, updated, by)
    except Exception:  # noqa: BLE001 — the call has been made either way
        logger.exception("result of direct call %s not recorded", action.action_id)


def _practice_run(run_id: Optional[str]) -> bool:
    from core.ingestion.sample_alerts import is_practice_run
    from core.storage.connection import get_db_manager
    from core.storage.models import WorkflowRun

    if not run_id:
        return False
    with get_db_manager().session_scope() as session:
        run = session.get(WorkflowRun, run_id)
        return run is not None and is_practice_run(session, run.trigger_context)


async def practice_direct(
    action: Optional[PendingAction],
    tool: str,
    args: Dict[str, Any],
    run_id: Optional[str],
    by: str,
) -> bool:
    """Whether a run's own call of a gated tool (#7016, or a person's approved
    checkpoint) is on practice data, so it is not made (#7216). ``action``, the
    row the call is recorded on, ends recorded and not run."""
    if action is not None and _undoes(action):
        return False  # lifting an act already in force always goes ahead
    practice = await asyncio.to_thread(
        practice_action if action is not None else _practice_run,
        action if action is not None else run_id,
    )
    if practice and action is not None:
        params = action.parameters or {}
        vendor, vendor_id = _vendor_of(params)
        base = {
            "tool": tool,
            "args": args,
            "vendor": vendor,
            "vendor_id": vendor_id,
            "run_by": by,
            "permitted": params.get("permitted") or {},
        }
        await _practised(action, base, ApprovalService())
    return practice


def register() -> None:
    from core.platform import notices

    notices.CONDITIONS.append(cap_reached)
