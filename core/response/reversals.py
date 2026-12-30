"""A person's undo or rejection of a containment (#5273, epic #5231 decisions 12–13).

A rejection is written as an analyst note on the target's entity key, in the
decision's own transaction; an undo's note is written once the tool confirms it
(#6884). The next run's recall reads it. A reversal also holds that kind on
that target for runs no person started: for ``HOLD`` after it, the autonomy
ceiling releases nothing of that kind there unless a person has approved one
since. Both are read from approval rows; nothing new is stored.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping, Optional

from sqlalchemy import or_, select, text

from core.auth.principals import SYSTEM_PRINCIPAL_ID
from core.auth.tool_principal import SYSTEM_UNDO
from core.ingestion.sample_alerts import practice_action_sql
from core.integrations.bindings import ever_carries, merged, shipped
from core.memory.recall_contract import EPISODIC_PROSE_CAP, bounded_prose
from core.response.containment import CEILING_APPROVER
from core.response.proposal_targets import (
    _UPN,
    DONE_STATE,
    TARGET_RULES,
    UNDONE_STATE,
    _agent,
    _domain,
    _grant,
    _host,
    _ip,
    _is_ip,
    _request,
    _tool,
    _user,
    _workload,
    grant_identity,
    request_key,
    request_target,
    tool_scope,
    workload_key,
    workload_target,
)
from core.storage.models import ApprovalAction as ApprovalActionRow
from core.time import utcnow

logger = logging.getLogger(__name__)

# How long a person's reversal holds that kind on that target.
HOLD = timedelta(days=7)
# Deciders that are not a person: a run's own withdrawal, expiry, settle-on-close,
# the sign-in stop, and the ceiling. A run's own direct call is ``run <id>`` and
# an ``agent:`` name is an agent's (both prefixes, see ``by_person``).
_NOT_PEOPLE = frozenset({"agent", "system", CEILING_APPROVER})


class PersonHold(str):
    """A refusal this hold made, so ``_release`` can say it on the case."""


def by_person(name: Optional[str], principal_id: Optional[str]) -> bool:
    if not name or name in _NOT_PEOPLE or name.startswith(("agent:", "run ")):
        return False
    return principal_id not in ("system",) and not (principal_id or "").startswith(
        "agent:"
    )


def _when(at: Optional[datetime]) -> str:
    return at.strftime("%Y-%m-%d %H:%M UTC") if at else "an unknown time"


def note_key(kind: str, target: Optional[str]) -> Optional[str]:
    """The target's entity key by its shape, or None (a network, an unknown kind)."""
    t = (target or "").strip()
    shape = TARGET_RULES.get(kind, (0, None))[1]
    if not t or shape is None:
        return None
    if shape is _agent:
        key = t  # already the agent's key, prefix included (#5815)
    elif shape is _tool:
        # A tool has no key of its own: the scope's agent, or no note (#6229).
        key = tool_scope(t)
        if key is None:
            return None
    elif shape is _grant:
        # The identity's own key, as _user keys it, so its history carries it (#6585).
        identity = grant_identity(t)
        if identity is None:
            return None
        key = f"{'email' if _UPN.fullmatch(identity) else 'user'}:{identity}"
    elif shape is _workload:
        # The workload's own key, under any policy (#7554).
        key = workload_key(t)
        if key is None:
            return None
    elif shape is _request:
        # A rule on a host: the host's own key (#7680); an expression has none.
        key = request_key(t)
        if key is None:
            return None
    elif _is_ip(t) and shape in (_host, _ip):
        key = f"ip:{t}"
    elif shape is _host:
        key = f"host:{t}"
    elif shape is _domain:
        key = f"domain:{t}"
    elif shape is _user:
        key = f"{'email' if _UPN.fullmatch(t) else 'user'}:{t}"
    else:
        return None
    from core.memory.notes import NoteError, entity_key_of

    try:
        return entity_key_of(key)
    except NoteError:
        return None


def _run_of(row: ApprovalActionRow) -> Optional[str]:
    return row.workflow_run_id or (row.parameters or {}).get("run_id")


def write_reversal_note(
    session,
    row: ApprovalActionRow,
    *,
    by: str,
    principal_id: Optional[str],
    reason: Optional[str],
) -> None:
    """The note for a person's rejection of ``row``. Never raises: a savepoint
    keeps a failed insert from failing the decision."""
    from core.memory.notes import write_note

    try:
        if row.action_type not in DONE_STATE or not by_person(by, principal_id):
            return
        if (row.parameters or {}).get("undoes"):
            return  # rejecting a held undo keeps the act: no reversal of it
        key = note_key(row.action_type, row.target)
        if key is None:
            return
        run = _run_of(row)
        proposed = f"proposed by run {run}" if run else "proposed by no run"
        said = (
            f"{by} rejected {row.action_type} on {row.target} on "
            f"{_when(utcnow())} ({row.action_id}, {proposed})."
        )
        from core.response.approval_service import unanswered_start

        if earlier := unanswered_start(row.execution_result):
            # Rejected before any answer: the tool may hold the act already (#6977).
            said += (
                f" An earlier attempt, set going at {earlier.get('started_at')}, has"
                " no recorded answer and may have reached the tool."
            )
        said += (
            f" Reason: {reason.strip()}"
            if (reason or "").strip()
            else (" No reason was given.")
        )
        with session.begin_nested():
            write_note(
                session,
                entity_key=key,
                statement=said,
                written_by=by,
                actor=principal_id or by,
            )
    except Exception:  # noqa: BLE001 — the decision stands without its note
        logger.exception("reversal note on %s not written", row.action_id)


def write_undo_note(
    session, original: ApprovalActionRow, undo: ApprovalActionRow, read_at: datetime
) -> None:
    """The note for a person's undo the tool has confirmed (#6884), in the
    transaction that records the confirmation. Vigil is its writer, never the
    person or whoever's read saw the confirmation. Never raises."""
    from core.memory.notes import write_note

    try:
        if original.action_type not in DONE_STATE or not by_person(
            undo.approved_by, undo.approved_by_principal_id
        ):
            return  # Vigil's own undo writes no note
        key = note_key(original.action_type, original.target)
        if key is None:
            return
        verb = UNDONE_STATE.get(original.action_type, "undid")
        run = _run_of(original)
        proposed = f"proposed by run {run}" if run else "proposed by no run"
        approved = (
            "the autonomy ceiling carried it out"
            if original.approved_by == CEILING_APPROVER
            else f"{original.approved_by or 'a person'} approved it"
        )
        vendor = (undo.execution_result or {}).get("vendor")
        asked, read = _when(undo.approved_at), _when(read_at)
        head = (
            f"{undo.approved_by} asked for {original.target} to be {verb} on {asked}; "
            f"{vendor or 'the security tool'} reported it {verb}"
            + (f", read by Vigil on {read}" if read != asked else "")
            + f", undoing {original.action_type} {original.action_id} "
            f"({proposed}; {approved})."
        )
        said = (reason_of(undo) or "").strip()
        if not said:
            tail = " No reason was given."
        else:
            # The facts above never give way to the reason: it is what is cut.
            room = EPISODIC_PROSE_CAP - len(head) - len(" Reason: ")
            said = bounded_prose(said, 10**6).strip()
            if len(said) > room:
                said = said[: max(room - len(_CUT), 0)] + _CUT
            tail = f" Reason: {said}"
        with session.begin_nested():
            write_note(
                session,
                entity_key=key,
                statement=head + tail,
                written_by=SYSTEM_UNDO.username,
                actor=SYSTEM_PRINCIPAL_ID,
            )
    except Exception:  # noqa: BLE001 — the confirmation stands without its note
        logger.exception("undo note on %s not written", original.action_id)


_CUT = " … [reason cut]"


def reason_of(undo: ApprovalActionRow) -> Optional[str]:
    """The person's reason on an undo row, after "<name> undid <id>: "."""
    said = undo.reason or ""
    prefix = f"{undo.approved_by} undid {(undo.parameters or {}).get('undoes')}: "
    return said[len(prefix) :] if said.startswith(prefix) else None


# ---- The hold ---------------------------------------------------------------


def _kind_of_act(tool: str) -> Optional[str]:
    return ever_carries(tool)


def _held_on(rows: list, kind: str) -> Optional[str]:
    """Why the newest person's reversal in ``rows`` (one target, oldest first)
    still holds, or None when there is none or a person approved since."""
    reversal = None
    for row in rows:
        if not by_person(row.approved_by, row.approved_by_principal_id):
            continue
        undoes = (row.parameters or {}).get("undoes")
        if undoes and row.status == "rejected":
            continue  # a held undo a person rejected: neither a reversal nor a lift
        if row.status == "rejected" or undoes:
            reversal = row
        # An accepted row is a recorded acceptance, nothing Vigil ran: not a lift.
        elif row.status in ("approved", "executed", "failed") and reversal is not None:
            reversal = None  # a person approved it since: the lift
    if reversal is None:
        return None
    until = f"until {_when(reversal.approved_at + HOLD)} only a person may take it there again"
    if not (reversal.parameters or {}).get("undoes"):
        why = reversal.rejection_reason
        return PersonHold(
            f"{reversal.approved_by} rejected {kind} on {reversal.target} on "
            f"{_when(reversal.approved_at)} "
            f"({why.strip() if (why or '').strip() else 'no reason given'}); {until}"
        )
    # The person's request, and only what is known of it (#6884): never whether
    # the host is isolated now, nor that this request freed it.
    done = UNDONE_STATE.get(kind, "undid")
    confirmed = (reversal.execution_result or {}).get("state") == done and (
        reversal.status == "executed"
    )
    if confirmed:
        outcome = "the tool confirmed it"
    elif reversal.status == "failed":
        outcome = "it failed"
    else:
        outcome = "it is not confirmed"
    later = ""
    if not confirmed:
        # Vigil's own undo of the same act, once the tool has confirmed it.
        own = [
            r
            for r in rows
            if (r.parameters or {}).get("undoes")
            == (reversal.parameters or {}).get("undoes")
            and not by_person(r.approved_by, r.approved_by_principal_id)
            and r.status == "executed"
            and (r.execution_result or {}).get("state") == done
        ]
        if own:
            at = (own[-1].execution_result or {}).get("read_at") or own[-1].executed_at
            if isinstance(at, str):
                at = datetime.fromisoformat(at)
            later = f", and Vigil undid the act later (confirmed {_when(at)})"
    why = reason_of(reversal)
    return PersonHold(
        f"{reversal.approved_by} asked for {kind} on {reversal.target} to be "
        f"{done} on {_when(reversal.approved_at)}; {outcome}{later} "
        f"({why.strip() if (why or '').strip() else 'no reason given'}); {until}"
    )


def _tool_vendor_id(tool: str, args: Optional[Mapping[str, Any]]) -> Optional[str]:
    """The vendor ID a ``block_tool`` call records, ``<server>/<tool>`` with
    ``@<identity>`` when scoped, read from its own arguments (#6229)."""
    found = merged().get(tool) or shipped().get(tool)
    entry = found.carrier if found else None
    if not entry or not args or not isinstance(args.get(entry["id_arg"]), str):
        return None
    scope = args.get(entry["scope_arg"]) if entry.get("scope_arg") else None
    if isinstance(scope, int) and not isinstance(scope, bool):
        scope = str(scope)  # a rule id sent as a number (#7680)
    key = args[entry["id_arg"]]
    return f"{key}@{scope}" if isinstance(scope, str) and scope else key or None


def reversal_held(
    tool: str,
    values: Iterable[str],
    args: Optional[Mapping[str, Any]] = None,
    *,
    kind: Optional[str] = None,
) -> Optional[str]:
    """Why an act a person reversed on this target is left for a person, or None.

    ``tool`` must be a containment act; ``values`` are the call's exact string
    arguments. Rows that can't be read hold the act. A ``block_agent`` or
    ``slow_agent`` row also counts on the identity it acted on (its vendor ID),
    so another agent key that resolves to the same identity is held too
    (#5815). A ``block_tool`` row counts on its vendor ID when ``args`` name the
    same tool and identity, so a direct call with no target is held too (#6229).
    ``kind`` names an act no tool carries (``open_fix``, #6587). A
    ``contain_workload`` row counts on its workload alone, so a Release under
    one policy holds the same workload under any other (#7554).
    """
    kind = kind or _kind_of_act(tool)
    if kind is None:
        return None
    targets = sorted({v for v in values if isinstance(v, str) and v})
    workload = kind == "contain_workload"

    def same(t: str) -> str:
        # The key a row or value is held on: a workload drops its @<policy>.
        found = workload_target(t) if workload else None
        return found[0] if found else t

    if workload:
        targets = sorted({f[0] for t in targets if (f := workload_target(t))})
    elif kind == "block_request" and request_target(
        carried := _tool_vendor_id(tool, args)
    ):
        # A direct call names its rule's <host>@<id> only through its arguments.
        targets = sorted({*targets, carried})
    if not targets:
        return None
    from core.storage.unit_of_work import unit_of_work

    if kind in ("block_agent", "slow_agent"):
        by_vendor = set(targets)
    elif kind == "block_tool":
        by_vendor = {_tool_vendor_id(tool, args)} - {None}
    else:
        by_vendor = set()
    vendor_id = ApprovalActionRow.execution_result["vendor_id"].astext
    via: dict[str, dict] = {}  # a linked bare value -> the link that brought it
    try:
        if kind not in ("block_agent", "slow_agent", "block_tool"):
            # Links in force widen the targets (#6583); a refused one never holds.
            # An agent is never linked, so its vendor paths stay as they are.
            from core.memory.entity_links import linked

            asked = {k: t for t in targets if (k := note_key(kind, t))}
            for link in linked(asked, now_only=True) if asked else []:
                bare = link["linked_key"].partition(":")[2]
                if link["refused"] or not bare or bare in targets or bare in via:
                    continue
                via[bare] = {**link, "value": asked.get(link["key"], link["key"])}
        matched = ApprovalActionRow.target.in_(targets + sorted(via))
        if workload:
            # DNS-1123 names hold no % or _, so the pattern is literal.
            matched = or_(
                matched,
                *(
                    ApprovalActionRow.target.like(f"{w}@%")
                    for w in targets + sorted(via)
                ),
            )
        with unit_of_work() as session:
            rows = (
                session.execute(
                    select(ApprovalActionRow)
                    .where(
                        ApprovalActionRow.action_type == kind,
                        (
                            or_(matched, vendor_id.in_(by_vendor))
                            if by_vendor
                            else matched
                        ),
                        ApprovalActionRow.approved_at >= utcnow() - HOLD,
                        # A decision on practice data holds nothing (#7216).
                        text("NOT " + practice_action_sql()),
                    )
                    .order_by(ApprovalActionRow.approved_at.asc())
                )
                .scalars()
                .all()
            )
            by_target: dict[str, list] = {}
            for row in rows:
                keys = {same(row.target)} & (set(targets) | set(via))
                vid = str((row.execution_result or {}).get("vendor_id") or "")
                if vid in by_vendor:
                    keys.add(vid)
                for key in keys:
                    by_target.setdefault(key, []).append(row)
            for target in sorted(set(targets) | by_vendor) + sorted(via):
                if held := _held_on(by_target.get(target, []), kind):
                    if link := via.get(target):
                        from core.memory.entity_links import said_by

                        held = PersonHold(
                            f"{held}; {target} is linked to {link['value']} "
                            f"by {said_by(link)}"
                        )
                    return held
    except Exception as exc:  # noqa: BLE001 — no answer is not permission
        logger.error("earlier decisions not read; act held: %s", exc)
        return PersonHold(
            f"a person's earlier decisions on this target could not be read "
            f"({type(exc).__name__})"
        )
    return None
