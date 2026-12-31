"""One autonomy ceiling (#2918).

The stored row is ``autonomy.ceiling``. Read is always on. Write of Vigil's
own records and propose are on unless ``stopped``. The act flags are off until a person
raises them. ``DAEMON_FORCE_APPROVAL`` and ``DAEMON_AUTO_RESPONSE`` can only
force the effective act flags off. Four-eyes is enforced where an approval
is recorded, in ``ApprovalService.approve_action`` (#2932).
An unbound caller is not denied here; the HTTP gates are the permission
checks on the routes, and ``/internal/tools/invoke`` refuses a tool call that
names nobody.

Each outside tool also has one stored effect class (#3304), read here by every
caller that decides whether a tool call needs an approval.

Each investigate-kind workflow may carry its own tier in the same row (#3624):
``act`` or ``assist`` replaces the fleet's ``act_reversible`` for its runs. A
person raises it with an agreement floor; Vigil drops it to ``assist`` when a
person's closure takes its agreement below that floor, or when the Wilson lower
bound on its sampled false closes sits above the complement of that floor.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field, replace
from datetime import timedelta
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, Optional

from sqlalchemy import event, select, text
from sqlalchemy.orm import Session

from core.config import Settings, get_settings
from core.response.config import (
    applied_intent,
    applied_values,
    managed_widening,
    settle_pending,
)
from core.response.effect_classes import (  # noqa: F401 - re-exported
    EFFECT_CLASSES,
    IRREVERSIBLE,
    READ,
    READ_UNVERIFIED,
    REVERSIBLE,
)
from core.response.effect_classes import loosens as _loosens
from core.storage import config_service as config_store
from core.storage.connection import get_db_session
from core.storage.models import (
    Finding,
    SystemConfig,
    ToolEffectClass,
    WorkflowRun,
    case_findings,
)
from core.storage.unit_of_work import unit_of_work
from core.time import utcnow

logger = logging.getLogger(__name__)

CEILING_KEY = "autonomy.ceiling"
ACT = "act"
ASSIST = "assist"
TIERS = (ACT, ASSIST)
AGREEMENT_WINDOW = timedelta(days=30)
# The case lists a lowering records on the entry (``counted``): what counted against it.
_COUNTED = ("disagreed", "false_closed")
RELEASED_PER_HOUR = 10
RELEASED_PER_HOUR_MAX = 1000


def _no_workflows() -> Mapping[str, dict]:
    return MappingProxyType({})


@dataclass(frozen=True)
class Ceiling:
    act_reversible: bool = False
    act_irreversible: bool = False
    stopped: bool = False
    # Latest stop. Cleared on resume. The id is the principal's (a person's
    # or a service account's user id).
    stopped_by: Optional[str] = None
    stopped_at: Optional[str] = None
    four_eyes: bool = False
    # workflow id -> {tier, floor, bar, evidence, by, at}. Absent follows the fleet.
    workflows: Mapping[str, dict] = field(default_factory=_no_workflows)
    # Declared crown jewels are left for a person (#5227). On unless stored off.
    hold_crown_jewels: bool = True
    # Step-score factors in force (#5277). On unless stored off; off is a loosening.
    confidence_precedent: bool = True
    confidence_blind_spots: bool = True
    confidence_run_quality: bool = True
    # Factors added by #5387. Off unless stored on (epic #5385 decision 1).
    confidence_proven_detection: bool = False
    confidence_detector_score: bool = False
    confidence_seen_before: bool = False
    # Added by #5782. Off unless stored on, as the three above.
    confidence_rule_guide: bool = False
    # Added by #7709. Off unless stored on, as the four above.
    confidence_outside_influence: bool = False
    # Proposals the ceiling releases in any 60 minutes (#5274). 0 releases none.
    released_per_hour: int = RELEASED_PER_HOUR
    # Vigil applies a model card itself, and undoes it when the follow-up reads
    # worse (#6062). Off unless stored on; on is the loosening.
    auto_model_changes: bool = False
    # Vigil applies a procedure card itself (#7755). On unless stored off: a
    # procedure makes read calls only.
    auto_procedures: bool = True
    # Agent runs read tool output through the guarded reader (#7700). Off unless
    # stored on for now; off is a loosening, governed as a factor's off is.
    guarded_reader: bool = False


# Ceiling attribute -> INTENT.md key for each step-score factor switch (#5277).
CONFIDENCE_SWITCHES = {
    "confidence_precedent": "confidence.precedent",
    "confidence_blind_spots": "confidence.blind_spots",
    "confidence_run_quality": "confidence.run_quality",
    "confidence_proven_detection": "confidence.proven_detection",
    "confidence_detector_score": "confidence.detector_score",
    "confidence_seen_before": "confidence.seen_before",
    "confidence_rule_guide": "confidence.rule_guide",
    "confidence_outside_influence": "confidence.outside_influence",
}

# INTENT.md key of the ceiling's automatic model changes switch (#6062).
AUTO_MODEL_CHANGES = "act.auto_model_changes"
# INTENT.md key of the ceiling's automatic procedures switch (#7755).
AUTO_PROCEDURES = "act.auto_procedures"

# INTENT.md key of the guarded reader switch (#7700). Not a step-score factor.
GUARDED_READER = "agent.guarded_reader"

# Ceiling attribute -> INTENT.md key for each switch governed as a factor is:
# on is the tighter value, off a person's loosening.
ON_TIGHTER_SWITCHES = {**CONFIDENCE_SWITCHES, "guarded_reader": GUARDED_READER}

# Switches a stored row without the key reads as on; the rest read off.
_ON_UNLESS_STORED = frozenset(
    ("confidence_precedent", "confidence_blind_spots", "confidence_run_quality")
)


def factors_in_force(ceiling: Ceiling) -> list[str]:
    """The step-score factors switched on, in rule order."""
    return [
        key.split(".", 1)[1]
        for attr, key in CONFIDENCE_SWITCHES.items()
        if getattr(ceiling, attr)
    ]


@dataclass(frozen=True)
class CeilingView:
    """What the console API returns.

    The act flags and ``four_eyes`` are the stored ceiling. Effective act is
    off while ``stopped`` or ``environment_locked``. Read stays on while
    stopped; write and propose follow ``stopped`` only.
    """

    act_reversible: bool
    act_irreversible: bool
    stopped: bool
    read: bool
    write: bool
    propose: bool
    environment_locked: bool
    four_eyes: bool


class CeilingRefusal(Exception):
    """A ceiling write the caller is not allowed to store."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


class CeilingWriteError(Exception):
    """The ceiling row was not stored."""


def _flag(value: Any) -> bool:
    return value if isinstance(value, bool) else False


def _on(value: Any) -> bool:
    """A missing or non-boolean value reads on: the reverse of ``_flag``."""
    return value if isinstance(value, bool) else True


def _cap(value: Any) -> int:
    """A whole number in 0..RELEASED_PER_HOUR_MAX; anything else reads as the default."""
    if isinstance(value, int) and not isinstance(value, bool):
        if 0 <= value <= RELEASED_PER_HOUR_MAX:
            return value
    return RELEASED_PER_HOUR


def _text(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def environment_locks_act(settings: Optional[Settings] = None) -> bool:
    """Force-approval, or auto-response turned off, beats a stored act flag.

    Neither variable can turn an act flag on. ``DAEMON_AUTO_RESPONSE`` defaults
    to true, which is not a grant. An applied INTENT.md ``respond.auto_response:
    false`` locks too; a declared true never clears the env lock.
    """
    settings = get_settings() if settings is None else settings
    return (
        bool(settings.daemon_force_approval)
        or not bool(settings.daemon_auto_response)
        or applied_values().get("respond.auto_response") is False
    )


def _workflow_entries(value: Any) -> Mapping[str, dict]:
    """Entries with a known tier; anything else follows the fleet."""
    if not isinstance(value, dict):
        return _no_workflows()
    return MappingProxyType(
        {
            str(wid): dict(entry)
            for wid, entry in value.items()
            if isinstance(entry, dict) and entry.get("tier") in TIERS
        }
    )


def _parse(value: Any) -> Ceiling:
    if not isinstance(value, dict):
        return Ceiling()
    return Ceiling(
        act_reversible=_flag(value.get("act_reversible")),
        act_irreversible=_flag(value.get("act_irreversible")),
        stopped=_flag(value.get("stopped")),
        stopped_by=_text(value.get("stopped_by")),
        stopped_at=_text(value.get("stopped_at")),
        four_eyes=_flag(value.get("four_eyes")),
        workflows=_workflow_entries(value.get("workflows")),
        hold_crown_jewels=_on(value.get("hold_crown_jewels")),
        **{
            attr: (_on if attr in _ON_UNLESS_STORED else _flag)(value.get(attr))
            for attr in ON_TIGHTER_SWITCHES
        },
        released_per_hour=_cap(value.get("released_per_hour")),
        auto_model_changes=_flag(value.get("auto_model_changes")),
        auto_procedures=_on(value.get("auto_procedures")),
    )


def read_stored_ceiling() -> tuple[Ceiling, bool]:
    """The stored row. ``(defaults, False)`` when the key is absent.

    Raises when the read fails. A missing row is the seeded off state, not Act.
    """
    value = config_store.get_config_service().read_system_config(CEILING_KEY)
    if value is None:
        return Ceiling(), False
    return _parse(value), True


def read_ceiling() -> Ceiling:
    stored, _found = read_stored_ceiling()
    return stored


def try_read_stored_ceiling() -> Optional[tuple[Ceiling, bool]]:
    """The stored row, or None when the read fails (act flags stay off)."""
    try:
        return read_stored_ceiling()
    except Exception as exc:  # noqa: BLE001
        logger.error("autonomy ceiling not read; act flags stay off: %s", exc)
        return None


def autonomy_permit(stored: Ceiling, run_id: Optional[str] = None) -> dict:
    """What lets a run no person started act, read now (#7012): a short string
    plus the limits that act. Kept on the action it released; never read back to
    decide anything."""
    workflow, read = _workflow_held(run_id)
    tier = workflow_tier(stored, workflow) if read else None
    limits = {
        "act_reversible": stored.act_reversible,
        "act_irreversible": stored.act_irreversible,
        "four_eyes": stored.four_eyes,
        "released_per_hour": stored.released_per_hour,
    }
    acts = [
        w
        for w, on in (
            ("reversible", limits["act_reversible"]),
            ("irreversible", limits["act_irreversible"]),
        )
        if on
    ]
    text = (
        f"Autonomy ceiling ({tier + ' tier' if tier else 'fleet setting'}): acts on "
        f"{' and '.join(acts) or 'nothing'}; four-eyes {'on' if stored.four_eyes else 'off'}; "
        f"up to {stored.released_per_hour} released per hour"
    )
    return {"text": text, "limits": limits}


def workflow_tier(stored: Ceiling, workflow_id: Optional[str]) -> Optional[str]:
    entry = stored.workflows.get(workflow_id) if workflow_id else None
    return entry.get("tier") if entry else None


def stored_act(
    stored: Ceiling, effect: Optional[str], workflow_id: Optional[str]
) -> bool:
    """Whether the stored row lets a run of ``workflow_id`` take ``effect``.

    Stop and the environment lock are not read here. A workflow's tier replaces
    the fleet's ``act_reversible``; ``irreversible`` always needs the fleet's
    ``act_irreversible`` and never runs under ``assist``.
    """
    tier = workflow_tier(stored, workflow_id)
    if effect == REVERSIBLE:
        return stored.act_reversible if tier is None else tier == ACT
    if effect == IRREVERSIBLE:
        return stored.act_irreversible and tier != ASSIST
    return False


def effective_act(
    stored: Ceiling,
    effect: Optional[str],
    workflow_id: Optional[str] = None,
    settings: Optional[Settings] = None,
) -> bool:
    """The one answer to "may this run act": stop and the lock beat every tier."""
    if stored.stopped or environment_locks_act(settings):
        return False
    return stored_act(stored, effect, workflow_id)


def workflow_of(run_id: Optional[str]) -> Optional[str]:
    """The workflow behind a run, or None (no workflow: the fleet applies).

    Raises when the read fails: an unknown workflow may be on Assist, so the
    caller holds rather than falling back to the fleet flags.
    """
    if not run_id:
        return None
    with unit_of_work() as session:
        return session.execute(
            select(WorkflowRun.workflow_id).where(WorkflowRun.run_id == run_id)
        ).scalar()


def _workflow_held(run_id: Optional[str]) -> tuple[Optional[str], bool]:
    """``(workflow, read)``; ``read`` is False when the lookup failed."""
    try:
        return workflow_of(run_id), True
    except Exception as exc:  # noqa: BLE001 — no answer is not permission
        logger.error("workflow of run %s not read; act held: %s", run_id, exc)
        return None, False


Values = Iterable[str] | Callable[[], Iterable[str]]


def crown_jewel_held(
    values: Values,
    stored: Ceiling,
    *,
    exact: bool = False,
    action_type: Optional[str] = None,
) -> Optional[str]:
    """Why an act naming a declared crown jewel or OT machine is left for a
    person, or None (#5227, #7205); and a ``mark_ip`` on a declared proxy, VPN,
    router or firewall's address (#7597), which ``action_type`` names.

    ``values`` are Entity Keys or argument values, or a callable read only once
    a site is declared. None while the hold is off or no site is declared. A
    site that has never been read, or values that can't be read, hold the act.
    """
    if not stored.hold_crown_jewels:
        return None
    from core import site

    try:
        row = site.applied_site(strict=True)
        if not site.declared(row):
            return None
        named = list(
            dict.fromkeys(
                v
                for v in (values() if callable(values) else values)
                if isinstance(v, str)
            )
        )
        jewel, link = site.crown_jewel(named, row, exact=exact), None
        if jewel is None:
            jewel, link = _linked_jewel(named, row, exact=exact)
        # A declared OT role is held like a crown jewel (#7205); links stay jewel-only.
        ot = site.ot_role(named, row, exact=exact) if jewel is None else None
        # A mark on a shared exit moves everyone behind it (#7597): held, not refused.
        exit_ = (
            site.shared_exit_role(named, row, exact=exact)
            if action_type == "mark_ip" and jewel is None and ot is None
            else None
        )
    except Exception as exc:  # noqa: BLE001 — no answer is not permission
        logger.error("crown jewels not checked; act held: %s", exc)
        return f"declared crown jewels could not be checked ({type(exc).__name__})"
    if exit_ is not None:
        from core.response.reversals import PersonHold

        # Said on the case, as a person's reversal is.
        return PersonHold(
            f"{exit_['name']}: {exit_['value']} is a declared shared exit "
            f"({exit_.get('file')}:{exit_.get('line')}, revision "
            f"{exit_.get('revision')}, matched by {exit_.get('matched_by')})"
        )
    hit = jewel or ot
    if hit is None:
        return None
    # A pattern match still holds, but says so: a person judges a fitted name.
    selector = hit.get("matched_by") or ""
    by = f", matched by pattern {selector}" if "*" in selector else ""
    if jewel is None:
        return (
            f"{hit['name']}: {hit['value']} is a declared OT machine "
            f"({hit.get('file')}:{hit.get('line')}, revision {hit.get('revision')}{by})"
        )
    reason = (
        f"{jewel['name']} is a declared crown jewel "
        f"({jewel.get('file')}:{jewel.get('line')}, revision {jewel.get('revision')}{by})"
    )
    if link:
        from core.memory.entity_links import said_by

        reason += f", linked to {link['value']} by {said_by(link)}"
    return reason


def _linked_jewel(
    values: list[str], row: dict, *, exact: bool
) -> tuple[Optional[dict], Optional[dict]]:
    """The crown jewel a link in force joins one of ``values`` to, with that
    link (#6583). A refused link never holds; a link only adds a hold. Raises
    when the links can't be read, so the caller holds."""
    from core import site
    from core.memory.entity_links import linked

    asked: dict[str, str] = {}
    for value in values:
        for key in site._value_keys(value)[0]:
            if key:
                asked.setdefault(key, value)
    if not asked:
        return None, None
    for link in linked(asked, now_only=True):
        if link["refused"]:
            continue
        jewel = site.crown_jewel([link["linked_key"]], row, exact=exact)
        if jewel:
            return jewel, {**link, "value": asked.get(link["key"], link["key"])}
    return None, None


# The Entity Key kinds each containment's target is compared as (#7711).
_TARGET_KINDS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "isolate_host": ("host",),
        "disable_user": ("user", "email"),
        "revoke_session": ("user", "email"),
        "block_ip": ("ip",),
        "mark_ip": ("ip",),
        "block_domain": ("domain",),
        "quarantine_file": ("hash",),
        "block_agent": ("agent",),
        "slow_agent": ("agent",),
        "contain_workload": ("workload",),
    }
)
_NOT_CHECKED: Mapping[str, str] = MappingProxyType(
    {
        "block_tool": "no finding names a tool",
        "revoke_grant": "no finding names a grant",
        "block_request": "its host is a listed application, checked at entry",
        "open_fix": "a fix's cloud resource is checked against its failing control",
        "custom": "a custom action names no kind of target",
    }
)
CONTAINMENT_KINDS = frozenset(_TARGET_KINDS) | frozenset(_NOT_CHECKED)


def _target_keys(action_type: str, target: str) -> tuple[list[str], Optional[str]]:
    """``(keys, None)``: the target minted as each kind it is compared as; or
    ``([], reason)`` when its form is one no finding names."""
    import ipaddress

    from core.memory.entity_keys import entity_key, normalise_key
    from core.response.proposal_targets import _HASH, workload_key

    t = (target or "").strip()
    if action_type in ("block_ip", "mark_ip") and "/" in t:
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            return [], "not an address"
        if net.num_addresses > 1:
            return [], "a network prefix names no one address"
        t = str(net.network_address)
    if action_type == "quarantine_file" and not _HASH.fullmatch(t):
        return [], "a file path, which no finding names as a hash"
    if action_type in ("block_agent", "slow_agent"):
        keys = [normalise_key(t if t.lower().startswith("agent:") else f"agent:{t}")]
    elif action_type == "contain_workload":
        keys = [normalise_key(workload_key(t) or "")]
    else:
        keys = [entity_key(kind, t) for kind in _TARGET_KINDS[action_type]]
    keys = [k for k in keys if k]
    return (keys, None) if keys else ([], "the target mints no Entity Key")


def _folded(key: str) -> str:
    """A host's short name or an account's local part, for the fold signal only."""
    kind, _, value = key.partition(":")
    if kind == "host":
        return value.split(".", 1)[0]
    if kind in ("user", "email"):
        return value.rsplit("\\", 1)[-1].split("@", 1)[0]
    return value


def target_named(
    action_type: str, target: str, case_id: Optional[str]
) -> dict[str, Any]:
    """Whether a containment's target is named in its case's telemetry findings
    (#7711): ``named``, ``not_named``, ``unknown`` (they name nothing of that
    kind) or ``not_applicable`` with a reason. Records counts, never another
    case's or finding's id. Holds nothing; raises when a read fails."""
    from core.memory.entity_keys import entity_key, finding_entity_keys
    from core.memory.entity_links import linked, said_by
    from core.memory.source_tier import (
        InvestigationKind,
        SourceTier,
        resolve_source_tier,
    )

    kinds = _TARGET_KINDS.get(action_type)
    if kinds is None:
        why = _NOT_CHECKED.get(action_type, "not a containment")
        return {"result": "not_applicable", "reason": why}
    out: dict[str, Any] = {"kind": "|".join(kinds)}
    if not case_id:
        return {**out, "result": "not_applicable", "reason": "no case"}
    keys, why = _target_keys(action_type, target)
    if why:
        return {**out, "result": "not_applicable", "reason": why}
    out["key"] = keys[0]
    query = (
        select(Finding.entity_context, Finding.ip_addresses, Finding.data_source)
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .where(case_findings.c.case_id == case_id)
    )
    with unit_of_work() as session:
        rows = session.execute(query).all()
    telemetry: list[dict] = []
    skipped = {"feed": 0, "not_evidence": 0}
    named: set[str] = set()
    for context, ips, source in rows:
        tier = resolve_source_tier(source or "", InvestigationKind.CASE)
        if tier is not SourceTier.TELEMETRY:
            skipped["feed" if tier is SourceTier.FEED else "not_evidence"] += 1
            continue
        telemetry.append({"entity_context": context})
        named.update(k for k in (entity_key("ip", ip) for ip in ips or []) if k)
    named.update(finding_entity_keys(telemetry))
    same = {k for k in named if k.partition(":")[0] in kinds}
    folded = {_folded(k) for k in same}
    out.update(
        named_of_kind=len(same),
        telemetry_read=len(telemetry),
        feed_skipped=skipped["feed"],
        not_evidence_skipped=skipped["not_evidence"],
        # A difference of form only (a short name, a local part): never a match.
        folds=any(_folded(k) in folded for k in keys),
    )
    if any(k in same for k in keys):
        return {**out, "result": "named"}
    if not same:
        return {**out, "result": "unknown"}
    refused = 0
    for link in linked(keys, now_only=True):
        if link["refused"]:
            refused += 1
        elif link["linked_key"] in named:
            return {
                **out,
                "result": "named",
                "through": link["linked_key"],
                "link_source": said_by(link),
            }
    return {
        **out,
        "result": "not_named",
        **({"links_refused": refused} if refused else {}),
    }


def target_named_stamp(
    action_type: str, target: str, case_id: Optional[str]
) -> dict[str, Any]:
    """:func:`target_named`, or ``unknown`` with the exception's type when a read
    fails: the check never fails a filing."""
    try:
        return target_named(action_type, target, case_id)
    except Exception as exc:  # noqa: BLE001 — recorded, never raised
        logger.warning("target of %s not checked: %s", action_type, exc)
        return {"result": "unknown", "error": type(exc).__name__}


def finding_keys(
    *, case_id: Optional[str] = None, finding_ids: Iterable[str] = ()
) -> list[str]:
    """The Entity Keys of a case's findings, or of the findings ``finding_ids`` name."""
    from core.memory.entity_keys import finding_entity_keys

    query = select(Finding.entity_context)
    if case_id:
        query = query.join(
            case_findings, case_findings.c.finding_id == Finding.finding_id
        ).where(case_findings.c.case_id == case_id)
    else:
        ids = [str(i) for i in finding_ids if i]
        if not ids:
            return []
        query = query.where(Finding.finding_id.in_(ids))
    with unit_of_work() as session:
        contexts = session.execute(query).scalars().all()
    return finding_entity_keys([{"entity_context": c} for c in contexts])


def finding_priorities(finding_ids: Iterable[str]) -> list[Optional[str]]:
    """The severity of each finding ``finding_ids`` names, as intake bands it."""
    ids = [str(i) for i in finding_ids if i]
    if not ids:
        return []
    with unit_of_work() as session:
        return list(
            session.execute(
                select(Finding.severity).where(Finding.finding_id.in_(ids))
            ).scalars()
        )


CLOSE_HELD = "autonomy does not let a model close cases on its own"


def workflow_bar(stored: Ceiling, workflow_id: Optional[str]) -> Optional[float]:
    """The workflow's bar (#5276): a step scoring under it waits for a person."""
    entry = stored.workflows.get(workflow_id) if workflow_id else None
    bar = (entry or {}).get("bar")
    if isinstance(bar, (int, float)) and not isinstance(bar, bool) and 0 <= bar <= 1:
        return float(bar)
    return None


class BarHeld(str):
    """The reason a step is held by its workflow's bar, carrying what was compared."""

    kind = "autonomy.bar.hold"
    workflow_id: str
    bar: float
    score: Optional[float]


def bar_held(
    stored: Ceiling, workflow_id: Optional[str], score: Optional[float]
) -> Optional[BarHeld]:
    """Why a step scoring ``score`` (None: unknown) is held by the bar, or None."""
    bar = workflow_bar(stored, workflow_id)
    if bar is None:
        return None
    known = isinstance(score, (int, float)) and not isinstance(score, bool)
    if known and score >= bar:
        return None
    said = f"scores {score:.2f}" if known else "has no known score"
    why = BarHeld(f"the step {said}, under the bar of {bar:.2f} on {workflow_id}")
    why.workflow_id, why.bar, why.score = workflow_id, bar, score if known else None
    return why


def priority_band(priority: Any) -> Optional[str]:
    """``priority`` trimmed and lowercased, or None when it is not a rated level."""
    from core.storage.intake_queue import intake_severity_band

    band = intake_severity_band(None, priority=priority)
    return None if band == "unknown" else band


def highest_priority(priorities: Iterable[Any]) -> Optional[str]:
    """The highest rated of ``priorities``, or None when none is rated."""
    from core.storage.intake_queue import SEVERITY_BANDS

    bands = [b for b in map(priority_band, priorities) if b]
    return min(bands, key=SEVERITY_BANDS.index) if bands else None


def workflow_cap(stored: Ceiling, workflow_id: Optional[str]) -> Optional[str]:
    """The workflow's cap (#5770): a case above it waits for a person."""
    entry = stored.workflows.get(workflow_id) if workflow_id else None
    return priority_band((entry or {}).get("max_priority"))


class CapHeld(str):
    """The reason a step is held by its workflow's cap, carrying what was compared."""

    kind = "autonomy.cap.hold"
    workflow_id: str
    cap: str
    priority: str


def cap_held(
    stored: Ceiling,
    workflow_id: Optional[str],
    priority: Any | Callable[[], Any],
) -> Optional[CapHeld]:
    """Why a case at ``priority`` (a callable is read only under a cap) is held, or None."""
    from core.storage.intake_queue import SEVERITY_BANDS

    cap = workflow_cap(stored, workflow_id)
    if cap is None:
        return None
    band = priority_band(priority() if callable(priority) else priority)
    if band and SEVERITY_BANDS.index(band) >= SEVERITY_BANDS.index(cap):
        return None
    said = f"priority {band} is above" if band else "priority unknown is unrated, above"
    why = CapHeld(f"{said} this workflow's cap ({cap})")
    why.workflow_id, why.cap, why.priority = workflow_id, cap, band or "unknown"
    return why


def lowers_capped(
    stored: Ceiling, workflow_id: Optional[str], before: Any, after: Any
) -> Optional[CapHeld]:
    """Why a run may not set a case at ``before`` to ``after`` (#5770), or None.

    Under a cap, a case above it or unrated may not be brought to the cap or under.
    """
    held = cap_held(stored, workflow_id, before)
    if held and not cap_held(stored, workflow_id, after):
        return held
    return None


def record_hold(
    why: "BarHeld | CapHeld",
    step: str,
    case_id: Optional[str],
    run_id: Optional[str],
) -> None:
    """One trail entry of ``why.kind`` for a step the bar or cap held. Never raises."""
    from core.audit import trail
    from core.response.step_confidence import RULE_VERSION

    if isinstance(why, CapHeld):
        detail = {"cap": why.cap, "priority": why.priority}
    else:
        detail = {"score": why.score, "bar": why.bar, "rule_version": RULE_VERSION}
    try:
        trail.append_or_hold(
            {
                trail.ACTION: why.kind,
                trail.ACTOR: trail.SYSTEM,
                trail.OUTCOME: trail.OUTCOME_DONE,
                "step": step,
                "case_id": case_id,
                "run_id": run_id,
                "workflow_id": why.workflow_id,
                **detail,
            },
            actor_text=trail.SYSTEM,
        )
    except Exception:  # noqa: BLE001
        logger.exception("%s on run %s not recorded", why.kind, run_id)


def close_held(
    run_id: Optional[str],
    keys: Values = (),
    score: Optional[float] = None,
    priority: Any | Callable[[], Any] = None,
) -> Optional[str]:
    """Why a model's close of a case is held, or None when it may close (#4819).

    Closing is a reversible act: it passes only where the run's workflow, or
    with no workflow (chat, an /mcp caller) the fleet, may act on its own, and
    then only when the case's ``keys`` name no declared crown jewel (#5227).
    Then a workflow with a cap holds a close of a case whose ``priority`` (a
    callable is read only under a cap) is above it or unrated (#5770); that
    reason is a :class:`CapHeld`. Last, a workflow with a bar holds a close
    whose step ``score`` is under it or unknown (#5276); that reason is a
    :class:`BarHeld`. With no run there is no workflow and so no cap or bar. A
    ceiling that can't be read holds the close.
    """
    try:
        stored = read_ceiling()
        workflow_id = workflow_of(run_id)
        if effective_act(stored, REVERSIBLE, workflow_id):
            # No keys (the production report's status read) never reads the site.
            jewel = crown_jewel_held(keys, stored) if keys else None
            return (
                jewel
                or cap_held(stored, workflow_id, priority)
                or bar_held(stored, workflow_id, score)
            )
        return CLOSE_HELD
    except Exception as exc:  # noqa: BLE001 — no answer is not permission
        logger.exception("autonomy not read; close for run %s held", run_id)
        return f"the autonomy setting could not be read ({type(exc).__name__})"


def close_authority(run_id: Optional[str]) -> Optional[dict[str, Any]]:
    """What let a model close a case on its own, for its trail entry (#7003).

    The run's workflow and its tier when the workflow has one, else the fleet's
    ``act_reversible``; the run beside either. Read again here, so
    ``close_held``'s falsy "allowed" stays as it is. None when unread.
    """
    try:
        stored = read_ceiling()
        workflow_id = workflow_of(run_id)
    except Exception:  # noqa: BLE001 — the close stands; the entry says not recorded
        logger.exception("autonomy not read; close authority for run %s", run_id)
        return None
    tier = workflow_tier(stored, workflow_id)
    authority: dict[str, Any] = (
        {"setting": "workflow", "workflow_id": workflow_id, "tier": tier}
        if tier is not None
        else {"setting": "fleet", "act_reversible": stored.act_reversible}
    )
    if run_id:
        authority["run_id"] = run_id
    return authority


def ceiling_view(stored: Ceiling, settings: Optional[Settings] = None) -> CeilingView:
    return CeilingView(
        act_reversible=stored.act_reversible,
        act_irreversible=stored.act_irreversible,
        stopped=stored.stopped,
        read=True,
        write=not stored.stopped,
        propose=not stored.stopped,
        environment_locked=environment_locks_act(settings),
        four_eyes=stored.four_eyes,
    )


def _labels(ids: set) -> dict[str, str]:
    """Principal id to its label; blank or erased labels are left out."""
    if not ids:
        return {}
    with get_db_session() as session:
        rows = session.execute(
            text(
                "SELECT principal_id, label FROM public.principals "
                "WHERE principal_id = ANY(:ids)"
            ),
            {"ids": list(ids)},
        ).all()
    return {pid: label.strip() for pid, label in rows if label and label.strip()}


def ceiling_read() -> dict[str, Any]:
    """The ceiling as ``GET /api/v1/autonomy`` and the MCP tool return it.

    Each workflow entry gains ``by_label``, the principal's name read now (#3642).
    A stop names ``stopped_by`` the same way. ``held`` is the approved outside
    actions that stop is still holding.
    """
    stored = read_ceiling()
    named = {
        e.get("by")
        for e in stored.workflows.values()
        if e.get("by") not in (None, "system")
    }
    if stored.stopped_by not in (None, "system"):
        named.add(stored.stopped_by)
    labels = _labels(named)
    # approval_service imports this module; a top-level import cycles.
    from core.response.approval_service import held_for_ceiling

    return {
        **vars(ceiling_view(stored)),
        "stopped_by": stored.stopped_by,
        "stopped_at": stored.stopped_at,
        "stopped_by_label": (
            labels.get(stored.stopped_by) if stored.stopped_by else None
        ),
        # ``counted`` names cases, some of which this reader may not read: it stays off the wire.
        "workflows": {
            wid: {
                **{k: v for k, v in entry.items() if k != "counted"},
                "by_label": labels.get(entry.get("by")),
            }
            for wid, entry in stored.workflows.items()
        },
        "held": held_for_ceiling(),
        "hold_crown_jewels": stored.hold_crown_jewels,
        "crown_jewels": _crown_jewel_count(),
        "ot_roles": _ot_role_count(),
        **{attr: getattr(stored, attr) for attr in ON_TIGHTER_SWITCHES},
        "released_per_hour": stored.released_per_hour,
        "auto_model_changes": stored.auto_model_changes,
        "auto_procedures": stored.auto_procedures,
    }


def _crown_jewel_count() -> int:
    """Crown jewels in the applied site revision; 0 when none or unreadable."""
    from core import site

    try:
        row = site.applied_site()
        if not site.declared(row):
            return 0
        return len((row.get("items") or {}).get("crown_jewels") or [])
    except Exception as exc:  # noqa: BLE001 — a count, never a refusal
        logger.warning("crown jewels not counted: %s", exc)
        return 0


def _ot_role_count() -> int:
    """Declared OT roles in the applied site revision; 0 when none or unreadable."""
    from core import site

    try:
        return len(site.ot_roles())
    except Exception as exc:  # noqa: BLE001 — a count, never a refusal
        logger.warning("OT roles not counted: %s", exc)
        return 0


def execution_held() -> bool:
    """No outside action runs while stopped, or while the ceiling cannot be read."""
    try:
        stored, _found = read_stored_ceiling()
    except Exception as exc:  # noqa: BLE001
        logger.error("autonomy ceiling not read; holding execution: %s", exc)
        return True
    return stored.stopped


def _dump(ceiling: Ceiling) -> dict[str, Any]:
    return {
        "act_reversible": ceiling.act_reversible,
        "act_irreversible": ceiling.act_irreversible,
        "stopped": ceiling.stopped,
        "stopped_by": ceiling.stopped_by,
        "stopped_at": ceiling.stopped_at,
        "four_eyes": ceiling.four_eyes,
        "workflows": {wid: dict(e) for wid, e in ceiling.workflows.items()},
        "hold_crown_jewels": ceiling.hold_crown_jewels,
        **{attr: getattr(ceiling, attr) for attr in ON_TIGHTER_SWITCHES},
        "released_per_hour": ceiling.released_per_hour,
        "auto_model_changes": ceiling.auto_model_changes,
        "auto_procedures": ceiling.auto_procedures,
    }


def _raises(current: bool, requested: Optional[bool]) -> bool:
    return requested is True and not current


def raises_cap(current: int, requested: Optional[int]) -> bool:
    return requested is not None and requested > current


def update_ceiling(
    *,
    user_id: str,
    caller_is_service: bool,
    act_reversible: Optional[bool] = None,
    act_irreversible: Optional[bool] = None,
    four_eyes: Optional[bool] = None,
    hold_crown_jewels: Optional[bool] = None,
    confidence_precedent: Optional[bool] = None,
    confidence_blind_spots: Optional[bool] = None,
    confidence_run_quality: Optional[bool] = None,
    confidence_proven_detection: Optional[bool] = None,
    confidence_detector_score: Optional[bool] = None,
    confidence_seen_before: Optional[bool] = None,
    confidence_rule_guide: Optional[bool] = None,
    confidence_outside_influence: Optional[bool] = None,
    released_per_hour: Optional[int] = None,
    auto_model_changes: Optional[bool] = None,
    auto_procedures: Optional[bool] = None,
    guarded_reader: Optional[bool] = None,
    lowers_only: bool = False,
    locked: Optional[bool] = None,
    session: Optional[Session] = None,
) -> Ceiling:
    """Store a person's edit of the ceiling. Does not execute anything.

    With ``session`` the write joins that transaction, the caller commits, and
    settling INTENT.md's pending keys is left to the caller once it has.

    A service account may lower an act flag. It may not raise one, resume,
    switch four-eyes, turn the crown-jewel hold, a step-score factor or the
    guarded reader off, turn automatic model changes on, or raise the hourly
    cap; it may turn automatic procedures on, as they make read calls only. An act flag is not stored on while the environment has locked them
    off. While stopped,
    raising an act flag or the hourly cap, turning automatic model changes or
    procedures on,
    or turning four-eyes, the crown-jewel hold or a factor off is refused; a
    lower, and turning any of them on, still store.
    The refusal is decided on the locked row, so a stop that lands during
    the write is not stored past.
    """
    if locked is None:
        locked = environment_locks_act()
    applied = applied_intent(fresh=True)
    factors = {
        attr: value
        for attr, value in (
            ("confidence_precedent", confidence_precedent),
            ("confidence_blind_spots", confidence_blind_spots),
            ("confidence_run_quality", confidence_run_quality),
            ("confidence_proven_detection", confidence_proven_detection),
            ("confidence_detector_score", confidence_detector_score),
            ("confidence_seen_before", confidence_seen_before),
            ("confidence_rule_guide", confidence_rule_guide),
            ("confidence_outside_influence", confidence_outside_influence),
            ("guarded_reader", guarded_reader),
        )
        if value is not None
    }
    asked = {
        key: value
        for key, value in (
            ("act.reversible", act_reversible),
            ("act.irreversible", act_irreversible),
            ("act.four_eyes", four_eyes),
            ("act.hold_crown_jewels", hold_crown_jewels),
            (AUTO_MODEL_CHANGES, auto_model_changes),
            (AUTO_PROCEDURES, auto_procedures),
            *((ON_TIGHTER_SWITCHES[a], v) for a, v in factors.items()),
        )
        if value is not None
    }

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        # A lower-only caller whose number is above a cap lowered since it read
        # leaves the cap as it is; the rest of its edit still stores.
        cap = (
            None
            if lowers_only and raises_cap(current.released_per_hour, released_per_hour)
            else released_per_hour
        )
        # A factor switched off that is on now: a loosening, as the hold's off is.
        factor_off = any(v is False and getattr(current, a) for a, v in factors.items())
        wants_act_on = act_reversible is True or act_irreversible is True
        if locked and wants_act_on:
            raise CeilingRefusal(409, "The environment wins; Act was not saved.")
        # A declared directory's act.*, confidence.* and agent.* keys may be narrowed here, never widened.
        for key, value in asked.items():
            refused = managed_widening(key, value, applied)
            if refused:
                raise CeilingRefusal(409, refused)
        if caller_is_service:
            if four_eyes is not None and four_eyes != current.four_eyes:
                raise CeilingRefusal(403, "A service account cannot switch four-eyes")
            if hold_crown_jewels is False and current.hold_crown_jewels:
                raise CeilingRefusal(
                    403, "A service account cannot turn the crown-jewel hold off"
                )
            if factor_off:
                raise CeilingRefusal(
                    403,
                    (
                        "A service account cannot switch the guarded reader off"
                        if guarded_reader is False and current.guarded_reader
                        else "A service account cannot switch a step-score factor off"
                    ),
                )
            if (
                _raises(current.act_reversible, act_reversible)
                or _raises(current.act_irreversible, act_irreversible)
                or _raises(current.auto_model_changes, auto_model_changes)
                or raises_cap(current.released_per_hour, cap)
            ):
                raise CeilingRefusal(403, "A service account cannot raise the ceiling")
        if current.stopped and (
            _raises(current.act_reversible, act_reversible)
            or _raises(current.act_irreversible, act_irreversible)
            or _raises(current.auto_model_changes, auto_model_changes)
            or _raises(current.auto_procedures, auto_procedures)
            or (four_eyes is False and current.four_eyes)
            or (hold_crown_jewels is False and current.hold_crown_jewels)
            or factor_off
            or raises_cap(current.released_per_hour, cap)
        ):
            raise CeilingRefusal(409, "Stopped: resume first")
        edit = {
            name: value
            for name, value in (
                ("act_reversible", act_reversible),
                ("act_irreversible", act_irreversible),
                ("four_eyes", four_eyes),
                ("hold_crown_jewels", hold_crown_jewels),
                ("released_per_hour", cap),
                ("auto_model_changes", auto_model_changes),
                ("auto_procedures", auto_procedures),
            )
            if value is not None
        } | factors
        return replace(current, **edit), "Autonomy ceiling updated"

    stored = _locked_update(change, user_id, session=session)
    if session is None:
        settle_pending(asked, user_id)
    return stored


def stop_ceiling(user_id: str) -> Ceiling:
    """Set ``stopped`` and record who stopped it, and when.

    Stored act flags stay, so a later resume restores them. A stop while
    already stopped keeps that first snapshot, updates who stopped it, and
    writes its own entry. Approved outside actions the executor runs are
    marked held in this same transaction. This does not execute anything.
    """

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        return (
            replace(
                current,
                stopped=True,
                stopped_by=user_id,
                stopped_at=utcnow().isoformat(),
            ),
            "Autonomy stopped",
        )

    def hold(session: Any) -> None:
        # approval_service imports this module; a top-level import cycles.
        from core.response.approval_service import stamp_held_approvals

        stamp_held_approvals(session)

    # A stop only tightens, so it lands during a restore's write pause too.
    return _locked_update(change, user_id, after=hold, gated=False)


# The change reason a resume's trail entry gives; the Stop's caseless runs are named
# from the last one on (#7021).
RESUMED = "Autonomy resumed"


def resume_ceiling(*, user_id: str, caller_is_service: bool) -> Ceiling:
    """Clear ``stopped``. Act flags already lowered during the stop stay off.

    Held actions stay held. Executes nothing. A service account cannot resume.
    """
    if caller_is_service:
        raise CeilingRefusal(403, "A service account cannot resume")

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        if not current.stopped:
            return current, RESUMED
        return (
            replace(current, stopped=False, stopped_by=None, stopped_at=None),
            RESUMED,
        )

    return _locked_update(change, user_id)


def locked_flags(session: Any) -> tuple[bool, bool]:
    """``(stopped, four_eyes)`` with the ceiling row share-locked until commit.

    Call this before locking an approval row. Stop locks the ceiling first
    and then the approval rows; the other order deadlocks.
    """
    row = session.execute(
        select(SystemConfig)
        .where(SystemConfig.key == CEILING_KEY)
        .with_for_update(read=True)
    ).scalar_one_or_none()
    value = row.value if row is not None and isinstance(row.value, dict) else {}
    return value.get("stopped") is True, value.get("four_eyes") is True


def raises_workflow(current: Ceiling, workflow_id: str, after: Ceiling) -> bool:
    """A raise is anything that lets the workflow act where it could not.

    Stop and the environment lock are ignored: they hold every tier alike.
    """
    return any(
        stored_act(after, effect, workflow_id)
        and not stored_act(current, effect, workflow_id)
        for effect in (REVERSIBLE, IRREVERSIBLE)
    )


def _evidence(tally: Optional[dict], window_end: str) -> dict[str, Any]:
    tally = tally or {}
    return {
        "agreed": tally.get("agreed", 0),
        "disagreed": tally.get("disagreed", 0),
        "agreement_rate": tally.get("agreement_rate"),
        "agreement_wilson_low": tally.get("agreement_wilson_low"),
        "agreement_wilson_high": tally.get("agreement_wilson_high"),
        "window_end": window_end,
        "agreed_unchecked": tally.get("agreed_unchecked", 0),
        "agreed_unknown": tally.get("agreed_unknown", 0),
        "false_close_rate": tally.get("false_close_rate"),
        "draws": tally.get("draws", 0),
        "answered": tally.get("answered", 0),
        "not_checked_yet": tally.get("not_checked_yet", 0),
        "wilson_low": tally.get("wilson_low"),
        "wilson_high": tally.get("wilson_high"),
    }


def _false_close_above(tally: dict, floor: int) -> bool:
    """Act drops when the sample is large enough and its Wilson low is too high.

    At least 20 draws answered, at least half the draws answered, and the
    Wilson lower bound strictly above the complement of the floor.
    """
    answered = tally.get("answered") or 0
    draws = tally.get("draws") or 0
    low = tally.get("wilson_low")
    if answered < 20 or draws < 1 or answered * 2 < draws:
        return False
    if not isinstance(low, (int, float)):
        return False
    # Same 4 decimals as the stored bound. ``1 - floor / 100`` is a hair under
    # the complement for many floors, which would treat a bound that landed on
    # the complement as strictly above it.
    return low > round((100 - floor) / 100, 4)


def counted_cases(tally: Optional[dict]) -> Optional[dict[str, list]]:
    """The cases behind a tally's disagreements and false closes; None when no case."""
    ids = (tally or {}).get("case_ids") or {}
    found = {key: sorted(set(ids.get(key) or ())) for key in _COUNTED}
    return found if any(found.values()) else None


def holds_raise(entry: Mapping[str, Any], tally: dict) -> bool:
    """A person's raise holds until a case that was not counted at the lowering
    disagrees. An entry that records no cases is judged as always."""
    counted = entry.get("counted")
    if not counted:
        return False
    seen = {c for key in _COUNTED for c in counted.get(key) or ()}
    now = counted_cases(tally) or {}
    return all(c in seen for key in _COUNTED for c in now.get(key, ()))


def agreement_by_workflow(session) -> tuple[dict[str, dict], str]:
    """Each workflow's 30-day agreement tally, with its ``by_model`` split, and
    the window's end. Each tally also names the cases behind it (``case_ids``)."""
    from core.reporting.analytics_service import agent_agreement

    end = utcnow()
    scored = agent_agreement(session, end - AGREEMENT_WINDOW, end, with_cases=True)
    tallies = {t["workflow_id"]: t for t in scored["by_workflow"]}
    return tallies, end.isoformat()


def model_tally(tally: Optional[dict], model: Optional[str]) -> Optional[dict]:
    """The workflow's tally under ``model``; the blended one when no model is named.

    None when the model has no record on the workflow."""
    if not model:
        return tally
    return next(
        (m for m in (tally or {}).get("by_model", ()) if m.get("model") == model),
        None,
    )


def investigation_model() -> Optional[str]:
    """The model an investigation is handed now, or None when it cannot be resolved."""
    from core.llm import target

    try:
        resolved = target.resolve_component("investigation")
    except Exception:  # noqa: BLE001 - unresolved is judged on the blended tally
        logger.exception("investigation model not resolved")
        return None
    return resolved[1] if resolved else None


def workflow_evidence(workflow_id: str, model: Optional[str] = None) -> dict[str, Any]:
    """The workflow's 30-day agreement under ``model`` (blended when None),
    computed here and never taken from a client."""
    with unit_of_work() as session:
        tallies, window_end = agreement_by_workflow(session)
    return _evidence(model_tally(tallies.get(workflow_id), model), window_end)


def workflow_entry(
    tier: str,
    floor: Optional[int],
    evidence: Optional[dict],
    by: str,
    model: Optional[str] = None,
    bar: Optional[float] = None,
    max_priority: Optional[str] = None,
    counted: Optional[dict] = None,
) -> dict[str, Any]:
    entry = {
        "tier": tier,
        "floor": floor,
        # A step scoring under it waits for a person (#5276). Only clearing the entry drops it.
        "bar": bar,
        # A case above it, or unrated, waits for a person (#5770). Kept as the bar is.
        "max_priority": max_priority,
        "evidence": evidence,
        "by": by,
        "at": utcnow().isoformat(),
    }
    # The model the tier was earned (or lost) on; absent when it was not resolved.
    if model:
        entry["model"] = model
    # The cases that counted at a lowering, so a person's raise holds against them (#7059).
    if counted:
        entry["counted"] = counted
    return entry


def _locked_update(
    change: Callable[[Ceiling], tuple[Ceiling, str]],
    actor: str,
    after: Optional[Callable[[Any], None]] = None,
    *,
    gated: bool = True,
    session: Optional[Session] = None,
) -> Ceiling:
    """Read, change and write the row in one transaction with it locked.

    ``change`` sees the row as it is now, so no other write is lost, and the
    write leaves the same ``config.change`` entry as ``set_system_config``.
    ``after`` runs in that transaction, before the write is skipped as a no-op.
    ``gated=False`` is for a change that only lowers autonomy. With ``session``
    that transaction is the caller's.
    """
    try:
        if session is not None:
            return _write_in(session, change, actor, after, gated)
        with unit_of_work() as own:
            return _write_in(own, change, actor, after, gated)
    except CeilingRefusal:
        raise
    except Exception as exc:  # noqa: BLE001
        raise CeilingWriteError("autonomy.ceiling was not stored") from exc


def _write_in(
    session: Session,
    change: Callable[[Ceiling], tuple[Ceiling, str]],
    actor: str,
    after: Optional[Callable[[Any], None]],
    gated: bool,
) -> Ceiling:
    row = session.execute(
        select(SystemConfig).where(SystemConfig.key == CEILING_KEY).with_for_update()
    ).scalar_one_or_none()
    current = _parse(row.value) if row is not None else Ceiling()
    updated, reason = change(current)
    if after is not None:
        after(session)
    if updated == current:
        return current
    old = row.value if row is not None else None
    value = _dump(updated)
    if row is None:
        session.add(
            SystemConfig(
                key=CEILING_KEY,
                value=value,
                description="Autonomy ceiling",
                config_type="autonomy",
                updated_by=actor,
            )
        )
    else:
        row.value = value
        row.updated_by = actor
    config_store.ConfigService(user_id=actor)._create_audit_log(
        session,
        config_type="autonomy",
        config_key=CEILING_KEY,
        action="create" if old is None else "update",
        old_value=old,
        new_value=value,
        change_reason=reason,
        gated=gated,
    )
    return updated


def set_workflow_tier(
    workflow_id: str,
    entry: Optional[dict],
    user_id: str,
    *,
    raises: bool,
    keep_bar: bool = False,
    keep_cap: bool = False,
    session: Optional[Session] = None,
) -> Ceiling:
    """Store one workflow's entry; None returns it to the fleet flags.

    A raise is refused if a stop landed since the caller looked. ``keep_bar``
    and ``keep_cap`` take the bar and cap from the locked row; a write that
    would lower the bar, or raise or clear the cap, is refused unless the
    caller was gated as a loosening (``raises``). With ``session`` the write
    commits (or rolls back) with the caller's transaction.
    """

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        nonlocal entry
        if raises and current.stopped:
            raise CeilingRefusal(409, "Stopped: resume first")
        before = workflow_bar(current, workflow_id)
        cap_before = workflow_cap(current, workflow_id)
        if keep_bar and entry is not None:
            entry = {**entry, "bar": before}
        if keep_cap and entry is not None:
            entry = {**entry, "max_priority": cap_before}
        after = entry.get("bar") if entry else None
        if not raises and before is not None and (after is None or after < before):
            raise CeilingRefusal(409, "The bar changed meanwhile: reload")
        cap_after = priority_band((entry or {}).get("max_priority"))
        if not raises and cap_loosens(cap_before, cap_after):
            raise CeilingRefusal(409, "The cap changed meanwhile: reload")
        workflows = dict(current.workflows)
        if entry is None:
            workflows.pop(workflow_id, None)
        else:
            # The cases counted at Vigil's lowering stay with a person's raise, read
            # from the locked row. Going back to the fleet drops them.
            held = (current.workflows.get(workflow_id) or {}).get("counted")
            if held and not entry.get("counted"):
                entry = {**entry, "counted": held}
            workflows[workflow_id] = entry
        updated = replace(current, workflows=MappingProxyType(workflows))
        return updated, f"Autonomy of workflow {workflow_id} set"

    return _locked_update(change, user_id, session=session)


def set_workflow_bar(
    workflow_id: str, bar: Optional[float], user_id: str, *, lowers: bool
) -> Ceiling:
    """Store one workflow's bar alone; its tier, floor, record, by and at stay (#5276).

    Refused when the workflow has no entry, when a lowering meets a stop, and
    when the bar moved since the caller looked so that this now lowers it.
    """

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        entry = current.workflows.get(workflow_id)
        if entry is None:
            raise CeilingRefusal(
                409, "The workflow follows the fleet, which has no bar"
            )
        before = workflow_bar(current, workflow_id)
        now_lowers = before is not None and (bar is None or bar < before)
        if now_lowers and not lowers:
            raise CeilingRefusal(409, "The bar changed meanwhile: reload")
        if now_lowers and current.stopped:
            raise CeilingRefusal(409, "Stopped: resume first")
        workflows = {**current.workflows, workflow_id: {**entry, "bar": bar}}
        updated = replace(current, workflows=MappingProxyType(workflows))
        return updated, f"Bar of workflow {workflow_id} set to {bar}"

    # A higher bar only lowers autonomy: not held by a restore's write pause.
    return _locked_update(change, user_id, gated=lowers)


def cap_loosens(before: Optional[str], after: Optional[str]) -> bool:
    """Whether moving a cap from ``before`` to ``after`` raises or clears it."""
    from core.storage.intake_queue import SEVERITY_BANDS

    if before is None:
        return False
    return after is None or SEVERITY_BANDS.index(after) < SEVERITY_BANDS.index(before)


def set_workflow_cap(
    workflow_id: str, cap: Optional[str], user_id: str, *, loosens: bool
) -> Ceiling:
    """Store one workflow's cap alone; the rest of its entry stays (#5770).

    Refused when the workflow has no entry, when a loosening meets a stop, and
    when the cap moved since the caller looked so that this now loosens it.
    """

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        entry = current.workflows.get(workflow_id)
        if entry is None:
            raise CeilingRefusal(
                409, "The workflow follows the fleet, which has no cap"
            )
        now_loosens = cap_loosens(workflow_cap(current, workflow_id), cap)
        if now_loosens and not loosens:
            raise CeilingRefusal(409, "The cap changed meanwhile: reload")
        if now_loosens and current.stopped:
            raise CeilingRefusal(409, "Stopped: resume first")
        workflows = {**current.workflows, workflow_id: {**entry, "max_priority": cap}}
        updated = replace(current, workflows=MappingProxyType(workflows))
        return updated, f"Cap of workflow {workflow_id} set to {cap}"

    return _locked_update(change, user_id, gated=loosens)


def drop_below_floor() -> None:
    """Drop Act workflows that missed a floor or whose false-close interval is too high.

    Each entry is judged on the record of the model it names. An Act entry that
    names none (written before #5222) is stamped with the investigation model in
    force and judged on that model's record; when that cannot be resolved it
    stays unstamped and is judged on the workflow's blended tally.

    Written as the system, under the row lock, so a concurrent edit is not
    lost. Never raises. A person's raise is still ``put_workflow_autonomy``.
    """
    try:
        with unit_of_work() as session:
            tallies, window_end = agreement_by_workflow(session)
        # Resolved only when an Act entry still lacks a model, and outside the lock.
        read = try_read_stored_ceiling()
        unstamped = read is None or any(
            e.get("tier") == ACT and not e.get("model")
            for e in read[0].workflows.values()
        )
        in_force = investigation_model() if unstamped else None
        below: list[str] = []
        false_close: list[str] = []
        stamped: list[str] = []
        lowered: dict[str, dict] = {}

        def change(current: Ceiling) -> tuple[Ceiling, str]:
            workflows = dict(current.workflows)
            for wid, entry in current.workflows.items():
                floor = entry.get("floor")
                if entry.get("tier") != ACT or not isinstance(floor, int):
                    continue
                model = entry.get("model")
                if not model and in_force:
                    model = in_force
                    workflows[wid] = {**entry, "model": model}
                    stamped.append(wid)
                tally = model_tally(tallies.get(wid), model) or {}
                evidence = _evidence(tally, window_end)
                rate = evidence["agreement_rate"]
                missed = rate is not None and rate < floor / 100
                sampled = _false_close_above(tally, floor)
                if not missed and not sampled:
                    continue
                # A person's raise holds until a case not yet counted disagrees.
                if holds_raise(entry, tally):
                    continue
                why = [
                    f"Agreement fell below the {floor}% floor" if missed else None,
                    (
                        "False-close interval above the complement of the floor"
                        if sampled
                        else None
                    ),
                ]
                workflows[wid] = lowered[wid] = {
                    **workflow_entry(
                        ASSIST,
                        floor,
                        evidence,
                        _SYSTEM,
                        model,
                        entry.get("bar"),
                        entry.get("max_priority"),
                        counted_cases(tally),
                    ),
                    "reason": "; ".join(w for w in why if w),
                }
                if missed:
                    below.append(wid)
                if sampled:
                    false_close.append(wid)
            parts: list[str] = []
            if below:
                parts.append(
                    "Agreement fell below the floor: " + ", ".join(sorted(below))
                )
            if false_close:
                parts.append(
                    "False-close interval above the complement of the floor: "
                    + ", ".join(sorted(false_close))
                )
            if stamped:
                parts.append(
                    "Model stamped on Act workflows: " + ", ".join(sorted(stamped))
                )
            reason = "; ".join(parts) if parts else "Agreement fell below the floor"
            return replace(current, workflows=MappingProxyType(workflows)), reason

        # A demotion only lowers autonomy: not held by a restore's write pause.
        _locked_update(change, _SYSTEM, gated=False)
        moved = sorted(set(below) | set(false_close))
        if moved:
            logger.warning("workflows dropped to Assist: %s", ", ".join(moved))
        tell_leads(lowered)
    except Exception:  # noqa: BLE001 - a close never fails on this
        logger.exception("agreement floors not checked after a close")


def tell_leads(lowered: Mapping[str, dict]) -> None:
    """Tell every lead of each lowering, once it has committed. Never raises.

    A workflow whose notice could not be sent says so on its entry, so Settings
    shows it, and on the trail."""
    from core.response import lowered_notice

    unsent = []
    for wid, entry in lowered.items():
        try:
            lowered_notice.send(wid, entry)
        except Exception:  # noqa: BLE001 - the lowering stands
            logger.exception("lowering of %s was not told to every lead", wid)
            unsent.append((wid, entry["at"]))
    if not unsent:
        return
    sent_wrong: list[str] = []

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        workflows = dict(current.workflows)
        for wid, at in unsent:
            entry = workflows.get(wid)
            # Only the lowering that was not told of; a later change replaced the rest.
            if entry and entry.get("at") == at:
                workflows[wid] = {**entry, "notice": NOTICE_NOT_SENT}
                sent_wrong.append(wid)
        reason = "Notice of a lowering not sent: " + ", ".join(sorted(sent_wrong))
        return replace(current, workflows=MappingProxyType(workflows)), reason

    def record(session: Any) -> None:
        from core.auth import trail_events

        for wid in sent_wrong:
            trail_events.record(session, NOTICE_FAILED, actor=_SYSTEM, workflow_id=wid)

    try:
        _locked_update(change, _SYSTEM, record, gated=False)
    except Exception:  # noqa: BLE001 - the lowering stands
        logger.exception("unsent lowering notices were not recorded")


_DROP_PENDING = "autonomy.drop_pending"


def _after_commit(session) -> None:
    # A SAVEPOINT release fires this too; only the outermost commit counts.
    if session.in_nested_transaction():
        return
    if session.info.pop(_DROP_PENDING, False):
        drop_below_floor()


def _after_rollback(session) -> None:
    if not session.in_nested_transaction():
        session.info.pop(_DROP_PENDING, None)


def drop_after_commit(session) -> None:
    """Check the floors once ``session`` commits; a rolled-back close drops nothing."""
    session.info[_DROP_PENDING] = True
    if not event.contains(session, "after_commit", _after_commit):
        event.listen(session, "after_commit", _after_commit)
        event.listen(session, "after_rollback", _after_rollback)


class ModelJudgeError(Exception):
    """A model change could not be judged. A run handed that model does not start."""


_SCORED = 20  # the sample the false-close rule and the run judge use


def _latest_replay(session, candidate: str) -> Optional[dict]:
    """The candidate model's newest succeeded comparison result within the
    agreement window, at any effort, else None."""
    from core.storage.models import InvestigationReplay

    row = (
        session.query(InvestigationReplay)
        .filter(
            InvestigationReplay.model_id == candidate,
            InvestigationReplay.status == "succeeded",
            InvestigationReplay.started_at >= utcnow() - AGREEMENT_WINDOW,
        )
        .order_by(InvestigationReplay.started_at.desc(), InvestigationReplay.id.desc())
        .first()
    )
    if row is None:
        return None
    return {
        "model": row.model_id,
        "started_at": row.started_at.isoformat(),
        "by_workflow": row.by_workflow or {},
    }


def _short(tally: Optional[dict], floor: int) -> Optional[str]:
    """Why ``tally`` does not hold Act at ``floor``; None when it does."""
    if not tally:
        return "no record"
    scored = (tally.get("agreed") or 0) + (tally.get("disagreed") or 0)
    rate = tally.get("agreement_rate")
    if scored < _SCORED:
        return f"{scored} scored closes, under {_SCORED}"
    if not isinstance(rate, (int, float)) or rate < floor / 100:
        return f"agreement {rate} below the floor {floor}%"
    if _false_close_above(tally, floor):
        return "false-close interval above the complement of the floor"
    return None


def _verdict(
    wid: str,
    floor: Any,
    candidate: str,
    tallies: dict,
    replay: Optional[dict],
    window_end: str,
) -> tuple[bool, dict, str]:
    """``(keeps, evidence, why)``: the candidate's live record, else its latest replay."""
    live = model_tally(tallies.get(wid), candidate)
    live_ev = {**_evidence(live, window_end), "source": "live"}
    if not isinstance(floor, int):
        return False, live_ev, "no floor"
    why_live = _short(live, floor)
    if why_live is None:
        return True, live_ev, "live record"
    part = (replay or {}).get("by_workflow", {}).get(wid)
    if replay is None or replay["model"] != candidate:
        why_replay = "no replay in the window"
    elif not part:
        why_replay = "replay holds no closes of this workflow"
    else:
        from core.reporting.analytics_service import _wilson

        spread = _wilson(
            part.get("agreed") or 0,
            (part.get("agreed") or 0) + (part.get("disagreed") or 0),
        )
        # Replayed stands for answered, as _false_close_above reads the live sample.
        tally = {
            "agreed": part.get("agreed"),
            "disagreed": part.get("disagreed"),
            "agreement_rate": part.get("agreement_rate"),
            "agreement_wilson_low": spread[0] if spread else None,
            "agreement_wilson_high": spread[1] if spread else None,
            "false_close_rate": part.get("false_close_rate"),
            "answered": part.get("replayed"),
            "draws": part.get("total"),
            "wilson_low": part.get("false_close_wilson_low"),
            "wilson_high": part.get("false_close_wilson_high"),
        }
        why_replay = _short(tally, floor)
        if why_replay is None:
            ev = {
                **_evidence(tally, replay["started_at"]),
                "source": "replay",
                "replay_started_at": replay["started_at"],
            }
            return True, ev, "replay"
    return False, live_ev, f"live: {why_live}; replay: {why_replay}"


def _judge(
    workflows: Mapping[str, dict],
    candidate: Optional[str],
    stamp: Optional[str],
    only: Optional[str],
    tallies: Optional[dict],
    replay: Optional[dict],
    window_end: Optional[str],
) -> tuple[dict[str, dict], list[dict], str]:
    """The entries after judging, one result per Act workflow, and the audit reason.

    An unstamped Act entry takes ``stamp`` first. Never raises a workflow.
    """
    out = dict(workflows)
    results: list[dict] = []
    for wid, entry in workflows.items():
        if (only is not None and wid != only) or entry.get("tier") != ACT:
            continue
        model = entry.get("model")
        result = {"workflow_id": wid, "from_model": model, "to_model": candidate}
        if not model:
            if not stamp:
                results.append(
                    {
                        **result,
                        "outcome": "unstamped",
                        "reason": "Names no model and none to stamp",
                    }
                )
                continue
            model = stamp
            out[wid] = {**entry, "model": model}
            result.update(
                from_model=model, outcome="stamped", reason=f"Stamped with {model}"
            )
            if model == candidate:
                results.append(result)
                continue
        if model == candidate:
            results.append(
                {**result, "outcome": "unchanged", "reason": "Model unchanged"}
            )
            continue
        if candidate is None:
            raise ModelJudgeError(
                f"{wid} is on Act under {model} and the investigation model was not resolved"
            )
        if tallies is None:
            raise ModelJudgeError("the agreement record was not read")
        floor = entry.get("floor")
        keeps, evidence, why = _verdict(
            wid, floor, candidate, tallies, replay, window_end
        )
        if keeps:
            reason = f"Model changed from {model} to {candidate}: kept Act on {candidate}'s {why}"
            out[wid] = {
                **out[wid],
                "model": candidate,
                "evidence": evidence,
                "reason": reason,
            }
        else:
            reason = (
                f"Model changed from {model} to {candidate}: dropped to Assist ({why})"
            )
            out[wid] = {
                **workflow_entry(
                    ASSIST,
                    floor,
                    evidence,
                    _SYSTEM,
                    candidate,
                    entry.get("bar"),
                    entry.get("max_priority"),
                    # The candidate's live tally; a replay holds no cases.
                    counted_cases(model_tally(tallies.get(wid), candidate)),
                ),
                "from_model": model,
                "reason": reason,
            }
        results.append(
            {
                **result,
                "from_model": model,
                "outcome": "keep" if keeps else "drop",
                "source": evidence["source"] if keeps else None,
                "reason": reason,
                "evidence": evidence,
            }
        )
    audit = "; ".join(
        f"{r['workflow_id']}: {r['reason']}"
        for r in results
        if r["outcome"] != "unchanged"
    )
    return out, results, audit or "Model change judged"


def judge_model_change(
    candidate: Optional[str],
    *,
    stamp: Optional[str] = None,
    only: Optional[str] = None,
    write: bool = False,
) -> list[dict]:
    """Judge each Act workflow (or ``only`` that one) whose model is not ``candidate``.

    It keeps Act where the candidate's live record, or its latest replay, for
    that workflow holds the floor on at least 20 scored closes, and otherwise
    drops to Assist by the system with a reason naming both models. An Act entry
    with no model takes ``stamp`` first. ``write=False`` is the preview: the same
    judgement, nothing stored. Raises ModelJudgeError when it cannot be made.
    """
    read = try_read_stored_ceiling()
    if read is None:
        raise ModelJudgeError("Could not read the autonomy ceiling")

    def judged(current: Ceiling) -> list[tuple[str, dict]]:
        return [
            (wid, e)
            for wid, e in current.workflows.items()
            if (only is None or wid == only)
            and e.get("tier") == ACT
            and (e.get("model") or stamp) != candidate
            and (e.get("model") or stamp)
        ]

    pending = judged(read[0])
    tallies = replay = window_end = None
    if pending:
        if candidate is None:
            raise ModelJudgeError(
                "The investigation model was not resolved, and Act workflows name "
                + ", ".join(sorted({e.get("model") or stamp for _, e in pending}))
            )
        try:
            with unit_of_work() as session:
                tallies, window_end = agreement_by_workflow(session)
                replay = _latest_replay(session, candidate)
        except Exception as exc:  # noqa: BLE001
            raise ModelJudgeError("Could not read the agreement record") from exc
    workflows, results, _ = _judge(
        read[0].workflows, candidate, stamp, only, tallies, replay, window_end
    )
    if not write or workflows == dict(read[0].workflows):
        return results

    def change(current: Ceiling) -> tuple[Ceiling, str]:
        # Judged again on the locked row, so a concurrent edit is not lost.
        workflows, fresh, reason = _judge(
            current.workflows, candidate, stamp, only, tallies, replay, window_end
        )
        results[:] = fresh
        stored.update(workflows)
        return replace(current, workflows=MappingProxyType(workflows)), reason

    stored: dict[str, dict] = {}
    try:
        # Only lowers or restamps: not held by a restore's write pause.
        _locked_update(change, _SYSTEM, gated=False)
    except CeilingWriteError as exc:
        raise ModelJudgeError("The judgement was not stored") from exc
    dropped = [r["workflow_id"] for r in results if r["outcome"] == "drop"]
    if dropped:
        logger.warning(
            "model change dropped workflows to Assist: %s", ", ".join(dropped)
        )
        tell_leads({wid: stored[wid] for wid in dropped})
    return results


def preview_model_change(component: str, provider_id: str, model_id: str) -> dict:
    """What saving ``component`` as ``provider_id``/``model_id`` would do to Act
    workflows: the investigation model before and after, and each Act workflow's
    outcome. Read only, through the judgement the save runs.

    ValueError when the save itself would be refused (unknown component, or a
    provider that is missing or inactive); ModelJudgeError when it cannot be judged.
    """
    from core.llm import target
    from core.llm.providers.registry import (
        FALLBACK_KEY,
        FALLBACK_PROVIDER_KEY,
        ComponentAssignment,
        fallback_of,
        get_registry,
        is_valid_component,
    )
    from core.storage.models import LLMProviderConfig

    if not is_valid_component(component):
        raise ValueError(f"unknown component: {component}")
    with unit_of_work() as session:
        provider = session.get(LLMProviderConfig, provider_id)
        if provider is None or not provider.is_active:
            raise ValueError(f"provider {provider_id} is missing or not active")

    assignments = dict(get_registry().get_all_assignments())
    stored = assignments.get(component)
    settings: dict = {}
    # The save keeps a stored fallback, on its provider, unless it is the model.
    fallback = fallback_of(stored.provider_id, stored.settings) if stored else None
    if fallback and fallback != (provider_id, model_id):
        settings[FALLBACK_KEY] = fallback[1]
        if fallback[0] != provider_id:
            settings[FALLBACK_PROVIDER_KEY] = fallback[0]
    assignments[component] = ComponentAssignment(
        component, provider_id, model_id, settings
    )
    before = investigation_model()
    after = target.resolve_component("investigation", assignments)
    candidate = after[1] if after else None
    moves = _moves(before, candidate)
    return {
        "component": component,
        "provider_id": provider_id,
        "model_id": model_id,
        "investigation_model_before": before,
        "investigation_model_after": candidate,
        "moves": moves,
        # The save judges only a move; anything else is left to the handoff.
        "workflows": judge_model_change(candidate, stamp=before) if moves else [],
    }


def _moves(before: Optional[str], after: Optional[str]) -> bool:
    """Whether an assignment write moved the investigation model to one it can judge."""
    return after is not None and after != before


_JUDGE_PENDING = "autonomy.model_judge_pending"


def _judge_after_commit(session) -> None:
    if session.in_nested_transaction() or _JUDGE_PENDING not in session.info:
        return
    before = session.info.pop(_JUDGE_PENDING)
    try:
        after = investigation_model()
        if not _moves(before, after):
            return
        judge_model_change(after, stamp=before, write=True)
    except Exception:  # noqa: BLE001 - the assignment saved; the handoff judges again
        logger.exception("model change not judged after an assignment write")


def _judge_after_rollback(session) -> None:
    if not session.in_nested_transaction():
        session.info.pop(_JUDGE_PENDING, None)


def judge_after_commit(session, before: Optional[str]) -> None:
    """Judge Act workflows once ``session`` commits, if the investigation model
    moved from ``before``. The registry reads through its own session, so it
    only sees the new row after the commit."""
    session.info.setdefault(_JUDGE_PENDING, before)
    if not event.contains(session, "after_commit", _judge_after_commit):
        event.listen(session, "after_commit", _judge_after_commit)
        event.listen(session, "after_rollback", _judge_after_rollback)


# Effect classes, loosest first (#3304), and ``loosens`` live in
# core.response.effect_classes, imported above, so core.intent can read them.
# Bound here, not at the import: set_workflow_cap's parameter shares the name.
loosens = _loosens
# What chat may reach, and what a direct-action call runs without an approval for.
_READS = frozenset({READ, READ_UNVERIFIED})
APPROVAL_TOOL = "create_approval_action"
TOOL_CLASSIFIED = "autonomy.tool_classified"
TOOL_PINNED = "autonomy.tool_pinned"
TOOL_WITHDRAWN = "autonomy.tool_withdrawn"
TOOL_BOUND = "autonomy.tool_bound"
NOTICE_FAILED = "autonomy.notice_failed"
# On the entry the notice could not be sent for (Settings says so).
NOTICE_NOT_SENT = "not_sent"
SHIPPED_BINDING = "shipped"
_SYSTEM = "system"

_own: Optional[frozenset[str]] = None


def own_tool_names() -> frozenset[str]:
    """Names Vigil answers itself: its built-ins and its own MCP server's.

    Neither is an outside tool, so neither has a class. The set is fixed at
    import, so it is remembered once both halves are read.
    """
    global _own
    if _own is not None:
        return _own
    from core.llm.tool_schemas import ALL_TOOLS

    names = {t["name"] for t in ALL_TOOLS if t.get("name")}
    try:
        from core.integrations.mcp import in_process

        names |= {t["name"] for t in in_process.list_tools()}
    except Exception:  # noqa: BLE001 - not remembered; the next call retries
        logger.exception("Vigil's own MCP tool names were not read")
        return frozenset(names)
    _own = frozenset(names)
    return _own


def stored_classes(session, names: Iterable[str]) -> dict[str, str]:
    """The rows for ``names``. A name with no row, or a withdrawn one, is absent."""
    rows = session.execute(
        select(ToolEffectClass.tool_name, ToolEffectClass.effect_class).where(
            ToolEffectClass.tool_name.in_(list(names)),
            ToolEffectClass.changed_definition.is_(None),
        )
    )
    return {name: effect_class for name, effect_class in rows}


def _read_classes(names: list[str]) -> dict[str, str]:
    with unit_of_work() as session:
        return stored_classes(session, names)


def tool_classes(names: Iterable[str]) -> dict[str, Optional[str]]:
    """Each outside name's class, or None when it is unclassified. One query.

    Names Vigil answers itself are left out. A store that cannot be read
    leaves every name unclassified, which asks first.
    """
    own = own_tool_names()
    outside = sorted({n for n in names if n and n not in own})
    if not outside:
        return {}
    try:
        stored = _read_classes(outside)
    except Exception as exc:  # noqa: BLE001
        logger.error(
            "tool classes not read; %d treated as unclassified: %s", len(outside), exc
        )
        stored = {}
    return {name: stored.get(name) for name in outside}


def is_read(effect_class: Optional[str]) -> bool:
    return effect_class in _READS


def gated_tools(names: Iterable[str]) -> frozenset[str]:
    """Outside tools that wait for an approval: reversible, irreversible, unclassified."""
    return frozenset(
        name for name, effect in tool_classes(names).items() if not is_read(effect)
    )


def asks_first(names: Iterable[str]) -> frozenset[str]:
    """The approval tool, and every gated outside tool, among ``names``."""
    names = list(names)
    return gated_tools(names) | ({APPROVAL_TOOL} & set(names))


STOPPED = "Stopped"


# Own tools that change what Vigil detects (#3949), or confirm a feed indicator
# was seen (#6969): held to the ceiling as reversible. Fixed here, not a stored
# class an operator could loosen to read.
def _own_reversible(tool: str, args: Optional[Mapping[str, Any]]) -> Optional[str]:
    """Why the call is refused unless the run may act, or None for an ordinary write."""
    held = "and the autonomy ceiling does not let a run no person started make it"
    if tool == "detection_rule_exception":
        return f"{tool} changes what a rule detects, {held}"
    if tool == "confirm_case_indicator":
        return f"{tool} changes what Vigil reports an indicator was seen, {held}"
    exceptions = (args or {}).get("exceptions")
    if tool == "save_detection_rule" and isinstance(exceptions, Mapping):
        if any(exceptions.values()):
            return (
                f"{tool} with exceptions changes what a rule detects, {held}; "
                "save it without exceptions"
            )
    return None


def _exception_values(tool: str, args: Optional[Mapping[str, Any]]) -> list:
    """Each ``match`` value of the exceptions a call adds; removals are not read."""
    args = args or {}
    if tool == "detection_rule_exception":
        adds = [args] if args.get("action") == "add" else []
    else:
        per_copy = args.get("exceptions")
        per_copy = per_copy.values() if isinstance(per_copy, Mapping) else []
        adds = [e for items in per_copy if isinstance(items, list) for e in items]
    return [
        value
        for add in adds
        if isinstance(add, Mapping) and isinstance(add.get("match"), Mapping)
        for value in add["match"].values()
        if isinstance(value, str)
    ]


def _string_values(value: Any) -> Iterable[str]:
    """Every string value in nested dicts and lists; keys are not read."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _string_values(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _string_values(item)


def _act_values(args: Any) -> list[str]:
    """An act's string values, plus the agent key a scoped block_tool target
    names (#6229): the identity alone may not be the declared crown jewel; and
    the identity a revoke_grant target names (#6585); and the hosts a
    block_request expression is limited to (#7385); and a contain_workload's
    ``workload:<namespace>/<name>``, without its policy (#7554); and a
    rule-shaped block_request's ``host:<host>`` (#7680)."""
    from core.response.proposal_targets import (
        grant_identity,
        request_key,
        rule_hosts,
        tool_scope,
        workload_key,
    )

    values = list(_string_values(args))
    hosts = [h for v in values for h in (rule_hosts(v)[0] or [])]
    keyed = (tool_scope, grant_identity, workload_key, request_key)
    return values + [k for f in keyed for k in map(f, values) if k] + hosts


def unattended_refusal(
    tool: str,
    *,
    writes: bool,
    run_id: Optional[str] = None,
    args: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    """Why a run no person started may not make this call, or None (#3306).

    Reads run, stopped or not. ``writes`` says whether one of Vigil's own tools
    changes a record; those run unless stopped, except a rule exception, which
    needs the effective act a reversible call does (#3949). An outside call runs
    only under the effective act its class needs, for the run's own workflow
    (#3624). A ceiling that cannot be read grants nothing. Where the act would
    pass, an exception add or outside call naming a declared crown jewel is
    refused, and a dismissal of a crown jewel's finding always is (#5227); so is
    a containment act a person undid or rejected on that target (#5273), and a
    contain_workload whose policy, or rule-shaped block_request whose rule, has
    not earned enforce (#7573, #7680).
    """
    classes = tool_classes([tool])
    own = tool not in classes
    if (own and not writes) or (not own and is_read(classes[tool])):
        return None
    held = try_read_stored_ceiling()
    if held is None:
        return "the autonomy ceiling could not be read"
    stored, _found = held
    if stored.stopped:
        return STOPPED
    if own:
        # No ceiling gates a dismissal; a crown jewel's still waits for a person.
        if tool == "dismiss_finding" and (
            jewel := crown_jewel_held(
                lambda: finding_keys(finding_ids=[(args or {}).get("finding_id")]),
                stored,
            )
        ):
            return jewel
        refusal = _own_reversible(tool, args)
        if refusal is None:
            return None
        workflow, read = _workflow_held(run_id)
        if read and effective_act(stored, REVERSIBLE, workflow):
            return crown_jewel_held(lambda: _exception_values(tool, args), stored)
        return refusal if read else "the run's workflow could not be read"
    effect = classes[tool]
    if effect in (REVERSIBLE, IRREVERSIBLE):
        workflow, read = _workflow_held(run_id)
        if not read:
            return "the run's workflow could not be read"
        if effective_act(stored, effect, workflow):
            # Patterns hold too: a fitted name only waits for a person, never
            # blocks the act, while skipping them would release it unattended.
            from core.response.reversals import _kind_of_act, reversal_held

            if jewel := crown_jewel_held(
                lambda: _act_values(args), stored, action_type=_kind_of_act(tool)
            ):
                return jewel
            # A person's undo or rejection of this act on this target holds it (#5273).

            if held := reversal_held(tool, _string_values(args), args):
                return held
            # A workload's policy, or a rule on a host, enforces unattended only
            # once it has earned it (#7573, #7680); an expression never asks.
            from core.response.enforce_record import enforce_held, on_rule

            kind = _kind_of_act(tool)
            if kind == "contain_workload" or (
                kind == "block_request" and on_rule(tool, _string_values(args), args)
            ):
                return enforce_held(tool, _string_values(args), args, kind=kind)
            return None
    return ceiling_refusal(tool, effect)


def ceiling_refusal(tool: str, effect: Optional[str]) -> str:
    """The ceiling's word for an outside call it does not let an unattended run make."""
    return (
        f"{tool} is {effect or 'unclassified'} and the autonomy ceiling "
        "does not let a run no person started take it"
    )


def direct_act_refusal(tool: str, run_id: Optional[str]) -> Optional[str]:
    """Why a run no person started may not call a gated outside tool directly.

    ``unattended_refusal`` has already held the call to the ceiling's act
    flags, crown jewels and reversals. A proposal of the same act also waits on
    four-eyes, the workflow's priority cap and its step bar in
    ``containment._release``; a direct call has no row, so it meets them here.
    The run's step score is the one its terminal stored, usually none mid-run,
    so under a bar the call holds as unknown, as a row filed with no score does.
    The hourly cap counts released rows, which a direct call does not create.
    Unreadable state holds the call.
    """
    try:
        stored = read_ceiling()
        if stored.four_eyes:
            return "four-eyes is on"
        workflow = workflow_of(run_id)
        if capped := cap_held(stored, workflow, lambda: _run_case_priority(run_id)):
            return str(capped)
        score = None
        if run_id and workflow_bar(stored, workflow) is not None:
            from core.workflows.workflow_run_service import WorkflowRunService

            row = WorkflowRunService().get_run(run_id) or {}
            score = (row.get("step_score") or {}).get("value")
        if barred := bar_held(stored, workflow, score):
            return str(barred)
    except Exception as exc:  # noqa: BLE001 — unreadable is not allowed
        logger.error("direct act gates not read for %s; held: %s", tool, exc)
        return f"the autonomy ceiling could not be read ({type(exc).__name__})"
    return None


def _run_case_priority(run_id: Optional[str]) -> Optional[str]:
    """The priority of the case the run belongs to now; None (unrated) without one."""
    from core.cases.case_access import run_case_id
    from core.storage.models import Case

    with unit_of_work() as session:
        case_id = run_case_id(session, run_id)
        if not case_id:
            return None
        return session.scalar(select(Case.priority).where(Case.case_id == case_id))


def store_tool_class(
    session,
    name: str,
    before: Optional[str],
    after: str,
    actor: str,
    pin: Optional[dict] = None,
    pin_hash: Optional[str] = None,
) -> None:
    """Write one class and its trail entry in the caller's transaction.

    ``pin`` is the definition a person classified against: it is pinned and any
    withdrawal is cleared. Without it the pin and a withdrawal stay as they are.
    ``pin_hash`` pins a declared hash instead (#5811): ``pin`` is kept as the
    pinned definition only when it hashes to it, so ``check_pins`` withdraws the
    tool on the first listing that does not match.
    """
    from core.auth import trail_events

    row = session.get(ToolEffectClass, name)
    if row is None:
        row = ToolEffectClass(tool_name=name, effect_class=after, classified_by=actor)
        session.add(row)
    else:
        row.effect_class = after
        row.classified_by = actor
        row.classified_at = utcnow()
    digest = None
    if pin_hash is not None:
        held = (
            pin if pin is not None and tool_definition_hash(pin) == pin_hash else None
        )
        row.pinned_definition, row.pinned_hash = held, pin_hash
        row.changed_definition = None
        digest = pin_hash
    elif pin is not None:
        digest = tool_definition_hash(pin)
        row.pinned_definition, row.pinned_hash = pin, digest
        row.changed_definition = None
    session.flush()
    trail_events.record(
        session,
        TOOL_CLASSIFIED,
        actor=actor,
        tool=name,
        class_before=before or "unclassified",
        class_after=after,
        definition_hash=digest,
    )
    if digest is not None:
        _refresh_pins_after_commit(session)


def tool_row_state(row: Optional[ToolEffectClass]) -> dict[str, Any]:
    """A class row as INTENT.md's ``tools`` entries are compared with it: the
    class in force (None when unclassified or withdrawn), the stored binding
    (None: the shipped one) and the pinned hash."""
    if row is None:
        return {
            "class": None,
            "binding": None,
            "definition_hash": None,
            "withdrawn": False,
        }
    withdrawn = row.changed_definition is not None
    return {
        "class": None if withdrawn else row.effect_class,
        "binding": row.binding,
        "definition_hash": row.pinned_hash,
        "withdrawn": withdrawn,
    }


def store_tool_binding(
    session, name: str, before: Optional[dict], after: Optional[dict], actor: str
) -> None:
    """Write one tool's stored binding and its trail entry in the caller's
    transaction (#5312). The row exists: a tool is classified before it binds.

    ``None`` puts the shipped binding back; ``{}`` binds nothing.
    """
    from core.auth import trail_events
    from core.integrations import bindings

    row = session.get(ToolEffectClass, name)
    row.binding = after
    session.flush()
    trail_events.record(
        session,
        TOOL_BOUND,
        actor=actor,
        tool=name,
        # The trail drops a null field: name the shipped binding instead.
        binding_before=SHIPPED_BINDING if before is None else before,
        binding_after=SHIPPED_BINDING if after is None else after,
    )
    # This process reads the change on its next resolve; others within the TTL.
    event.listen(session, "after_commit", lambda _s: bindings.invalidate(), once=True)


# --- Definition pins (#5300) -------------------------------------------------
# A remote server's tool is pinned to the name, description and input schema a
# person classified. A definition that differs withdraws it until a person
# classifies it again; changing back does not restore it.


def tool_definition(tool: Mapping[str, Any]) -> dict:
    """What a model reads of a tool, as the server lists it: the pinned form."""
    schema = tool.get("inputSchema", tool.get("input_schema"))
    return {
        "name": tool.get("name") or "",
        "description": tool.get("description") or "",
        "inputSchema": schema if isinstance(schema, dict) else {},
    }


def tool_definition_hash(definition: Mapping[str, Any]) -> str:
    """Full SHA-256 hex of the definition's canonical JSON; never shortened.

    The pin and the run ledger's call entry both use it.
    """
    canonical = json.dumps(
        tool_definition(definition),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_PINS_TTL_SECONDS = 10.0
Pins = dict[str, tuple[Optional[str], Optional[str]]]
# (read at, tool name -> (pinned hash, changed definition's hash), whether any
# read in this process has succeeded), every row.
_pins_cache: tuple[float, Pins, bool] = (float("-inf"), {}, False)


def _read_pins(names: Optional[list[str]] = None) -> Pins:
    query = select(
        ToolEffectClass.tool_name,
        ToolEffectClass.pinned_hash,
        ToolEffectClass.changed_definition,
    )
    if names is not None:
        query = query.where(ToolEffectClass.tool_name.in_(names))
    with unit_of_work() as session:
        rows = session.execute(query).all()
    return {
        name: (pinned, tool_definition_hash(changed) if changed else None)
        for name, pinned, changed in rows
    }


def tool_pins(*, fresh: bool = False) -> Pins:
    """Each class row's pinned hash and changed hash, through a short cache.

    As ``site.applied`` is read: each process re-reads at most every 10 s and a
    failed read keeps the last value. A stale entry only withholds, since
    ``withheld`` also compares the held definition with the pin itself, and
    ``check_pins`` reads a remote tool missing here from the store.
    """
    global _pins_cache
    now = time.monotonic()
    at, value, ok = _pins_cache
    if fresh or now - at >= _PINS_TTL_SECONDS:
        try:
            value, ok = _read_pins(), True
        except Exception as exc:  # noqa: BLE001
            logger.debug("tool pins not read; keeping last: %s", exc)
            if not ok:
                return value  # never read: not stamped, so the next call retries
        _pins_cache = (now, value, ok)
    return value


def withheld(name: str, tool: Mapping[str, Any]) -> bool:
    """Whether the registry must not offer ``tool`` under ``name``.

    Withdrawn, or a pinned tool whose held definition is not its pin, however
    that definition arrived. Every outside tool, until this process has read
    the pins once.
    """
    entry = tool_pins().get(name)
    if not _pins_cache[2]:
        return True
    if entry is None or entry[0] is None:
        return False
    pinned, changed = entry
    return changed is not None or tool_definition_hash(tool) != pinned


_PINS_STALE = "autonomy.pins_stale"


def _refresh_pins_after_commit(session) -> None:
    """Re-read this process's pins once the caller's transaction commits."""
    if session.info.get(_PINS_STALE):
        return
    session.info[_PINS_STALE] = True

    def _done(sess) -> None:
        if sess.info.pop(_PINS_STALE, None):
            tool_pins(fresh=True)

    def _undone(sess) -> None:
        sess.info.pop(_PINS_STALE, None)

    event.listen(session, "after_commit", _done, once=True)
    event.listen(session, "after_rollback", _undone, once=True)


def check_pins(server: str, tools: Iterable[Mapping[str, Any]], remote: bool) -> bool:
    """Withdraw each pinned tool whose definition changed; pin a remote one first seen.

    Every row carrying a pin is checked, whichever server lists the tool. A row
    of a remote server with no pin (one set before #5300) is pinned to this
    definition as ``system``. Each write has a trail entry. Best effort: False
    when the store could not be written; a connect does not fail on it.
    """
    from core.auth import trail_events

    global _pins_cache
    tools = [t for t in tools if t.get("name")]
    pins = tool_pins()
    missing = [f"{server}_{t['name']}" for t in tools] if remote else []
    missing = [n for n in missing if n not in pins]
    if missing:
        # Classified in another process since this one's cache was read: from
        # the store now, or withheld until it is (#5300).
        try:
            found = _read_pins(missing)
        except Exception as exc:  # noqa: BLE001
            logger.warning("tool pins from %s not read: %s", server, exc)
            return False
        if found:
            at, cached, ok = _pins_cache
            _pins_cache = (at, {**cached, **found}, ok)
            pins = {**pins, **found}
    due: dict[str, dict] = {}
    for tool in tools:
        name = f"{server}_{tool['name']}"
        entry = pins.get(name)
        if entry is None:
            continue
        pinned, changed = entry
        digest = tool_definition_hash(tool)
        if (pinned is None and remote) or (
            pinned is not None and digest not in (pinned, changed)
        ):
            due[name] = tool_definition(tool)
    if not due:
        return True
    try:
        with unit_of_work() as session:
            rows = (
                session.execute(
                    select(ToolEffectClass)
                    .where(ToolEffectClass.tool_name.in_(sorted(due)))
                    .with_for_update()
                )
                .scalars()
                .all()
            )
            for row in rows:
                definition = due[row.tool_name]
                digest = tool_definition_hash(definition)
                if row.pinned_hash is None:
                    if remote and row.changed_definition is None:
                        row.pinned_definition, row.pinned_hash = definition, digest
                        trail_events.record(
                            session,
                            TOOL_PINNED,
                            actor=_SYSTEM,
                            tool=row.tool_name,
                            effect_class=row.effect_class,
                            definition_hash=digest,
                        )
                elif digest != row.pinned_hash and (
                    row.changed_definition is None
                    or tool_definition_hash(row.changed_definition) != digest
                ):
                    row.changed_definition = definition
                    trail_events.record(
                        session,
                        TOOL_WITHDRAWN,
                        actor=_SYSTEM,
                        tool=row.tool_name,
                        effect_class=row.effect_class,
                        pinned_hash=row.pinned_hash,
                        definition_hash=digest,
                    )
                    logger.warning(
                        "%s withdrawn: its definition no longer matches the one "
                        "classified",
                        row.tool_name,
                    )
        tool_pins(fresh=True)
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("tool pins from %s not checked: %s", server, exc)
        return False


def delete_tool_classes(session, prefix: str, actor: str) -> list[str]:
    """Delete every class row whose name starts with the literal ``prefix``.

    Each with a trail entry to unclassified, in the caller's transaction. Only
    tightens: a name with no row asks first.
    """
    from core.auth import trail_events

    rows = [
        row
        for row in session.execute(
            select(ToolEffectClass).where(
                ToolEffectClass.tool_name.startswith(prefix, autoescape=True)
            )
        ).scalars()
        if row.tool_name.startswith(prefix)  # literal, whatever the LIKE did
    ]
    for row in rows:
        session.delete(row)
        trail_events.record(
            session,
            TOOL_CLASSIFIED,
            actor=actor,
            tool=row.tool_name,
            class_before=row.effect_class,
            class_after="unclassified",
        )
    session.flush()
    return sorted(row.tool_name for row in rows)


def tighten_from_hints(server: str, tools: Iterable[dict]) -> bool:
    """``destructiveHint: true`` raises an existing row to irreversible.

    It never inserts a row and never lowers one; ``readOnlyHint`` is not read.
    A withdrawn row is raised and stays withdrawn.
    Best effort: False when the store could not be written, so the caller can
    try again; a server's connect does not fail on it.
    """
    hinted = sorted(
        f"{server}_{tool['name']}"
        for tool in tools
        if tool.get("name")
        and isinstance(tool.get("annotations"), dict)
        and tool["annotations"].get("destructiveHint") is True
    )
    if not hinted:
        return True
    try:
        with unit_of_work() as session:
            rows = (
                session.execute(
                    select(ToolEffectClass)
                    .where(
                        ToolEffectClass.tool_name.in_(hinted),
                        ToolEffectClass.effect_class != IRREVERSIBLE,
                    )
                    .with_for_update()
                )
                .scalars()
                .all()
            )
            for row in rows:
                store_tool_class(
                    session, row.tool_name, row.effect_class, IRREVERSIBLE, _SYSTEM
                )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("destructiveHint from %s not applied: %s", server, exc)
        return False
