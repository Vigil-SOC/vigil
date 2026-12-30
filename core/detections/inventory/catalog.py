"""What the agent detection tools read: the active rules and their latest versions.

A rule's tool is where it was read: 'overlay' for Vigil's own overlay source,
'repo' for any other configured repo, else the SIEM (source 'elastic' for Kibana,
'splunk' for Splunk saved searches, or 'wazuh'). Only active rules count as
deployed; search also finds the disabled ones, each hit saying so. An overlay hit
also carries its rollout stage and stage history. ``rule_for_finding`` names the
rule and version that fired a finding.

A SIEM copy may be linked to the repo rule it came from (origin_rule_id); an
overlay rule counts as a repo rule here. A repo rule's state in a SIEM is its
linked copies' (disabled, or their Runs result, each beside its Quiet), or
'not deployed' when it has none there. Every SIEM Vigil reads (Kibana,
'elastic'; Splunk, 'splunk'; the Wazuh manager, 'wazuh') is listed. Kibana,
Wazuh and Splunk rules get a Sees check; a Wazuh rule's data source is its
decoder, a Splunk search's its index/sourcetype or data model. Kibana,
Wazuh and Splunk rules get a Quiet check, an Accurate one (``accurate``) and a
Caught one (``caught``: pass, or untested); Kibana, Wazuh and Splunk rules
get Noisy and Silent (a Wazuh rule below level 3 with no alerts, or a Splunk
scheduled report, cannot alert: it passes both and is not counted as
never-firing; a Wazuh rule below level 3 that has alerts is judged on them).

A linked Kibana or Splunk copy also carries checks['drift']: fail when it was
disabled, removed or edited in the SIEM while its repo rule stayed the same.

A repo or overlay rule's latest version carries checks['lint'] (sync lints it),
result 'none' when there is nothing to lint, which is coverage like a pass.
One failing lint is keyed to one environment: it is listed and searched, but
left out of every coverage count (``CREDITED``), and analyze_coverage's by_tool
counts it as ``lint_failing``. Lint is no flag and no rule_health entry.

A new repo or local rule, or a new version of one (not the overlay's, never a
SIEM copy), also carries checks['import'] (``import_check``): pending, then
passed, flagged, failed or approved; unchecked with the check switched off.
Only passed, approved and unchecked count; a held rule is listed and searched
(its hit says ``held``), never counted, and by_tool counts it as ``held``.

An overlay copy switched off (``OFF``: its current stage is off, or a Sigma
copy whose rule's SIEM copies are all off) is listed and searched, never
counted, and by_tool's overlay entry counts it as ``off``.

A flag is a (rule, check) whose latest recorded change went pass -> fail, on a
rule not removed (a drift flag stays on a removed copy). Nothing to fail, or a
change to unknown, is no flag; a later change back to pass clears it. It is a
query over detection_rule_check_changes.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import threading
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from sqlalchemy import Text, and_, case, cast, func, or_, select, text, tuple_
from sqlalchemy.orm import aliased, defer

from core.detections.inventory.readers import OVERLAY_SOURCE
from core.detections.inventory.record import RUNTIME_NAMES
from core.integrations.http_push.fields import RULE_KEY
from core.storage.connection import get_db_manager
from core.storage.models import (
    DetectionRule,
    DetectionRuleCheckChange,
    DetectionRuleException,
    DetectionRuleStage,
    DetectionRuleVersion,
    Finding,
    FindingMitrePrediction,
    case_findings,
)
from core.time import utcnow

logger = logging.getLogger(__name__)

ACTIVE = DetectionRule.status == "active"
LISTED = DetectionRule.status.in_(("active", "disabled"))
REPO_PREFIX = "repo:"
OVERLAY = "overlay"
TOOL = case(
    (DetectionRule.source == OVERLAY_SOURCE, OVERLAY),
    (DetectionRule.source.startswith(REPO_PREFIX), "repo"),
    else_=DetectionRule.source,
)
RUNS = DetectionRuleVersion.checks["runs"]["result"].astext
SEES = DetectionRuleVersion.checks["sees"]["result"].astext
QUIET = DetectionRuleVersion.checks["quiet"]["result"].astext
ACCURATE = DetectionRuleVersion.checks["accurate"]["result"].astext
NOISY = DetectionRuleVersion.checks["noisy"]["result"].astext
SILENT = DetectionRuleVersion.checks["silent"]["result"].astext
CAUGHT = DetectionRuleVersion.checks["caught"]["result"].astext
# A repo or overlay rule whose latest version failed lint (keyed to one
# environment): listed and searched, never counted as coverage.
LINT = DetectionRuleVersion.checks["lint"]["result"].astext
LINT_FAILS = LINT == "fail"
# A new repo rule or version (not the overlay's) is held from coverage until the
# import check passes or a person approves it (``import_check``); a version
# stored before the hold has no key and counts.
IMPORT = DetectionRuleVersion.checks["import"]["result"].astext
IMPORT_COUNTS = ("passed", "approved", "unchecked")
IMPORT_HELD = ("pending", "flagged", "failed")
HELD = IMPORT.in_(IMPORT_HELD)
# No alert across Quiet's whole 30-day search: a never-firing rule.
NEVER_FIRED = DetectionRuleVersion.checks["silent"]["days_fired"].astext == "0"
RUNS_RESULTS = ("pass", "fail", "unknown")
# The rollout stages a listed copy can be in (#3995).
STAGES = ("shadow", "live", "off")
# Every rule's stage rows, newest first by time then id: the order CURRENT_STAGE,
# rollout and GET /rules/{id}/stages all read them in.
STAGE_ROWS = select(
    DetectionRuleStage.rule_id,
    DetectionRuleStage.stage,
    DetectionRuleStage.actor,
    DetectionRuleStage.proof,
    DetectionRuleStage.reason,
).order_by(
    DetectionRuleStage.rule_id,
    DetectionRuleStage.at.desc(),
    DetectionRuleStage.id.desc(),
)
# Each rule's current stage: its latest stage row.
CURRENT_STAGE = (
    select(DetectionRuleStage.rule_id, DetectionRuleStage.stage, DetectionRuleStage.at)
    .distinct(DetectionRuleStage.rule_id)
    .order_by(
        DetectionRuleStage.rule_id,
        DetectionRuleStage.at.desc(),
        DetectionRuleStage.id.desc(),
    )
    .subquery("current_stage")
)


def _is_off(rule: Any) -> Any:
    """``rule`` (DetectionRule or an alias) is in the off stage now."""
    return (
        select(CURRENT_STAGE.c.rule_id)
        .where(CURRENT_STAGE.c.rule_id == rule.id, CURRENT_STAGE.c.stage == "off")
        .correlate(rule)
        .exists()
    )


# Another listed copy of the same overlay rule (as _rule_of_copy groups them).
_SIBLING = aliased(DetectionRule, name="sibling")
_SIBLINGS = and_(
    _SIBLING.source == DetectionRule.source,
    _SIBLING.name == DetectionRule.name,
    _SIBLING.id != DetectionRule.id,
    _SIBLING.status.in_(("active", "disabled")),
)
# A switched-off overlay copy, no coverage (#6780): a SIEM copy whose current
# stage is off, or a Sigma copy (never staged) whose rule has a staged copy and
# no listed SIEM copy that isn't off (a Wazuh copy has no stage, so it isn't).
OFF = and_(
    DetectionRule.source == OVERLAY_SOURCE,
    or_(
        and_(DetectionRule.language != "sigma", _is_off(DetectionRule)),
        and_(
            DetectionRule.language == "sigma",
            select(_SIBLING.id)
            .join(DetectionRuleStage, DetectionRuleStage.rule_id == _SIBLING.id)
            .where(_SIBLINGS)
            .correlate(DetectionRule)
            .exists(),
            ~select(_SIBLING.id)
            .where(_SIBLINGS, _SIBLING.language != "sigma", ~_is_off(_SIBLING))
            .correlate(DetectionRule)
            .exists(),
        ),
    ),
)
# The one predicate for what counts as coverage, everywhere: not failing lint,
# not held by the import check, not switched off.
CREDITED = and_(
    LINT.is_distinct_from("fail"),
    or_(IMPORT.is_(None), IMPORT.in_(IMPORT_COUNTS)),
    ~OFF,
)
# The per-tool tally columns _by_tool reads, in order, before the count.
TALLIED = (
    TOOL,
    RUNS,
    SEES,
    QUIET,
    ACCURATE,
    NOISY,
    SILENT,
    CAUGHT,
    NEVER_FIRED,
    LINT_FAILS,
    HELD,
    OFF,
)
LINKED_KINDS = ("same_id", "known_name", "agent")
LINKED = DetectionRule.link_kind.in_(LINKED_KINDS)
# What search matches a query against: language, path and the parsed content.
HAYSTACK = (
    DetectionRule.language
    + " "
    + func.coalesce(DetectionRule.path, "")
    + " "
    + cast(DetectionRuleVersion.content, Text)
)
NOT_DEPLOYED = "not deployed"
SEES_TOOLS = ("elastic", "wazuh", "splunk", "microsoft_defender")
# The tools whose findings resolve to a rule version (rule_for_finding):
# Accurate and Caught run there. Accurate also grades PROVIDER_SOURCES.
RESOLVES = ("elastic", "wazuh", "splunk")
# Runtime rules (record.RUNTIME_NAMES) resolve by language, not source: a library
# row carries its git source's name. Caught and Accurate judge them beside RESOLVES.
RUNTIME_RULES = DetectionRule.language.in_(tuple(RUNTIME_NAMES))
# Noisy, Silent and the never-firing count read a rule's own history.
HISTORY_TOOLS = ("elastic", "wazuh", "splunk")
CHANGE = DetectionRuleCheckChange
RECENT_CHANGES = 10
# The Detections page's rule listing: health states worst first, and its caps.
HEALTH_ORDER = (
    "fails_to_run",
    "data_silent",
    "missing_field",
    "never_fired",
    "fires",
    "disabled",
    "no_fire_data",
)
# What an operator has to act on: a rule that can't fire, or never has.
ATTENTION = ("fails_to_run", "data_silent", "missing_field", "never_fired")
CANT_FIRE = ("fails_to_run", "data_silent", "missing_field")
LISTING_SIEMS = ("elastic", "splunk", "wazuh")
# The checks past Runs and Sees, as a rule's flags on the listing: a fail on
# any of them, worst first. Caught is the one a pass is worth showing.
FLAG_CHECKS = ("noisy", "quiet", "accurate", "silent", "drift", "kept")
CAUGHT_CHECK = "caught"
# A rule's newest variation result beside Caught (caught.resilience, #6788).
RESILIENCE_CHECK = "resilience"
FLAGS = FLAG_CHECKS + (CAUGHT_CHECK,)
# A row's worst problem across every check, worst first: a rule that can't
# fire, then a failing flag, then whether it fires; caught ranks as the best.
WORST_ORDER = (
    "fails_to_run",
    "data_silent",
    "missing_field",
    *FLAG_CHECKS,
    "never_fired",
    "fires",
    CAUGHT_CHECK,
    "disabled",
    # Only a Case's card can name a removed rule: the listing shows none.
    "removed",
    "no_fire_data",
)
# The listing's orders besides worst first (HEALTH_ORDER, then rule id). Each
# ties on rule id, so a page boundary never moves between requests.
SORTS = {
    "most_fires": lambda row: (-row["fires"], row["rule_id"]),
    "fewest_fires": lambda row: (row["fires"], row["rule_id"]),
    "name": lambda row: (row["name"].strip().casefold(), row["rule_id"]),
    "worst": lambda row: (WORST_ORDER.index(row["worst"]), row["rule_id"]),
}
FIRES_WINDOW_DAYS = 90
# Findings kept per copy for its click-through, newest first.
FIRES_LISTED = 50
RULE_ROWS = 300


def _series(*where: Any):
    """Each (rule, check)'s change rows less the unknown ones: an unknown neither
    opens nor closes a flag (#6775). ``prev`` is the result before in this series;
    ``run`` numbers the stretches that start at a non-fail row, so that row and
    the fails after it share one. ``where`` narrows the rows read."""
    w = {
        "partition_by": (CHANGE.rule_id, CHANGE.check_key),
        "order_by": (CHANGE.changed_at, CHANGE.id),
    }
    return (
        select(
            CHANGE,
            func.lag(CHANGE.new_result).over(**w).label("prev"),
            func.count()
            .filter(CHANGE.new_result.is_distinct_from("fail"))
            .over(**w)
            .label("run"),
        )
        .where(CHANGE.new_result.is_distinct_from("unknown"), *where)
        .cte("series")
    )


def _flags():
    """Every open flag: its opening row (a fail following a pass), the latest row of
    its series (what the check says now) as ``now_*``, and the rule. A flag stays
    open while every row after its opener is a fail, so its id survives an unknown
    and a fail -> fail reason change."""
    s = _series()
    latest = (
        select(s)
        .distinct(s.c.rule_id, s.c.check_key)
        .order_by(s.c.rule_id, s.c.check_key, s.c.changed_at.desc(), s.c.id.desc())
        .subquery("latest")
    )
    return (
        select(
            s.c.id,
            s.c.rule_id,
            s.c.check_key,
            s.c.version,
            s.c.changed_at,
            latest.c.reason.label("now_reason"),
            latest.c.data_source.label("now_source"),
            latest.c.missing_fields.label("now_missing"),
            DetectionRule,
        )
        .join(
            latest,
            and_(
                latest.c.rule_id == s.c.rule_id,
                latest.c.check_key == s.c.check_key,
                latest.c.run == s.c.run,
            ),
        )
        .join(DetectionRule, DetectionRule.id == s.c.rule_id)
        .where(
            s.c.prev == "pass", s.c.new_result == "fail", latest.c.new_result == "fail"
        )
    )


def siem_of(source: str, language: Optional[str]) -> Optional[str]:
    """The SIEM a rule's Sees searches: a SIEM copy's own, an overlay copy's language's."""
    if source in SEES_TOOLS:
        return source
    if source == OVERLAY_SOURCE and language in SEES_TOOLS:
        return language
    return None


def source_key(
    siem: Optional[str], data_source: Optional[str], field: Optional[str] = None
) -> tuple:
    """What one data source is, for the bell's items and ``blind_spots`` alike: the
    SIEM Sees searched and the source as Sees stores it; with a field, one missing
    field of it. A Kibana rule and its Elastic overlay copy on one index share it."""
    key = (siem or "unknown", data_source or "unknown")
    return key + (field,) if field else key


def flag_cause(check: str, source: Optional[str], missing: Any) -> str:
    """source, field, drift or rule: a Sees flag's cause comes from its latest
    non-unknown row; one with no source recorded (from before #6775) is a rule cause."""
    if check == "drift":
        return "drift"
    if check != "sees" or not source:
        return "rule"
    return "field" if missing else "source"


def _change_row(c: Any) -> Dict[str, Any]:
    return {
        "check": c.check_key,
        "old": c.old_result,
        "new": c.new_result,
        "changed_at": c.changed_at.isoformat(),
        "version": c.version,
        "reason": c.reason,
    }


# caught.py's label for its evidence: "caught in Case <id> (proven, <trust>)",
# "caught in hunt <id> (...)", "caught in emulation <run id> (compose run on <host>)",
# and a fail's "missed in emulation <run id> (...)".
_CAUGHT_IN = re.compile(r"(caught|missed) in (Case|hunt|emulation) (\S+) \([^)]*\)")
_HIDDEN_CAUGHT = {
    "case": "a Case you cannot read",
    "hunt": "a hunt on a Case you cannot read",
    "emulation": "an emulation on a Case you cannot read",
}
# Fields a Caught result names its run by, dropped with the run.
_CAUGHT_RUN_FIELDS = ("run_id", "hostname")


def _caught_of(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Where a payload row holds a Caught reason: a caught change row itself, its
    checks' Caught, or a deployed copy's own Caught."""
    if row.get("check") == CAUGHT_CHECK:
        return row
    checks = row.get("checks")
    held = (
        checks.get(CAUGHT_CHECK) if isinstance(checks, dict) else row.get(CAUGHT_CHECK)
    )
    return held if isinstance(held, dict) else None


def _resilience_of(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    checks = row.get("checks")
    held = checks.get(RESILIENCE_CHECK) if isinstance(checks, dict) else None
    return held if isinstance(held, dict) and held.get("run_id") else None


def redact_caught(session: Any, rows: Iterable[Dict[str, Any]]) -> None:
    """Each row's Caught reason as the reader may see it (#4718): one naming a Case,
    or a hunt or emulation run on a Case, the reader cannot read keeps its result,
    technique and day but names neither (nor the run's id and host fields). A
    variation result (checks.resilience) from such a run drops the same fields.
    Rewrites the payload rows, never the stored checks.
    """
    rows = list(rows)
    runs: Dict[str, Tuple[str, str]] = {}
    for row in rows:
        reason = (_caught_of(row) or {}).get("reason")
        if isinstance(reason, str) and (m := _CAUGHT_IN.search(reason)):
            runs[reason] = (m.group(2).lower(), m.group(3))
    variations = {
        ("emulation", held["run_id"]) for row in rows if (held := _resilience_of(row))
    }
    if not runs and not variations:
        return
    from core.detections.gaps import _unreadable_runs

    hidden = _unreadable_runs(
        session,
        [
            {"investigation_kind": kind, "investigation_id": run_id}
            for kind, run_id in set(runs.values()) | variations
        ],
    )
    for row in rows:
        held = _resilience_of(row)
        if held and ("emulation", held["run_id"]) in hidden:
            kept = {k: v for k, v in held.items() if k not in _CAUGHT_RUN_FIELDS}
            row["checks"] = {**row["checks"], RESILIENCE_CHECK: kept}
    for row in rows:
        held = _caught_of(row)
        run = runs.get((held or {}).get("reason"))
        if held is None or run not in hidden:
            continue
        new = _CAUGHT_IN.sub(
            lambda m: f"{m.group(1)} in {_HIDDEN_CAUGHT[run[0]]}",
            held["reason"],
            count=1,
        )
        kept = {k: v for k, v in held.items() if k not in _CAUGHT_RUN_FIELDS} | {
            "reason": new
        }
        if held is row:  # a change row carries no run fields
            row["reason"] = new
        elif isinstance(row.get("checks"), dict):
            row["checks"] = {**row["checks"], CAUGHT_CHECK: kept}
        else:
            row[CAUGHT_CHECK] = kept


def _latest_join():
    return and_(
        DetectionRuleVersion.rule_id == DetectionRule.id,
        DetectionRuleVersion.version == DetectionRule.latest_version,
    )


def in_repo(source: str) -> bool:
    """A repo-side rule (a configured repo or Vigil's overlay), not a SIEM copy."""
    return source.startswith(REPO_PREFIX)


def tool_of(source: str) -> str:
    if source == OVERLAY_SOURCE:
        return OVERLAY
    return "repo" if source.startswith(REPO_PREFIX) else source


def _summary(
    rule: DetectionRule, content: Dict[str, Any], checks: Dict[str, Any], width: int
) -> Dict:
    description = content.get("description") if isinstance(content, dict) else None
    return {
        "rule_id": rule.id,
        "title": rule.name,
        "source": rule.language,
        "id": rule.native_key,
        "repo": rule.source,
        "tool": tool_of(rule.source),
        "status": rule.status,
        "version": rule.latest_version,
        "description": str(description or "")[:width],
        "file_path": rule.path,
        "checks": checks or {},
        # Held from coverage by the import check: checks.import says why.
        "held": held_state(checks) is not None,
    }


def held_state(checks: Optional[Dict[str, Any]]) -> Optional[str]:
    """The import check's result when it holds the version from coverage, else None."""
    result = ((checks or {}).get("import") or {}).get("result")
    return result if result in IMPORT_HELD else None


def open_flags() -> List[Dict[str, Any]]:
    """Every open flag, newest first. ``change_id`` is its opening (pass -> fail)
    change row, so a check that clears and breaks again is a new flag with a new
    id. ``reason`` is the check's latest; ``cause`` (``flag_cause``), ``siem``, and
    on a Sees flag the ``data_source`` and ``missing_fields`` it last named."""
    with get_db_manager().session_scope() as session:
        flags = []
        for row in session.execute(_flags()).all():
            rule = row.DetectionRule
            flag = {
                "change_id": row.id,
                "rule_id": row.rule_id,
                "name": rule.name,
                "tool": tool_of(rule.source),
                "siem": siem_of(rule.source, rule.language),
                "status": rule.status,
                "check": row.check_key,
                "old": "pass",
                "new": "fail",
                "version": row.version,
                "reason": row.now_reason,
                "cause": flag_cause(row.check_key, row.now_source, row.now_missing),
                "since": row.changed_at.isoformat(),
            }
            if row.check_key == "sees":
                flag["data_source"] = row.now_source
                flag["missing_fields"] = list(row.now_missing or [])
                if not row.now_source:
                    flag["note"] = "the data source was not recorded"
            flags.append(flag)
        # A Caught fail names its emulation run and host: hidden as on a rule's row.
        redact_caught(session, flags)
    flags.sort(key=lambda f: f["since"], reverse=True)
    return flags


def open_vigil_moves() -> List[Dict[str, Any]]:
    """Each rule Vigil itself last moved live -> shadow (a Revert) or turned off from
    live or shadow, and no one has moved since, newest first, shaped like a flag.
    ``change_id`` is the stage row's id negated, so it never meets a check change's id.
    """
    s = DetectionRuleStage
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                s.id,
                s.rule_id,
                s.version,
                s.stage,
                s.actor,
                s.reason,
                s.at,
                DetectionRule.name,
                DetectionRule.source,
                DetectionRule.status,
            )
            .join(DetectionRule, DetectionRule.id == s.rule_id)
            .where(s.rule_id.in_(select(s.rule_id).where(s.actor == "system")))
            .order_by(s.rule_id, s.at, s.id)
        ).all()
    return vigil_moves(rows)


def vigil_moves(rows: Iterable[Any]) -> List[Dict[str, Any]]:
    """The bell entries in stage ``rows``: per rule, its last row in time order (at,
    then id, as CURRENT_STAGE and rollout read them) when Vigil wrote it as a Revert
    (live -> shadow) or as an off from live or shadow. A rule that started off, or
    was removed, has none."""
    last: Dict[int, Tuple[Any, Optional[str]]] = {}
    for row in sorted(rows, key=lambda r: (r.rule_id, r.at, r.id)):
        prev = last.get(row.rule_id)
        last[row.rule_id] = (row, prev[0].stage if prev else None)
    out = []
    for row, prev in last.values():
        if row.actor != "system":
            continue
        if row.stage == "shadow" and prev == "live":
            check = "revert"
        elif (
            row.stage == "off"
            and prev in ("live", "shadow")
            and row.status != "removed"
        ):
            check = "off"
        else:
            continue
        out.append(
            {
                "change_id": -row.id,
                "rule_id": row.rule_id,
                "name": row.name,
                "tool": tool_of(row.source),
                "siem": None,
                "status": row.status,
                "check": check,
                "cause": "rule",
                "old": prev,
                "new": row.stage,
                "version": row.version,
                "reason": row.reason,
                "since": row.at.isoformat(),
            }
        )
    return sorted(out, key=lambda f: f["since"], reverse=True)


HEALTH_MAX_DAYS = 90


def rule_health(days: int = 7, mine: Optional[str] = None) -> Dict[str, Any]:
    """The open flags as the bell's items (``health_inbox.items``, no read state),
    how many flags opened and cleared in the last ``days`` (at most
    ``HEALTH_MAX_DAYS``), and ``by_source``: each data source's outages then.
    ``mine`` (a principal id; "" for none) keeps only the items its teams own."""
    from core.detections.inventory.health_inbox import items, owned_by

    days = min(max(int(days), 1), HEALTH_MAX_DAYS)
    since = datetime.now(timezone.utc) - timedelta(days=days)
    led = _led(_series())
    with get_db_manager().session_scope() as session:
        opened, cleared = session.execute(
            select(
                # The same series the open flags read: unknown rows skipped.
                func.count().filter(led.c.prev == "pass", led.c.new_result == "fail"),
                func.count().filter(
                    led.c.prev == "fail",
                    led.c.new_result.is_distinct_from("fail"),
                    led.c.prev_lead == "pass",
                ),
            ).where(led.c.changed_at >= since)
        ).one()
    listed = items(open_flags() + open_vigil_moves())
    return {
        "items": listed if mine is None else owned_by(listed, mine),
        "days": days,
        "opened": opened,
        "cleared": cleared,
        "by_source": by_source(since),
    }


def _led(s: Any):
    """``s`` with each row's ``lead``, the row its run starts at (a fail run led by
    a pass is an open flag), and ``prev_lead``, the previous row's."""
    lead = func.first_value(s.c.new_result).over(
        partition_by=(s.c.rule_id, s.c.check_key, s.c.run),
        order_by=(s.c.changed_at, s.c.id),
    )
    inner = select(s, lead.label("lead")).subquery("led_inner")
    prev_lead = func.lag(inner.c.lead).over(
        partition_by=(inner.c.rule_id, inner.c.check_key),
        order_by=(inner.c.changed_at, inner.c.id),
    )
    return select(inner, prev_lead.label("prev_lead")).subquery("led")


def by_source(since: datetime) -> List[Dict[str, Any]]:
    """Per (SIEM, data source) since ``since``, from the Sees rows' ``data_source``:
    how many times it opened, its open hours (total and longest) and whether it is
    open now, most hours first. A source is open while any rule's open Sees flag
    has it as a source cause (``flag_cause``); rows from before #6775 name none."""
    led = _led(_series(CHANGE.check_key == "sees"))
    before = (
        select(led.c.id)
        .where(led.c.changed_at < since)
        .distinct(led.c.rule_id)
        .order_by(led.c.rule_id, led.c.changed_at.desc(), led.c.id.desc())
    )
    now = datetime.now(timezone.utc)
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                led.c.rule_id,
                led.c.changed_at,
                led.c.new_result,
                led.c.lead,
                led.c.data_source,
                led.c.missing_fields,
                DetectionRule.source,
                DetectionRule.language,
            )
            .join(DetectionRule, DetectionRule.id == led.c.rule_id)
            .where(or_(led.c.changed_at >= since, led.c.id.in_(before)))
            .order_by(led.c.rule_id, led.c.changed_at, led.c.id)
        ).all()
    # Each rule's stretches down on one source, clipped to the window.
    spans: Dict[tuple, List[Tuple[datetime, datetime]]] = {}
    for i, row in enumerate(rows):
        down = (
            row.new_result == "fail"
            and row.lead == "pass"
            and flag_cause("sees", row.data_source, row.missing_fields) == "source"
        )
        if not down:
            continue
        nxt = rows[i + 1] if i + 1 < len(rows) else None
        end = nxt.changed_at if nxt and nxt.rule_id == row.rule_id else now
        key = source_key(siem_of(row.source, row.language), row.data_source)
        spans.setdefault(key, []).append((max(row.changed_at, since), end))
    out = []
    for (siem, source), parts in spans.items():
        merged: List[List[datetime]] = []
        for start, end in sorted(parts):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        hours = [(end - start).total_seconds() / 3600 for start, end in merged]
        out.append(
            {
                "siem": siem,
                "data_source": source,
                # An outage already open when the window began did not open in it.
                "opened": sum(1 for start, _ in merged if start > since),
                "open_hours": round(sum(hours), 1),
                "longest_hours": round(max(hours), 1),
                "open_now": merged[-1][1] == now,
            }
        )
    return sorted(out, key=lambda r: (-r["open_hours"], r["siem"], r["data_source"]))


def recent_changes(rule_id: int, limit: int = RECENT_CHANGES) -> List[Dict[str, Any]]:
    """A rule's latest recorded check changes, newest first."""
    with get_db_manager().session_scope() as session:
        rows = session.scalars(
            select(CHANGE)
            .where(CHANGE.rule_id == rule_id)
            .order_by(CHANGE.changed_at.desc(), CHANGE.id.desc())
            .limit(limit)
        ).all()
        changes = [_change_row(c) for c in rows]
        redact_caught(session, changes)
        return changes


def _tally(bucket: Dict[str, int], result: Optional[str], count: int) -> None:
    key = result if result in RUNS_RESULTS else "unchecked"
    bucket[key] = bucket.get(key, 0) + count


def _siem_tools(session: Any) -> List[str]:
    """The SIEMs with a listed rule: the tools a repo rule can be deployed to."""
    return sorted(
        session.scalars(
            select(DetectionRule.source)
            .where(DetectionRule.source.in_(LISTING_SIEMS), LISTED)
            .distinct()
        )
    )


def _state(status: str, checks: Dict[str, Any]) -> str:
    """A SIEM copy's state: 'disabled', or its Runs result, or 'unchecked'."""
    if status == "disabled":
        return "disabled"
    result = ((checks or {}).get("runs") or {}).get("result")
    return result if result in RUNS_RESULTS else "unchecked"


def _copies(session: Any, origins: Iterable[int]) -> Dict[int, Dict[str, List[Dict]]]:
    """Each repo rule's listed, linked SIEM copies, by tool."""
    out: Dict[int, Dict[str, List[Dict]]] = {}
    ids = list(origins)
    if not ids:
        return out
    rows = session.execute(
        select(DetectionRule, DetectionRuleVersion.checks)
        .join(DetectionRuleVersion, _latest_join())
        .where(DetectionRule.origin_rule_id.in_(ids), LINKED, LISTED)
        .order_by(DetectionRule.id)
    ).all()
    for copy, checks in rows:
        out.setdefault(copy.origin_rule_id, {}).setdefault(copy.source, []).append(
            {
                "rule_id": copy.id,
                "id": copy.native_key,
                "title": copy.name,
                "state": _state(copy.status, checks),
                "runs": (checks or {}).get("runs"),
                "quiet": (checks or {}).get("quiet"),
                "accurate": (checks or {}).get("accurate"),
                "caught": (checks or {}).get("caught"),
                "link": copy.link_kind,
            }
        )
    return out


def _link(rule: DetectionRule) -> Optional[Dict[str, Any]]:
    if rule.link_kind is None:
        return None
    return {
        "origin_rule_id": rule.origin_rule_id,
        "kind": rule.link_kind,
        "by": rule.linked_by,
        "reason": rule.link_reason,
        "at": rule.linked_at.isoformat() if rule.linked_at else None,
    }


def _with_links(session: Any, hits: List[Dict], rules: List[DetectionRule]) -> None:
    """A repo hit gets ``deployed`` per SIEM; a SIEM hit its ``origin`` link."""
    repo = [r.id for r in rules if in_repo(r.source)]
    copies = _copies(session, repo)
    tools = _siem_tools(session) if repo else []
    for hit, rule in zip(hits, rules):
        if in_repo(rule.source):
            mine = copies.get(rule.id, {})
            hit["deployed"] = {t: mine.get(t) or NOT_DEPLOYED for t in tools}
        else:
            hit["origin"] = _link(rule)


def _by_tool(rows: Iterable[Any]) -> Dict[str, Dict[str, Any]]:
    """(TALLIED..., count) rows as rules per tool, and for a SIEM's its Runs, Sees,
    Quiet, Accurate, Noisy, Silent and Caught, and (where Noisy and Silent run)
    its never-firing rules. A repo or overlay entry counts its rules failing lint
    (``lint_failing``) and those held by the import check (``held``), and an
    overlay entry its switched-off copies (``off``, ``OFF``), which are not
    coverage."""
    out: Dict[str, Dict[str, Any]] = {}
    for *tallied, count in rows:
        (
            tool,
            runs,
            sees,
            quiet,
            accurate,
            noisy,
            silent,
            caught,
            never,
            lint_fails,
            held,
            off,
        ) = tallied
        entry = out.setdefault(tool, {"rules": 0})
        entry["rules"] += count
        if tool in ("repo", OVERLAY):
            entry["lint_failing"] = entry.get("lint_failing", 0) + (
                count if lint_fails else 0
            )
            entry["held"] = entry.get("held", 0) + (count if held else 0)
            if tool == OVERLAY:
                entry["off"] = entry.get("off", 0) + (count if off else 0)
        elif tool in LISTING_SIEMS:  # a provider inventory has no checks to tally
            for check, result in (
                ("runs", runs),
                ("sees", sees),
                ("quiet", quiet),
                ("accurate", accurate),
                ("noisy", noisy),
                ("silent", silent),
                ("caught", caught),
            ):
                bucket = entry.setdefault(
                    check, {**dict.fromkeys(RUNS_RESULTS, 0), "unchecked": 0}
                )
                _tally(bucket, result, count)
            if tool in HISTORY_TOOLS:
                entry["never_firing"] = entry.get("never_firing", 0) + (
                    count if never else 0
                )
    return out


def rule_counts() -> Dict[str, int]:
    """Active rules per format."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(DetectionRule.language, func.count())
            .where(ACTIVE)
            .group_by(DetectionRule.language)
        ).all()
    return {language: count for language, count in rows}


def rules_by_technique() -> Dict[str, Set[int]]:
    """Each technique an active rule declares, and the ids of those rules; a rule
    failing lint, held by the import check or switched off is no coverage and left out.
    """
    technique = func.unnest(DetectionRule.techniques).table_valued("t").alias("t")
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(technique.c.t, func.array_agg(DetectionRule.id))
            .select_from(DetectionRule)
            .join(DetectionRuleVersion, _latest_join())
            .join(technique, technique.c.t.isnot(None))
            .where(ACTIVE, CREDITED)
            .group_by(technique.c.t)
        ).all()
    return {t: set(ids) for t, ids in rows}


def rules_by_tactic() -> Dict[str, int]:
    """How many active rules declare each tactic (only Sigma and Elastic do),
    leaving out rules failing lint, held or switched off."""
    tactic = func.unnest(DetectionRule.tactics).table_valued("t").alias("t")
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(tactic.c.t, func.count())
            .select_from(DetectionRule)
            .join(DetectionRuleVersion, _latest_join())
            .join(tactic, tactic.c.t.isnot(None))
            .where(ACTIVE, CREDITED)
            .group_by(tactic.c.t)
        ).all()
    return {t: count for t, count in rows}


def techniques_per_language() -> Dict[str, int]:
    """Distinct techniques the active rules of each format declare, leaving out
    rules failing lint, held or switched off."""
    technique = func.unnest(DetectionRule.techniques).table_valued("t").alias("t")
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(DetectionRule.language, func.count(func.distinct(technique.c.t)))
            .select_from(DetectionRule)
            .join(DetectionRuleVersion, _latest_join())
            .join(technique, technique.c.t.isnot(None))
            .where(ACTIVE, CREDITED)
            .group_by(DetectionRule.language)
        ).all()
    return {language: count for language, count in rows}


def rules_for_technique(technique: str, top: int = 5) -> Dict[str, Any]:
    """Active rules declaring ``technique``: the count by format (rules failing lint,
    held or switched off left out, as they are no coverage) and the first ``top`` with their stage,
    what LogLM flagged on it, and the concluded hunts that tested it."""
    declares = DetectionRule.techniques.contains([technique])
    with get_db_manager().session_scope() as session:
        by_source = dict(
            session.execute(
                select(DetectionRule.language, func.count())
                .join(DetectionRuleVersion, _latest_join())
                .where(ACTIVE, declares, CREDITED)
                .group_by(DetectionRule.language)
            ).all()
        )
        by_tool = _by_tool(
            session.execute(
                select(*TALLIED, func.count())
                .select_from(DetectionRule)
                .join(DetectionRuleVersion, _latest_join())
                .where(ACTIVE, declares)
                .group_by(*TALLIED)
            ).all()
        )
        first = session.execute(
            select(
                DetectionRule, DetectionRuleVersion.content, DetectionRuleVersion.checks
            )
            .join(DetectionRuleVersion, _latest_join())
            .where(ACTIVE, declares)
            .order_by(DetectionRule.id)
            .limit(top)
        ).all()
        max_days = _caught_max_days()
        detections = [
            _summary(rule, content, _with_resilience_age(checks, max_days), 200)
            for rule, content, checks in first
        ]
        _with_links(session, detections, [rule for rule, _, _ in first])
        # Each listed rule's current rollout stage, as _stage_fields reads it:
        # an overlay copy has stage rows, any other rule has none (null).
        stages = dict(
            session.execute(
                select(CURRENT_STAGE.c.rule_id, CURRENT_STAGE.c.stage).where(
                    CURRENT_STAGE.c.rule_id.in_([d["rule_id"] for d in detections])
                )
            ).all()
        )
        for detection in detections:
            detection["stage"] = stages.get(detection["rule_id"])
        redact_caught(session, detections)
        deployed = _repo_deployed(session, declares)
        loglm = _loglm_flags(session, technique)
        earlier = _earlier_hunts(session, technique)
    return {
        "count": sum(by_source.values()),
        "by_source": by_source,
        "by_tool": by_tool,
        "repo_deployed": deployed,
        "detections": detections,
        "loglm": loglm,
        "earlier_hunts": earlier,
    }


LOGLM_DAYS = 30
LOGLM_IDS = 5
EARLIER_HUNTS = 10


def _loglm_flags(session: Any, technique: str) -> Dict[str, Any]:
    """LogLM findings stored in the last LOGLM_DAYS days with a prediction on
    ``technique``: how many, and the newest few ids. An id linked to a Case the
    caller can't read (#4359) is left out of the ids; it still counts."""
    # Here, not at import: core.auth needs the JWT secret, which image builds lack.
    from core.auth.permissions import case_read_clause
    from core.storage.models import Case

    flagged = (
        Finding.data_source == "loglm",
        Finding.created_at >= utcnow() - timedelta(days=LOGLM_DAYS),
        select(FindingMitrePrediction.finding_id)
        .where(
            FindingMitrePrediction.finding_id == Finding.finding_id,
            func.upper(FindingMitrePrediction.technique_id) == technique,
        )
        .exists(),
    )
    restricted = (
        select(case_findings.c.finding_id)
        .join(Case, Case.case_id == case_findings.c.case_id)
        .where(case_findings.c.finding_id == Finding.finding_id, ~case_read_clause())
        .exists()
    )
    count = session.scalar(select(func.count()).select_from(Finding).where(*flagged))
    ids = session.scalars(
        select(Finding.finding_id)
        .where(*flagged, ~restricted)
        .order_by(Finding.created_at.desc(), Finding.finding_id.desc())
        .limit(LOGLM_IDS)
    ).all()
    return {"days": LOGLM_DAYS, "count": count or 0, "newest": list(ids)}


def _earlier_hunts(session: Any, technique: str) -> List[Dict[str, Any]]:
    """Concluded hunts on ``technique``, newest first, one per hunt with each
    hypothesis outcome. A hunt whose run the caller can't read is left out by
    ``list_prior_hunts`` itself."""
    from core.memory.prior_hunts import list_prior_hunts

    hunts: Dict[str, Dict[str, Any]] = {}
    skipped: Set[str] = set()
    for row in list_prior_hunts((), [technique], session=session)["concluded"]:
        if row["investigation_id"] in skipped:
            continue
        hunt = hunts.get(row["investigation_id"])
        if hunt is None:
            if len(hunts) == EARLIER_HUNTS:
                skipped.add(row["investigation_id"])
                continue
            hunt = hunts[row["investigation_id"]] = {
                "origin_run_id": row["origin_run_id"],
                "concluded_at": row["concluded_at"],
                "outcomes": [],
            }
        hunt["outcomes"].append(
            {"hypothesis": str(row["statement"] or "")[:200], "outcome": row["outcome"]}
        )
    return list(hunts.values())


def _repo_deployed(session: Any, declares: Any) -> Dict[str, Dict[str, int]]:
    """Per SIEM, the active repo rules declaring a technique: their copies'
    states counted (each copy once), and the rules with no copy there."""
    tools = _siem_tools(session)
    repo_ids = session.scalars(
        select(DetectionRule.id).where(
            ACTIVE, declares, DetectionRule.source.startswith(REPO_PREFIX)
        )
    ).all()
    copies = _copies(session, repo_ids)
    out: Dict[str, Dict[str, int]] = {}
    for tool in tools:
        counts = dict.fromkeys(
            (*RUNS_RESULTS, "unchecked", "disabled", NOT_DEPLOYED), 0
        )
        for rule_id in repo_ids:
            mine = copies.get(rule_id, {}).get(tool)
            if not mine:
                counts[NOT_DEPLOYED] += 1
            for copy in mine or ():
                counts[copy["state"]] += 1
        out[tool] = counts
    return out


def live_overlay_ids(session: Any) -> Set[int]:
    """Overlay copies that count as SIEM coverage: active, in the live stage,
    credited and passing Runs and Sees, and not handed off to a linked SIEM copy
    (which counts instead). A shadow or off copy, and a Wazuh one (it has no
    stage row), does not count."""
    from core.detections.inventory.rollout import handed_off

    ids = set(
        session.scalars(
            select(DetectionRule.id)
            .join(DetectionRuleVersion, _latest_join())
            .join(CURRENT_STAGE, CURRENT_STAGE.c.rule_id == DetectionRule.id)
            .where(
                ACTIVE,
                DetectionRule.source == OVERLAY_SOURCE,
                CURRENT_STAGE.c.stage == "live",
                CREDITED,
                RUNS == "pass",
                SEES == "pass",
            )
        )
    )
    return ids - handed_off(list(ids))


def _counted(session: Any) -> Any:
    """The one clause for an active rule that counts as SIEM coverage: a credited
    SIEM copy, or a live overlay copy (``live_overlay_ids``). A repo rule of a
    configured repo, and a provider inventory's rule, never do."""
    return and_(
        ACTIVE,
        CREDITED,
        or_(
            and_(
                ~DetectionRule.source.startswith(REPO_PREFIX),
                DetectionRule.source.not_in(PROVIDER_SOURCES),
            ),
            DetectionRule.id.in_(live_overlay_ids(session)),
        ),
    )


def siem_checks_by_technique(ids: bool = False) -> Dict[str, Dict[str, Any]]:
    """Each technique an active SIEM rule declares: its rules' Runs and Sees results
    counted, how many rules, how many fail either, and how many are proven: pass
    Runs and Sees on the same rule. With ``ids``, each also carries
    ``proven_ids``, the ids of those proven rules.

    A rule counts if it is a SIEM copy or a live overlay copy (``_counted``); a
    rule from a configured repo does not. A rule with no result yet counts as
    'unchecked'.
    """
    technique = func.unnest(DetectionRule.techniques).table_valued("t").alias("t")
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(
                technique.c.t,
                RUNS,
                SEES,
                func.array_agg(DetectionRule.id) if ids else func.count(),
            )
            .select_from(DetectionRule)
            .join(DetectionRuleVersion, _latest_join())
            .join(technique, technique.c.t.isnot(None))
            .where(_counted(session))
            .group_by(technique.c.t, RUNS, SEES)
        ).all()
    out: Dict[str, Dict[str, Any]] = {}
    for t, runs, sees, counted in rows:
        count = len(counted) if ids else counted
        entry = out.setdefault(
            t, {"runs": {}, "sees": {}, "rules": 0, "failing": 0, "proven": 0}
        )
        if ids:
            entry.setdefault("proven_ids", [])
        _tally(entry["runs"], runs, count)
        _tally(entry["sees"], sees, count)
        entry["rules"] += count
        if "fail" in (runs, sees):
            entry["failing"] += count
        if runs == sees == "pass":
            entry["proven"] += count
            if ids:
                entry["proven_ids"] += counted
    return out


def siem_rules_by_technique() -> Dict[str, Set[int]]:
    """Each technique an active SIEM rule declares (``_counted``) and the ids of those
    rules: the rules ``blind_spots`` is read against to tell a blind-spot technique."""
    technique = func.unnest(DetectionRule.techniques).table_valued("t").alias("t")
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(technique.c.t, func.array_agg(DetectionRule.id))
            .select_from(DetectionRule)
            .join(DetectionRuleVersion, _latest_join())
            .join(technique, technique.c.t.isnot(None))
            .where(_counted(session))
            .group_by(technique.c.t)
        ).all()
    return {t: set(ids) for t, ids in rows}


def blind_spots() -> List[Dict[str, Any]]:
    """Each data source an active SIEM rule fails Sees on, and the rules it starves:
    one per ``source_key`` (SIEM and source), as the bell's source items are. Its
    ``renames``: one item per old field its failing rules' Sees paired with new
    names (``renamed``), with the candidates, when events last held it, and the
    rules reading it. One candidate is a likely rename; two or more are shown,
    none claimed; none reads "no name match found"."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(DetectionRule, DetectionRuleVersion.checks["sees"])
            .join(DetectionRuleVersion, _latest_join())
            .where(ACTIVE, SEES == "fail")
            .order_by(DetectionRule.id)
        ).all()
        spots: Dict[tuple, List[Dict[str, Any]]] = {}
        renames: Dict[tuple, Dict[str, Dict[str, Any]]] = {}
        for rule, sees in rows:
            key = source_key(
                siem_of(rule.source, rule.language), sees.get("data_source")
            )
            spots.setdefault(key, []).append(
                {
                    "rule_id": rule.id,
                    "id": rule.native_key,
                    "title": rule.name,
                    "tool": tool_of(rule.source),
                    "reason": sees.get("reason"),
                    "checked_at": sees.get("checked_at"),
                }
            )
            for old, pair in (sees.get("renamed") or {}).items():
                item = renames.setdefault(key, {}).setdefault(
                    old, {"field": old, "to": [], "last_held": None, "rules": []}
                )
                item["to"] += [n for n in pair.get("to") or [] if n not in item["to"]]
                held = pair.get("last_held")
                if held and (not item["last_held"] or held > item["last_held"]):
                    item["last_held"] = held  # the latest any rule's Sees recorded
                item["rules"].append(
                    {
                        "rule_id": rule.id,
                        "title": rule.name,
                        "tool": tool_of(rule.source),
                    }
                )
    return [
        {
            "siem": siem,
            "data_source": source,
            "rules": rules,
            "renames": list(renames.get((siem, source), {}).values()),
        }
        for (siem, source), rules in sorted(spots.items(), key=lambda kv: -len(kv[1]))
    ]


def _rule_of_copy(
    session: Any, rule_ids: Optional[Set[int]] = None
) -> Dict[int, Tuple[Any, ...]]:
    """Which rule each stored copy (or each of these) belongs to, so one rule's
    copies count once.

    A linked SIEM copy belongs to its origin. The overlay saves one rule's copies under one name.
    """
    query = select(
        DetectionRule.id,
        DetectionRule.source,
        DetectionRule.name,
        DetectionRule.origin_rule_id,
        DetectionRule.link_kind,
    )
    if rule_ids is not None:
        origins = select(DetectionRule.origin_rule_id).where(
            DetectionRule.id.in_(rule_ids)
        )
        query = query.where(
            or_(DetectionRule.id.in_(rule_ids), DetectionRule.id.in_(origins))
        )
    rows = session.execute(query).all()
    own = {
        r.id: (OVERLAY_SOURCE, r.name) if r.source == OVERLAY_SOURCE else (r.id,)
        for r in rows
    }
    return {
        r.id: (
            own[r.origin_rule_id]
            if r.origin_rule_id is not None and r.link_kind != "declined"
            else own[r.id]
        )
        for r in rows
        if rule_ids is None or r.id in rule_ids
    }


def _fires(session: Any) -> Dict[str, Dict[Any, List[Dict[str, Any]]]]:
    """Findings in the window, newest first, by the rule that fired them.

    A finding goes to the rule ``resolve_findings`` traces it to (the rule id or
    saved search the alert names, or the overlay rule that made it). One that
    doesn't resolve falls back to the rule name the alert carries, else its
    title, so a SIEM whose alerts name no rule id still counts."""
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(
        days=FIRES_WINDOW_DAYS
    )
    rows = session.execute(
        select(
            Finding.finding_id,
            Finding.title,
            Finding.severity,
            Finding.timestamp,
            Finding.data_source,
            Finding.entity_context,
        )
        .where(Finding.timestamp >= since)
        .order_by(Finding.timestamp.desc(), Finding.finding_id)
    ).all()
    resolved = (
        resolve_findings(
            session,
            {
                # The alert time picks the rule version: without it no SIEM
                # finding resolves.
                r.finding_id: {
                    "data_source": r.data_source,
                    "entity_context": r.entity_context,
                    "timestamp": r.timestamp,
                    "title": r.title,  # a Defender alert's rule is its title's
                }
                for r in rows
            },
            full=False,
        )
        if rows
        else {}
    )
    by_rule: Dict[Any, List[Dict[str, Any]]] = {}
    by_name: Dict[Any, List[Dict[str, Any]]] = {}
    for r in rows:
        hit = {
            "finding_id": r.finding_id,
            "title": r.title,
            "severity": r.severity,
            # Stored naive, in UTC (as the window above reads it).
            "timestamp": (
                r.timestamp.replace(tzinfo=timezone.utc).isoformat()
                if r.timestamp
                else None
            ),
        }
        found = resolved.get(r.finding_id) or {}
        if found.get("resolved"):
            by_rule.setdefault(found["rule_id"], []).append(hit)
            continue
        if not _name_answers(r.data_source):
            continue  # attributed by its provider's rule id or not at all
        context = r.entity_context if isinstance(r.entity_context, dict) else {}
        name = context.get("rule_name") or r.title
        if name:
            by_name.setdefault(name, []).append(hit)
    return {"by_rule": by_rule, "by_name": by_name}


def _fired(
    fires: Dict[str, Dict[Any, List[Dict[str, Any]]]], rule: Any, shared: bool
) -> Tuple[List[Dict[str, Any]], int]:
    """A copy's findings (those traced to it, then those only its name matches)
    and how many name-only findings it left out. A name more than one listed
    copy carries (``shared``) can't tell them apart, so its name-only findings
    count on none of them."""
    traced = fires.get("by_rule", {}).get(rule.id, [])
    if not _name_answers(rule.source):
        return traced, 0
    named = fires.get("by_name", {}).get(rule.name, [])
    return (traced, len(named)) if shared else (traced + named, 0)


def _siem_alerts(checks: Dict[str, Any]) -> Tuple[Optional[int], Optional[int]]:
    """(alerts, days) the SIEM itself counted for the rule, as Quiet stored them."""
    quiet = checks.get("quiet")
    if not isinstance(quiet, dict):
        return None, None
    count, days = quiet.get("count"), quiet.get("days")
    return (
        count if isinstance(count, int) and not isinstance(count, bool) else None,
        days if isinstance(days, int) and not isinstance(days, bool) else None,
    )


def _health(
    status: str, checks: Dict[str, Any], fires: int
) -> Tuple[str, str, Optional[str]]:
    """(health, why, raw), the first that holds, worst first. ``raw`` is the
    failing check's stored reason, as the SIEM or the check wrote it."""
    runs = checks.get("runs") or {}
    sees = checks.get("sees") or {}
    silent = checks.get("silent") or {}
    if status == "disabled":
        return "disabled", "Switched off in the SIEM.", None
    if status == "removed":
        return "removed", "Removed from its SIEM or repo: it fires nowhere now.", None
    if runs.get("result") == "fail":
        raw = str(runs.get("reason") or "")
        return "fails_to_run", _first_line(raw) or "Its last run failed.", raw or None
    if sees.get("result") == "fail":
        raw = str(sees.get("reason") or "")
        missing = sees.get("missing_fields") or "not in the mapping" in raw
        state = "missing_field" if missing else "data_silent"
        return state, _first_line(raw) or "Its data is not arriving.", raw or None
    if fires:
        return "fires", f"Fired {fires} times in {FIRES_WINDOW_DAYS} days.", None
    alerts, days_counted = _siem_alerts(checks)
    if alerts:
        span = f" in {days_counted} days" if days_counted else ""
        return (
            "fires",
            f"The SIEM counted {alerts} alerts{span}; none became a finding.",
            None,
        )
    # Silent's days_fired is the SIEM's own count; with no finding and no
    # count, the fire count is unknown, not zero.
    days = silent.get("days_fired")
    if isinstance(days, int) and days > 0:
        return "fires", f"Alerted on {days} days in the SIEM.", None
    if days == 0:
        return (
            "never_fired",
            str(silent.get("reason") or "The SIEM saw no alert from it."),
            None,
        )
    return (
        "no_fire_data",
        "No finding names it, and its SIEM reports no alert counts for it.",
        None,
    )


def _check_flags(checks: Dict[str, Any]) -> Tuple[List[str], bool]:
    """The rule's failing flag checks, worst first, and whether Caught passed."""

    def result(key: str) -> Any:
        check = checks.get(key)
        return check.get("result") if isinstance(check, dict) else None

    return [k for k in FLAG_CHECKS if result(k) == "fail"], result(
        CAUGHT_CHECK
    ) == "pass"


def _caught_max_days() -> int:
    """The age a Caught pass counts as fresh for: read once per call, never per row."""
    from core.detections.inventory.rollout_limits import read_limits

    return read_limits().caught_max_days


def _caught_age(
    stored: Any, max_days: int, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """A stored Caught result's ``caught_at`` and ``stale`` (a pass older than
    ``max_days``): shown beside ``caught``, never a state of its own."""
    from core.detections.inventory.caught import stale

    at = stored.get("at") if isinstance(stored, dict) else None
    return {"caught_at": at, "stale": stale(stored, max_days, now)}


def _resilience_age(
    stored: Any, max_days: int, now: Optional[datetime] = None
) -> Optional[Dict[str, Any]]:
    """A stored variation result with ``stale``: older than ``max_days``, as a
    Caught pass ages (the result itself is never a pass or a fail)."""
    from core.detections.inventory.caught import stale

    if not isinstance(stored, dict):
        return None
    aged = {"result": "pass", "at": stored.get("at")}
    return {**stored, "stale": stale(aged, max_days, now)}


def _with_resilience_age(checks: Any, max_days: int) -> Dict[str, Any]:
    """Checks as a read returns them: a variation result with its ``stale``."""
    checks = dict(checks or {})
    if isinstance(checks.get(RESILIENCE_CHECK), dict):
        checks[RESILIENCE_CHECK] = _resilience_age(checks[RESILIENCE_CHECK], max_days)
    return checks


def _worst(health: str, flags: List[str], caught: bool) -> str:
    """The row's worst problem: a rule that can't fire, or is off or removed,
    stays so; else its worst failing flag; else Caught over Fires; else its health."""
    if health in CANT_FIRE or health in ("disabled", "removed"):
        return health
    if flags:
        return flags[0]
    if caught and health in ("fires", "no_fire_data", "never_fired"):
        return CAUGHT_CHECK
    return health


def _first_line(reason: str) -> str:
    """The reason's first line without its status prefix; a bare error code
    takes the next line too, so the line says what went wrong."""
    lines = [ln.strip() for ln in reason.strip().splitlines() if ln.strip()]
    if not lines:
        return ""
    line = lines[0]
    for prefix in ("fail: ", "failed: ", "skipped: ", "partial failure: "):
        if line.startswith(prefix):
            line = line[len(prefix) :]
            break
    if " " not in line and len(lines) > 1:
        line = f"{line}: {lines[-1]}"
    return line[:1].upper() + line[1:]


def _results(checks: Dict[str, Any]) -> List[Any]:
    """Each stored check's result; drift compares copies, so it is no check of
    the rule, a lint with nothing to lint ('none') checked nothing, and Caught's
    stored facts (newest miss, overlaps) are no result."""
    return [
        value.get("result")
        for key, value in checks.items()
        if key not in ("drift", "caught_miss", "overlaps")
        and isinstance(value, dict)
        and value.get("result") != "none"
    ]


def _by_siem(listed: List[Dict[str, Any]]) -> Dict[str, Dict[str, int]]:
    """Per SIEM or provider inventory, its enabled copies: how many can't fire,
    have no Runs or Sees pass or fail yet, and the rest. Providers are never
    checked, so theirs all count as not checked."""
    out = {
        tool: {"rules": 0, "cant_fire": 0, "not_checked": 0, "can_fire": 0}
        for tool in (*LISTING_SIEMS, *PROVIDER_SOURCES)
        if any(r["tool"] == tool for r in listed)
    }
    for row in listed:
        entry = out.get(row["tool"])
        if entry is None or row["status"] != "active":
            continue
        entry["rules"] += 1
        if row["health"] in CANT_FIRE:
            entry["cant_fire"] += 1
        # A stored check with no pass or fail (an "unknown" Sees) is no result.
        elif not any(
            isinstance(c, dict) and c.get("result") in ("pass", "fail")
            for c in (row["runs"], row["sees"])
        ):
            entry["not_checked"] += 1
        else:
            entry["can_fire"] += 1
    return out


def _haystack(row: Dict[str, Any]) -> str:
    """What a search reads, lowercased once: name, reason, techniques, where
    the rule reads its data, and its named Splunk instance if any."""
    return "\n".join(
        (
            row["name"],
            row["why"],
            row["where"] or "",
            row.get("instance") or "",
            *row["techniques"],
        )
    ).lower()


def _where(checks: Dict[str, Any], tool: str) -> Optional[str]:
    """The data source a rule reads, as its Sees check names it: a Kibana index
    pattern, a Wazuh decoder, or a Splunk index/sourcetype or data model. A
    leading tool name ("wazuh decoder x") is dropped: the row names the tool."""
    sees = checks.get("sees")
    source = sees.get("data_source") if isinstance(sees, dict) else None
    if not isinstance(source, str) or not source.strip():
        return None
    source = source.strip()
    if source.lower().startswith(tool + " "):
        source = source[len(tool) + 1 :].strip()
    return source or None


def _reads(checks: Dict[str, Any]) -> Optional[List[str]]:
    """The fields a rule reads, as its Sees check recorded them; None when no
    check derived them or the list is empty (never "reads no field": an Elastic
    rule declaring no required_fields records [])."""
    sees = checks.get("sees")
    reads = sees.get("reads") if isinstance(sees, dict) else None
    fields = [f for f in reads if isinstance(f, str)] if isinstance(reads, list) else []
    return fields or None


# A listed copy's evidence within the proof age (#6783), read from stored checks
# only: no SIEM search, no Findings query beyond the listing's own Fires.
EVIDENCE = ("unable_to_fire", "has_evidence", "not_tested", "unknown", "no_evidence")
# The tools whose rows keep a last-alert (Quiet) or last-hit (rollout) fact and
# that Caught judges: Quiet counts no Sentinel or Defender alert, and a repo rule
# or an overlay rule's Sigma form fires only through its SIEM copies.
_ALERT_FACT_TOOLS = ("elastic", "splunk", "wazuh", OVERLAY)
SIEM_NAMES = {"azure_sentinel": "Sentinel", "microsoft_defender": "Defender"}


def _day_of(value: Any) -> Optional[str]:
    at = _when(value)
    return at.date().isoformat() if at else None


def _evidence(
    rule: Any,
    stage: Optional[str],
    handed: Set[int],
    health: str,
    fired_days: Dict[str, int],
    now: datetime,
    max_days: int,
) -> Dict[str, Any]:
    """``{state, reason, facts}``: the first of EVIDENCE that holds, with the
    stored facts it read. ``unknown`` wins over ``no_evidence`` while any fact
    that could show evidence has not covered the whole proof age."""
    from core.detections.inventory.caught import MISS_CHECK, stale

    checks = rule.checks or {}
    tool = tool_of(rule.source)
    since = now - timedelta(days=max_days)
    since_day = since.date().isoformat()
    first_seen = _when(getattr(rule, "first_seen", None))
    caught = (
        checks.get(CAUGHT_CHECK) if isinstance(checks.get(CAUGHT_CHECK), dict) else {}
    )
    miss = checks.get(MISS_CHECK) if isinstance(checks.get(MISS_CHECK), dict) else {}
    quiet = checks.get("quiet") if isinstance(checks.get("quiet"), dict) else {}
    replay = checks.get("replay") if isinstance(checks.get("replay"), dict) else {}
    # An overlay copy's hits, in shadow then live (one version, so one span of
    # counting); a SIEM rule's alerts are Quiet's.
    blocks = [
        b
        for b in (checks.get("shadow"), checks.get("live"))
        if tool == OVERLAY and isinstance(b, dict)
    ]
    hits = [b["last_hit_at"] for b in blocks if _when(b.get("last_hit_at"))]
    starts = [
        b["last_hit_counted_since"]
        for b in blocks
        if _when(b.get("last_hit_counted_since"))
    ]
    life = [d for d in fired_days if d >= max(since_day, _day_of(first_seen) or "")]
    facts = {
        k: v
        for k, v in {
            "first_seen": first_seen.isoformat() if first_seen else None,
            "last_finding_day": max(life, default=None),
            "last_alert_day": quiet.get("last_alert_day"),
            "last_alert_counted_since": quiet.get("last_alert_counted_since"),
            "last_hit_at": max(hits, key=_when, default=None),
            "last_hit_counted_since": min(starts, key=_when, default=None),
            "caught_result": caught.get("result"),
            "caught_at": caught.get("at"),
            "replay_at": (
                replay.get("checked_at")
                if replay.get("result") == "pass" and replay.get("source") == "siem"
                else None
            ),
            "miss_at": miss.get("at"),
            "miss_technique": miss.get("technique"),
            "miss_counted_since": miss.get("counted_since"),
        }.items()
        if v is not None
    }

    def out(state: str, reason: str) -> Dict[str, Any]:
        return {"state": state, "reason": reason, "facts": facts}

    if rule.status == "disabled" or stage == "off":
        return out("unable_to_fire", "Switched off: it fires nowhere.")
    if rule.id in handed:
        return out(
            "unable_to_fire",
            "Handed off: a SIEM rule runs in its place, and that rule's row carries the evidence.",
        )
    if health in CANT_FIRE:
        check = "Runs" if health == "fails_to_run" else "Sees"
        return out("unable_to_fire", f"Its {check} check fails: it cannot alert.")
    seen = []
    if facts.get("last_finding_day"):
        seen.append(f"a finding on {facts['last_finding_day']}")
    if (facts.get("last_alert_day") or "") >= since_day:
        seen.append(f"an alert in the SIEM on {facts['last_alert_day']}")
    hit = _when(facts.get("last_hit_at"))
    if hit and hit >= since:
        seen.append(f"a hit on {hit.date().isoformat()}")
    if caught.get("result") == "pass" and not stale(caught, max_days, now):
        seen.append(f"a Caught pass on {_day_of(caught.get('at')) or 'an unknown day'}")
    replayed = _when(facts.get("replay_at"))
    if "replay_at" in facts and (replayed is None or replayed >= since):
        seen.append("a replay pass in its SIEM")
    if seen:
        return out("has_evidence", f"Within {max_days} days: {', '.join(seen)}.")
    if tool == "repo" or (tool == OVERLAY and rule.language == "sigma"):
        return out(
            "unknown",
            "It fires only through its SIEM copies: their rows carry the evidence.",
        )
    if tool not in _ALERT_FACT_TOOLS:
        name = SIEM_NAMES.get(tool, tool)
        return out(
            "unknown",
            f"Vigil keeps no last-alert fact or Caught result for {name} rules, "
            "so neither an alert nor a test can be ruled out.",
        )
    if MISS_CHECK not in checks and caught.get("result") not in ("pass", "fail"):
        return out(
            "unknown",
            "Caught has not judged this version yet, so whether it was tested is unknown.",
        )
    if not facts.get("miss_at") and caught.get("result") not in ("pass", "fail"):
        counted = _day_of(facts.get("miss_counted_since"))
        return out(
            "not_tested",
            "No emulated step on its technique was scored against this version"
            + (f" since {counted}" if counted else "")
            + ": Caught holds neither a miss nor a pass.",
        )
    if first_seen and first_seen > since:
        return out(
            "unknown",
            f"This version was first seen on {first_seen.date().isoformat()}, "
            f"inside the {max_days}-day proof age.",
        )
    kind, counted = (
        ("hit", facts.get("last_hit_counted_since"))
        if tool == OVERLAY
        else ("alert", facts.get("last_alert_counted_since"))
    )
    start = _when(counted)
    if start is None:
        return out("unknown", f"No last-{kind} fact is stored for it yet.")
    if start > since:
        return out(
            "unknown",
            f"Its last {kind} is counted only since {start.date().isoformat()}, "
            f"inside the {max_days}-day proof age.",
        )
    missed = (
        f" It missed {facts.get('miss_technique') or 'its technique'} on "
        f"{_day_of(facts['miss_at'])}."
        if facts.get("miss_at")
        else ""
    )
    if caught.get("result") == "pass":  # stale, or it would be evidence
        missed += f" Its Caught pass of {_day_of(caught.get('at'))} is older than that."

    return out(
        "no_evidence",
        f"No alert, hit, Caught pass or SIEM replay pass since {since_day}.{missed}",
    )


def _overlaps(
    rule_id: int, lists: Dict[int, List[Dict[str, Any]]], by_id: Dict[int, Any]
) -> List[Dict[str, Any]]:
    """The rules whose cited steps hold this one's (``inside``), whose steps this
    one's hold (``contains``), or that caught the same steps (``same``), from the
    stored overlap lists: a rule lists another only when its own steps are all
    among the other's."""
    mine = {o["rule_id"]: o for o in lists.get(rule_id, [])}
    out = []
    for other, entry in mine.items():
        back = any(o["rule_id"] == rule_id for o in lists.get(other, []))
        out.append((other, entry, "same" if back else "inside"))
    for other, theirs in lists.items():
        if other not in mine:
            entry = next((o for o in theirs if o["rule_id"] == rule_id), None)
            if entry is not None:
                out.append((other, entry, "contains"))
    return [
        {
            "rule_id": other,
            "name": by_id[other].name if other in by_id else None,
            "tool": tool_of(by_id[other].source) if other in by_id else None,
            "steps": entry.get("steps"),
            "runs": entry.get("runs"),
            "relation": relation,
        }
        for other, entry, relation in sorted(out, key=lambda o: o[0])
    ]


def _evidence_counts(
    rows: Iterable[Dict[str, Any]],
) -> Dict[str, Dict[Optional[str], Any]]:
    """Copies per evidence state and copies with an overlap, across every tool
    (None) and per tool."""
    counts: Dict[Optional[str], Dict[str, int]] = {None: dict.fromkeys(EVIDENCE, 0)}
    overlaps: Dict[Optional[str], int] = {None: 0}
    for row in rows:
        state = row["evidence"]["state"]
        counts[None][state] += 1
        counts.setdefault(row["tool"], dict.fromkeys(EVIDENCE, 0))[state] += 1
        if row["overlaps"]:
            overlaps[None] += 1
            overlaps[row["tool"]] = overlaps.get(row["tool"], 0) + 1
    return {"evidence_counts": counts, "overlap_counts": overlaps}


# The listing reads every listed copy (about 2 s on 19k copies), so it is built
# once and reused for every page, filter and search until a table it reads is
# written, by this process or the daemon's syncs, runs and sweeps.
_LISTING_TABLES = (
    "detection_rules",
    "detection_rule_versions",
    "detection_rule_check_changes",
    "detection_rule_exceptions",
    "detection_rule_stages",
)
# Whether those tables were written is read exactly at commit, in every process:
# Postgres's write statistics lag a commit by seconds. A table whose rows are
# updated in place (a run rewrites a version's checks) is marked by its row
# count and the sum of its rows' xmin, the transaction that last wrote each row:
# an insert, update or delete changes one or the other once it commits, not
# before. VACUUM FREEZE keeps a row's xmin (Postgres 9.4 on), and anything that
# did change it would only force a rebuild. Missing a write would take an update
# by a transaction whose id equals that row's own xmin, reused after a
# wraparound (2^32 transactions later). The append-only tables are marked by
# their newest id. The in-place tables are scanned whole, so the scan runs at
# most once a second (a screen's burst of reads pays once): a write to a rule no
# stage row moved shows within that second. The stage marks are read every time,
# and a moved rule's own copy is read again before it is patched, so a move is
# never shown with its rule's old version or checks.
_SCAN_EVERY = 1.0
_EXACT_MARKS = text(
    "SELECT"
    " (SELECT count(*) FROM detection_rules),"
    " (SELECT sum(xmin::text::bigint) FROM detection_rules),"
    " (SELECT count(*) FROM detection_rule_versions),"
    " (SELECT sum(xmin::text::bigint) FROM detection_rule_versions),"
    " (SELECT count(*) FROM detection_rule_exceptions),"
    " (SELECT sum(xmin::text::bigint) FROM detection_rule_exceptions),"
    " (SELECT max(id) FROM detection_rule_check_changes)"
)
_STAGE_MARKS = text("SELECT count(*), max(id) FROM detection_rule_stages")
_FIRES_TABLES = ("findings",)
_listing_lock = threading.Lock()
_listing: Dict[str, Any] = {}


def _write_marks(session: Any, tables: Tuple[str, ...]) -> Tuple[Any, ...]:
    """Each table's insert/update/delete counts. They lag a commit by at most
    Postgres's stats flush (seconds), and a stats reset only forces a rebuild."""
    rows = session.execute(
        text(
            "SELECT relname, n_tup_ins, n_tup_upd, n_tup_del FROM pg_stat_user_tables"
            " WHERE relname = ANY(:tables) ORDER BY relname"
        ),
        {"tables": list(tables)},
    ).all()
    return tuple(tuple(r) for r in rows)


def _copy_rows(session: Any, rule_ids: Optional[Set[int]] = None) -> List[Any]:
    """The listed copies (or these of them) as the listing reads them, each with
    its latest version's number and checks."""
    query = (
        select(
            DetectionRule.id,
            DetectionRule.name,
            DetectionRule.language,
            DetectionRule.source,
            DetectionRule.status,
            DetectionRule.techniques,
            DetectionRule.latest_version,
            DetectionRuleVersion.checks,
            DetectionRuleVersion.first_seen,
            case(
                (
                    and_(
                        DetectionRule.source == OVERLAY_SOURCE,
                        DetectionRule.language == "splunk",
                    ),
                    func.nullif(
                        func.btrim(DetectionRuleVersion.content["instance"].astext), ""
                    ),
                ),
                else_=None,
            ).label("instance"),
        )
        .join(DetectionRuleVersion, _latest_join())
        .where(LISTED)
        .order_by(DetectionRule.id)
    )
    if rule_ids is not None:
        query = query.where(DetectionRule.id.in_(rule_ids))
    return session.execute(query).all()


def _active_exceptions(
    session: Any, rule_ids: Optional[Set[int]] = None
) -> Dict[int, List[int]]:
    """Each rule's active exception ids (or these rules')."""
    query = (
        select(DetectionRuleException.rule_id, DetectionRuleException.id)
        .where(DetectionRuleException.removed_at.is_(None))
        .order_by(DetectionRuleException.id)
    )
    if rule_ids is not None:
        query = query.where(DetectionRuleException.rule_id.in_(rule_ids))
    active: Dict[int, List[int]] = {}
    for rid, eid in session.execute(query):
        active.setdefault(rid, []).append(eid)
    return active


def _copies_listed(session: Any) -> Dict[str, Any]:
    """Every listed copy with its checks, which rule each belongs to, and the blind spots."""
    from core.detections.inventory.rollout import handed_off

    rows = _copy_rows(session)
    stages = {
        rid: (stage, at) for rid, stage, at in session.execute(select(CURRENT_STAGE))
    }
    sensor = _sensor_counts(session, rows, stages)
    return {
        "rows": rows,
        # Overlay copies an active SIEM copy runs instead: unable to fire here.
        "handed": handed_off([r.id for r in rows if r.source == OVERLAY_SOURCE]),
        "exceptions": _active_exceptions(session),
        "stages": stages,
        "moves": stage_moves(session.execute(STAGE_ROWS)),
        "waiting": _not_loaded(rows),
        "unproven": _unproven(rows, sensor),
        "sensor": sensor,
        "rule_of": _rule_of_copy(session),
        "blind_spots": _blind_by_tool(),
    }


def _blind_by_tool() -> List[Dict[str, Any]]:
    """Each blind spot's rules per tool, one row per (source, tool): an overlay
    copy's spots on two SIEMs under one source name count as one row. A spot's
    rename items go on its SIEM's row, naming every rule that reads the old
    field, Vigil's own copies too."""
    rows: Dict[tuple, int] = {}
    renames: Dict[tuple, List[Dict[str, Any]]] = {}
    for spot in blind_spots():
        for rule in spot["rules"]:
            key = (spot["data_source"], rule["tool"])
            rows[key] = rows.get(key, 0) + 1
        for item in spot["renames"]:
            renames.setdefault((spot["data_source"], spot["siem"]), []).append(
                {
                    **{k: item[k] for k in ("field", "to", "last_held")},
                    "rule_ids": [r["rule_id"] for r in item["rules"]],
                }
            )
    for (source, siem), items in list(renames.items()):
        if (source, siem) not in rows:  # only Vigil's copies fail there: on their row
            renames[(source, OVERLAY)] = items
    return [
        {
            "data_source": source,
            "tool": tool,
            "rules": count,
            "renames": renames.get((source, tool), []),
        }
        for (source, tool), count in rows.items()
    ]


def _not_loaded(rows: List[Any]) -> Dict[int, Dict[str, str]]:
    """Each Wazuh copy the manager doesn't run yet (no manager rule loaded from
    Vigil's file for it, ``rollout.handed_off``), with where its deploy got: its
    PR (and ``pr_state``, open, closed or merged, as the sweep last read it), its
    file already on the default branch, or the error. Vigil runs a Wazuh
    copy only in shadow, so a live one runs nowhere until the manager loads it."""
    from core.detections.inventory.rollout import WAZUH, handed_off

    mine = [r for r in rows if r.source == OVERLAY_SOURCE and r.language == WAZUH]
    loaded = handed_off([r.id for r in mine])
    return {
        r.id: {
            k: str(v)
            for k in ("pr_url", "pr_state", "in_repo", "error")
            if (v := ((r.checks or {}).get("deploy") or {}).get(k))
        }
        for r in mine
        if r.id not in loaded
    }


def _unproven(rows: List[Any], sensor: Mapping[int, Dict[str, Any]]) -> Dict[int, str]:
    """Each overlay copy not yet shown to fire, with why it stays in shadow, as
    the rollout sweep judges it (``rollout.unproven``)."""
    from core.detections.inventory.rollout import _week, emulation_gap, unproven
    from core.detections.inventory.rollout_limits import read_limits

    week = _week(datetime.now(timezone.utc), read_limits().shadow_days)
    gap: List[Optional[str]] = []  # read once, and only with a runtime copy unproven

    def why_not(r: Any) -> Optional[str]:
        if r.language not in RUNTIME_NAMES:
            return unproven(r.language, r.checks or {}, week)
        accepted = bool((sensor.get(r.id) or {}).get("accepted"))
        if unproven(r.language, r.checks or {}, week, accepted, "") is None:
            return None
        if not gap:
            gap.append(emulation_gap())
        return unproven(r.language, r.checks or {}, week, accepted, gap[0])

    return {
        r.id: why for r in rows if r.source == OVERLAY_SOURCE and (why := why_not(r))
    }


def _sensor_counts(
    session: Any, rows: List[Any], stages: Mapping[int, Tuple[Any, Any]]
) -> Dict[int, Dict[str, Any]]:
    """Each runtime overlay copy in shadow or live: the findings resolving to its
    version since its stage began, as the rollout sweep last counted them
    (``findings``, ``busiest`` day), and a person's acceptance of it unproven."""
    from core.detections.inventory.rollout import accepted_unproven

    out: Dict[int, Dict[str, Any]] = {}
    for r in rows:
        stage, at = stages.get(r.id, (None, None))
        if r.source != OVERLAY_SOURCE or r.language not in RUNTIME_NAMES:
            continue
        counted: List[int] = []
        if stage in ("shadow", "live") and at is not None:
            first = at.astimezone(timezone.utc).date().isoformat()
            days = ((r.checks or {}).get(stage) or {}).get("days") or {}
            counted = [int(n or 0) for d, n in days.items() if d >= first]
        out[r.id] = {
            "findings": sum(counted),
            "busiest": max(counted, default=0),
            "accepted": None,
            "version": r.latest_version,
            "stage": stage,
        }
    keys = [(rid, c["version"]) for rid, c in out.items()]
    for (rid, _ver), given in accepted_unproven(session, keys).items():
        out[rid]["accepted"] = given
    return out


def _window_start(today: Optional[date] = None) -> str:
    """The first UTC day of the window the runner keeps exception matches for."""
    from core.detections.inventory.rollout import KEEP_DAYS

    today = today or datetime.now(timezone.utc).date()
    return (today - timedelta(days=KEEP_DAYS - 1)).isoformat()


def _silenced(checks: Dict[str, Any], exception_ids: List[int], since_day: str) -> int:
    """Hits these active exceptions dropped on UTC days from ``since_day`` on. A
    day the runner has not trimmed yet is outside the window and not counted."""
    counts = checks.get("exceptions") or {}
    total = 0
    for eid in exception_ids:
        mine = counts.get(str(eid))
        days = mine.get("days") if isinstance(mine, dict) else None
        if isinstance(days, dict):
            total += sum(
                v for d, v in days.items() if d >= since_day and isinstance(v, int)
            )
    return total


def _overlap_lists(rows: Iterable[Any]) -> Dict[int, List[Dict[str, Any]]]:
    """Each copy's stored overlap list (``checks.overlaps.rules``), well-formed entries only."""
    from core.detections.inventory.caught import OVERLAP_CHECK

    out = {}
    for r in rows:
        stored = (r.checks or {}).get(OVERLAP_CHECK)
        pairs = stored.get("rules") if isinstance(stored, dict) else None
        out[r.id] = [
            o
            for o in pairs or []
            if isinstance(o, dict) and type(o.get("rule_id")) is int
        ]
    return out


def _health_rows(
    copies: Dict[str, Any],
    fires: Dict[str, int],
    today: Optional[date] = None,
    max_days: Optional[int] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Each copy's health row, worst first, and the totals that don't depend on a filter."""
    rule_of = copies["rule_of"]
    since_day = _window_start(today)
    now = now or datetime.now(timezone.utc)
    max_days = max_days or _caught_max_days()
    by_id = {r.id: r for r in copies["rows"]}
    lists = _overlap_lists(copies["rows"])
    excepted = copies.get("exceptions") or {}
    listed = []
    fired: Dict[int, List[Dict[str, Any]]] = {}
    # Each copy's counted findings per UTC day, so a shorter window than Fires'
    # (the exceptions panel's) counts the same findings the same way.
    fired_days: Dict[int, Dict[str, int]] = {}
    # The rules (not copies) carrying each name: a SIEM copy and its linked
    # repo origin share one, and are one rule.
    names: Dict[str, set] = {}
    for rule in copies["rows"]:
        if _name_answers(rule.source):
            names.setdefault(rule.name, set()).add(rule_of[rule.id])
    mapped = set()
    for rule in copies["rows"]:
        checks = rule.checks or {}
        if rule.techniques:
            mapped.add(rule_of[rule.id])
        hits, unsure = _fired(fires, rule, len(names.get(rule.name, ())) > 1)
        fired[rule.id] = hits[:FIRES_LISTED]
        days: Dict[str, int] = {}
        for hit in hits:
            if hit.get("timestamp"):
                day = hit["timestamp"][:10]
                days[day] = days.get(day, 0) + 1
        fired_days[rule.id] = days
        count = len(hits)
        alerts, days_counted = _siem_alerts(checks)
        state, why, raw = _health(rule.status, checks, count)
        flags, caught = _check_flags(checks)
        results = _results(checks)
        staged = _stage_fields(rule.id, copies)
        listed.append(
            {
                "rule_id": rule.id,
                "name": rule.name,
                "language": rule.language,
                "source": rule.source,
                "tool": tool_of(rule.source),
                "status": rule.status,
                "techniques": list(rule.techniques or []),
                # Named in an Emulate's goal: the version a catch proves.
                "version": rule.latest_version,
                "where": _where(checks, tool_of(rule.source)),
                # Named Splunk instance for an overlay Splunk copy; None for base.
                "instance": rule.instance,
                # The fields its Sees derived (Splunk today); None is "not known".
                "reads": _reads(checks),
                "health": state,
                "flags": flags,
                "caught": caught,
                # The stored Caught result: its age is judged on each read.
                "_caught": checks.get(CAUGHT_CHECK),
                "_resilience": checks.get(RESILIENCE_CHECK),
                "worst": _worst(state, flags, caught),
                "why": why,
                "raw": raw,
                "fires": count,
                # Findings that name it but also another listed copy: on neither.
                "fires_unsure": unsure,
                "siem_alerts": alerts,
                "siem_days": days_counted,
                "checks_passing": results.count("pass"),
                "checks_run": len(results),
                "runs": checks.get("runs"),
                "sees": checks.get("sees"),
                # A Wazuh copy counted on a sample by Vigil's sandbox (#4099).
                "sampled": (checks.get("runs") or {}).get("sampled"),
                # Its active exceptions, and the hits they silenced (#3794).
                "exceptions": len(excepted.get(rule.id, [])),
                "silenced": _silenced(checks, excepted.get(rule.id, []), since_day),
                # The Accurate sweep's judged-false split. The screen reads it
                # here and does not scan findings.
                "false_split": _false_split(checks),
                # The import check on this version (checks['import']): its own key,
                # as ``held`` here is a person's Revert hold on the stage.
                "import_result": (checks.get("import") or {}).get("result"),
                "import_reason": (checks.get("import") or {}).get("reason"),
                **staged,
                # Its evidence within the proof age, and the rules doing the same work (#6783).
                "evidence": _evidence(
                    rule,
                    staged["stage"],
                    copies.get("handed") or set(),
                    state,
                    days,
                    now,
                    max_days,
                ),
                "overlaps": _overlaps(rule.id, lists, by_id),
            }
        )
    listed.sort(key=lambda row: (HEALTH_ORDER.index(row["health"]), row["rule_id"]))
    stage_counts = _stage_counts(listed)
    by_state: Dict[str, List[Tuple[str, str, Dict[str, Any]]]] = {
        state: [] for state in HEALTH_ORDER
    }
    counts: Dict[Optional[str], Dict[str, int]] = {None: dict.fromkeys(HEALTH_ORDER, 0)}
    flag_counts: Dict[Optional[str], Dict[str, int]] = {None: dict.fromkeys(FLAGS, 0)}
    for row in listed:
        for key in _row_flags(row):
            flag_counts[None][key] += 1
            flag_counts.setdefault(row["tool"], dict.fromkeys(FLAGS, 0))[key] += 1
        page_row = {k: v for k, v in row.items() if k not in ("runs", "sees")}
        by_state[row["health"]].append((row["tool"], _haystack(row), page_row))
        counts[None][row["health"]] += 1
        counts.setdefault(row["tool"], dict.fromkeys(HEALTH_ORDER, 0))[
            row["health"]
        ] += 1
    return {
        "total": len(listed),
        "by_state": by_state,
        "counts": counts,
        "flag_counts": flag_counts,
        "stage_counts": stage_counts,
        **_evidence_counts(listed),
        # What the evidence was read against, for a stage patch to read the same.
        "evidence_at": (now, max_days),
        "never_fired_rules": len(
            {
                rule_of[row["rule_id"]]
                for row in listed
                if row["health"] == "never_fired"
            }
        ),
        "fired": fired,
        "fired_days": fired_days,
        "rule_total": len({rule_of[row["rule_id"]] for row in listed}),
        "mapped": len(mapped),
        "by_siem": _by_siem(listed),
    }


def _false_split(checks: Dict[str, Any]) -> Optional[Dict[str, int]]:
    """Judged-false counts on an Accurate payload, or None before a sweep wrote them."""
    # accurate imports this module; the keys live with the sweep that writes them.
    from core.detections.inventory.accurate import FALSE_SPLIT

    accurate = checks.get("accurate")
    if not isinstance(accurate, dict) or "not_given" not in accurate:
        return None
    out: Dict[str, int] = {}
    for key in FALSE_SPLIT:
        value = accurate.get(key, 0)
        out[key] = value if type(value) is int else 0
    return out


_UNCOUNTED = {"findings": 0, "busiest": 0}


def _stage_fields(rule_id: int, copies: Dict[str, Any]) -> Dict[str, Any]:
    """A row's stage fields: its overlay copy's rollout stage and when its current
    stage row was written (days_in_shadow is worked out when read), and its stage
    moves and hold, as GET /rules/{id}/stages reads them. A SIEM copy has no stage
    rows and none of the moves fields."""
    stage, entered = (copies.get("stages") or {}).get(rule_id, (None, None))
    waiting = (copies.get("waiting") or {}).get(rule_id)
    return {
        "stage": stage,
        "stage_since": entered.isoformat() if entered else None,
        "days_in_shadow": None,
        # A live Wazuh copy the manager hasn't loaded: it runs nowhere yet.
        "waiting": waiting if stage == "live" and waiting is not None else None,
        # A shadow copy never shown to fire: why it is not promoted (#4212).
        "unproven": (
            (copies.get("unproven") or {}).get(rule_id) if stage == "shadow" else None
        ),
        # A runtime copy in shadow or live: its sensor's findings in this stage and
        # any acceptance; none counted yet after a move not read again since.
        "sensor": (
            (sensor if sensor["stage"] == stage else {**sensor, **_UNCOUNTED})
            if (sensor := (copies.get("sensor") or {}).get(rule_id))
            and stage in ("shadow", "live")
            else None
        ),
        **(copies.get("moves") or {}).get(rule_id, {}),
    }


def _stage_counts(
    rows: Iterable[Dict[str, Any]],
) -> Dict[Optional[str], Dict[str, int]]:
    """Copies per stage, across every tool (None) and per tool."""
    counts: Dict[Optional[str], Dict[str, int]] = {None: dict.fromkeys(STAGES, 0)}
    for row in rows:
        if row["stage"] in STAGES:
            counts[None][row["stage"]] += 1
            counts.setdefault(row["tool"], dict.fromkeys(STAGES, 0))[row["stage"]] += 1
    return counts


def _restage(session: Any, copies: Dict[str, Any]) -> Tuple[Dict[str, Any], Set[int]]:
    """The copies with their stages and moves read again (a few rows, unlike the
    copies themselves), and the rules whose stage fields that changed."""
    stages = {
        rid: (stage, at) for rid, stage, at in session.execute(select(CURRENT_STAGE))
    }
    moves = stage_moves(session.execute(STAGE_ROWS))
    old_stages, old_moves = copies.get("stages") or {}, copies.get("moves") or {}
    changed = {
        rid
        for rid in set(stages) | set(old_stages) | set(moves) | set(old_moves)
        if stages.get(rid) != old_stages.get(rid)
        or moves.get(rid) != old_moves.get(rid)
    }
    return {**copies, "stages": stages, "moves": moves}, changed


def _rows_unchanged(session: Any, copies: Dict[str, Any], changed: Set[int]) -> bool:
    """Whether what the listing holds for the moved rules is still current: each
    one's copy (version, checks, status and the rest), its active exceptions,
    and the rule it belongs to. Only then is patching their stage fields the full
    rebuild's answer. Inside the scan's second, a stage row written with a new
    version, after a run, or after an exception or link change is read before
    the marks show it."""
    if not changed:
        return True

    def state(rows, exceptions, rule_of):
        return {
            row.id: (tuple(row), tuple(exceptions.get(row.id, ())), rule_of.get(row.id))
            for row in rows
            if row.id in changed
        }

    held = state(copies["rows"], copies["exceptions"], copies["rule_of"])
    fresh = state(
        _copy_rows(session, changed),
        _active_exceptions(session, changed),
        _rule_of_copy(session, changed),
    )
    return fresh == held


def _rebuild(
    session: Any,
    stage_marks: Tuple[Any, ...],
    marks: Optional[Tuple[Any, ...]] = None,
) -> None:
    """Read every copy again. The marks are taken first (or were, just now, by
    the caller), so a write that lands while the copies are read moves them and
    is read next time."""
    if marks is None:
        marks = tuple(session.execute(_EXACT_MARKS).one())
    _listing.clear()
    _listing["scanned"] = time.monotonic()
    _listing["copies"] = _copies_listed(session)
    _listing["marks"] = marks
    _listing["stage_marks"] = stage_marks


def _restaged(
    health: Dict[str, Any], copies: Dict[str, Any], changed: Set[int]
) -> Dict[str, Any]:
    """The health rows with only the ``changed`` rules' stage fields replaced, and
    the stage counts taken again. Nothing else in a row reads its stage, so this
    is the full rebuild's answer without reading every copy again. New lists and
    rows, never edits: a reader may still hold the old ones."""
    moved = set(STAGE_MOVE_FIELDS)
    by_id = {r.id: r for r in copies["rows"] if r.id in changed}
    now, max_days = health["evidence_at"]

    def patched(page_row: Dict[str, Any]) -> Dict[str, Any]:
        kept = {k: v for k, v in page_row.items() if k not in moved}
        staged = _stage_fields(page_row["rule_id"], copies)
        rule = by_id.get(page_row["rule_id"])
        if rule is not None:  # an off copy, or a hit's stage, reads the new stage
            kept["evidence"] = _evidence(
                rule,
                staged["stage"],
                copies.get("handed") or set(),
                page_row["health"],
                health["fired_days"].get(rule.id, {}),
                now,
                max_days,
            )
        return {**kept, **staged}

    by_state = {
        state: [
            (tool, hay, patched(row) if row["rule_id"] in changed else row)
            for tool, hay, row in rows
        ]
        for state, rows in health["by_state"].items()
    }
    every = [row for rows in by_state.values() for _, _, row in rows]
    return {
        **health,
        "by_state": by_state,
        "stage_counts": _stage_counts(every),
        **_evidence_counts(every),
    }


def _row_flags(row: Dict[str, Any]) -> List[str]:
    """The flag filters a row matches: its failing flags, and Caught if it passed."""
    return row["flags"] + ([CAUGHT_CHECK] if row["caught"] else [])


def listing_changed() -> None:
    """Make the next listing read scan its marks now, not after ``_SCAN_EVERY``:
    for a write the stage marks don't show (an approval rewrites checks only)."""
    with _listing_lock:
        if "scanned" in _listing:
            _listing["scanned"] = float("-inf")


def listing_stale() -> None:
    """Make the next listing read every copy again: for a write no mark shows (a
    person's acceptance of a runtime copy unproven, on its proposal's record)."""
    with _listing_lock:
        _listing.pop("marks", None)


def _listing_now(max_days: Optional[int] = None) -> Dict[str, Any]:
    """The health rows, rebuilt only when a table they read was written: the
    copies on a rules or checks write, the fire counts on a findings write or a
    new day (the window rolls). A stage write alone (a Revert, a release, a
    sweep's move) reads the stages again and patches the rows that moved, which
    takes milliseconds where reading every copy takes seconds."""
    with _listing_lock, get_db_manager().session_scope() as session:
        written = _write_marks(session, _FIRES_TABLES)
        # Stage rows are only ever added: their count and newest id, every read. A
        # Revert or release read straight after sees its own row.
        stage_marks = tuple(session.execute(_STAGE_MARKS).one())
        if "marks" not in _listing:
            _rebuild(session, stage_marks)
        elif time.monotonic() - _listing["scanned"] >= _SCAN_EVERY:
            marks = tuple(session.execute(_EXACT_MARKS).one())
            _listing["scanned"] = time.monotonic()
            if marks != _listing["marks"]:
                _rebuild(session, stage_marks, marks)
        if _listing["stage_marks"] != stage_marks:
            copies, changed = _restage(session, _listing["copies"])
            if _rows_unchanged(session, _listing["copies"], changed):
                # Only stages moved for these rules: patching their stage fields
                # is a rebuild's answer.
                _listing["copies"] = copies
                _listing["stage_marks"] = stage_marks
                if changed and "health" in _listing:
                    _listing["health"] = _restaged(_listing["health"], copies, changed)
            else:
                # The move came with a new version or new checks (a sync, or a
                # run then the sweep) that the throttled marks don't show yet.
                _rebuild(session, stage_marks)
        max_days = max_days or _caught_max_days()
        # Evidence ages by the hour (a pass or a version crossing the proof age),
        # and moves with the proof age's setting.
        hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        fires_marks = (written, hour, max_days)
        if _listing.get("fires_marks") != fires_marks or "health" not in _listing:
            _listing["health"] = _health_rows(
                _listing["copies"], _fires(session), max_days=max_days
            )
            _listing["fires_marks"] = fires_marks
        return {**_listing["health"], "blind_spots": _listing["copies"]["blind_spots"]}


# The fields stage_moves gives each rule with stage rows.
STAGE_MOVE_FIELDS = (
    "stage_moves",
    "stage_from",
    "stage_actor",
    "stage_reason",
    "held",
    "held_by",
)


def stage_moves(rows: Iterable[Any]) -> Dict[int, Dict[str, Any]]:
    """Per rule, from its stage rows ``(rule_id, stage, actor, proof, reason)`` ordered by
    rule then newest first (``STAGE_ROWS``, ``stages.history``'s order): how many there are, the
    latest one's actor, reason and from-stage, and whether a person holds the rule and
    who (the latest row with a ``hold`` key decides, as rollout reads it)."""
    by_rule: Dict[int, List[Any]] = {}
    for rule_id, stage, actor, proof, reason in rows:
        by_rule.setdefault(rule_id, []).append(
            (stage, actor, proof or {}, reason or "")
        )
    out: Dict[int, Dict[str, Any]] = {}
    for rule_id, rule_rows in by_rule.items():
        hold = next((r for r in rule_rows if "hold" in r[2]), None)
        held = hold is not None and hold[2]["hold"] is True
        out[rule_id] = {
            "stage_moves": len(rule_rows),
            "stage_from": rule_rows[1][0] if len(rule_rows) > 1 else None,
            "stage_actor": rule_rows[0][1],
            # Why the latest move: a new version going back to shadow is not a Revert.
            "stage_reason": rule_rows[0][3],
            "held": held,
            "held_by": hold[1] if held else None,
        }
    return out


def _with_days_in_shadow(row: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    """The row with whole 24-hour days since its shadow stage began, the count
    rollout's promotion uses (``now - stage_since`` against the stored shadow days)."""
    if row.get("stage") != "shadow" or not row.get("stage_since"):
        return row
    since = now - datetime.fromisoformat(row["stage_since"])
    return {**row, "days_in_shadow": since // timedelta(days=1)}


def _page_row(row: Dict[str, Any], now: datetime, max_days: int) -> Dict[str, Any]:
    """A listed row as the page shows it: its shadow days, its Caught age and
    its variation result, without the run it came from (the page names none)."""
    out = {k: v for k, v in row.items() if k not in ("_caught", "_resilience")}
    variations = _resilience_age(row.get("_resilience"), max_days, now)
    if variations:
        variations = {
            k: v for k, v in variations.items() if k not in _CAUGHT_RUN_FIELDS
        }
    return _with_days_in_shadow(
        {
            **out,
            **_caught_age(row.get("_caught"), max_days, now),
            "resilience": variations,
        },
        now,
    )


def health_listing(
    health: Optional[str] = None,
    tool: Optional[str] = None,
    q: Optional[str] = None,
    offset: int = 0,
    sort: str = "worst",
    flag: Optional[str] = None,
    rule_ids: Optional[Iterable[int]] = None,
    has_exceptions: bool = False,
    stage: Optional[str] = None,
    import_held: bool = False,
    now: Optional[datetime] = None,
    evidence: Optional[str] = None,
    overlaps: bool = False,
    reads: Optional[str] = None,
) -> Dict[str, Any]:
    """Every listed copy's health, ``RULE_ROWS`` from ``offset``, narrowed to one
    ``health`` (or "attention", the states to act on), one ``tool``, one ``stage``
    (shadow, live or off: the copy's current rollout stage), one ``flag``
    (a failing Noisy, Quiet, Accurate, Silent or drift check, or a passing
    Caught), a ``q`` over name, technique, reason and data source, and
    ``rule_ids`` (the copies a rule-health entry names) before the cap. ``sort``
    is one of SORTS: worst first across every check (the default), most or
    fewest fires, or by name. ``has_exceptions`` lists every copy with an active
    exception, whatever its health. ``import_held`` keeps only copies the import
    check holds from coverage (``import_result`` in IMPORT_HELD), not a row's
    ``held``, which is a person's shadow hold. ``evidence`` keeps one of
    EVIDENCE (each row's ``evidence.state`` within the proof age,
    ``caught_max_days``); ``overlaps`` keeps copies that share caught steps with
    another rule of their SIEM (each row's ``overlaps``). ``reads`` keeps copies
    whose latest Sees recorded that field name (exact, any case) among the
    fields it reads (each row's ``reads``); the answer then adds
    ``fields_unknown``, the copies in this view before ``reads`` with no recorded
    fields (not known, never "reads no field"), and ``would_lose``, each
    technique whose every proven rule (``siem_checks_by_technique``) reads it.

    The counts cover every copy of ``tool`` (every copy when none); rule_total
    and mapped count each rule once, across every tool. With ``q`` or ``reads``,
    ``matched_elsewhere`` counts its matches per health state outside this view.
    ``with_exceptions`` counts the copies of ``tool`` with an active exception;
    ``exceptions_elsewhere`` the ones the search keeps that this view leaves out,
    so a healthy rule's exceptions are never out of sight.
    """
    max_days = _caught_max_days()
    built = _listing_now(max_days)
    states = (
        HEALTH_ORDER
        if has_exceptions
        else (
            ATTENTION
            if health == "attention"
            else (health,) if health else HEALTH_ORDER
        )
    )
    needle = (q or "").strip().lower()
    ids = None if rule_ids is None else set(rule_ids)
    field = (reads or "").strip().lower() or None

    def reads_it(row: Dict[str, Any]) -> bool:
        return field is None or field in {f.lower() for f in row.get("reads") or ()}

    def kept(row_tool: str, hay: str, row: Dict[str, Any]) -> bool:
        return (
            (tool is None or row_tool == tool)
            and needle in hay
            and (ids is None or row["rule_id"] in ids)
            and reads_it(row)
        )

    # by_state keeps worst-first order, so the states' lists in HEALTH_ORDER are too.
    # The view before ``reads``: its fields_unknown counts there.
    view = [
        row
        for state in HEALTH_ORDER
        if state in states
        for row_tool, hay, row in built["by_state"][state]
        if (tool is None or row_tool == tool)
        and needle in hay
        and (ids is None or row["rule_id"] in ids)
        and (stage is None or row["stage"] == stage)
        and (flag is None or flag in _row_flags(row))
        and (not has_exceptions or row.get("exceptions"))
        and (not import_held or row.get("import_result") in IMPORT_HELD)
        and (evidence is None or row["evidence"]["state"] == evidence)
        and (not overlaps or row["overlaps"])
    ]
    shown = [row for row in view if reads_it(row)]
    shown_ids = {row["rule_id"] for row in shown}
    excepted = [
        (row_tool, hay, row)
        for state in HEALTH_ORDER
        for row_tool, hay, row in built["by_state"][state]
        if row.get("exceptions")
    ]
    # A search that misses here may hit in a view the chips leave out: say where,
    # so a healthy rule's name never reads as "no such rule".
    elsewhere = {
        state: n
        for state in HEALTH_ORDER
        if (needle or field) and state not in states
        if (
            n := sum(
                1
                for row_tool, hay, row in built["by_state"][state]
                if kept(row_tool, hay, row)
            )
        )
    }
    shown = sorted(shown, key=SORTS[sort])
    impact = (
        {
            "reads": field,
            "fields_unknown": sum(1 for row in view if row.get("reads") is None),
            "would_lose": _would_lose(built, reads_it),
        }
        if field
        else {}
    )
    return {
        **impact,
        "total": built["total"],
        "rule_total": built["rule_total"],
        "mapped": built["mapped"],
        "counts": built["counts"].get(tool, dict.fromkeys(HEALTH_ORDER, 0)),
        "flag_counts": built["flag_counts"].get(tool, dict.fromkeys(FLAGS, 0)),
        "stage_counts": built.get("stage_counts", {}).get(
            tool, dict.fromkeys(STAGES, 0)
        ),
        "evidence_counts": built["evidence_counts"].get(
            tool, dict.fromkeys(EVIDENCE, 0)
        ),
        "overlap_count": built["overlap_counts"].get(tool, 0),
        "proof_age_days": max_days,
        "never_fired_rules": built.get("never_fired_rules", 0),
        "matched": len(shown),
        "matched_elsewhere": elsewhere,
        "with_exceptions": sum(
            1 for t, _h, _r in excepted if tool is None or t == tool
        ),
        "exceptions_elsewhere": sum(
            1
            for t, hay, row in excepted
            if kept(t, hay, row) and row["rule_id"] not in shown_ids
        ),
        "offset": offset,
        "rules": [
            _page_row(row, now or datetime.now(timezone.utc), max_days)
            for row in shown[offset : offset + RULE_ROWS]
        ],
        "by_siem": built["by_siem"],
        "blind_spots": built["blind_spots"],
        "fires_window_days": FIRES_WINDOW_DAYS,
        "limits": (
            "Fires counts the findings Vigil traced to the rule (by the rule id or "
            "saved search its alert names), else the ones that name it, in the last "
            f"{FIRES_WINDOW_DAYS} days. A rule with none whose SIEM counted alerts "
            "(Quiet) still fires; with neither, and a Silent check that saw no alert, it "
            "never fired; with no count at all it reads No fire data. Never fired "
            "counts rules once, however many copies. Runs and Sees results exist only "
            "for rules Vigil reads from Kibana, Wazuh and Splunk, and Sees for "
            "Defender rules reading one table. Evidence reads "
            f"stored facts over the {max_days}-day proof age: unknown, never no "
            "evidence, while the version or its last-alert or last-hit count is "
            "younger than that, and for Sentinel, Defender and repo rules, whose "
            "alerts no stored fact counts. Overlaps are Caught's daily list of "
            "rules cited on the same emulated steps. Reads: on Splunk, the fields "
            "a search's first clause names (OR'd and negated ones too), on a "
            "parsed index/sourcetype search only; not fields made later by eval, "
            "rex or lookup, nor ones only later commands use (where, stats), nor "
            "index, sourcetype, source, host or date_ fields. On Wazuh 4.x, the "
            "<field> conditions and static elements (srcip, user…) of the rule and "
            "its if_sid ancestors, negated ones too; not match, regex, hostname, "
            "program_name, location, lists, geoip or time. On Wazuh 5.x, every "
            "field its detection names, under not or or and null matches too. On "
            "Elastic rules and Vigil's Elastic copies, only the declared "
            "required_fields, not fields the query uses undeclared. Fields are not "
            "known for Sentinel, Defender and repo rules, Wazuh overlay copies, "
            "Splunk data-model or unparsed searches, ML, no-index or unreadable "
            "ES|QL Elastic rules, a rule that recorded no field (as an Elastic "
            "rule declaring no required_fields), and any rule not yet checked."
        ),
    }


def _would_lose(built: Dict[str, Any], reads_it: Any) -> List[Dict[str, Any]]:
    """Each technique with a proven rule, every one of which reads the field: its
    proven rules. Over every counted rule, whatever the view, so another tool's
    proven rule keeps its technique off the list. A proven rule not listed has
    no known fields and keeps its technique too."""
    rows = {
        row["rule_id"]: row
        for state in HEALTH_ORDER
        for _t, _h, row in built["by_state"][state]
    }
    out = []
    for technique, entry in sorted(siem_checks_by_technique(ids=True).items()):
        proven = [rows.get(i) for i in dict.fromkeys(entry["proven_ids"])]
        if proven and all(row is not None and reads_it(row) for row in proven):
            out.append(
                {
                    "technique": technique,
                    "rules": [
                        {k: row.get(k) for k in ("rule_id", "name", "tool", "stage")}
                        for row in proven
                    ],
                }
            )
    return out


def fired_in_window(rule_id: int, since_day: str) -> int:
    """A listed copy's Fires count from UTC day ``since_day`` on: the findings
    traced to it (or, when no other listed copy shares its name, naming it), as
    the Fires column counts them."""
    days = _listing_now().get("fired_days", {}).get(rule_id, {})
    return sum(n for day, n in days.items() if day >= since_day)


def rule_findings(rule_id: int) -> Dict[str, Any]:
    """The findings a listed copy fired in the window, newest first
    (``FIRES_LISTED`` at most), and how many in all."""
    built = _listing_now()
    for state in HEALTH_ORDER:
        for _tool, _hay, row in built["by_state"][state]:
            if row["rule_id"] == rule_id:
                return {
                    "rule_id": rule_id,
                    "name": row["name"],
                    "total": row["fires"],
                    "days": FIRES_WINDOW_DAYS,
                    "findings": built["fired"].get(rule_id, []),
                    "unsure": row.get("fires_unsure", 0),
                }
    return {"rule_id": rule_id, "total": 0, "days": FIRES_WINDOW_DAYS, "findings": []}


def rule_detail(rule_id: int) -> Optional[Dict[str, Any]]:
    """One active or disabled rule as ``search`` finds it by id (its latest
    version's stored checks, an overlay rule's stage rows with their proof, its
    link or deployed copies, its recent check changes), with that version's
    query, its parsed content and the whole description. None when the rule is
    not listed."""
    hits = search("", None, 1, rule_id=rule_id)
    if not hits:
        return None
    hit = hits[0]
    with get_db_manager().session_scope() as session:
        version = session.get(DetectionRuleVersion, (rule_id, hit["version"]))
        content = version.content if version else {}
        hit["query"] = version.query if version else ""
    hit["content"] = content
    description = content.get("description") if isinstance(content, dict) else None
    hit["description"] = str(description or "")
    return hit


def search(
    query: str,
    language: Optional[str],
    limit: int,
    tool: Optional[str] = None,
    runs: Optional[str] = None,
    stage: Optional[str] = None,
    sees: Optional[str] = None,
    flagged: Optional[bool] = None,
    quiet: Optional[str] = None,
    accurate: Optional[str] = None,
    caught: Optional[str] = None,
    rule_id: Optional[int] = None,
    held: Optional[bool] = None,
) -> List[Dict]:
    """Active and disabled rules whose format, path or parsed content contains ``query``.

    ``tool`` is 'overlay', 'repo' or a SIEM source; ``runs``, ``sees`` and
    ``quiet`` and ``accurate`` keep rules whose latest version has that check result;
    ``caught`` 'pass' keeps caught versions, 'untested' the rest; ``stage`` keeps
    rules currently there; ``flagged`` keeps rules with (or without) an open
    flag. ``rule_id`` keeps that one rule. ``held`` keeps rules the import check
    holds from coverage (or those it does not). Each hit says whether it is
    flagged and whether it is held; a single hit carries its recent check changes.
    """
    escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    statement = (
        select(DetectionRule, DetectionRuleVersion.content, DetectionRuleVersion.checks)
        .join(DetectionRuleVersion, _latest_join())
        .where(LISTED, HAYSTACK.ilike(f"%{escaped}%", escape="\\"))
        .order_by(DetectionRule.id)
        .limit(limit)
    )
    if language:
        statement = statement.where(DetectionRule.language == language)
    if tool:
        statement = statement.where(TOOL == tool)
    if runs:
        statement = statement.where(RUNS == runs)
    if stage:
        statement = statement.join(
            CURRENT_STAGE, CURRENT_STAGE.c.rule_id == DetectionRule.id
        ).where(CURRENT_STAGE.c.stage == stage)
    if sees:
        statement = statement.where(SEES == sees)
    if quiet:
        statement = statement.where(QUIET == quiet)
    if accurate:
        statement = statement.where(ACCURATE == accurate)
    if caught:
        statement = statement.where(
            CAUGHT.is_(None) if caught == "untested" else CAUGHT == caught
        )
    if rule_id is not None:
        statement = statement.where(DetectionRule.id == rule_id)
    if held is not None:
        statement = statement.where(HELD if held else HELD.isnot(True))
    flags = _flags().subquery()
    if flagged is not None:
        is_flagged = DetectionRule.id.in_(select(flags.c.rule_id))
        statement = statement.where(is_flagged if flagged else ~is_flagged)
    with get_db_manager().session_scope() as session:
        rows = session.execute(statement).all()
        max_days = _caught_max_days()
        ids = [rule.id for rule, _, _ in rows]
        flagged_ids = set(
            session.scalars(
                select(flags.c.rule_id).where(flags.c.rule_id.in_(ids))
            ).all()
        )
        hits = [
            {
                **_summary(rule, content, _with_resilience_age(checks, max_days), 300),
                **_caught_age((checks or {}).get(CAUGHT_CHECK), max_days),
                "flagged": rule.id in flagged_ids,
            }
            for rule, content, checks in rows
        ]
        _with_links(session, hits, [rule for rule, _, _ in rows])
        overlay = [hit for hit in hits if hit["tool"] == OVERLAY]
        if overlay:
            history = _stage_rows(session, [hit["rule_id"] for hit in overlay])
            for hit in overlay:
                hit["stages"] = history.get(hit["rule_id"], [])
                hit["stage"] = hit["stages"][-1]["stage"] if hit["stages"] else None
        copies = [
            c
            for hit in hits
            for listed in (hit.get("deployed") or {}).values()
            if isinstance(listed, list)
            for c in listed
        ]
        redact_caught(session, hits + copies)
    if len(hits) == 1:
        hits[0]["recent_changes"] = recent_changes(hits[0]["rule_id"])
    return hits


CVE_ID = re.compile(r"cve[-.](\d{4})[-.](\d{4,})", re.IGNORECASE)


def _cves(*values: Any) -> Set[str]:
    """The CVE ids in these strings, one form: CVE-2021-44228, cve-2021-44228
    and Sigma's cve.2021-44228 alike."""
    return {
        f"CVE-{year}-{number}"
        for value in values
        if isinstance(value, str)
        for year, number in CVE_ID.findall(value)
    }


def _declared_cves(name: str, content: Any) -> Set[str]:
    """The CVE ids a rule names: its name or title, its ``tags`` (a list; ESCU's
    dict has a ``cve`` list; Elastic's are under ``rule.tags`` in the TOML), a
    ``cve`` list, or a Splunk search's annotations. A mention in a comment,
    description or query is not one."""
    from core.detections.inventory.rollout import _toml_rule
    from core.detections.inventory.splunk import _annotations

    if not isinstance(content, dict):
        return _cves(name)
    rule = content.get("rule")
    docs = [content, rule if isinstance(rule, dict) else {}, _toml_rule(content)]
    values: List[Any] = [name, *_annotations(content).get("cve", [])]
    for doc in docs:
        tags = doc.get("tags")
        tags = tags.get("cve") if isinstance(tags, dict) else tags
        cve = doc.get("cve")
        for value in (tags, cve):
            values += value if isinstance(value, list) else [value]
        values += [doc.get("name"), doc.get("title")]
    return _cves(*values)


def covered_cves(cves: Iterable[str]) -> Set[str]:
    """The CVEs of ``cves`` an active rule that passes Runs and Sees, and counts as
    coverage (``_counted``), names (``_declared_cves``). A CVE named on a linked rule
    counts for the passing copy: a SIEM copy by its origin_rule_id, a live overlay
    copy by the repo rule carrying its key, and the other way round. The same few
    queries however many CVEs are asked. Returns them as asked."""
    asked: Dict[str, str] = {}  # each CVE as asked, by its one canonical form
    for cve in cves:
        if len(one := _cves(cve)) == 1:
            asked[cve] = next(iter(one))
    wanted = set(asked.values())
    if not wanted:
        return set()
    with get_db_manager().session_scope() as session:
        # The haystack match only narrows to candidates; the parse decides.
        rows = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.name,
                DetectionRule.source,
                DetectionRule.language,
                DetectionRule.native_key,
                DetectionRule.origin_rule_id,
                DetectionRule.link_kind,
                DetectionRule.path,
                DetectionRuleVersion.content,
            ).join(DetectionRuleVersion, _latest_join())
            # One regex pass over each haystack; the digits carry no metacharacter.
            .where(ACTIVE, HAYSTACK.op("~")("|".join(c[4:] for c in sorted(wanted))))
        ).all()
        named = []
        for r in rows:
            # A CVE counts on a rule only when its haystack holds it (its name alone
            # does not), as each CVE's own match did; jsonb's text keeps the digits.
            hay = f"{r.language} {r.path or ''} {json.dumps(r.content, ensure_ascii=False)}"
            hit = {
                c for c in wanted & _declared_cves(r.name, r.content) if c[4:] in hay
            }
            if hit:
                named.append((r, hit))
        if not named:
            return set()
        # What a passing rule must match to cover a named rule's CVEs.
        by_id: Dict[int, Set[str]] = {}
        by_origin: Dict[int, Set[str]] = {}  # a linked named copy's origin
        by_key: Dict[Tuple[str, str], Set[str]] = {}
        by_splunk: Dict[str, Set[str]] = {}
        for r, hit in named:
            by_id.setdefault(r.id, set()).update(hit)
            if r.link_kind in LINKED_KINDS and r.origin_rule_id is not None:
                by_origin.setdefault(r.origin_rule_id, set()).update(hit)
            if r.source.startswith(REPO_PREFIX):
                by_key.setdefault((r.language, r.native_key), set()).update(hit)
                if r.language == "splunk":
                    by_splunk.setdefault(r.name, set()).update(hit)
        passing = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.name,
                DetectionRule.source,
                DetectionRule.language,
                DetectionRule.native_key,
                DetectionRule.origin_rule_id,
                DetectionRule.link_kind,
            )
            .join(DetectionRuleVersion, _latest_join())
            .where(
                _counted(session),
                RUNS == "pass",
                SEES == "pass",
                or_(
                    DetectionRule.id.in_(by_id.keys() | by_origin.keys()),
                    and_(DetectionRule.origin_rule_id.in_(list(by_id)), LINKED),
                    and_(
                        DetectionRule.source == OVERLAY_SOURCE,
                        or_(
                            tuple_(
                                DetectionRule.language, DetectionRule.native_key
                            ).in_(list(by_key)),
                            and_(
                                DetectionRule.language == "splunk",
                                DetectionRule.name.in_(list(by_splunk)),
                            ),
                        ),
                    ),
                ),
            )
        ).all()
    out: Set[str] = set()
    for p in passing:
        out |= by_id.get(p.id, set()) | by_origin.get(p.id, set())
        if p.link_kind in LINKED_KINDS:
            out |= by_id.get(p.origin_rule_id, set())
        if p.source == OVERLAY_SOURCE:
            out |= by_key.get((p.language, p.native_key), set())
            if p.language == "splunk":
                out |= by_splunk.get(p.name, set())
    return {cve for cve, one in asked.items() if one in out}


def _stage_rows(session: Any, rule_ids: List[int]) -> Dict[int, List[Dict]]:
    """Every stage row of ``rule_ids``, oldest first, by rule."""
    out: Dict[int, List[Dict]] = {}
    for row in session.scalars(
        select(DetectionRuleStage)
        .where(DetectionRuleStage.rule_id.in_(rule_ids))
        .order_by(DetectionRuleStage.rule_id, DetectionRuleStage.id)
    ):
        out.setdefault(row.rule_id, []).append(
            {
                "version": row.version,
                "stage": row.stage,
                "proof": row.proof,
                "actor": row.actor,
                "reason": row.reason,
                "at": row.at.isoformat(),
            }
        )
    return out


def _dig(value: Any, *keys: str) -> Any:
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _kibana_rule_id(record: Any) -> Optional[str]:
    """The Kibana rule_id an alert document names, flat-dotted or nested."""
    source = _dig(record, "_source") or record
    for value in (
        _dig(source, "kibana.alert.rule.rule_id"),
        _dig(source, "kibana", "alert", "rule", "rule_id"),
        _dig(source, "signal", "rule", "rule_id"),
    ):
        if value and isinstance(value, (str, int)):
            return str(value)
    return None


def _when(value: Any) -> Optional[datetime]:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _unknown(reason: str) -> Dict[str, Any]:
    return {"resolved": False, "reason": reason}


def _wazuh_rule_id(record: Any) -> Optional[str]:
    """The Wazuh rule id an alert (4.x ``rule``) or finding (5.x ``wazuh.rule``)
    document names, nested or flat-dotted.

    A Wazuh alert's rule always has a level; an ECS rule.id alone is not Wazuh's.
    """
    source = _dig(record, "_source") or record
    for value, level in (
        (_dig(source, "rule", "id"), _dig(source, "rule", "level")),
        (_dig(source, "rule.id"), _dig(source, "rule.level")),
        (_dig(source, "wazuh", "rule", "id"), _dig(source, "wazuh", "rule", "level")),
        (_dig(source, "wazuh.rule.id"), _dig(source, "wazuh.rule.level")),
        (_dig(source, "wazuh", "rule.id"), _dig(source, "wazuh", "rule.level")),
    ):
        if (
            value not in (None, "")
            and isinstance(value, (str, int))
            and level is not None
        ):
            return str(value)
    return None


def _text(record: Any, field: str) -> Optional[str]:
    value = record.get(field) if isinstance(record, dict) else None
    return value.strip() if isinstance(value, str) and value.strip() else None


# A scheduled search's sid: scheduler_<owner>_<app>_<search>_at_<epoch>_<n>
# ('rt_scheduler_' when real-time), owner and app each written '_<name>' when
# plain alphanumeric, else as unpadded base64 (nobody_U3BsdW5rX1NBX0NJTQ is
# nobody, Splunk_SA_CIM); the search is '_<name>' or RMD5<hash>.
_SID = re.compile(r"(?:rt_)?scheduler_(.+?)_at_\d")


def _sid_owner_app(sid: Optional[str]) -> Optional[Tuple[str, str]]:
    """(owner, app) a scheduler sid names, or None when it is not readable."""
    match = _SID.match(sid or "")
    if not match:
        return None
    tokens = iter(match.group(1).split("_"))
    parts: List[str] = []
    for token in tokens:
        if len(parts) == 2:
            break  # the search part, which the notable's search_name gives
        if token == "":
            parts.append(next(tokens, ""))
            continue
        try:
            parts.append(
                base64.b64decode(
                    token + "=" * (-len(token) % 4), validate=True
                ).decode()
            )
        except (binascii.Error, UnicodeDecodeError):
            return None
    else:
        return None  # no search part after owner and app: not a scheduler sid
    return (parts[0], parts[1]) if all(parts) else None


# One key=value pair of a Splunk stash record (an ES notable's _raw), its value
# quoted with backslash escapes or bare to a comma or space; a key only at a
# field boundary. A lone quoted string is matched too, so nothing inside one
# reads as a pair.
_STASH = re.compile(
    r'(?:(?<=[,\s])|^)([A-Za-z_][\w.]*)=("(?:\\.|[^"\\])*"|[^,\s"]*)'
    r'|"(?:\\.|[^"\\])*"'
)


def _stash_fields(raw: Any) -> Dict[str, str]:
    """search_name and orig_sid a stash _raw names, first match of each."""
    fields: Dict[str, str] = {}
    for match in _STASH.finditer(raw if isinstance(raw, str) else ""):
        key, value = match.groups()
        if key in ("search_name", "orig_sid") and key not in fields:
            if value.startswith('"'):
                value = re.sub(r"\\(.)", r"\1", value[1:-1])
            fields[key] = value
    return fields


def _splunk_ref(records: List[Any]) -> Any:
    """(saved search name, inventory keys to try in order) a notable names, or why not.

    A record's top-level search_name and orig_sid are read first; without them,
    the pair its _raw stash record names (a notable fetched before the adapter
    asked for every field kept only Splunk's default fields, _raw among them).
    The keys are saved_search_key's: app/name@owner (shared with its owner only),
    then app/name. With no readable orig_sid there are none: match on name alone.
    """
    for record in records:
        if _text(record, "search_name"):
            name, sid = _text(record, "search_name"), _text(record, "orig_sid")
            break
        stash = _stash_fields(record.get("_raw") if isinstance(record, dict) else None)
        if _text(stash, "search_name"):
            name, sid = _text(stash, "search_name"), _text(stash, "orig_sid")
            break
    else:
        return _unknown("the Splunk alert names no saved search (no search_name)")
    owner_app = _sid_owner_app(sid)
    if owner_app is None:
        return name, ()
    owner, app = owner_app
    return name, (f"{app}/{name}@{owner}", f"{app}/{name}")


_ALERT_RULES = re.compile(r"/alertRules/", re.IGNORECASE)


def _sentinel_rule_ids(record: Any) -> List[str]:
    """The analytic rule names an incident's related_analytic_rule_ids end in,
    deduplicated: ARM ids cut at the last /alertRules/, a bare name kept."""
    ids = record.get("related_analytic_rule_ids") if isinstance(record, dict) else None
    out: Dict[str, None] = {}
    for value in ids if isinstance(ids, list) else []:
        if isinstance(value, str) and value.strip():
            name = _ALERT_RULES.split(value.strip())[-1].strip("/")
            if name:
                out[name] = None
    return list(out)


def _sentinel_rule_id(record: Any) -> Optional[str]:
    """The one analytic rule that raised the incident, or None: of several, none."""
    ids = _sentinel_rule_ids(record)
    return ids[0] if len(ids) == 1 else None


# Inventory source -> the SIEM a reason names.
SIEM_NAMES = {
    "elastic": "Kibana",
    "wazuh": "Wazuh",
    "splunk": "Splunk",
    "azure_sentinel": "Sentinel",
    "microsoft_defender": "Defender",
}
DEFENDER = "microsoft_defender"
# A {{Column}} placeholder in a Defender alert title, filled per alert.
_PLACEHOLDER = re.compile(r"\{\{.*?\}\}")
# A finding's data_source -> (inventory source, key reader), in order: a Kibana
# rule wins over a Wazuh one. Splunk reads its search name in _splunk_ref.
KEY_READERS = {
    "elastic": (("elastic", _kibana_rule_id), ("wazuh", _wazuh_rule_id)),
    "azure_sentinel": (("azure_sentinel", _sentinel_rule_id),),
}
# Read-only provider inventories, never traced by a rule name. No Runs, Sees or
# Caught: only Accurate grades them, from findings Vigil already holds.
# Sentinel attributes by the analytic rule id; Defender by an alertTemplate.title
# exactly one microsoft_defender rule publishes, within that source only.
PROVIDER_SOURCES = ("azure_sentinel", DEFENDER)


def _name_answers(source: Optional[str]) -> bool:
    """Whether a rule of ``source`` (or a finding from it) can be traced by name."""
    return source not in PROVIDER_SOURCES


def _named(finding: Mapping[str, Any]) -> Optional[Tuple[int, int]]:
    """(rule id, version) an overlay runner's finding names, or None."""
    context = finding.get("entity_context")
    named = context.get("detection_rule") if isinstance(context, dict) else None
    if (
        not isinstance(named, dict)
        or not named.get("rule_id")
        or not named.get("version")
    ):
        return None
    try:
        return int(named["rule_id"]), int(named["version"])
    except (TypeError, ValueError):
        return None


# A push source's rule_path lands here, {"name": ..., "namespace"?: ...}.
SENSOR_RULE = RULE_KEY
PUSH_SOURCES = ("http-push", "sqs-relay")
# _rule_ref's first item for a sensor finding: resolved by language, any source.
RUNTIME = "runtime"


def _is_push(source: Any) -> bool:
    return isinstance(source, str) and any(
        source == b or source.startswith(f"{b}-") for b in PUSH_SOURCES
    )


def _sensor_ref(finding: Mapping[str, Any]) -> Any:
    """(RUNTIME, keys to try, alert time, rule name) for a push finding naming its
    rule, or None when it names none. A namespace tries <ns>/<name> first."""
    if not _is_push(finding.get("data_source")):
        return None
    context = finding.get("entity_context")
    named = context.get(SENSOR_RULE) if isinstance(context, dict) else None
    name = named.get("name") if isinstance(named, dict) else None
    if not isinstance(name, str) or not name.strip():
        return None
    name, ns = name.strip(), named.get("namespace")
    keys = (
        (f"{ns.strip()}/{name}", name)
        if isinstance(ns, str) and ns.strip()
        else (name,)
    )
    fired = _when(finding.get("timestamp"))
    if fired is None:
        return _unknown("the finding has no alert time to pick a version by")
    return RUNTIME, keys, fired, name


def _sensor_match(keys: Tuple[str, ...], by_key: Dict[str, List[DetectionRule]]) -> Any:
    """Per key in order: its overlay copy, else its one library rule; else why none.
    Of two keys, the first is <ns>/<name>, which only a Tetragon policy is keyed by."""
    for i, key in enumerate(keys):
        found = sorted(
            (
                r
                for r in by_key.get(key, [])
                if not (i == 0 and len(keys) > 1) or r.language == "tetragon"
            ),
            key=lambda r: r.source,
        )
        mine = next((r for r in found if r.source == OVERLAY_SOURCE), None)
        library = [r for r in found if r.source != OVERLAY_SOURCE]
        # A removed rule (copy or library) gives way to a listed one.
        listed = [r for r in library if r.status != "removed"]
        if mine is not None and (mine.status != "removed" or not listed):
            return mine
        if len(library) == 1 or len(listed) == 1:
            return (listed or library)[0]
        if library:
            out = _unknown(
                f"{len(library)} library runtime rules are keyed {key!r} ("
                + ", ".join(f"{r.source}: {r.name}" for r in library)
                + ") and no Vigil copy is"
            )
            out["candidates"] = [
                {
                    "rule_id": r.id,
                    "source": r.source,
                    "native_key": r.native_key,
                    "name": r.name,
                }
                for r in library
            ]
            return out
    return _unknown(
        f"no runtime rule ({', '.join(RUNTIME_NAMES.values())}) keyed {keys[-1]!r}"
        + (f" (nor Tetragon policy {keys[0]!r})" if len(keys) > 1 else "")
        + " is in the inventory"
    )


def tetragon_policies(
    session: Any, named: Iterable[Tuple[Optional[str], str]]
) -> Dict[Tuple[Optional[str], str], Any]:
    """Per (namespace, policy) a contain_workload names (#7573): its Tetragon rule,
    as ``_sensor_match`` picks one (<ns>/<policy> first, then <policy>), or why
    none. Only Tetragon rules are read, so neither key matches a Falco rule."""
    keys = {(ns, p): ((f"{ns}/{p}", p) if ns else (p,)) for ns, p in set(named) if p}
    wanted = {k for ks in keys.values() for k in ks}
    by_key: Dict[str, List[DetectionRule]] = {}
    if wanted:
        for r in session.scalars(
            select(DetectionRule).where(
                DetectionRule.language == "tetragon",
                DetectionRule.native_key.in_(wanted),
            )
        ):
            by_key.setdefault(r.native_key, []).append(r)
    return {pair: _sensor_match(ks, by_key) for pair, ks in keys.items()}


def seclang_rules(session: Any, ids: Iterable[str]) -> Dict[str, Any]:
    """Per SecLang rule id a rule-shaped block_request names (#7680): Vigil's copy,
    else its one library rule, as ``_sensor_match`` picks one; or why none."""
    wanted = {i for i in ids if i}
    by_key: Dict[str, List[DetectionRule]] = {}
    if wanted:
        for r in session.scalars(
            select(DetectionRule).where(
                DetectionRule.language == "seclang",
                DetectionRule.native_key.in_(wanted),
            )
        ):
            by_key.setdefault(r.native_key, []).append(r)
    return {i: _sensor_match((i,), by_key) for i in wanted}


def _tool_name(rule: DetectionRule) -> str:
    return (
        SIEM_NAMES.get(rule.source) or RUNTIME_NAMES.get(rule.language) or rule.source
    )


def _rule_ref(finding: Mapping[str, Any]) -> Any:
    """(inventory source, native keys to try, alert time, Splunk search name) the
    finding names, or why it is unknown. No keys: match the search name alone."""
    source = finding.get("data_source")
    if (sensor := _sensor_ref(finding)) is not None:
        return sensor
    if source == DEFENDER:
        return _defender_ref(finding)
    if source != "splunk" and source not in KEY_READERS:
        return _unknown(
            "only Kibana, Wazuh, Splunk, Sentinel, Defender and runtime "
            f"({', '.join(RUNTIME_NAMES.values())}) rules resolve (a runtime rule "
            "through a push source's Rule Path); "
            f"this finding is from {source}"
        )
    context = finding.get("entity_context")
    evidence = context.get("source_evidence") if isinstance(context, dict) else None
    records = evidence.get("records") if isinstance(evidence, dict) else None
    records = records if isinstance(records, list) else []
    name = None
    if source == "splunk":
        ref = _splunk_ref(records)
        if not isinstance(ref, tuple):
            return ref
        siem, (name, keys) = "splunk", ref
    else:
        for siem, read in KEY_READERS[source]:
            key = next(filter(None, map(read, records)), None)
            if key is not None:
                keys = (key,)
                break
        else:
            if source == "elastic":
                return _unknown("the alert names no Kibana or Wazuh detection rule")
            named = max((len(_sentinel_rule_ids(r)) for r in records), default=0)
            return _unknown(
                f"the incident names {named} analytic rules, so no one rule raised it"
                if named > 1
                else "the incident names no analytic rule id"
            )
    fired = _when(finding.get("timestamp"))
    if fired is None:
        return _unknown("the finding has no alert time to pick a version by")
    return siem, keys, fired, name


def _title(value: Any) -> str:
    return re.sub(r"\s+", " ", value).strip() if isinstance(value, str) else ""


def _defender_ref(finding: Mapping[str, Any]) -> Any:
    """(DEFENDER, no keys, alert time, alert title) for a custom-detection
    finding, or why it is unknown: built-in detections are not in the inventory."""
    context = finding.get("entity_context")
    detected = context.get("detectionSource") if isinstance(context, dict) else None
    if not isinstance(detected, str) or detected.casefold() != "customdetection":
        return _unknown(
            "only Defender custom detections are listed by "
            "/security/rules/detectionRules; this finding's detectionSource is "
            f"{detected or 'absent'}"
        )
    title = _title(finding.get("title"))
    if not title:
        return _unknown("the Defender custom-detection finding has no title")
    fired = _when(finding.get("timestamp"))
    if fired is None:
        return _unknown("the finding has no alert time to pick a version by")
    return DEFENDER, (), fired, title


def _defender_titles(
    session: Any,
) -> Tuple[Dict[str, Dict[int, DetectionRule]], List[Tuple[DetectionRule, str]]]:
    """Every alert title any stored version of a Defender rule published (its
    name when the template has none): exact titles to their rules, and the
    {{placeholder}} templates apart. Removed and disabled rules count."""
    template = DetectionRuleVersion.content["detectionAction"]["alertTemplate"]
    exact: Dict[str, Dict[int, DetectionRule]] = {}
    templates: Dict[Tuple[int, str], DetectionRule] = {}
    for rule, raw in session.execute(
        select(DetectionRule, template["title"].astext)
        .join(DetectionRuleVersion, DetectionRuleVersion.rule_id == DetectionRule.id)
        .where(DetectionRule.source == DEFENDER)
    ):
        title = _title(raw) or _title(rule.name)
        if _PLACEHOLDER.search(title):
            templates[(rule.id, title)] = rule
        elif title:
            exact.setdefault(title, {})[rule.id] = rule
    return exact, [(r, t) for (_, t), r in templates.items()]


def _defender_match(
    title: str,
    exact: Dict[str, Dict[int, DetectionRule]],
    templates: List[Tuple[DetectionRule, str]],
) -> Any:
    """The one Defender rule publishing ``title``, or why there is none."""
    found = sorted(exact.get(title, {}).values(), key=lambda r: r.native_key)
    if len(found) == 1:
        return found[0]
    if found:
        out = _unknown(
            f"{len(found)} Defender custom detections share alertTemplate.title "
            f"{title!r} (" + ", ".join(f"{r.native_key}: {r.name}" for r in found) + ")"
        )
        out["candidates"] = [
            {"rule_id": r.id, "native_key": r.native_key, "name": r.name} for r in found
        ]
        return out
    for rule, template in templates:
        pattern = ".+".join(map(re.escape, _PLACEHOLDER.split(template)))
        if re.fullmatch(pattern, title):
            return _unknown(
                "the Defender alert title matches a parameterized template rule "
                f"({rule.native_key}: {rule.name}) and cannot be attributed "
                "unambiguously on Graph v1.0"
            )
    return _unknown(
        "no Defender custom detection in the inventory publishes "
        f"alertTemplate.title {title!r}"
    )


def rule_for_finding(finding: Mapping[str, Any]) -> Dict[str, Any]:
    """The inventory rule and version that fired a finding, or why it is unknown.

    A finding the overlay runner made names its rule and version
    (entity_context.detection_rule) and resolves to exactly that. Otherwise it is
    read from the stored alert (entity_context.source_evidence); the version is
    the latest one first seen at or before the alert. Kibana (source 'elastic')
    and Wazuh (source 'wazuh') rules resolve by the rule id the alert names. A
    Splunk notable resolves by its search_name, with app and owner read from its
    orig_sid (its top-level fields, else its _raw stash record); with no
    readable sid, by search_name alone only when exactly one Splunk saved search
    has that name. A Sentinel incident resolves by the one analytic rule its
    related_analytic_rule_ids names. A push finding resolves by the sensor rule
    its rule_path stored (SENSOR_RULE), among Falco and Tetragon rules: the
    overlay copy first, else exactly one library rule.
    """
    if _named(finding) is None:
        ref = _rule_ref(finding)
        if not isinstance(ref, tuple):
            return ref  # unknown without reading the inventory
    try:
        with get_db_manager().session_scope() as session:
            found = resolve_findings(session, {0: finding})[0]
            redact_caught(session, [found])
            return found
    except Exception:  # a finding read must not fail on the inventory
        logger.exception("Could not resolve the rule of a finding")
        return _unknown("the rule inventory could not be read")


def resolve_findings(
    session: Any, findings: Mapping[Any, Mapping[str, Any]], full: bool = True
) -> Dict[Any, Dict[str, Any]]:
    """``rule_for_finding`` for many findings in one session: the one mapping.

    ``full`` False leaves out the version's query and checks.
    """
    named = {k: n for k, f in findings.items() if (n := _named(f)) is not None}
    refs = {k: _rule_ref(f) for k, f in findings.items() if k not in named}
    wanted = {
        (r[0], key)
        for r in refs.values()
        if isinstance(r, tuple) and r[0] != RUNTIME
        for key in r[1]
    }
    # Sensor findings: matched on native key among runtime-language rules.
    sensor_keys = {
        key
        for r in refs.values()
        if isinstance(r, tuple) and r[0] == RUNTIME
        for key in r[1]
    }
    # Splunk notables with no readable sid: matched on the saved search's name.
    names = {
        r[3]
        for r in refs.values()
        if isinstance(r, tuple) and not r[1] and r[0] != DEFENDER
    }
    # Defender custom detections: matched on the alert title, within Defender.
    titles: Dict[Any, Any] = {}
    if any(isinstance(r, tuple) and r[0] == DEFENDER for r in refs.values()):
        exact, templates = _defender_titles(session)
        titles = {
            k: _defender_match(r[3], exact, templates)
            for k, r in refs.items()
            if isinstance(r, tuple) and r[0] == DEFENDER
        }
    rules: Dict[tuple, DetectionRule] = {}
    by_name: Dict[str, List[DetectionRule]] = {}
    versions: Dict[int, List[DetectionRuleVersion]] = {}
    if wanted:
        rules = {
            (r.source, r.native_key): r
            for r in session.scalars(
                select(DetectionRule).where(
                    tuple_(DetectionRule.source, DetectionRule.native_key).in_(wanted)
                )
            )
        }
    if names:
        for r in session.scalars(
            select(DetectionRule).where(
                DetectionRule.source == "splunk", DetectionRule.name.in_(names)
            )
        ):
            by_name.setdefault(r.name, []).append(r)
    by_key: Dict[str, List[DetectionRule]] = {}
    if sensor_keys:
        for r in session.scalars(
            select(DetectionRule).where(
                RUNTIME_RULES, DetectionRule.native_key.in_(sensor_keys)
            )
        ):
            by_key.setdefault(r.native_key, []).append(r)
    sensors = {
        k: _sensor_match(r[1], by_key)
        for k, r in refs.items()
        if isinstance(r, tuple) and r[0] == RUNTIME
    }
    ids = (
        {r.id for r in rules.values()}
        | {r.id for r in sensors.values() if isinstance(r, DetectionRule)}
        | {r.id for found in by_name.values() for r in found}
        | {r.id for r in titles.values() if isinstance(r, DetectionRule)}
    )
    if ids:
        loads = [defer(DetectionRuleVersion.content)]
        if not full:
            loads += [
                defer(DetectionRuleVersion.query),
                defer(DetectionRuleVersion.checks),
            ]
        for v in session.scalars(
            select(DetectionRuleVersion)
            .options(*loads)
            .where(DetectionRuleVersion.rule_id.in_(ids))
            .order_by(DetectionRuleVersion.rule_id, DetectionRuleVersion.version.desc())
        ):
            versions.setdefault(v.rule_id, []).append(v)
    out: Dict[Any, Dict[str, Any]] = {}
    for k, (rule_id, number) in named.items():
        rule = session.get(DetectionRule, rule_id)
        row = session.get(DetectionRuleVersion, (rule_id, number)) if rule else None
        out[k] = (
            _unknown(f"rule {rule_id} v{number} is not in the inventory")
            if row is None
            else _resolved(rule, row, full)
        )
    for k, ref in refs.items():
        if not isinstance(ref, tuple):
            out[k] = ref
            continue
        siem, keys, fired, name = ref
        if siem in (DEFENDER, RUNTIME):
            rule = titles[k] if siem == DEFENDER else sensors[k]
            out[k] = (
                _pick(rule, versions.get(rule.id, []), fired, full)
                if isinstance(rule, DetectionRule)
                else rule
            )
            continue
        if keys:
            rule = next((rules[(siem, n)] for n in keys if (siem, n) in rules), None)
            missing = f"{SIEM_NAMES[siem]} rule {keys[-1]} is not in the inventory"
        else:
            found = by_name.get(name, [])
            rule = found[0] if len(found) == 1 else None
            missing = (
                f"Splunk saved search name {name!r} is not unique "
                f"({', '.join(sorted(r.native_key for r in found))}) and the "
                "notable has no readable orig_sid to tell them apart"
                if found
                else f"no Splunk saved search named {name!r} is in the inventory"
            )
        out[k] = (
            _unknown(missing)
            if rule is None
            else _pick(rule, versions.get(rule.id, []), fired, full)
        )
    return out


def _pick(
    rule: DetectionRule,
    versions: List[DetectionRuleVersion],
    fired: datetime,
    full: bool,
) -> Dict[str, Any]:
    """The latest of ``versions`` (newest first) first seen at or before ``fired``."""
    version = next((v for v in versions if v.first_seen <= fired), None)
    if version is None:
        first = min((v.first_seen for v in versions), default=None)
        return _unknown(
            f"the alert predates the first sync of {_tool_name(rule)} rule "
            f"{rule.native_key}"
            + (
                f" ({first.astimezone(timezone.utc):%Y-%m-%d %H:%M} UTC)"
                if first
                else ""
            )
        )
    return _resolved(rule, version, full)


def _resolved(
    rule: DetectionRule, version: DetectionRuleVersion, full: bool = True
) -> Dict[str, Any]:
    out = {
        "resolved": True,
        "rule_id": rule.id,
        "source": rule.source,
        "native_key": rule.native_key,
        "name": rule.name,
        "status": rule.status,
        "version": version.version,
        "latest_version": rule.latest_version,
        "first_seen": version.first_seen.isoformat(),
    }
    if full:
        out.update(query=version.query, checks=version.checks or {})
    return out


# The checks a Case's proof card shows, as each version stored them.
CARD_CHECKS = (
    "runs",
    "sees",
    "quiet",
    "accurate",
    "noisy",
    "silent",
    "caught",
    "drift",
)


def case_rules(session: Any, findings: Iterable[Any]) -> Dict[str, Any]:
    """The proof cards of the rule versions behind a Case's alerts.

    ``findings`` are the Case's finding rows (finding_id, title, timestamp,
    data_source, entity_context). Each is traced as Fires traces it: to the
    version ``resolve_findings`` maps it to; an alert that names no rule falls
    back to the rule name it carries, else its title, when exactly one rule
    (its copies counted once, as Fires counts them) carries that name, the
    version being the one live at the alert's time. One version is one card,
    worst first; an alert traced to none is counted in ``unresolved`` with why.
    """
    rows = list(findings)
    alerts = {
        r.finding_id: {
            "data_source": r.data_source,
            "entity_context": r.entity_context,
            "timestamp": r.timestamp,
            "title": r.title,
        }
        for r in rows
    }
    resolved = resolve_findings(session, alerts) if rows else {}
    names = {
        r.finding_id: _alert_name(r)
        for r in rows
        if not (resolved.get(r.finding_id) or {}).get("resolved")
        and _name_answers(r.data_source)
    }
    carriers, versions = _name_carriers(session, {n for n in names.values() if n})
    cards: Dict[Tuple[int, int], Dict[str, Any]] = {}
    unresolved: List[Dict[str, Any]] = []
    for r in rows:
        found = resolved.get(r.finding_id) or _unknown("no rule could be read")
        by_name = False
        # A provider-attributed alert keeps _rule_ref's reason: no name fallback.
        if not found.get("resolved") and _name_answers(r.data_source):
            alt = _by_name(names[r.finding_id], r.timestamp, carriers, versions)
            if alt.get("resolved"):
                found, by_name = alt, True
            elif _names_no_rule(alerts[r.finding_id]):
                # Why its name traced to none; one naming a rule keeps that reason.
                found = alt
        if not found.get("resolved"):
            unresolved.append(
                {"finding_id": r.finding_id, "reason": found.get("reason") or ""}
            )
            continue
        key = (found["rule_id"], found["version"])
        if key not in cards:
            cards[key] = _card(found)
        card = cards[key]
        card["findings"].append(r.finding_id)
        card["by_name"] += by_name
    overlay = [c["rule_id"] for c in cards.values() if c["tool"] == OVERLAY]
    stages = _stage_rows(session, overlay) if overlay else {}
    max_days = _caught_max_days()
    listed = []
    for card in cards.values():
        history = stages.get(card["rule_id"]) or []
        card["stage"] = history[-1]["stage"] if history else None
        checks = card.pop("_checks")
        card.update(_caught_age(checks.get(CAUGHT_CHECK), max_days))
        health, _why, _raw = _health(card["status"], checks, len(card["findings"]))
        card["health"] = health
        card["worst"] = _worst(health, card["flags"], card["caught"])
        listed.append(card)
    redact_caught(session, listed)
    listed.sort(
        key=lambda c: (WORST_ORDER.index(c["worst"]), c["rule_id"], -c["version"])
    )
    return {
        "rules": listed,
        "unresolved": len(unresolved),
        "unresolved_findings": unresolved,
    }


def _names_no_rule(alert: Mapping[str, Any]) -> bool:
    """Whether an alert names no rule by id or version, only by name if at all."""
    return _named(alert) is None and not isinstance(_rule_ref(alert), tuple)


def _alert_name(row: Any) -> Optional[str]:
    """The rule name an alert carries, else its title: Fires' fallback."""
    context = row.entity_context if isinstance(row.entity_context, dict) else {}
    return context.get("rule_name") or row.title or None


def _by_name(
    name: Optional[str],
    timestamp: Any,
    carriers: Dict[str, List[List[DetectionRule]]],
    versions: Dict[int, List[DetectionRuleVersion]],
) -> Dict[str, Any]:
    """The version a name-only alert traces to, or why it traces to none."""
    if not name:
        return _unknown("the alert carries no rule name or title")
    rules = carriers.get(name, [])
    if not rules:
        return _unknown(f"no listed rule is named {name!r}")
    if len(rules) > 1:
        return _unknown(
            f"the name {name!r} is shared by {len(rules)} rules, so the alert "
            "cannot be traced to one"
        )
    fired = _when(timestamp)
    if fired is None:
        return _unknown("the alert has no readable time to pick a rule version by")
    rule = _firing_copy(rules[0])
    return _pick(rule, versions.get(rule.id, []), fired, True)


def _firing_copy(copies: List[DetectionRule]) -> DetectionRule:
    """Of one rule's copies, the one that fires: a SIEM copy, then an overlay
    copy Vigil runs, then any other."""
    return min(
        copies,
        key=lambda c: (
            c.source.startswith(REPO_PREFIX),
            not (c.source == OVERLAY_SOURCE and c.language in ("elastic", "splunk")),
            c.id,
        ),
    )


def _name_carriers(
    session: Any, names: Set[str]
) -> Tuple[Dict[str, List[List[DetectionRule]]], Dict[int, List[DetectionRuleVersion]]]:
    """name -> the listed rules carrying it, each as its copies (grouped as
    ``_rule_of_copy`` groups them: a linked copy with its origin, an overlay
    rule's copies by name); and each copy's versions, newest first."""
    if not names:
        return {}, {}
    copies = list(
        session.scalars(
            select(DetectionRule).where(
                LISTED,
                DetectionRule.name.in_(names),
                DetectionRule.source.not_in(PROVIDER_SOURCES),
            )
        )
    )
    origin_ids = {
        c.origin_rule_id
        for c in copies
        if c.origin_rule_id is not None and c.link_kind != "declined"
    }
    origins = (
        {
            r.id: r
            for r in session.scalars(
                select(DetectionRule).where(DetectionRule.id.in_(origin_ids))
            )
        }
        if origin_ids
        else {}
    )

    def own(rule: Any) -> Tuple[Any, ...]:
        return (
            (OVERLAY_SOURCE, rule.name) if rule.source == OVERLAY_SOURCE else (rule.id,)
        )

    def group(copy: Any) -> Tuple[Any, ...]:
        origin = origins.get(copy.origin_rule_id)
        linked = origin is not None and copy.link_kind != "declined"
        return own(origin) if linked else own(copy)

    grouped: Dict[str, Dict[Tuple[Any, ...], List[DetectionRule]]] = {}
    for copy in copies:
        grouped.setdefault(copy.name, {}).setdefault(group(copy), []).append(copy)
    carriers = {name: list(rules.values()) for name, rules in grouped.items()}
    versions: Dict[int, List[DetectionRuleVersion]] = {}
    if copies:
        for v in session.scalars(
            select(DetectionRuleVersion)
            .options(defer(DetectionRuleVersion.content))
            .where(DetectionRuleVersion.rule_id.in_({c.id for c in copies}))
            .order_by(DetectionRuleVersion.rule_id, DetectionRuleVersion.version.desc())
        ):
            versions.setdefault(v.rule_id, []).append(v)
    return carriers, versions


def _card(found: Dict[str, Any]) -> Dict[str, Any]:
    """A resolved version's card, before its findings, stage and health."""
    checks = found.get("checks") or {}
    flags, caught = _check_flags(checks)
    return {
        "rule_id": found["rule_id"],
        "version": found["version"],
        "latest_version": found["latest_version"],
        "name": found["name"],
        "source": found["source"],
        "tool": tool_of(found["source"]),
        "native_key": found["native_key"],
        "status": found["status"],
        "checks": {
            k: checks[k] for k in CARD_CHECKS if isinstance(checks.get(k), dict)
        },
        "flags": flags,
        "caught": caught,
        "findings": [],
        "by_name": 0,
        "_checks": checks,
    }
