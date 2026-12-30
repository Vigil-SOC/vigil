"""ATT&CK coverage by technique and SIEM: the heat map (#4103).

One row per technique an active rule declares or a stored alert shows, in
ATT&CK tactic columns, with its state:

- ``proven``: an active SIEM copy of a rule declaring it passes both Runs and
  Sees, as ``catalog.siem_checks_by_technique`` counts ``proven`` (#3910); a live
  overlay copy passing both counts too, under its language's SIEM
  (``catalog.live_overlay_ids``), one handed off to a linked SIEM copy not;
- ``unproven``: an active rule declares it, but no SIEM copy of one is proven;
- ``no_rule``: no active rule that counts declares it: only a disabled, held,
  switched-off or lint-failing rule does, or only alerts show it.

What counts is ``catalog.CREDITED``, as everywhere coverage is read: a rule
failing lint, held by the import check (``import_check``: a new repo rule
or version not yet passed or approved), or switched off (``catalog.OFF``: an
overlay copy whose current stage is off, or its Sigma copy once every SIEM copy
of the rule is off) is no coverage. Each row says how many held rules and how
many off rules declare it (``held``, ``off``), as it says for disabled ones.

Each row is split by SIEM (Elastic, Splunk, Wazuh): that SIEM's active copies
declaring it and how many are proven and caught. A rule counts once however many copies
it has (``catalog._rule_of_copy``, as the Rules page counts rules). A disabled
rule is no coverage, but each technique says how many disabled rules declare it,
so the map lists every technique the Rules page counts as declared (``mapped``).

Each row also says how many active rules were ``caught``: their copy's latest
version passed the caught check (``catalog.CAUGHT``: it alerted on a real
attack step, #3803). ``caught`` is a detail beside the state; it does
not change what proven means. ``caught_stale`` says every caught rule's pass
is older than ``rollout_limits.caught_max_days`` (``caught.stale``), with
``caught_at`` its newest pass; stale is a detail too, not a state.
``caught_variations`` is the lowest fresh variation result (``checks.resilience``,
#6788) a caught rule holds for the technique (parent level) with a variation
missed. ``emulate_next`` lists the techniques in the order to emulate next: no
rule, then unproven, then proven with nothing caught, then caught with every
catch stale, then caught with a fresh result that missed a variation, then the
rest; most alerts seen first within each. It says nothing
about which tests an emulation runner holds (#5050).

Ported from Alex Margaris's heat map on the 1.x line (vigil-1.x d0a56ef6 and
7ee99b3f, ``core/detections/engineering/program.py::coverage``), without its
threat model and proposal replays, which main does not have: "proven" here is
main's Runs-and-Sees meaning, and a Sigma replay that passed on events Vigil
read from the SIEM (``checks.replay``, source ``siem``, #4212) is a detail on
the row; one on events the caller wrote is not counted. Read-only.

``read`` adds, only when asked, the map by detection layer (#5135): each
technique's state per layer (a SIEM whose rules Vigil reads, an alert source
that labels techniques, LogLM) and for the layers together, from the compose
emulation runs of the last ``caught.LOOKBACK_DAYS`` days, with the measures. It
replays those runs, so the map, the Day 1 checks and emulate-next never pay for
it: ``coverage()`` is unchanged.
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from sqlalchemy import and_, func, select

from core.detections.inventory import catalog, defender_blocks
from core.detections.inventory.record import RUNTIME_LANGUAGES
from core.ingestion.sample_alerts import PRACTICE_SOURCES
from core.storage.connection import get_db_manager
from core.storage.models import DetectionRule, DetectionRuleVersion
from core.storage.models.finding import Finding, FindingMitrePrediction
from core.threat_intel.mitre_lookup import (
    SUB_TECHNIQUE_SUFFIX,
    TECHNIQUE_ID,
    atlas_tactics,
    attack_tactics,
    resolve_technique,
    technique_parent,
    technique_tactics,
)
from core.time import utcnow

logger = logging.getLogger(__name__)

SIEMS = ("elastic", "splunk", "wazuh")
RUNTIME_LENSES = RUNTIME_LANGUAGES
# The map's lenses: the SIEMs plus the read-only provider inventories and runtime
# sensor formats. SIEMS alone still decides which sources by_layer gives alert-label credit.
LENSES = (*SIEMS, *catalog.PROVIDER_SOURCES, *RUNTIME_LENSES)
UNMAPPED_TACTIC = "Unmapped"
# Defense Evasion, which ATT&CK 18 split into Stealth and Defense Impairment, is
# kept as a column for a rule that still declares it on an id ATT&CK lacks.
LEGACY_TACTICS = {"Stealth": "Defense Evasion"}
STATES = ("proven", "unproven", "no_rule")


def _copies(session: Any) -> List[Any]:
    """Each listed (active or disabled) copy's techniques, tactics, source and
    latest Runs, Sees, caught and replay, as the Rules page lists copies."""
    return session.execute(
        select(
            DetectionRule.id,
            DetectionRule.status,
            DetectionRule.source,
            DetectionRule.language,
            DetectionRule.techniques,
            DetectionRule.tactics,
            catalog.RUNS.label("runs"),
            catalog.SEES.label("sees"),
            catalog.CAUGHT.label("caught"),
            DetectionRuleVersion.checks["caught"]["at"].astext.label("caught_at"),
            DetectionRuleVersion.checks[catalog.RESILIENCE_CHECK].label("resilience"),
            catalog.CREDITED.label("credited"),
            catalog.HELD.label("held"),
            catalog.OFF.label("off"),
            DetectionRuleVersion.checks["replay"]["result"].astext.label("replay"),
            DetectionRuleVersion.checks["replay"]["source"].astext.label(
                "replay_source"
            ),
        )
        .join(DetectionRuleVersion, catalog._latest_join())
        .where(catalog.LISTED)
    ).all()


def _seen(session: Any) -> Dict[str, int]:
    """How many stored alerts were mapped to each technique."""
    seen: Dict[str, int] = {}
    column = FindingMitrePrediction.technique_id
    rows = session.execute(
        select(column, func.count()).where(column.is_not(None)).group_by(column)
    )
    for label, count in rows:
        value = str(label).strip().upper()
        if TECHNIQUE_ID.match(value):
            seen[value] = seen.get(value, 0) + count
    return seen


def tactic_order() -> List[str]:
    """The tactic columns: the pinned ATT&CK release's own, in matrix order, so a
    tactic ATT&CK adds can't fall into Unmapped, with Defense Evasion before
    Stealth; then the ATLAS tactics no ATT&CK column shares a name with (AI Model
    Access, AI Attack Adaptation), in ATLAS order; then Unmapped."""
    order: List[str] = []
    for tactic in attack_tactics():
        if tactic in LEGACY_TACTICS:
            order.append(LEGACY_TACTICS[tactic])
        order.append(tactic)
    labels = {_label(t) for t in order}
    order += [t for t in atlas_tactics() if _label(t) not in labels]
    return [*dict.fromkeys(order), UNMAPPED_TACTIC]


def _label(tactic: str) -> str:
    """defense_evasion, Defense-Evasion, defense evasion -> defense evasion."""
    return re.sub(r"[\s_-]+", " ", tactic.strip().lower())


def _tactic_of(
    technique: str, declared: Dict[str, str], columns: Dict[str, str]
) -> Tuple[str, str]:
    """(name, tactic column): the catalogue's own (an ATLAS row in its tactic's
    column), else the one tactic a rule declares."""
    _, name, tactic = resolve_technique(technique)
    if tactic == "Unknown":
        tactic = declared.get(technique, UNMAPPED_TACTIC)
    return name, columns.get(_label(tactic), UNMAPPED_TACTIC)


def _siem_of(source: str) -> Optional[str]:
    """The SIEM a copy runs in; None for a repo or overlay rule (a live overlay
    copy is its language's: see ``coverage``)."""
    return None if source.startswith(catalog.REPO_PREFIX) else source


def emulate_next(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The rows in the order to emulate next: no rule, unproven, proven with
    nothing caught, caught with every catch stale, caught with a fresh result
    that missed a variation, then the rest; within each, most alerts seen
    first, then the map's order."""

    def group(row: Dict[str, Any]) -> int:
        if row["state"] != "proven":
            return 0 if row["state"] == "no_rule" else 1
        if not row["caught"]:
            return 2
        if row.get("caught_stale"):
            return 3
        return 4 if row.get("caught_variations") else 5

    return sorted(rows, key=lambda r: (group(r), -r["seen"], r["technique"]))


def _share(result: Optional[Dict[str, Any]]) -> float:
    """A variation result's caught/total for ordering: none read as 2 (past any)."""
    if not result:
        return 2.0
    total = result.get("total")
    return result["caught"] / total if total else 1.5


def coverage() -> Dict[str, Any]:
    """The heat map: each technique's state and SIEM split, the tactics in
    order, and the totals."""
    from core.detections.inventory import caught as caught_check
    from core.detections.inventory.rollout_limits import read_limits

    max_days = read_limits().caught_max_days
    with get_db_manager().session_scope() as session:
        copies = _copies(session)
        seen = _seen(session)
        rule_of = catalog._rule_of_copy(session)
        live = catalog.live_overlay_ids(session)
    rules: Dict[str, Set[Any]] = {}
    disabled: Dict[str, Set[Any]] = {}
    held: Dict[str, Set[Any]] = {}
    off: Dict[str, Set[Any]] = {}
    # Techniques an active rule declares that is no coverage (lint, held or off).
    uncounted: Set[str] = set()
    replayed: Dict[str, Set[Any]] = {}
    caught: Dict[str, Set[Any]] = {}
    # Caught rules with a pass no older than caught_max_days, and the newest pass.
    fresh: Dict[str, Set[Any]] = {}
    caught_at: Dict[str, datetime] = {}
    # The lowest fresh variation result with a miss, by technique (#6788).
    narrow: Dict[str, Dict[str, Any]] = {}
    siems: Dict[str, Dict[str, Dict[str, int]]] = {}
    declared: Dict[str, str] = {}
    for copy in copies:
        rule = rule_of.get(copy.id, (copy.id,))
        siem = _siem_of(copy.source)
        if copy.id in live:  # a live overlay copy runs in its language's SIEM
            siem = copy.language if copy.language in SIEMS else None
        elif siem is None and copy.language in RUNTIME_LENSES:
            siem = copy.language
        for technique in copy.techniques or []:
            if copy.tactics and len(copy.tactics) == 1:
                declared.setdefault(technique, copy.tactics[0])
            if copy.status != "active":
                disabled.setdefault(technique, set()).add(rule)
                continue
            if not copy.credited:
                uncounted.add(technique)
                if copy.off:
                    off.setdefault(technique, set()).add(rule)
                elif copy.held:
                    held.setdefault(technique, set()).add(rule)
                continue
            rules.setdefault(technique, set()).add(rule)
            if (
                copy.language == "sigma"
                and copy.replay == "pass"
                and copy.replay_source == "siem"
            ):
                replayed.setdefault(technique, set()).add(rule)
            if copy.caught == "pass":
                caught.setdefault(technique, set()).add(rule)
                stored = {"result": copy.caught, "at": copy.caught_at}
                if not caught_check.stale(stored, max_days):
                    fresh.setdefault(technique, set()).add(rule)
                at = catalog._when(copy.caught_at)
                if at and (technique not in caught_at or at > caught_at[technique]):
                    caught_at[technique] = at
                result = copy.resilience
                if (
                    isinstance(result, dict)
                    and result.get("missed")
                    and technique_parent(str(result.get("technique") or ""))
                    == technique_parent(technique)
                    and not caught_check.stale(
                        {"result": "pass", "at": result.get("at")}, max_days
                    )
                    and _share(result) < _share(narrow.get(technique))
                ):
                    narrow[technique] = {
                        k: result.get(k) for k in ("caught", "total", "at")
                    }
            if siem is None:
                continue
            tally = siems.setdefault(technique, {}).setdefault(
                siem, {"copies": 0, "proven": 0, "caught": 0, "failing": 0}
            )
            tally["copies"] += 1
            # A runtime copy has no Runs or Sees: its sensor runs it, so emulation
            # (a Caught pass on its resolved finding) is its only proof.
            if copy.runs == copy.sees == "pass" or (
                siem in RUNTIME_LENSES and copy.caught == "pass"
            ):
                tally["proven"] += 1
            if copy.caught == "pass":
                tally["caught"] += 1
            if "fail" in (copy.runs, copy.sees):
                tally["failing"] += 1
    order = tactic_order()
    columns = {_label(tactic): tactic for tactic in order}
    rows = []
    for technique in sorted({*rules, *disabled, *uncounted, *seen}):
        split = siems.get(technique, {})
        proven = sum(t["proven"] for t in split.values())
        state = "proven" if proven else "unproven" if technique in rules else "no_rule"
        name, tactic = _tactic_of(technique, declared, columns)
        rows.append(
            {
                "technique": technique,
                "name": name,
                "tactic": tactic,
                "state": state,
                "rules": len(rules.get(technique, ())),
                # Disabled rules declaring it that no active copy of covers.
                "disabled": len(
                    disabled.get(technique, set()) - rules.get(technique, set())
                ),
                # Active rules declaring it held by the import check.
                "held": len(held.get(technique, set()) - rules.get(technique, set())),
                # Rules declaring it whose overlay copies are switched off.
                "off": len(off.get(technique, set()) - rules.get(technique, set())),
                "seen": seen.get(technique, 0),
                "replayed": len(replayed.get(technique, ())),
                "caught": len(caught.get(technique, ())),
                # Every caught rule's pass is past caught_max_days: still caught.
                "caught_stale": bool(caught.get(technique))
                and not fresh.get(technique),
                "caught_at": (
                    caught_at[technique].isoformat() if technique in caught_at else None
                ),
                # A caught rule's fresh result that missed a variation: the lowest.
                "caught_variations": narrow.get(technique),
                "siems": {
                    siem: {
                        **split[siem],
                        "state": "proven" if split[siem]["proven"] else "unproven",
                    }
                    for siem in LENSES
                    if siem in split
                },
            }
        )
    tactics = [t for t in order if any(row["tactic"] == t for row in rows)]
    listed_siems = {
        c.language if c.language in RUNTIME_LENSES else _siem_of(c.source)
        for c in copies
    }
    return {
        "techniques": rows,
        "tactics": tactics,
        # Every SIEM with a listed rule, so the lens hides none: one whose rules
        # declare no technique has no row to show it by.
        "siems": [s for s in LENSES if s in listed_siems],
        "summary": {s: sum(1 for row in rows if row["state"] == s) for s in STATES},
        # Techniques with any caught rule, beside the states, not one of them.
        "caught_techniques": sum(1 for row in rows if row["caught"]),
        "caught_stale_techniques": sum(1 for row in rows if row["caught_stale"]),
        "caught_max_days": max_days,
        "emulate_next": [row["technique"] for row in emulate_next(rows)],
        "rule_total": len(
            {rule_of.get(c.id, (c.id,)) for c in copies if c.status == "active"}
        ),
        # Rules (active or disabled) declaring a technique: the Rules page's ``mapped``.
        "mapped": len({rule_of.get(c.id, (c.id,)) for c in copies if c.techniques}),
        "source": (
            "Active and disabled rules in the inventory (detection_rules, their "
            "latest version's checks) and alerts mapped to a technique "
            "(finding_mitre_predictions). Proven: an active SIEM copy passes Runs "
            "and Sees, or an active runtime copy (Falco, Tetragon, SecLang) passes Caught (emulation "
            "is a runtime rule's only proof). Caught: an active rule's latest version passed the caught "
            "check (it alerted on a real attack step: a scored run, or a proven "
            "hunt or Case). Caught stale: every caught rule's pass is older than "
            "caught_max_days (the rollout limit), still counted as caught. Caught "
            "variations: the lowest share of labelled variations a caught rule "
            "caught in its newest compose run (checks.resilience), when it missed "
            "one and is no older than caught_max_days. The "
            "emulate-next order is no rule, then unproven, then proven with nothing "
            "caught, then caught with every catch stale, then caught with a fresh "
            "result that missed a variation, then the rest, most alerts "
            "seen first; it "
            "says nothing about which tests an emulation runner holds. A disabled "
            "rule, one failing lint, one held by the import check (a new repo "
            "rule or version not yet passed or approved), or a switched-off overlay "
            "copy (its current stage is off; its Sigma copy once every SIEM copy of "
            "the rule is off) is no coverage; each row counts its off rules. A rule "
            "counts once however many copies it has."
        ),
    }


# --- By layer (#5135) ------------------------------------------------------

SCOPES = ("all", "emulated", "intel")
LOGLM = "loglm"
# An engagement step with no technique: it ran, its citations shown, never credited.
NO_TECHNIQUE = "cited, not credited: no technique"
COMBINED = "combined"
NOT_CHECKED = "not_checked"
LAYER_SOURCE = (
    "Rows are detection layers keyed by a finding's data_source: one per SIEM "
    "with listed rules (elastic, splunk, wazuh; a Wazuh alert stored as elastic "
    "counts for wazuh by the rule it resolves to), one per other source whose "
    "findings in the window carry a technique label (finding_mitre_predictions), "
    "loglm when LogLM findings exist in the window, and the combined row last. "
    "Probe is never a layer; a source with findings and no labels is listed under "
    "unlabelled. Evidence is the compose emulation runs finished in the last "
    "window_days days, the engagements that ended in it (read from their stored "
    "verdicts, each named by engagement_id, never a run id, its paths one per "
    "campaign; a step with no technique counts toward depth and credits nothing, "
    "its citations shown as cited, not credited) and, when the calling agent "
    "reads it through its own "
    "coverage tool, that agent's own run as it stands though unfinished (marked "
    "in_progress, read as of now; a step that ended under 30 minutes ago reads "
    "unknown). Each step is scored as the coverage report scores it; a step a "
    "rule cited that also recorded a reason (its runner failed or gave no exit, "
    "or it ended under 30 minutes ago) reads unknown with that reason unless a "
    "checked layer other than LogLM credits its own technique. A step "
    "scored unknown counts toward nothing, but each technique row's unknown gives "
    "the steps scored unknown in the newest run that tried it, each with its "
    "host and reason, whether or not that run scored other steps; emulation."
    "set_aside gives, per run, the steps its emulators reported that were never "
    "scored, with why, and the handles still unfinished. emulation.paths gives, "
    "per run newest first and whatever the scope, its path: every step in order "
    "of start (unknown ones in place, counting toward nothing; untimed ones last "
    "in recorded order) with the checked layers crediting it; depth, the scored "
    "steps before the first credited one; first_layers, those crediting it; "
    "seconds_to_first, from the first scored step's start to when Vigil held "
    "the earliest finding crediting it (time_not_read with the reason when that "
    "read failed); and the uncredited scored steps. A not_checked layer credits "
    "nothing on a path and is named under not_checked; a run with no credited "
    "step reads seen false, with no depth, first layer or time. A step's citation "
    "credits a SIEM row "
    "only when it resolves to an active rule version whose rule declares the "
    "step's technique at parent level (Caught's rule); it credits an alert source "
    "or LogLM when the cited finding's own predictions hold that technique at "
    "parent level, or else name one of its tactics as the pinned ATT&CK release "
    "names them (ignoring case, spaces, hyphens and underscores; a key that is "
    "neither, such as mitre_class_7, credits nothing): a tactic-level credit, "
    "which a technique-level one by the same layer outranks. A step counts toward a technique when it is that technique or "
    "a sub-technique of it. The newest run in the window that scored the technique "
    "decides: every step credited is validated, some is partial, none is "
    "no_detection marked tested_missed; a cell where any credited step in that "
    "run rests only on a tactic-level credit is marked tactic_level (the combined "
    "cell when every layer that credited such a step did so on a tactic label "
    "alone); a SIEM row whose only catch is a shadow "
    "Caught pass in the window reads partial marked shadow. With no run: present "
    "(not validated) when an active rule in that SIEM declares it, the source "
    "labelled it on a finding in the window, or a LogLM finding predicted it in "
    "the window (a tactic label never makes a cell present); else no_detection. A SIEM cell whose every declaring active copy "
    "fails Sees is marked not_observable (no other layer is ever marked). The "
    "combined row counts a step caught when any checked layer credited it, and is "
    "not_observable only when every shown layer is. A layer whose read failed "
    "reads not_checked with the reason and counts toward nothing. Measures are "
    "counts: validated per row; lift, per layer, the techniques the combined row "
    "validates that it would not with that layer left out, and "
    "validated_only_by naming them (a not_checked layer adds nothing); "
    "validated_on_tactic_labels, per row, the validated techniques marked "
    "tactic_level; loglm_lift (only with a loglm row, equal to lift's loglm) and "
    "loglm_lift_on_tactic_labels, how many of those rest on tactic labels alone; "
    "validated by exactly one layer; present and never validated; and not observable by any "
    "layer. Each layer row also gives judged_real: its findings created in the "
    "window, how many carry a determination, how many of those were judged real "
    "and not real, and whether a person or an agent made the winning one, read "
    "with the Accurate check's own readers (a noise mark, or a closed Case's "
    "proven or false_positive close; the latest person's determination wins, else "
    "the latest agent's). An elastic or splunk finding counts on the SIEM row of "
    "the rule it resolves to (any version or status, so a Wazuh alert stored as "
    "elastic counts for wazuh); one that resolves to no rule of a SIEM row goes on "
    "no row and is counted once, as unresolved_findings. Any other finding counts on the "
    "row of its data_source. A finding a scored emulation step cites is counted "
    "apart, as emulation. Counts only: under 20 judged it reads unknown; no pass "
    "or fail, no finding ids. If the determinations cannot be read, only "
    "judged_real reads not_checked. "
    "Real attempts (#7654): each technique row also gives real_attempts, from "
    "the site's own closed cases in the last 365 days (by the alert's time, else "
    "when Vigil stored it): an alert that is not practice data, not LogLM and "
    "not cited by an emulation or engagement step counts when its winning "
    "determination (as judged_real reads it: the newest close by concluded_at, "
    "Jira closes and closes that determine neither left out, a newer noise mark "
    "overriding it) is a close that says real. blocked: its tool recorded a "
    "block on it (entity_context.blocked, any source); else reached: that close "
    "is attack_confirmed, the case's conclusion, not a sensor's; else no_result "
    "(attack_blocked with no tool record, the older resolved). An attempt goes "
    "on each row its exact technique ids reach (a sub-technique counts toward its "
    "parent): the ids the alert is labelled with and those the active rule it "
    "resolves to declares; a tactic label never places one. shared counts the "
    "alerts that also sit on another technique, so counts do not add up across "
    "techniques. alerts lists each: finding_id, case_id, outcome (the deciding "
    "close's category), result, at, techniques, shared and, when blocked, each "
    "block's source, word, device, program and at. A line on a Case the caller "
    "can't read reads finding_id and case_id null, restricted true, and still "
    "counts. The top-level real_attempts gives window_days, unplaced (attempts "
    "no row in scope places, by result) and notes. Real attempts never change a "
    "cell, the combined state, a measure, a path or emulate_next, and a Day 1 "
    "record keeps none. If they cannot be read, real_attempts reads not_checked "
    "with the reason, never zeros. They are for ordering work only: an attacker "
    "can shape what gets blocked, so they never close a case or raise autonomy. "
    "A run on a Case the caller can't read counts, its id withheld. Scope: "
    "all (the map's techniques), emulated (those emulated in the window), intel "
    "(those the connected threat intelligence's newest intrusion sets and reports "
    "name), or an explicit techniques list (any ids, including ones the map has "
    "no row for). With crown_jewel, crown_jewel holds that declared crown "
    "jewel's paths, read from the same runs and reads (its own source says how), "
    "and its weak_points in a fixed order (their own source says how). "
    "Blocks (#6451): an alert a step cites, on its host or its target, may list "
    "what its tool recorded as blocked (Microsoft Defender: each process or file "
    "it marks blocked or prevented, with Defender's own word, the program, the "
    "device and, for a process, its start). A block is tied to the step when its "
    "device is the step's host or target, its time is inside the step's window "
    "(with no time, the alert's whole activity is), and the alert names the "
    "step's technique exactly (record_techniques lists them when it names "
    "several); one with no device ties to nothing. An untied block is shown "
    "beside the step (blocks_beside) and changes nothing. On the combined row "
    "only, a step no checked layer credits is prevented when a block is tied to "
    "it and its runner reported a failure (a non-zero or null exit), a checked "
    "step; with a tied block and no reported failure (exit 0, or no exit given) "
    "it is unchecked, its reason that a block was recorded but the step is not "
    "reported as failed. A combined cell whose checked steps are all caught or "
    "prevented, at least one prevented, reads prevented; some caught or "
    "prevented and the rest not reads partial; either gives counts (caught, "
    "prevented, checked). A layer's own cell is unchanged. Prevented never "
    "counts as validated, in any measure, or as missed. Every block line names "
    "its program, device, time and the tool's word; the Defender reading has "
    "not yet been run against a real Microsoft Defender tenant. Blocks without an "
    "alert (#6452): a compose run's T1047 step also reads Defender's PsExec/WMI "
    "attack surface reduction rule from its event data, kept with the run by the "
    "hourly Caught pass (never on opening the map). Such a block (word blocked, "
    "matched: Vigil did not match the program to the test) ties as above when its "
    "program is unusual for the host: the rule did not block or audit it on that "
    "device in the 7 days before, outside the windows of emulated steps; else it "
    "is shown beside the step as routine and changes nothing. An audit row is "
    "history only. With no tied block, a WMI step is unknown when such a block, in "
    "its window or the hour before, could not have its 7 days read in full (the "
    "earlier blocks on this host could not be read), else when an unusual one was "
    "in the hour before (blocked earlier in this hour; blocks_earlier). Every "
    "T1047 step of a compose run says in blocks_read whether its blocks without an "
    "alert were read and when, are not read yet, or were not read and why; it "
    "never says nothing was blocked when the read failed."
)


@dataclass
class _Step:
    technique: str
    host: Optional[str]
    cites: List[Tuple[str, str]]  # (finding id, data_source), probe dropped
    started_at: Optional[datetime] = None
    order: int = 0  # recorded order (the trace's index), for steps with no time
    reason: Optional[str] = None  # why it was scored unknown
    campaign: Optional[str] = None  # an engagement step's path id (D4)
    # A caught step's recorded reason, settled by _settle once credit is known.
    pending: Optional[str] = None
    # What a crown-jewel path reads (#6437); the map never does.
    hostname: Optional[str] = None
    address: Optional[str] = None
    subject: Optional[str] = None
    workload: Optional[str] = None  # <ns>/<name> it ran in (#7676)
    target: Optional[str] = None
    unlisted_target: Optional[str] = None
    target_cites: List[Tuple[str, str]] = field(default_factory=list)
    exit: Any = None
    exit_reported: bool = False
    ended_at: Optional[datetime] = None
    # Blocks a cited alert recorded (#6451): tied to this step, and shown beside it.
    tied: List[Dict[str, Any]] = field(default_factory=list)
    beside: List[Dict[str, Any]] = field(default_factory=list)
    # A scored step no checked layer credits, with a tied block and no reported
    # failure (or a WMI line, #6452): unchecked on the combined cell, as its layers
    # still count it. The reason it reads.
    block_unknown: Optional[str] = None
    # A compose run's T1047 step (#6452): whether Defender's event data was read
    # for it, its WMI-only unknown line, and the blocks that line rests on.
    event_read: Optional[Dict[str, Any]] = None
    event_reason: Optional[str] = None
    earlier: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class _Run:
    run_id: str
    at: datetime
    steps: List[_Step] = field(default_factory=list)  # scored (not unknown)
    techniques: Set[str] = field(default_factory=set)  # every emulated one
    # Steps scored unknown, with their reason: reported, credited nowhere.
    unknown: List[_Step] = field(default_factory=list)
    set_aside: List[Any] = field(default_factory=list)
    unfinished: List[Any] = field(default_factory=list)
    live: bool = False  # the calling agent's own run, read before it finished
    # An engagement (#5398): named by its id, never a run id, never restricted.
    engagement_id: Optional[str] = None
    campaign: Optional[str] = None  # set on one engagement path
    # What could not be read for it: its listed hosts or addresses, a capped answer.
    unread: List[str] = field(default_factory=list)
    # The rows Defender's PsExec/WMI rule recorded on its WMI hosts (#6452).
    events: List[Dict[str, Any]] = field(default_factory=list)


def _toward(t: str, technique: str) -> bool:
    """``t`` counts toward ``technique``: the same id, or a sub-technique of it."""
    t = str(t).strip().upper()
    return t == technique or technique_parent(t) == technique


def _runs(episodes: List[Dict[str, Any]], live: Optional[str] = None) -> List[_Run]:
    """Each episode's steps and notes, newest run first; ``live`` is the id of
    the calling agent's unfinished run, if one was added."""
    runs = []
    for episode in episodes:
        when = catalog._when(episode.get("concluded_at"))
        payload = episode["payload"]
        run = _Run(
            str(episode["investigation_id"]),
            when or datetime.min.replace(tzinfo=timezone.utc),
            set_aside=list(payload.get("set_aside") or []),
            unfinished=list(payload.get("unfinished") or []),
            live=str(episode["investigation_id"]) == live,
            engagement_id=episode.get("engagement_id"),
            unread=[
                *(payload.get("unread") or []),
                *(
                    ["an emulator's answer had more rows than the call allowed"]
                    if payload.get("capped")
                    else []
                ),
            ],
        )
        seq = 0
        held = payload.get("event_blocks") or {}
        if not run.engagement_id:
            run.events = [r for r in held.get("rows") or [] if isinstance(r, dict)]

        def add(technique: str, step: Dict[str, Any]) -> None:
            nonlocal seq
            seq += 1
            index = step.get("index")
            at = catalog._when(step.get("started_at"))
            order = index if isinstance(index, int) else 10**6 + seq
            # An engagement step may name only an address (D3); a workload
            # step names its workload (#7676).
            host = step.get("hostname") or step.get("address") or step.get("workload")
            campaign = step.get("campaign")
            cites, target_cites = (
                [
                    (str(c["finding_id"]), str(c.get("data_source") or ""))
                    for c in step.get(key) or []
                    if isinstance(c, dict)
                    and c.get("finding_id")
                    and c.get("data_source") not in PRACTICE_SOURCES
                ]
                for key in ("citations", "target_citations")
            )
            made = _Step(
                technique,
                host,
                cites,
                at,
                order,
                None,
                campaign,
                **{
                    k: step.get(k)
                    for k in (
                        "hostname",
                        "address",
                        "subject",
                        "workload",
                        "target",
                        "unlisted_target",
                        "exit",
                    )
                },
                target_cites=target_cites,
                exit_reported="exit" in step,
                ended_at=catalog._when(step.get("ended_at")),
            )
            if technique == defender_blocks.TECHNIQUE and not run.engagement_id:
                made.event_read = _event_read(step, held, run.at)
            if step.get("verdict") == "unknown":
                made.reason = str(step.get("reason") or "")
                run.unknown.append(made)
                return
            # A caught step that failed to run, or may still be joined: settled
            # once credit is known (_settle), as the step rule reads it (#6437).
            made.pending = step.get("reason") or None
            run.steps.append(made)

        for row in payload.get("techniques") or []:
            technique = str(row["technique_id"]).strip().upper()
            run.techniques.add(technique)
            for step in row.get("steps") or []:
                if isinstance(step, dict):
                    add(technique, step)
        # An engagement's steps with no technique: on its paths, credited nowhere.
        for step in payload.get("no_technique") or []:
            if isinstance(step, dict):
                add("", step)
        runs.append(run)
    return sorted(runs, key=lambda r: r.at, reverse=True)


# --- Blocks a security tool recorded (#6451) ---------------------------------

PREVENTED = "prevented"
PREVENTED_MEANS = (
    "the tool blocked at least part of the step, and the runner did not report "
    "success"
)
BLOCK_REASON = "a block was recorded, but the step is not reported as failed"
BLOCK_BESIDE = "a block was recorded on this host, not tied to this test"
UNTRIED = {
    "microsoft_defender": "not yet been run against a real Microsoft Defender tenant"
}


def _failed(step: _Step) -> bool:
    """The runner reported a failure: a non-zero or null exit. A step that
    leaves its exit out has not."""
    return step.exit_reported and step.exit != 0


# Defender's PsExec/WMI rule without an alert (#6452): T1047 steps of compose runs.
EVENT_UNREAD = "the earlier blocks on this host could not be read"
EVENT_EARLIER = "blocked earlier in this hour"
EVENT_EARLIER_MEANS = (
    "in the hour before the step, this rule blocked a program WMI started on this "
    "host that is unusual for it; an earlier test is the usual cause, and Defender "
    "lists a repeated block once an hour, so a repeat test cannot be told apart"
)


def _event_read(
    step: Dict[str, Any], held: Dict[str, Any], run_at: datetime
) -> Dict[str, Any]:
    """Whether a WMI step's blocks without an alert were read, when, or why not."""
    from core.detections.inventory.caught import RUNS_WINDOW

    line = step.get("event_read")
    if held.get("error"):
        line = {"state": "not_read", "why": held["error"]}
    elif not isinstance(line, dict):
        old = run_at < datetime.now(timezone.utc) - RUNS_WINDOW
        line = (
            {"state": "not_read", "why": defender_blocks.OLD}
            if old
            else {"state": "not_yet_read", "why": defender_blocks.NOT_YET}
        )
    return {**line, "unverified": defender_blocks.UNVERIFIED}


def _step_keys(step: _Step, addresses_of: Any) -> Set[str]:
    """The step's host and target as Entity Keys, case-folded."""
    subject = str(step.subject or "")
    return {
        k.casefold()
        for k in [
            *_host_keys(step.hostname, addresses_of),
            *_host_keys(step.target, addresses_of),
            *([f"ip:{step.address}"] if step.address else []),
            *([subject] if subject.startswith(("host:", "ip:")) else []),
        ]
    }


def _routine(
    block: Dict[str, Any], history: List[Dict[str, Any]], held: List[Any]
) -> Optional[str]:
    """Why an event-data block is not unusual for its host, or None when it is:
    its 7 days were not read in full, or this rule blocked or audited the same
    program on that device in them, outside every emulated step's window there."""
    at = catalog._when(block.get("at"))
    since = catalog._when(block.get("history_from"))
    if at is None or since is None or at - defender_blocks.LOOKBACK < since:
        return EVENT_UNREAD
    device = str(block.get("device") or "").casefold()
    program = str(block.get("program") or "").casefold()
    for row in history if program else ():  # no program: nothing to compare
        when = catalog._when(row.get("at"))
        if (
            when is not None
            and at - defender_blocks.LOOKBACK <= when < at
            and str(row.get("device") or "").casefold() == device
            and str(row.get("program") or "").casefold() == program
            and not any(d == device and s <= when <= e for d, s, e in held)
        ):
            return (
                f"this rule already {row.get('word')} {block.get('program')} on "
                "this device in the 7 days before, so it reads as routine"
            )
    return None


def tie_blocks(
    step: _Step,
    blocks: List[Dict[str, Any]],
    addresses_of: Any = None,
    history: Optional[List[Dict[str, Any]]] = None,
    held: Iterable[Any] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """The ``blocks`` tied to ``step``, and the rest, to show beside it. Each
    block is a plain dict (source, word, kind, program, device, at, and its
    record's techniques, first_activity_at and last_activity_at), whatever
    read it. Tied: its device is the step's host or target (by name or a
    listed address), its ``at`` is inside the step's window (with no ``at``,
    the record's whole activity is), and its techniques hold the step's
    technique exactly. A block from event data (no ``finding_id``, with the
    ``history`` its read holds, #6452) must also be unusual for the host
    (``_routine``, outside the ``held`` (device, start, end) step windows)."""
    addresses_of = addresses_of or (lambda host: ())
    keys = _step_keys(step, addresses_of)
    held = list(held)
    start = step.started_at
    end = step.ended_at or start
    want = step.technique.strip().upper()
    tied, beside = [], []
    for block in blocks:
        device = block.get("device")
        at = catalog._when(block.get("at"))
        first = catalog._when(block.get("first_activity_at"))
        last = catalog._when(block.get("last_activity_at"))
        first, last = first or last, last or first
        techniques = sorted(
            {str(t).strip().upper() for t in block.get("techniques") or () if t}
        )
        event = history is not None and not block.get("finding_id")
        why = None
        if not device:
            why = "it names no device"
        elif not keys & {k.casefold() for k in _host_keys(device, addresses_of)}:
            why = "it is on another device"
        elif start is None or end is None:
            why = "the step names no time"
        elif at is not None and not start <= at <= end:
            why = "it is outside the step's window"
        elif at is None and not (first and last and start <= first <= last <= end):
            why = (
                "it has no time of its own, and its alert's activity is not "
                "wholly inside the step's window"
            )
        elif want not in techniques:
            why = f"its record does not name {want or 'a technique'}"
        elif event:
            why = _routine(block, history or [], held)
        line = {
            k: block.get(k)
            for k in ("program", "device", "at", "word", "source", "kind")
        }
        if block.get("finding_id"):
            line["finding_id"] = block["finding_id"]
        if event:
            line["matched"] = defender_blocks.UNMATCHED
        if UNTRIED.get(str(block.get("source"))):
            line["unverified"] = UNTRIED[str(block.get("source"))]
        if why:
            beside.append({**line, "note": BLOCK_BESIDE, "why": why})
            continue
        if len(techniques) > 1:  # the record's techniques are for all of it
            line["record_techniques"] = techniques
        tied.append(line)
    return tied, beside


# A Tetragon containment in force across a workload step (#7676).
CONTAINED = "contained"
KIND_CONTAIN = "contain_workload"
CONTAINED_MEANS = (
    "by Vigil's record, a contain_workload on this workload was in force across "
    "the step, its policy's alert names the workload, and the runner exited {exit}"
)


def _step_workload(step: _Step) -> Optional[str]:
    """The ``<ns>/<name>`` a step ran in, case-folded: its workload, else an
    engagement step's ``workload:`` subject."""
    subject = str(step.subject or "")
    found = step.workload or (
        subject[len("workload:") :] if subject.lower().startswith("workload:") else ""
    )
    return str(found).strip().casefold() or None


def _containments(session: Any, runs: List[_Run]) -> Dict[str, Any]:
    """What ``tie_containment`` reads, once per report: each executed
    contain_workload on real data with its Tetragon rule and when it was first
    undone, each such rule's declared techniques (parent level), and the rule
    each workload step's cited Finding resolves to."""
    from core.detections.inventory import caught
    from core.response.enforce_record import _rows, _rule_ids
    from core.response.enforce_record import _workload as _pair

    steps = [s for run in runs for s in [*run.steps, *run.unknown] if _step_workload(s)]
    out: Dict[str, Any] = {"acts": [], "rules": {}, "resolved": {}}
    if not steps:
        return out
    rows = _rows(session, [KIND_CONTAIN])
    ids = _rule_ids(session, rows)

    def aware(at: Optional[datetime]) -> Optional[datetime]:
        return at.replace(tzinfo=timezone.utc) if at and not at.tzinfo else at

    undone: Dict[str, datetime] = {}
    for r in rows:
        undoes = (r.parameters or {}).get("undoes")
        if undoes and r.status != "rejected" and r.executed_at:
            at = aware(r.executed_at)
            undone[undoes] = min(undone.get(undoes, at), at)
    for r in rows:
        pair = _pair(r.target)
        if (
            (r.parameters or {}).get("undoes")
            or r.status != "executed"
            or not r.executed_at
            or not pair
            or r.action_id not in ids
        ):
            continue
        out["acts"].append(
            {
                "action_id": r.action_id,
                "workload": pair[0].casefold(),
                "shown": pair[0],
                "policy": pair[2],
                "rule_id": ids[r.action_id],
                "executed_at": aware(r.executed_at),
                "undone_at": undone.get(r.action_id),
            }
        )
    wanted = {a["rule_id"] for a in out["acts"]}
    if wanted:
        out["rules"] = {
            rid: {technique_parent(t) for t in techniques or []}
            for rid, techniques in session.execute(
                select(DetectionRule.id, DetectionRule.techniques).where(
                    DetectionRule.id.in_(wanted)
                )
            )
        }
        fids = {f for s in steps for f, ds in s.cites if ds != LOGLM}
        out["resolved"] = {
            fid: r["rule_id"]
            for fid, r in caught.resolve_cited(session, fids).items()
            if r.get("resolved")
        }
    return out


def tie_containment(step: _Step, held: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The block lines tying a workload step to a Tetragon containment (#7676),
    beside Defender's ``tie_blocks``; none unless all hold: an executed
    contain_workload on the step's workload was in force across its window
    (executed at or before its start, not undone by its end), its policy's rule
    declares the step's technique (parent level, as Caught compares), a Finding
    the step cites resolves to that rule (its join already names the workload),
    and the runner reported a non-zero exit. Exit 0 never ties."""
    workload = _step_workload(step)
    start = step.started_at
    end = step.ended_at or start
    want = technique_parent(step.technique)
    # A null exit (a timeout) is not a step reported stopped.
    if not workload or start is None or not want or not step.exit or not _failed(step):
        return []
    tied = []
    for act in held.get("acts") or []:
        undone = act["undone_at"]
        if (
            act["workload"] != workload
            or act["executed_at"] > start
            or (undone is not None and undone <= end)
            or want not in held["rules"].get(act["rule_id"], set())
        ):
            continue
        fid = next(
            (f for f, _ in step.cites if held["resolved"].get(f) == act["rule_id"]),
            None,
        )
        if fid is None:
            continue
        tied.append(
            {
                "kind": KIND_CONTAIN,
                "program": act["policy"],
                "device": act["shown"],
                "at": act["executed_at"].isoformat(),
                "word": CONTAINED,
                "source": "tetragon",
                "finding_id": fid,
                "action_id": act["action_id"],
                "matched": CONTAINED_MEANS.format(exit=step.exit),
            }
        )
    return tied


def _tie(
    runs: List[_Run],
    reads: Dict[str, Any],
    addresses_of: Any,
    siem_set: Set[str],
    checked: Set[str],
) -> None:
    """Each step's tied and untied blocks, from the alerts it cites on either
    side and, for a compose run's T1047 step, the run's event-data blocks
    (#6452). With no reported failure, a tied block makes a step unknown with
    the block reason; else, for a WMI step, an event-data block whose 7 days
    were not read in full (in the window or the hour before), then an unusual
    one in the hour before, give their reason. Unless a ``checked`` layer
    credits it: decided once, so leaving a layer out (lift) never moves a step
    in or out."""
    # Every emulated step's window, by device: what a block inside is explained by.
    held = [
        (str(h).casefold(), s.started_at, s.ended_at or s.started_at)
        for run in runs
        for s in [*run.steps, *run.unknown]
        if s.started_at
        for h in {s.hostname, s.target} - {None, ""}
    ]
    for run in runs:
        for scored, step in [(True, s) for s in run.steps] + [
            (False, s) for s in run.unknown
        ]:
            fids = dict.fromkeys(f for f, _ in [*step.cites, *step.target_cites])
            blocks = [b for f in fids for b in reads["blocks"].get(f, ())]
            wmi = step.event_read is not None and step.started_at is not None
            if _step_workload(step):
                # A workload step's block is a Tetragon containment (#7676).
                step.tied = tie_containment(step, reads.get("containments") or {})
            elif not wmi:
                step.tied, step.beside = tie_blocks(step, blocks, addresses_of)
            else:
                start = step.started_at
                end = step.ended_at or start
                keys = _step_keys(step, addresses_of)
                mine = [
                    r
                    for r in run.events
                    if r.get("word") == "blocked"  # an audit row is history only
                    and keys
                    & {k.casefold() for k in _host_keys(r.get("device"), addresses_of)}
                ]
                inside = [
                    r
                    for r in mine
                    if start <= (catalog._when(r.get("at")) or end) <= end
                ]
                step.tied, step.beside = tie_blocks(
                    step, blocks + inside, addresses_of, run.events, held
                )
                before = [
                    r
                    for r in mine
                    if start - defender_blocks.BEFORE
                    <= (catalog._when(r.get("at")) or start)
                    < start
                ]
                found = [(r, _routine(r, run.events, held)) for r in before]
                unread = [b for b in step.beside if b.get("why") == EVENT_UNREAD] + [
                    r for r, why in found if why == EVENT_UNREAD
                ]
                if unread:
                    step.event_reason, step.earlier = EVENT_UNREAD, unread
                elif any(why is None for _, why in found):
                    step.event_reason = EVENT_EARLIER
                    step.earlier = [r for r, why in found if why is None]
                step.earlier = [
                    {
                        **{
                            k: r.get(k)
                            for k in (
                                "program",
                                "device",
                                "at",
                                "word",
                                "source",
                                "kind",
                            )
                        },
                        "matched": defender_blocks.UNMATCHED,
                        "unverified": UNTRIED[defender_blocks.SOURCE],
                    }
                    for r in step.earlier
                ]
            if step.tied:
                if _failed(step):
                    continue
                reason = BLOCK_REASON
            elif step.event_reason:
                reason = step.event_reason
            else:
                continue
            if not scored:
                step.reason = reason
            elif not _credited(step, reads, siem_set)[0] & checked:
                step.block_unknown = reason


def _blocks_of(step: _Step, earlier: Optional[bool] = None) -> Dict[str, Any]:
    """A step's block lines: tied, then beside; the target's alerts when a
    block rests there, so the map does not claim none fired. A WMI step's
    event-data lines (#6452): the blocks its unknown line rests on, when that
    line is what it reads (``earlier``), and whether its blocks without an
    alert were read."""
    if earlier is None:
        earlier = step.event_reason in (step.reason, step.block_unknown)
    out: Dict[str, Any] = {}
    if step.tied:
        out["blocked"] = step.tied
        if step.target_cites:
            out["target_alerts"] = [f for f, _ in step.target_cites]
    if step.beside:
        out["blocks_beside"] = step.beside
    if earlier and step.earlier and not step.tied:
        out["blocks_earlier"] = step.earlier
        if step.event_reason == EVENT_EARLIER:
            out["blocks_earlier_means"] = EVENT_EARLIER_MEANS
    if step.event_read is not None:
        out["blocks_read"] = step.event_read
    return out


def _layer_siem(source: str, language: Optional[str]) -> Optional[str]:
    """The SIEM row a copy counts for: its own SIEM, or an overlay copy's language."""
    if source in SIEMS:
        return source
    if source == catalog.OVERLAY_SOURCE and language in SIEMS:
        return language
    return None


JUDGED = ("findings", "judged", "real", "not_real", "person", "agent", "emulation")


def _judged(
    session: Any, since: datetime, cited: Set[str]
) -> Tuple[Dict[str, Dict[str, int]], int]:
    """Per layer, the window's findings and their winning determinations (Accurate's
    readers); and the elastic or splunk findings resolving to no SIEM rule."""
    from core.detections.inventory import accurate

    window = (Finding.created_at >= since, Finding.data_source.notin_(PRACTICE_SOURCES))
    rows = session.execute(
        select(
            Finding.finding_id,
            Finding.data_source,
            Finding.noise_marked_at,
            Finding.noise_marked_by_kind,
        ).where(*window)
    ).all()
    # As caught.resolve_cited builds it, so an overlay (Wazuh) copy resolves.
    found = {
        fid: {
            "data_source": ds,
            "timestamp": ts,
            "entity_context": {"source_evidence": evidence, "detection_rule": named},
        }
        for fid, ds, ts, evidence, named in session.execute(
            select(
                Finding.finding_id,
                Finding.data_source,
                Finding.timestamp,
                Finding.entity_context["source_evidence"],
                Finding.entity_context["detection_rule"],
            ).where(*window, Finding.data_source.in_(accurate.FINDING_SOURCES))
        )
    }
    resolved = {
        fid: r["rule_id"]
        for fid, r in catalog.resolve_findings(session, found, full=False).items()
        if r.get("resolved")
    }
    siem_of = {
        rid: _layer_siem(source, language)
        for rid, source, language in session.execute(
            select(
                DetectionRule.id, DetectionRule.source, DetectionRule.language
            ).where(DetectionRule.id.in_(set(resolved.values())))
        )
    }
    closes = accurate._closes(session, *window, sources=None)
    counts: Dict[str, Dict[str, int]] = {}
    unresolved = 0
    for fid, ds, marked, kind in rows:
        siem = ds in accurate.FINDING_SOURCES
        layer = siem_of.get(resolved.get(fid)) if siem else ds
        if layer is None:
            unresolved += 1
            continue
        c = counts.setdefault(layer, dict.fromkeys(JUDGED, 0))
        if fid in cited:  # a test raised it, not the estate
            c["emulation"] += 1
            continue
        c["findings"] += 1
        won = accurate.determination_of(closes.get(fid, []), marked, kind)
        if won is None:
            continue
        c["judged"] += 1
        c["real" if won.real else "not_real"] += 1
        c["person" if won.analyst else "agent"] += 1
    return counts, unresolved


def _judged_real(counts: Dict[str, int]) -> Dict[str, Any]:
    from core.detections.inventory import accurate

    judged = counts["judged"]
    split = (
        f"{counts['real']} of {judged} judged real (person {counts['person']}, "
        f"agent {counts['agent']}); {counts['findings']} findings in the window"
    )
    if judged < accurate.MIN_JUDGED:
        result, reason = (
            "unknown",
            f"unknown: not enough data: {judged} of {accurate.MIN_JUDGED}; {split}",
        )
    else:
        result, reason = "counted", split
    return {"result": result, "reason": reason, **counts}


# --- Real attempts (#7654): what a control blocked when somebody really tried --

REAL_ATTEMPT_DAYS = 365  # its own window: real attacks are rarer than test runs
BLOCKED, REACHED, NO_RESULT = "blocked", "reached", "no_result"
REAL_ATTEMPT_NOTES = [
    "Counts do not add up across techniques: an alert naming several counts on "
    "each, marked shared.",
    "reached rests on the case's conclusion (closed attack_confirmed), not on a "
    "sensor: Vigil keeps no record of an attack's effect.",
    "blocked rests on the tool's own record of its block; the Microsoft Defender "
    "reading has " + UNTRIED["microsoft_defender"] + ".",
    "For ordering work only: an attacker can shape what gets blocked, so these "
    "counts never close a case or raise autonomy.",
]


def _attempts(session: Any, cited_any: Set[str]) -> List[Dict[str, Any]]:
    """The window's real attempts: each alert (no practice, LogLM or emulation
    citation) whose winning determination (Accurate's rule, a newer noise mark
    included; rescues never decide) is a real close, with its deciding case,
    its result and its exact techniques (the alert's labels and its active
    rule's declared ids). ``restricted`` when the reader may not read the case."""
    from core.auth.permissions import case_read_clause, current_case_reader
    from core.cases.closure import (
        CHANNEL_JIRA,
        ClosureCategory,
        closed_by_person,
        closure_says_real,
    )
    from core.detections.inventory import accurate, caught
    from core.storage.models import Case, CaseClosureInfo, case_findings

    window = (
        func.coalesce(Finding.timestamp, Finding.created_at)
        >= utcnow() - timedelta(days=REAL_ATTEMPT_DAYS),
        Finding.data_source.notin_((*PRACTICE_SOURCES, LOGLM)),
        Finding.finding_id.notin_(cited_any),
    )
    # accurate._closes's join and skips, keeping each close's case and category.
    closes: Dict[str, List[Tuple[Any, str, str]]] = {}
    for fid, case_id, category, channel, at in session.execute(
        select(
            case_findings.c.finding_id,
            Case.case_id,
            CaseClosureInfo.closure_category,
            CaseClosureInfo.close_channel,
            CaseClosureInfo.concluded_at,
        )
        .join(
            Case, and_(Case.case_id == case_findings.c.case_id, Case.status == "closed")
        )
        .join(CaseClosureInfo, CaseClosureInfo.case_id == Case.case_id)
        .join(Finding, Finding.finding_id == case_findings.c.finding_id)
        .where(*window)
    ):
        real = closure_says_real(category)
        if real is None or channel == CHANNEL_JIRA:
            continue
        close = accurate.Determination(
            accurate._utc(at), closed_by_person(channel), real, None, True
        )
        closes.setdefault(fid, []).append((close, case_id, str(category)))
    if not closes:
        return []
    found = []
    for fid, marked, kind, blocked, at in session.execute(
        select(
            Finding.finding_id,
            Finding.noise_marked_at,
            Finding.noise_marked_by_kind,
            Finding.entity_context["blocked"],
            func.coalesce(Finding.timestamp, Finding.created_at),
        ).where(Finding.finding_id.in_(set(closes)))
    ):
        won = accurate.determination_of([c[0] for c in closes[fid]], marked, kind)
        if won is None or not won.real:
            continue
        _, case_id, category = next(c for c in closes[fid] if c[0] is won)
        blocks = (
            [b for b in blocked if isinstance(b, dict)]
            if isinstance(blocked, list)
            else []
        )
        if blocks:
            result = BLOCKED
        elif category == ClosureCategory.ATTACK_CONFIRMED.value:
            result = REACHED
        else:  # attack_blocked with no tool record, the older resolved
            result = NO_RESULT
        found.append(
            {
                "finding_id": fid,
                "case_id": case_id,
                "outcome": category,
                "result": result,
                "at": accurate._utc(at).isoformat(),
                "techniques": set(),
                **(
                    {
                        "blocked": [
                            {
                                k: b.get(k)
                                for k in ("source", "word", "device", "program", "at")
                            }
                            for b in blocks
                        ]
                    }
                    if blocks
                    else {}
                ),
            }
        )
    if not found:
        return []
    by_id = {a["finding_id"]: a for a in found}
    # The ids the alert is labelled with (a tactic label never places it)...
    for fid, t in session.execute(
        select(
            FindingMitrePrediction.finding_id, FindingMitrePrediction.technique_id
        ).where(FindingMitrePrediction.finding_id.in_(set(by_id)))
    ):
        t = str(t or "").strip().upper()
        if TECHNIQUE_ID.match(t):
            by_id[fid]["techniques"].add(t)
    # ...and those its active rule declares.
    resolved = {
        fid: r["rule_id"]
        for fid, r in caught.resolve_cited(session, set(by_id)).items()
        if r["resolved"] and r["status"] == "active"
    }
    if resolved:
        declared = dict(
            session.execute(
                select(DetectionRule.id, DetectionRule.techniques).where(
                    DetectionRule.id.in_(set(resolved.values()))
                )
            ).all()
        )
        for fid, rid in resolved.items():
            for t in declared.get(rid) or ():
                t = str(t).strip().upper()
                if TECHNIQUE_ID.match(t):
                    by_id[fid]["techniques"].add(t)
    # Counted, not named: a failed check withholds every id.
    cases = {a["case_id"] for a in found}
    try:
        with session.begin_nested():
            hidden = cases - set(
                session.scalars(
                    select(Case.case_id).where(
                        Case.case_id.in_(cases), case_read_clause(current_case_reader())
                    )
                )
            )
    except Exception as exc:  # noqa: BLE001 -- withheld, not shown
        logger.warning("Real attempts: case access not checked: %s", exc)
        hidden = cases
    for a in found:
        a["techniques"] = sorted(a["techniques"])
        a["shared"] = len({technique_parent(t) for t in a["techniques"]}) > 1
        if a["case_id"] in hidden:
            a.update(case_id=None, finding_id=None, restricted=True)
    return found


def _real_attempts(attempts: List[Dict[str, Any]], technique: str) -> Dict[str, Any]:
    """A technique row's real attempts: counts by result, shared, and the lines."""
    mine = [a for a in attempts if any(_toward(t, technique) for t in a["techniques"])]
    return {
        **{
            r: sum(a["result"] == r for a in mine)
            for r in (BLOCKED, REACHED, NO_RESULT)
        },
        "shared": sum(a["shared"] for a in mine),
        "alerts": mine,
    }


def _unplaced(attempts: List[Dict[str, Any]], wanted: List[str]) -> Dict[str, int]:
    """Counts by result of the attempts no row in scope places."""
    out = [
        a
        for a in attempts
        if not any(_toward(t, w) for t in a["techniques"] for w in wanted)
    ]
    return {
        r: sum(a["result"] == r for a in out) for r in (BLOCKED, REACHED, NO_RESULT)
    }


def _reads(
    runs: List[_Run], since: datetime, paths: bool = False, attempts: bool = True
) -> Dict[str, Any]:
    """Everything the layers are judged on, each read in its own session so one
    failing leaves the others standing; a failure is kept as its reason.
    ``paths`` (a crown jewel's path read) also resolves the findings that only
    a path reads: target-side citations and those of steps scored unknown.
    ``attempts`` (False for a Day 1 record) also reads the real attempts."""
    from core.detections.inventory import caught
    from core.workflows.workflow_run_service import run_hidden

    cited = {fid: ds for run in runs for s in run.steps for fid, ds in s.cites}
    # Resolved, never counted: judged_real counts ``cited`` only, as before.
    resolve = dict(cited)
    if paths:
        for run in runs:
            for s in [*run.steps, *run.unknown]:
                for fid, ds in [*s.cites, *s.target_cites]:
                    resolve.setdefault(fid, ds)
    out: Dict[str, Any] = {"errors": {}}
    with get_db_manager().session_scope() as session:
        out["copies"] = session.execute(
            select(
                DetectionRule.id,
                DetectionRule.name,
                DetectionRule.source,
                DetectionRule.language,
                DetectionRule.techniques,
                catalog.RUNS.label("runs"),
                catalog.SEES.label("sees"),
                DetectionRuleVersion.checks["caught"].label("caught"),
                DetectionRuleVersion.checks["sees"]["data_source"].astext.label(
                    "blind"
                ),
            ).join(DetectionRuleVersion, catalog._latest_join())
            # A held, lint-failing or switched-off rule is no coverage, here as everywhere.
            .where(catalog.ACTIVE, catalog.CREDITED)
        ).all()
        out["rule_of"] = catalog._rule_of_copy(session)
        # Counted, not named (#4359): run_unreadable's test, in this session.
        # An engagement is no run: detections.read gates it, not a Case.
        out["hidden"] = {
            r.run_id
            for r in runs
            if not r.engagement_id and run_hidden(session, r.run_id)
        }
    try:
        with get_db_manager().session_scope() as session:
            # Per source, findings labelled with each id and with each parent
            # (a finding once however many of its labels match).
            labels: Dict[str, Dict[str, int]] = {}
            exact = func.upper(func.trim(FindingMitrePrediction.technique_id))
            parent = func.regexp_replace(exact, SUB_TECHNIQUE_SUFFIX, "")
            for technique in (exact, parent):
                for source, t, count in session.execute(
                    select(
                        Finding.data_source,
                        technique,
                        func.count(func.distinct(Finding.finding_id)),
                    )
                    .join(
                        FindingMitrePrediction,
                        FindingMitrePrediction.finding_id == Finding.finding_id,
                    )
                    .where(Finding.created_at >= since)
                    .group_by(Finding.data_source, technique)
                ):
                    if TECHNIQUE_ID.match(str(t)):
                        labels.setdefault(source, {})[str(t)] = count
            sources = set(
                session.scalars(
                    select(Finding.data_source)
                    .where(Finding.created_at >= since)
                    .distinct()
                )
            )
            predicted: Dict[str, Set[str]] = {}
            # The same labels unparented, for a path's exact reading (#6437).
            exact_ids: Dict[str, Set[str]] = {}
            # Each cited finding's labels that are not technique ids, normalised
            # as tactic labels are (#5370); a tactic name among them may credit.
            named: Dict[str, Set[str]] = {}
            if resolve:
                for fid, t in session.execute(
                    select(
                        FindingMitrePrediction.finding_id,
                        FindingMitrePrediction.technique_id,
                    ).where(FindingMitrePrediction.finding_id.in_(set(resolve)))
                ):
                    predicted.setdefault(fid, set()).add(technique_parent(t))
                    exact_ids.setdefault(fid, set()).add(str(t).strip().upper())
                    if not TECHNIQUE_ID.match(str(t).strip().upper()):
                        named.setdefault(fid, set()).add(_label(str(t)))
        out.update(
            labels=labels,
            sources=sources,
            predicted=predicted,
            predicted_exact=exact_ids,
            named=named,
        )
    except Exception as exc:  # noqa: BLE001 -- those layers read not checked
        out["errors"]["labels"] = f"the findings' labels could not be read: {exc}"
        # The cited sources still get rows, read not checked; none is unlabelled.
        out.update(
            labels={ds: {} for ds in cited.values()},
            sources=set(cited.values()),
            predicted={},
            predicted_exact={},
            named={},
        )
    try:
        with get_db_manager().session_scope() as session:
            resolved = {
                fid: r
                for fid, r in caught.resolve_cited(
                    session, {f for f, ds in resolve.items() if ds != LOGLM}
                ).items()
                if r["resolved"] and r["status"] == "active"
            }
            # Each rule's declared ids at parent level (the map) and as declared.
            rules = {
                rid: (
                    source,
                    language,
                    {technique_parent(t) for t in techniques or []},
                    {str(t).strip().upper() for t in techniques or []},
                )
                for rid, source, language, techniques in session.execute(
                    select(
                        DetectionRule.id,
                        DetectionRule.source,
                        DetectionRule.language,
                        DetectionRule.techniques,
                    ).where(
                        DetectionRule.id.in_({r["rule_id"] for r in resolved.values()})
                    )
                )
            }
        out["fired"] = {
            fid: (_layer_siem(*rules[r["rule_id"]][:2]), *rules[r["rule_id"]][2:])
            for fid, r in resolved.items()
            if r["rule_id"] in rules
        }
    except Exception as exc:  # noqa: BLE001 -- the SIEM rows read not checked
        out["errors"]["siem"] = f"the rules that fired could not be resolved: {exc}"
        out["fired"] = {}
    try:
        with get_db_manager().session_scope() as session:
            out["judged"] = _judged(session, since, set(cited))
    except Exception as exc:  # noqa: BLE001 -- only judged_real reads not checked
        out["errors"]["judged"] = f"the determinations could not be read: {exc}"
        out["judged"] = None
    # Blocks the alerts recorded (#6451), on both sides, on the map as on a
    # path; read apart, so judged_real and credit are untouched.
    cited_any = {
        fid
        for run in runs
        for s in [*run.steps, *run.unknown]
        for fid, _ in [*s.cites, *s.target_cites]
    }
    out["blocks"] = {}
    try:
        with get_db_manager().session_scope() as session:
            alerts: Dict[str, Dict[str, Any]] = {}
            for fid, blocked, first, last, t in session.execute(
                select(
                    Finding.finding_id,
                    Finding.entity_context["blocked"],
                    Finding.entity_context["first_activity_at"].astext,
                    Finding.entity_context["last_activity_at"].astext,
                    FindingMitrePrediction.technique_id,
                )
                .outerjoin(
                    FindingMitrePrediction,
                    FindingMitrePrediction.finding_id == Finding.finding_id,
                )
                .where(
                    Finding.finding_id.in_(cited_any),
                    Finding.entity_context.has_key("blocked"),
                )
            ):
                alert = alerts.setdefault(
                    fid,
                    {
                        "blocked": blocked if isinstance(blocked, list) else [],
                        "techniques": set(),
                        "first_activity_at": first,
                        "last_activity_at": last,
                    },
                )
                if t:
                    alert["techniques"].add(str(t).strip().upper())
        out["blocks"] = {
            fid: [
                {
                    **b,
                    "finding_id": fid,
                    "techniques": sorted(a["techniques"]),
                    "first_activity_at": a["first_activity_at"],
                    "last_activity_at": a["last_activity_at"],
                }
                for b in a["blocked"]
                if isinstance(b, dict)
            ]
            for fid, a in alerts.items()
        }
    except Exception as exc:  # noqa: BLE001 -- said; no step reads prevented
        out["errors"][
            "blocks"
        ] = f"the blocks the alerts recorded could not be read: {exc}"
    # The containments a workload step may be tied to (#7676), read apart.
    try:
        with get_db_manager().session_scope() as session:
            out["containments"] = _containments(session, runs)
    except Exception as exc:  # noqa: BLE001 -- said; no workload step ties
        out["errors"][
            "containments"
        ] = f"the workload containments could not be read: {exc}"
        out["containments"] = {}
    if attempts:  # apart from every read the cells and judged_real rest on
        try:
            with get_db_manager().session_scope() as session:
                out["attempts"] = _attempts(session, cited_any)
        except Exception as exc:  # noqa: BLE001 -- not checked, never zeros
            out["errors"][
                "real_attempts"
            ] = f"the real attempts could not be read: {exc}"
            out["attempts"] = None
    try:  # when Vigil held each cited finding: a path's time to first credit
        with get_db_manager().session_scope() as session:
            out["created"] = {
                fid: catalog._when(at)
                for fid, at in session.execute(
                    select(Finding.finding_id, Finding.created_at).where(
                        Finding.finding_id.in_(set(resolve))
                    )
                )
            }
    except Exception as exc:  # noqa: BLE001 -- only a path's time reads not read
        out["errors"]["created"] = f"the findings' times could not be read: {exc}"
        out["created"] = {}
    return out


def _tactics(technique: str) -> Set[str]:
    """The technique's tactics in its pinned release, as _label keys."""
    return {_label(tactic) for tactic in technique_tactics(technique)}


def _credited(
    step: _Step,
    reads: Dict[str, Any],
    siem_rows: Set[str],
    exact: bool = False,
    cites: Optional[List[Tuple[str, str]]] = None,
) -> Tuple[Set[str], Set[str]]:
    """The layers a step's citations credit, and those of them credited on a
    tactic label alone: a SIEM by Caught's rule; any other source (LogLM
    included) by the cited finding's own label, the technique, else one of its
    tactics (#5370). A technique-level match by the same layer wins.

    The map matches at the parent technique. ``exact`` (a crown jewel's path,
    #6437) needs the rule's declared id, or the finding's own label, to be the
    step's technique itself. ``cites`` replaces the step's own citations."""
    parent = technique_parent(step.technique)
    if not parent:  # a step with no technique is cited, never credited
        return set(), set()
    want = step.technique.strip().upper() if exact else parent
    labels = reads.get("predicted_exact", {}) if exact else reads["predicted"]
    tactics = _tactics(parent)
    layers, tactic_only = set(), set()
    for fid, ds in step.cites if cites is None else cites:
        siem, *declared = reads["fired"].get(fid, (None, set(), set()))
        if siem in siem_rows and want in declared[1 if exact else 0]:
            layers.add(siem)
        elif ds not in SIEMS and want in labels.get(fid, ()):
            layers.add(ds)
        elif ds not in SIEMS and tactics & reads["named"].get(fid, set()):
            tactic_only.add(ds)
    tactic_only -= layers
    return layers | tactic_only, tactic_only


def _settle(
    runs: List[_Run], reads: Dict[str, Any], siem_set: Set[str], failed: Dict[str, str]
) -> None:
    """The step rule with credit in view (#6437): a caught step that recorded a
    reason (its runner failed, or alerts may still arrive) stays scored only when
    a checked layer other than LogLM credits its own technique; otherwise it reads
    unknown with that reason, as it would with no unrelated alert."""
    for run in runs:
        kept = []
        for step in run.steps:
            if step.pending:
                credited, tactic = _credited(step, reads, siem_set)
                if not (credited - tactic) - {LOGLM} - set(failed):
                    step.reason, step.pending = step.pending, None
                    run.unknown.append(step)
                    continue
            kept.append(step)
        run.steps = kept


def _state(caught: int, scored: int) -> Tuple[str, List[str]]:
    if caught == scored:
        return "validated", []
    return ("partial", []) if caught else ("no_detection", ["tested_missed"])


def _tactic_level(
    credits: List[Set[str]], tactic: List[Set[str]], shown: Set[str]
) -> bool:
    """Some step the ``shown`` layers caught rests, for each of them that
    credited it, on a tactic label alone."""
    return any(c & shown and c & shown <= t for c, t in zip(credits, tactic))


def _ident(run: _Run, hidden: Set[str]) -> Dict[str, Any]:
    """What names a run (its id or that it is restricted, when it finished) or an
    engagement (its id and end)."""
    if run.engagement_id:
        return {"engagement_id": run.engagement_id, "ended_at": run.at.isoformat()}
    return {
        **_run_id(run, hidden),
        "finished_at": run.at.isoformat(),
        **({"in_progress": True} if run.live else {}),
    }


def _run_evidence(
    run: _Run, steps: List[_Step], caught: int, hidden: Set[str]
) -> Dict[str, Any]:
    return {
        **_ident(run, hidden),
        "hosts": sorted({s.host for s in steps if s.host}),
        "steps_caught": caught,
        "steps_run": len(steps),
    }


def _run_id(run: _Run, hidden: Set[str]) -> Dict[str, Any]:
    """The run's id, or only that it is restricted (counted, not named); an
    engagement's id."""
    if run.engagement_id:
        return {"engagement_id": run.engagement_id}
    if run.run_id in hidden:
        return {"run_id": None, "restricted": True}
    return {"run_id": run.run_id}


def _unknown(runs: List[_Run], technique: str, hidden: Set[str]) -> Dict[str, Any]:
    """The steps scored unknown in the newest run that tried ``technique``,
    each with its reason, whether or not that run scored any of its steps."""
    run = next(
        (r for r in runs if any(_toward(t, technique) for t in r.techniques)), None
    )
    if run is None:
        return {"steps": 0}
    reasons = [
        {
            "technique": s.technique,
            "host": s.host,
            "reason": s.reason,
            # Checked on the combined cell, never on a layer's own (#6451).
            **(
                {"combined": PREVENTED, "means": PREVENTED_MEANS}
                if s.tied and _failed(s)
                else {}
            ),
            **_blocks_of(s),
        }
        for s in run.unknown
        if _toward(s.technique, technique)
    ] + [
        # Still scored on its layers; unknown on the combined cell only.
        {
            "technique": s.technique,
            "host": s.host,
            "reason": s.block_unknown,
            "combined_only": True,
            **_blocks_of(s),
        }
        for s in run.steps
        if s.block_unknown and _toward(s.technique, technique)
    ]
    return {
        "steps": len(reasons),
        "reasons": reasons,
        **_run_id(run, hidden),
        **({"in_progress": True} if run.live else {}),
    }


def _path(
    run: _Run,
    reads: Dict[str, Any],
    siem_set: Set[str],
    layers: List[str],
    failed: Dict[str, str],
) -> Dict[str, Any]:
    """The run's steps in order of start (unknown ones in place, untimed ones last
    in recorded order), each with the checked layers ``_credited`` gives it; the
    depth before the first credited step, its layers, and the time from the first
    scored step's start to the earliest finding crediting it."""

    def layers_of(step: _Step) -> Set[str]:
        # Only the map's checked layers, as _combined counts them.
        # Tactic-level credits count here too, as they do on the map (#5370).
        credited, _ = _credited(step, reads, siem_set)
        return credited & (set(layers) - set(failed))

    def when(step: _Step) -> Optional[str]:
        return step.started_at.isoformat() if step.started_at else None

    path = sorted(
        [*run.steps, *run.unknown],
        key=lambda s: (s.started_at is None, s.started_at or run.at, s.order),
    )
    steps: List[Dict[str, Any]] = []
    first: Optional[int] = None
    depth = 0
    for step in path:
        entry = {
            "technique": step.technique or None,
            "host": step.host,
            "started_at": when(step),
        }
        if step.reason is not None:
            steps.append(
                {
                    **entry,
                    "unknown": step.reason,
                    **({"prevented": True} if step.tied and _failed(step) else {}),
                    **_blocks_of(step),
                }
            )
            continue
        credited = sorted(layers_of(step))
        if step.block_unknown:
            # A tied block with no reported failure, or a WMI line: unchecked,
            # as the combined cell reads it (#6451, #6452).
            steps.append({**entry, "unknown": step.block_unknown, **_blocks_of(step)})
            continue
        entry["layers"] = credited
        if step.tied and not credited:
            entry["prevented"] = True
        entry.update(_blocks_of(step))
        if not step.technique:  # it ran: depth counts it, no layer can be credited
            entry["cited"] = [fid for fid, _ in step.cites]
            entry["credit"] = NO_TECHNIQUE
        if first is None:
            if entry["layers"]:
                first = len(steps)
            else:
                depth += 1
        steps.append(entry)
    scored = [s for s in path if s.reason is None and not s.block_unknown]
    out: Dict[str, Any] = {
        **_ident(run, reads["hidden"]),
        **({"campaign": run.campaign} if run.engagement_id else {}),
        "steps": steps,
        "scored": len(scored),
        "seen": first is not None,
        "depth": depth if first is not None else None,
        "first_step": first,
        "first_layers": steps[first]["layers"] if first is not None else [],
        "seconds_to_first": None,
        "uncredited": [
            {
                "technique": s["technique"],
                "host": s["host"],
                "started_at": s["started_at"],
            }
            for s in steps
            if "layers" in s and not s["layers"]
        ],
        **({"not_checked": dict(failed)} if failed else {}),
    }
    if first is None:
        return out
    # The crediting findings of the first credited step, each judged on its own.
    step = next(s for s in scored if layers_of(s))
    held = [
        reads["created"].get(fid)
        for fid, ds in step.cites
        if layers_of(_Step(step.technique, step.host, [(fid, ds)]))
    ]
    start = scored[0].started_at
    if "created" in reads["errors"]:
        out["time_not_read"] = reads["errors"]["created"]
    elif start is None:
        out["time_not_read"] = "the first scored step names no start time"
    elif not held or None in held:
        out["time_not_read"] = "a crediting finding's time could not be read"
    else:
        out["first_finding_at"] = min(held).isoformat()
        out["seconds_to_first"] = round((min(held) - start).total_seconds())
    return out


def _campaigns(run: _Run) -> List[_Run]:
    """A run is one path; an engagement is one per ``campaign``, the steps naming
    none forming one more, each ordered by start by ``_path`` (D4: no branching
    on ``parent``). Paths in order of their first step."""
    if not run.engagement_id:
        return [run]
    groups: Dict[Optional[str], _Run] = {}
    for kind, step in [("steps", s) for s in run.steps] + [
        ("unknown", s) for s in run.unknown
    ]:
        path = groups.setdefault(
            step.campaign,
            _Run(run.run_id, run.at, engagement_id=run.engagement_id),
        )
        path.campaign = step.campaign
        getattr(path, kind).append(step)

    def first(path: _Run) -> Tuple[bool, datetime]:
        starts = [s.started_at for s in [*path.steps, *path.unknown] if s.started_at]
        return (not starts, min(starts) if starts else run.at)

    return sorted(groups.values(), key=first)


def _by_layer(
    report: Dict[str, Any],
    wanted: List[str],
    runs: List[_Run],
    emulation_error: Optional[str],
    since: datetime,
    crown_jewel: Optional[str] = None,
    unread: Optional[List[str]] = None,
    attempts: bool = True,
) -> Dict[str, Any]:
    from core.detections.inventory import caught as caught_check

    reads = _reads(runs, since, paths=bool(crown_jewel), attempts=attempts)
    errors = reads["errors"]
    # The age coverage() read, so the map and its layers judge one age.
    max_days = report["caught_max_days"]
    by_id = {row["technique"]: row for row in report["techniques"]}
    siem_rows = [s for s in SIEMS if s in report["siems"]]
    siem_set = set(siem_rows)
    labels = reads["labels"]
    # A SIEM's source is never an alert row, listed rules or not: Wazuh's alerts
    # are stored as elastic and count for wazuh only through their rule.
    alert_rows = sorted(
        s for s in labels if s and s not in (*SIEMS, LOGLM, *PRACTICE_SOURCES)
    )
    loglm = LOGLM in reads["sources"]
    layers = [*siem_rows, *alert_rows, *([LOGLM] if loglm else [])]
    unlabelled = sorted(
        s
        for s in reads["sources"] - set(labels) - {*SIEMS, LOGLM, *PRACTICE_SOURCES}
        if s
    )
    # Why a layer reads not checked: the emulation read is every layer's.
    failed: Dict[str, str] = {}
    for layer in layers:
        reason = emulation_error or errors.get(
            "siem" if layer in siem_set else "labels"
        )
        if reason:
            failed[layer] = reason
    _settle(runs, reads, siem_set, failed)
    from core.response.emulation import read_emulation

    _tie(
        runs, reads, read_emulation().addresses_of, siem_set, set(layers) - set(failed)
    )

    copies: Dict[str, List[Any]] = {}
    for copy in reads["copies"]:
        siem = _layer_siem(copy.source, copy.language)
        if siem in siem_set:
            copies.setdefault(siem, []).append(copy)

    aware = since.replace(tzinfo=timezone.utc)

    def held(copy: Any) -> Dict[str, Any]:
        return copy.caught if isinstance(copy.caught, dict) else {}

    def shadow_at(copy: Any, technique: str) -> bool:
        """A shadow pass in the window, from a step of this technique (parent level)."""
        stored = held(copy)
        at = catalog._when(stored.get("at"))
        return bool(
            stored.get("result") == "pass"
            and stored.get("shadow")
            and technique_parent(str(stored.get("technique") or ""))
            == technique_parent(technique)
            and at
            and at >= aware
        )

    order = tactic_order()
    columns = {_label(t): t for t in order}
    rank = {t: i for i, t in enumerate(order)}
    rows = []
    # Real attempts (#7654): beside the cells, never in them.
    found = reads.get("attempts")
    not_checked = {"result": NOT_CHECKED, "reason": errors.get("real_attempts")}
    # Per layer, the techniques the combined row validates only with it in.
    only: Dict[str, List[str]] = {layer: [] for layer in layers}
    for technique in wanted:
        known = by_id.get(technique)
        name, tactic = (
            (known["name"], known["tactic"])
            if known
            else _tactic_of(technique, {}, columns)
        )
        # The runs that scored it, newest first, each with its credited steps
        # and, per step, the layers that credited it on a tactic label alone.
        scored = []
        for run in runs:
            steps = [s for s in run.steps if _toward(s.technique, technique)]
            if steps:
                both = [_credited(s, reads, siem_set) for s in steps]
                scored.append((run, steps, [c for c, _ in both], [t for _, t in both]))
        # The combined cell also checks the steps a tied block prevented (#6451).
        combo = []
        for run in runs:
            steps = [s for s in run.steps if _toward(s.technique, technique)]
            both = [_credited(s, reads, siem_set) for s in steps]
            prevented = [
                s
                for s in run.unknown
                if _toward(s.technique, technique) and s.tied and _failed(s)
            ]
            if steps or prevented:
                combo.append(
                    (
                        run,
                        steps + prevented,
                        [c for c, _ in both] + [set()] * len(prevented),
                        [t for _, t in both] + [set()] * len(prevented),
                    )
                )
        cells: Dict[str, Dict[str, Any]] = {}
        for layer in layers:
            if layer in failed:
                cells[layer] = {"state": NOT_CHECKED, "reason": failed[layer]}
                continue
            evidence: Dict[str, Any] = {}
            marks: List[str] = []
            present = False
            if layer in siem_set:
                mine = [
                    c
                    for c in copies.get(layer, ())
                    if any(_toward(t, technique) for t in c.techniques or ())
                ]
                # Each declaring rule's checks; a Caught pass older than the
                # window, or one a newer run missed, stays here with its date.
                evidence["rules"] = [
                    {
                        "rule_id": c.id,
                        "name": c.name,
                        "runs": c.runs,
                        "sees": c.sees,
                        "caught": held(c).get("result"),
                        "caught_at": held(c).get("at"),
                        "stale": caught_check.stale(held(c), max_days),
                        **({"shadow": True} if held(c).get("shadow") else {}),
                    }
                    for c in mine
                ]
                blind = sorted({c.blind or "unknown" for c in mine if c.sees == "fail"})
                if blind:
                    evidence["blind_spot"] = blind
                present = bool(mine)
                shadow = any(shadow_at(c, technique) for c in mine)
                observable = not mine or any(c.sees != "fail" for c in mine)
            else:
                flagged = labels.get(layer, {}).get(technique, 0)
                evidence["loglm_flags" if layer == LOGLM else "labelled"] = flagged
                present, shadow, observable = flagged > 0, False, True
            if scored:
                run, steps, credits, on_tactic = scored[0]
                caught = sum(layer in c for c in credits)
                state, marks = _state(caught, len(steps))
                if _tactic_level(credits, on_tactic, {layer}):
                    marks = [*marks, "tactic_level"]
                evidence["newest_run"] = _run_evidence(
                    run, steps, caught, reads["hidden"]
                )
                evidence["older_runs"] = [
                    _run_evidence(r, s, sum(layer in c for c in cs), reads["hidden"])
                    for r, s, cs, _ in scored[1:]
                ]
            else:
                state = "present" if present else "no_detection"
            if shadow and state in ("present", "no_detection"):
                state, marks = "partial", ["shadow"]
            if not observable and state in ("present", "no_detection"):
                marks.append("not_observable")
            cells[layer] = {"state": state, **({"marks": marks} if marks else {})}
            cells[layer]["evidence"] = evidence
        cells[COMBINED] = _combined(cells, combo, reads["hidden"])
        if cells[COMBINED]["state"] == "validated":
            for layer in layers:
                without = _combined(cells, combo, reads["hidden"], without=layer)
                if without["state"] != "validated":
                    only[layer].append(technique)
        rows.append(
            {
                "technique": technique,
                "name": name,
                "tactic": tactic,
                "layers": cells,
                "unknown": _unknown(runs, technique, reads["hidden"]),
                **(
                    {"real_attempts": _real_attempts(found, technique)}
                    if attempts and found is not None
                    else {"real_attempts": not_checked} if attempts else {}
                ),
            }
        )
    rows.sort(key=lambda r: (rank.get(r["tactic"], len(order)), r["technique"]))

    def count(layer: str, state: str) -> int:
        return sum(r["layers"][layer]["state"] == state for r in rows)

    by_row = {r["technique"]: r["layers"] for r in rows}

    def tactic_marked(layer: str, technique: str) -> bool:
        return "tactic_level" in by_row[technique][layer].get("marks", ())

    measures: Dict[str, Any] = {
        "techniques": len(rows),
        "validated": {
            layer: count(layer, "validated") for layer in [*layers, COMBINED]
        },
        "validated_by_one_layer": sum(
            sum(r["layers"][x]["state"] == "validated" for x in layers) == 1
            for r in rows
        ),
        "present_never_validated": sum(
            r["layers"][COMBINED]["state"] not in ("validated", PREVENTED)
            and any(r["layers"][x]["state"] == "present" for x in layers)
            for r in rows
        ),
        "not_observable": sum(
            "not_observable" in r["layers"][COMBINED].get("marks", ()) for r in rows
        ),
        # What the layers together would lose without each one, and which.
        "lift": {layer: len(only[layer]) for layer in layers},
        "validated_only_by": {layer: sorted(only[layer]) for layer in layers},
        # Validated with some step resting only on a tactic label (#5370).
        "validated_on_tactic_labels": {
            layer: sum(
                r["layers"][layer]["state"] == "validated"
                and tactic_marked(layer, r["technique"])
                for r in rows
            )
            for layer in [*layers, COMBINED]
        },
    }
    if LOGLM in layers:
        measures["loglm_lift"] = measures["lift"][LOGLM]
        measures["loglm_lift_on_tactic_labels"] = sum(
            tactic_marked(LOGLM, t) for t in only[LOGLM]
        )
    rule_of = reads["rule_of"]
    judged, unresolved = reads["judged"] or ({}, None)
    if unresolved is not None:  # a SIEM the map has no row for is no row either
        unresolved += sum(
            c["findings"] + c["emulation"]
            for k, c in judged.items()
            if k in SIEMS and k not in siem_set
        )
    zero = dict.fromkeys(JUDGED, 0)
    engaged = sum(bool(r.engagement_id) for r in runs)
    return {
        "window_days": (utcnow() - since).days,
        "layers": [
            {
                **_layer_row(
                    layer,
                    siem_set,
                    {rule_of.get(c.id, (c.id,)) for c in copies.get(layer, ())},
                    failed.get(layer),
                ),
                "judged_real": (
                    _judged_real(judged.get(layer, zero))
                    if reads["judged"]
                    else {"result": NOT_CHECKED, "reason": errors["judged"]}
                ),
            }
            for layer in layers
        ]
        + [
            {
                "layer": COMBINED,
                "kind": COMBINED,
                "reads": "Every checked layer together.",
            }
        ],
        "unlabelled": unlabelled,
        **({} if unresolved is None else {"unresolved_findings": unresolved}),
        "emulation": {
            "runs": len(runs) - engaged,
            **({"engagements": engaged} if engaged else {}),
            **({"error": emulation_error} if emulation_error else {}),
            **({"blocks_not_read": errors["blocks"]} if "blocks" in errors else {}),
            **(
                {"containments_not_read": errors["containments"]}
                if "containments" in errors
                else {}
            ),
            # What each run's emulators reported that was never scored, and why.
            "set_aside": [
                {
                    **_ident(run, reads["hidden"]),
                    "set_aside": run.set_aside,
                    "unfinished": run.unfinished,
                }
                for run in runs
            ],
            # Each run's path (an engagement's, one per campaign), whatever the
            # scope: order, depth, first layer, time.
            "paths": [
                _path(path, reads, siem_set, layers, failed)
                for run in runs
                for path in _campaigns(run)
            ],
            **(
                {
                    "note": (
                        f"No compose emulation run finished in the last "
                        f"{(utcnow() - since).days} days with a scored step, so "
                        "nothing reads validated."
                        if engaged < len(runs) or not runs
                        else "No step of the engagement with a technique was "
                        "scored, so nothing reads validated."
                    )
                }
                if not any(s.technique for r in runs for s in r.steps)
                else {}
            ),
        },
        "techniques": rows,
        **(
            {
                "real_attempts": (
                    {
                        "window_days": REAL_ATTEMPT_DAYS,
                        "unplaced": _unplaced(found, wanted),
                        "notes": REAL_ATTEMPT_NOTES,
                    }
                    if found is not None
                    else {**not_checked, "window_days": REAL_ATTEMPT_DAYS}
                )
            }
            if attempts
            else {}
        ),
        "tactics": [t for t in order if any(r["tactic"] == t for r in rows)],
        "measures": measures,
        **(
            {
                "crown_jewel": _crown_jewel(
                    crown_jewel,
                    runs,
                    reads,
                    siem_set,
                    layers,
                    failed,
                    max_days,
                    [*([emulation_error] if emulation_error else []), *(unread or [])],
                )
            }
            if crown_jewel
            else {}
        ),
    }


def _combined(
    cells: Dict[str, Dict[str, Any]],
    scored: List[Tuple[_Run, List[_Step], List[Set[str]], List[Set[str]]]],
    hidden: Set[str],
    without: Optional[str] = None,
) -> Dict[str, Any]:
    """The layers together: a step caught when any checked layer credited it;
    else prevented when a block is tied to it and its runner reported a
    failure; a tied block with no reported failure leaves it unchecked
    (#6451). The newest run with a checked step decides."""
    shown = {
        layer: cell
        for layer, cell in cells.items()
        if layer not in (COMBINED, without) and cell["state"] != NOT_CHECKED
    }
    if not shown:
        return {"state": NOT_CHECKED, "reason": "no layer could be read"}
    states = {cell["state"] for cell in shown.values()}
    evidence: Dict[str, Any] = {}
    checked = None
    for run, steps, credits, on_tactic in scored:
        kept = [
            (s, c, t)
            for s, c, t in zip(steps, credits, on_tactic)
            if not s.block_unknown
        ]
        if kept:
            checked = (run, *map(list, zip(*kept)))
            break
    counts: Dict[str, int] = {}
    if checked:
        run, steps, credits, on_tactic = checked
        caught = sum(bool(c & set(shown)) for c in credits)
        prevented = sum(
            not c & set(shown) and bool(s.tied) and _failed(s)
            for s, c in zip(steps, credits)
        )
        state, marks = _state(caught, len(steps))
        if prevented:
            state = PREVENTED if caught + prevented == len(steps) else "partial"
            marks = []
            counts = {"caught": caught, "prevented": prevented, "checked": len(steps)}
        evidence["newest_run"] = _run_evidence(run, steps, caught, hidden)
        if state == "no_detection" and "partial" in states:
            state, marks = "partial", ["shadow"]  # a SIEM's shadow catch
        if _tactic_level(credits, on_tactic, set(shown)):
            marks = [*marks, "tactic_level"]
    elif "partial" in states:
        state, marks = "partial", ["shadow"]
    else:
        state, marks = ("present" if "present" in states else "no_detection"), []
    if all("not_observable" in c.get("marks", ()) for c in shown.values()):
        marks.append("not_observable")
    return {
        "state": state,
        **({"marks": marks} if marks else {}),
        **({"counts": counts} if counts else {}),
        "evidence": evidence,
    }


def _layer_row(
    layer: str, siems: Set[str], rules: Set[Any], reason: Optional[str]
) -> Dict[str, Any]:
    if layer in siems:
        row = {
            "layer": layer,
            "kind": "siem",
            "reads": f"Alerts its active rules raise in {layer}, credited only "
            "when the rule declares the technique.",
            "rules": len(rules),
        }
    elif layer == LOGLM:
        row = {
            "layer": layer,
            "kind": LOGLM,
            "reads": "LogLM findings and the techniques they predict.",
            "observable": "LogLM declares no list of the techniques it can "
            "observe, so no LogLM cell reads not observable.",
        }
    else:
        row = {
            "layer": layer,
            "kind": "alerts",
            "reads": f"Findings from {layer} and the techniques they are labelled with.",
        }
    if reason:
        row.update(state=NOT_CHECKED, reason=reason)
    return row


# --- Crown-jewel paths (#6437) ----------------------------------------------

# The ways in from an administrator's host to a Windows server (epic #6434, D2).
PATH_TECHNIQUES = ("T1021.002", "T1047", "T1021.001")
PATH_RELATION = "administered_by"
CAUGHT = "caught"
PARTLY = "partly_caught"
NEAR = "alert_seen_technique_not_matched"
TACTIC = "seen_at_tactic_level"
MISSED = "missed"
UNCHECKED = "not_checked"
COULD_NOT_READ = "not everything could be read"
NO_TARGET_STEP = (
    "no step named its target (an emulator step's target, or an engagement "
    "step's host: or ip: subject)"
)
UNLISTED_TARGET_STEP = (
    "a step's target is not listed for emulation, so it tests no path"
)
ACCOUNT_ENTRY = (
    "the administrator entry is an account, and a step records a host and not "
    "an account"
)
NO_SOURCE_HOST = "no listed emulation host matches the administrator entry"
NO_JEWEL_HOST = "no listed emulation host matches the crown jewel"
PATH_SOURCE = (
    "A path is one crown jewel and one entry of its declared administered_by "
    "list, as the site declares it; no path is found by observation. Each path is "
    "read for the techniques listed under techniques, from the same runs, reads "
    "and window as the map by layer. A compose step tests a path when it ran on "
    "a host the entry matches (an address listed for the host counts for ip: and "
    "cidr: entries) toward a target the crown jewel's selectors match that is not "
    "itself matched by the entry; an engagement step when its hostname or "
    "address matches the entry and its subject is a host: or ip: key the crown "
    "jewel's selectors match. A host matching two entries counts for each. Each "
    "step reads, the first that fits: caught (an alert naming this exact "
    "technique from a layer that could be judged joined it, on the source or the "
    "target, whatever the exit; a step with a reason needs a layer other than "
    "LogLM); not_checked, with the reason (the runner failed or gave no exit, "
    "alerts may still arrive, a layer that alerted could not be judged); "
    "alert_seen_technique_not_matched (an alert named only the parent or a "
    "sibling technique, or a SIEM alert resolving to no active rule is labelled "
    "with one); seen_at_tactic_level (a layer named one of its tactics only); "
    "missed. Per technique per path the newest run in the window with a checked "
    "step decides: all caught reads caught, some partly_caught, else "
    "alert_seen_technique_not_matched, seen_at_tactic_level or missed in that "
    "order; no checked step reads not_checked with the reason. unchecked counts "
    "the steps not checked; newer_unchecked is a newer attempt with no checked "
    "step. A caught result older than caught_max_days is marked stale. Any read "
    "that failed or was capped is listed under could_not_read and never reads "
    "not tested or missed. The summary counts a technique caught only when it "
    "was caught from every entry tested. Each result says the test ran from the "
    "source host, under the account the runner uses, toward the host the "
    "emulator reports; it does not show the administrator's own account was "
    "used. A match is by host, time and technique, so other activity of the same "
    "technique on those hosts in those minutes can match too. A miss rests on "
    "the runner's report that the step ran and on no matching alert; it does not "
    "show the connection was made, and a control that blocked a step without "
    "raising an alert reads as missed. A block an alert the step cites recorded "
    "(Microsoft Defender's blocked or prevented process or file; not yet been "
    "run against a real Microsoft Defender tenant) is tied to the step as the "
    "map ties it, and its lines (blocked) come straight after caught: a caught "
    "step with a tied block says so; else a tied block with a reported failure "
    "(a non-zero or null exit) reads prevented (the tool blocked at least part "
    "of the step, and the runner did not report success); else a tied block "
    "reads not_checked, a block was recorded but the step is not reported as "
    "failed. An untied block is shown beside the step (blocks_beside). A "
    "technique whose checked steps are all caught or prevented, at least one "
    "prevented, reads prevented; some caught or prevented and the rest not, "
    "partly_caught; both with counts. A compose run's T1047 step also reads "
    "Defender's PsExec/WMI rule's blocks without an alert as the map does "
    "(blocks_read, and the two unknown lines after the block lines: the earlier "
    "blocks on this host could not be read; blocked earlier in this hour). "
    "Prevented is never listed under "
    "test_next and never counts as caught in the summary. Not covered yet: the crown jewel's zone, "
    "what it depends on, and Linux, hypervisor and OT hosts. test_next lists per "
    "path what to test next (not checked, then missed, then partly caught), "
    "each with a listed source and target; needs_person when the crown-jewel "
    "hold would refuse that call for a run no person started. cannot_test lists "
    "what a test cannot settle, with what must change first. Nothing here "
    "starts a run."
)


def _host_keys(host: Optional[str], addresses_of: Any) -> List[str]:
    """A host's Entity Keys: its name and each address listed for it."""
    if not host:
        return []
    return [f"host:{host}", *(f"ip:{a}" for a in addresses_of(host))]


def _path_steps(
    runs: List[_Run], jewel: Dict[str, Any], row: Dict[str, Any], addresses_of: Any
) -> Dict[str, List[Tuple[_Run, _Step]]]:
    """Per administrator entry, the (run, step) pairs that test it, newest run
    first, each run's steps in order of start."""
    from core import site
    from core.memory.entity_keys import normalise_key

    def entries(keys: List[str]) -> Set[str]:
        return {
            m["selector"]
            for m in site.jewel_relations(keys, row, every=True)
            if m["relation"] == PATH_RELATION and m["name"] == jewel["name"]
        }

    def is_jewel(keys: List[str]) -> bool:
        return any(
            site.selector_matches(s, normalise_key(k))
            for s in jewel.get("selectors") or []
            for k in keys
        )

    out: Dict[str, List[Tuple[_Run, _Step]]] = {}
    for run in runs:
        steps = sorted(
            [*run.steps, *run.unknown],
            key=lambda s: (s.started_at is None, s.started_at or run.at, s.order),
        )
        for step in steps:
            if run.engagement_id:
                source = [
                    *([f"host:{step.hostname}"] if step.hostname else []),
                    *([f"ip:{step.address}"] if step.address else []),
                ]
                subject = str(step.subject or "")
                target = [subject] if subject.startswith(("host:", "ip:")) else []
            else:
                same = (step.target or "").lower() == (step.hostname or "").lower()
                source = _host_keys(step.hostname, addresses_of)
                target = [] if same else _host_keys(step.target, addresses_of)
            if not source or not target or not is_jewel(target):
                continue
            for entry in entries(source) - entries(target):
                out.setdefault(entry, []).append((run, step))
    return out


def _judge_on_path(
    step: _Step,
    reads: Dict[str, Any],
    siem_set: Set[str],
    checked: Set[str],
    failed: Dict[str, str],
    hidden: Set[str],
    run: _Run,
) -> Dict[str, Any]:
    """One step's result on a path, the first that fits (caught, not checked,
    near, tactic level, missed), with its evidence."""
    pairs = [*step.cites, *step.target_cites]
    side = {fid: "target" for fid, _ in step.target_cites}
    side.update({fid: "source" for fid, _ in step.cites})
    reason = step.reason or step.pending
    exact, exact_tactic = _credited(step, reads, siem_set, exact=True, cites=pairs)
    caught = (exact - exact_tactic) & checked
    if reason:  # as the map reads it: LogLM alone never settles such a step
        caught -= {LOGLM}
    parent, tactic = _credited(step, reads, siem_set, cites=pairs)
    near = ((parent - tactic) & checked) - (exact - exact_tactic)
    tactic &= checked
    fixes: List[str] = []
    unjudged: List[str] = []
    alerts = []
    parent_id = technique_parent(step.technique)
    for fid, ds in pairs:
        one = [(fid, ds)]
        fired = reads["fired"].get(fid)
        layer = fired[0] if fired and fired[0] else ds
        if (ds in SIEMS and "siem" in reads["errors"]) or layer in failed:
            unjudged.append(
                f"an alert from {layer} could not be judged: "
                f"{failed.get(layer) or reads['errors'].get('siem')}"
            )
        e, et = _credited(step, reads, siem_set, exact=True, cites=one)
        p, pt = _credited(step, reads, siem_set, cites=one)
        credit = (
            "exact"
            if e - et
            else "parent_or_sibling" if p - pt else "tactic" if pt else None
        )
        if ds in SIEMS and not fired and parent_id in reads["predicted"].get(fid, ()):
            # A SIEM alert resolving to no active rule, labelled near this technique.
            credit = credit or "unresolved_label"
            near.add(ds)
            fixes.append(
                f"an active {ds} rule that declares {step.technique}: alert {fid} "
                "resolves to no active rule"
            )
        elif credit == "parent_or_sibling" and fired:
            fixes.append(
                f"an active {layer} rule that declares {step.technique} itself: the "
                f"rule that fired on {fid} declares {', '.join(sorted(fired[2]))}"
            )
        elif credit == "parent_or_sibling":
            labels = sorted(reads.get("predicted_exact", {}).get(fid, ()))
            fixes.append(
                f"{ds} to label such alerts {step.technique}: alert {fid} is "
                f"labelled {', '.join(labels)}"
            )
        alerts.append(
            {
                "finding_id": fid,
                "data_source": ds,
                "seen_on": side[fid],
                **({"credit": credit} if credit else {}),
            }
        )
    out: Dict[str, Any] = {
        "technique": step.technique,
        "source": step.hostname or step.address,
        "target": step.target or step.subject,
        "started_at": step.started_at.isoformat() if step.started_at else None,
        **_ident(run, hidden),
        "test": "test not named",
    }
    if step.exit_reported and step.exit != 0:
        out["exit"] = step.exit
    # A tied block (#6451): its lines come straight after caught.
    blocks = _blocks_of(step, earlier=False)
    blocks.pop("target_alerts", None)  # a path lists every alert with its side
    if caught:
        out.update(result=CAUGHT, layers=sorted(caught))
        out.update(blocks)
        if tactic - caught:  # another layer saw it at tactic level only
            out["tactic_level_layers"] = sorted(tactic - caught)
    elif step.tied and _failed(step):
        out.update(result=PREVENTED, means=PREVENTED_MEANS, **blocks)
    elif step.tied:
        out.update(result=UNCHECKED, reason=BLOCK_REASON, **blocks)
    elif step.event_reason:  # a WMI step's event-data line (#6452)
        out.update(result=UNCHECKED, reason=step.event_reason, **_blocks_of(step, True))
    elif reason or unjudged:
        out.update(result=UNCHECKED, reason=reason or "; ".join(unjudged))
    elif near:
        out.update(result=NEAR, layers=sorted(near), fix=fixes)
    elif tactic:
        out.update(result=TACTIC, layers=sorted(tactic))
    else:
        out["result"] = MISSED
    for key in ("blocks_beside", "blocks_read"):
        if key in blocks and key not in out:
            out[key] = blocks[key]
    out["alerts"] = alerts
    return out


def _must_change(reason: str, entry: str) -> Optional[str]:
    """What must change before a test can settle a not-checked result, or None
    when a test settles it."""
    from core.detections.reconstruction import lag_reason
    from core.response.emulation import LIMITS_POINTER

    if reason == ACCOUNT_ENTRY:
        return (
            "declare the administrator by host, address or range (host:, ip: or "
            "cidr:), or the host the account works from: a step records a host"
        )
    if reason == NO_SOURCE_HOST:
        return f"list a host {entry} matches for emulation under {LIMITS_POINTER}"
    if reason == NO_JEWEL_HOST:
        return (
            "list a host the crown jewel's selectors match for emulation under "
            f"{LIMITS_POINTER}"
        )
    if reason == lag_reason():
        return "wait: alerts may still be arriving for the newest step"
    if reason.startswith("the runner"):
        return None  # a run that does run settles it
    if (
        reason == COULD_NOT_READ
        or reason.startswith("an alert from")
        or "was cut off" in reason
    ):
        return f"the read must succeed ({reason})"
    return None


def _path_technique(
    technique: str,
    attempts: List[Dict[str, Any]],
    live: Set[str],
    max_days: int,
    lookback: int,
    no_step: str,
    incomplete: bool,
) -> Dict[str, Any]:
    """One technique's state on one path from its judged steps (newest run
    first): the newest run with a checked step decides."""
    mine = [a for a in attempts if _toward(a["technique"], technique)]
    by_run: Dict[str, List[Dict[str, Any]]] = {}
    for a in mine:
        by_run.setdefault(a["_run"], []).append(a)
    decided = next(
        (
            k
            for k, steps in by_run.items()
            if any(s["result"] != UNCHECKED for s in steps)
        ),
        None,
    )
    unchecked = [a for a in mine if a["result"] == UNCHECKED]
    out: Dict[str, Any] = {"technique": technique, "unchecked": len(unchecked)}
    if decided is None:
        reason = unchecked[0]["reason"] if unchecked else no_step
        if incomplete and not unchecked and no_step != ACCOUNT_ENTRY:
            reason = COULD_NOT_READ  # an account entry stays what it is
        out.update(state=UNCHECKED, reason=reason)
        if unchecked:
            out["steps"] = [_shown(a) for a in by_run[unchecked[0]["_run"]]]
        return out
    steps = by_run[decided]
    results = [s["result"] for s in steps if s["result"] != UNCHECKED]
    caught, prevented = results.count(CAUGHT), results.count(PREVENTED)
    if caught == len(results):
        state = CAUGHT
    elif caught + prevented == len(results):
        state = PREVENTED
    elif caught or prevented:
        state = PARTLY
    else:
        state = next((r for r in (NEAR, TACTIC) if r in results), MISSED)
    if state in (PREVENTED, PARTLY):
        out["counts"] = {
            "caught": caught,
            "prevented": prevented,
            "checked": len(results),
        }
    if state == MISSED and incomplete:
        out.update(state=UNCHECKED, reason=COULD_NOT_READ)
    else:
        out["state"] = state
    out["steps"] = [_shown(s) for s in steps]
    if decided in live:
        out["in_progress"] = True
    beside = sorted(
        {layer for s in steps for layer in s.get("tactic_level_layers", ())}
    )
    if beside and state in (CAUGHT, PARTLY):
        out["tactic_level_layers"] = beside
    times = [
        s["started_at"] for s in steps if s["result"] == CAUGHT and s["started_at"]
    ]
    if times and max_days < lookback:
        newest = max(times)
        at = catalog._when(newest)
        if at and at < utcnow().replace(tzinfo=timezone.utc) - timedelta(days=max_days):
            out["stale"] = {"caught_at": newest, "caught_max_days": max_days}
    # A newer attempt with no checked step, beside the result.
    order = list(by_run)
    newer = order[: order.index(decided)]
    if newer:
        out["newer_unchecked"] = {
            "steps": [_shown(a) for a in by_run[newer[0]]],
            "reasons": sorted({a["reason"] for k in newer for a in by_run[k]}),
        }
    return out


def _shown(attempt: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in attempt.items() if not k.startswith("_")}


def _crown_jewel(
    name: str,
    runs: List[_Run],
    reads: Dict[str, Any],
    siem_set: Set[str],
    layers: List[str],
    failed: Dict[str, str],
    max_days: int,
    unread: List[str],
) -> Dict[str, Any]:
    """The crown jewel's declared paths, each technique's state on each, what
    to test next and what a test cannot settle (#6437). Read, never stored."""
    from core import site
    from core.detections.inventory import caught as caught_check
    from core.response.ceiling import crown_jewel_held, try_read_stored_ceiling
    from core.response.emulation import DEFAULTS, read_stored

    head: Dict[str, Any] = {
        "name": name,
        "relation": PATH_RELATION,
        "techniques": list(PATH_TECHNIQUES),
        "source": PATH_SOURCE,
    }
    try:
        row = site.applied_site(strict=True)
    except Exception as exc:  # noqa: BLE001 -- said, never read as untested
        return {
            **head,
            "could_not_read": [f"the declared site could not be read: {exc}"],
            "note": "Could not read everything: the declared site could not be "
            "read, so no path is shown.",
        }
    jewels = (row.get("items") or {}).get("crown_jewels") or []
    if not site.declared(row):
        return {
            **head,
            "note": "No site is declared. Declare one with crown_jewels (name, "
            "mission, selectors) and each crown jewel's administered_by to read "
            "its paths.",
        }
    if not jewels:
        return {
            **head,
            "note": "The declared site names no crown jewel. Declare crown_jewels "
            "(name, mission, selectors) and each one's administered_by to read "
            "its paths.",
        }
    jewel = next((j for j in jewels if j.get("name") == name), None) or next(
        (j for j in jewels if str(j.get("name", "")).lower() == name.lower()), None
    )
    if jewel is None:
        return {
            **head,
            "found": False,
            "declared": [j.get("name") for j in jewels],
            "note": f"No crown jewel named {name!r} is declared; declared lists "
            "the ones that are.",
        }
    head.update(
        name=jewel["name"],
        found=True,
        selectors=jewel.get("selectors") or [],
        revision=row.get("revision"),
    )
    entries = list(jewel.get(PATH_RELATION) or [])
    if not entries:
        return {
            **head,
            "administrators": "not declared",
            "paths": [],
            "note": f"{jewel['name']} declares no administered_by, so no path is "
            "declared: this is not a miss. Declare its administrators to read "
            "its paths.",
        }
    could_not = list(dict.fromkeys(unread))
    try:
        emulation = read_stored()
    except Exception as exc:  # noqa: BLE001 -- no listed host is known, said so
        emulation = DEFAULTS
        could_not.append(f"the hosts listed for emulation could not be read: {exc}")
    for key in ("labels", "siem", "blocks"):
        if key in reads["errors"]:
            could_not.append(reads["errors"][key])
    for run in runs:
        for note in run.unread:
            could_not.append(f"{_label_run(run, reads['hidden'])}: {note}")
    could_not = list(dict.fromkeys(could_not))
    incomplete = bool(could_not)
    ceiling = try_read_stored_ceiling()
    lookback = caught_check.LOOKBACK_DAYS
    checked = set(layers) - set(failed)
    by_entry = _path_steps(runs, jewel, row, emulation.addresses_of)
    live = {run.run_id for run in runs if run.live}

    def matching(selectors: List[str], hosts: Iterable[str]) -> List[str]:
        from core.memory.entity_keys import normalise_key

        return [
            h
            for h in hosts
            if any(
                site.selector_matches(s, normalise_key(k))
                for s in selectors
                for k in _host_keys(h, emulation.addresses_of)
            )
        ]

    targets = matching(jewel.get("selectors") or [], emulation.hosts)
    paths, test_next, cannot_test = [], [], []
    tested_entries: List[str] = []
    tested_hosts: Set[str] = set()
    newest: Optional[str] = None
    caught_by_entry: Dict[str, Set[str]] = {}
    for entry in entries:
        kind = entry.partition(":")[0]
        sources = [] if kind == "user" else matching([entry], emulation.hosts)
        # A host the entry matches too is the jewel administering itself.
        ends = [t for t in targets if t not in sources]
        attempts = []
        for run, step in by_entry.get(entry, []):
            judged = _judge_on_path(
                step, reads, siem_set, checked, failed, reads["hidden"], run
            )
            judged["_run"] = run.run_id
            if incomplete and judged["result"] == MISSED:
                # A gap in the reads is never a miss.
                judged.update(result=UNCHECKED, reason=COULD_NOT_READ)
            attempts.append(judged)
        on_host = [
            s
            for r in runs
            for s in [*r.steps, *r.unknown]
            if any(_toward(s.technique, t) for t in PATH_TECHNIQUES)
            and (s.hostname or "").lower() in {h.lower() for h in sources}
        ]
        if kind == "user":
            no_step = ACCOUNT_ENTRY
        elif not sources:
            no_step = NO_SOURCE_HOST
        elif not ends:
            no_step = NO_JEWEL_HOST
        elif any(s.unlisted_target for s in on_host):
            no_step = UNLISTED_TARGET_STEP
        elif on_host:
            no_step = NO_TARGET_STEP
        else:
            no_step = f"not tested in the last {lookback} days"
        rows = [
            _path_technique(
                t,
                attempts,
                live,
                max_days,
                lookback,
                no_step,
                incomplete,
            )
            for t in PATH_TECHNIQUES
        ]
        checked_rows = [r for r in rows if r["state"] != UNCHECKED]
        if checked_rows:
            tested_entries.append(entry)
            caught_by_entry[entry] = {
                r["technique"] for r in rows if r["state"] == CAUGHT
            }
            for r in checked_rows:
                for s in r["steps"]:
                    if s["result"] != UNCHECKED:
                        tested_hosts.add(s["source"])
                        if s["started_at"] and (
                            newest is None or s["started_at"] > newest
                        ):
                            newest = s["started_at"]
        rank = {UNCHECKED: 0, MISSED: 1, PARTLY: 2}
        for r in sorted(
            (r for r in rows if r["state"] in rank), key=lambda r: rank[r["state"]]
        ):
            change = (
                _must_change(r["reason"], entry) if r["state"] == UNCHECKED else None
            )
            if not change and not (sources and ends):
                # Steps ran from hosts no longer listed: listing them comes first.
                change = _must_change(
                    NO_JEWEL_HOST if sources else NO_SOURCE_HOST, entry
                )
            if change:
                cannot_test.append(
                    {
                        "entry": entry,
                        "technique": r["technique"],
                        "reason": r["reason"],
                        "must_change": change,
                    }
                )
                continue
            item = {
                "entry": entry,
                "technique": r["technique"],
                "state": r["state"],
                **({"reason": r["reason"]} if r.get("reason") else {}),
                "source": sources[0],
                "target": ends[0],
            }
            if ceiling is None:
                item["needs_person"] = "the autonomy ceiling could not be read"
            elif held := crown_jewel_held(
                [sources[0], ends[0], r["technique"]], ceiling[0]
            ):
                item["needs_person"] = held
            test_next.append(item)
        for r in rows:
            if r["state"] == NEAR:
                cannot_test.append(
                    {
                        "entry": entry,
                        "technique": r["technique"],
                        "reason": NEAR,
                        "must_change": sorted(
                            {f for s in r["steps"] for f in s.get("fix", ())}
                        ),
                    }
                )
        paths.append(
            {
                "entry": entry,
                "kind": kind,
                "declared": True,
                "sources": sources,
                "targets": ends,
                "techniques": rows,
            }
        )
    both = set.intersection(*caught_by_entry.values()) if caught_by_entry else set()
    days = (
        (utcnow().replace(tzinfo=timezone.utc) - catalog._when(newest)).days
        if newest and catalog._when(newest)
        else None
    )
    summary = (
        f"{len(both)} of {len(PATH_TECHNIQUES)} techniques caught, from "
        f"{len(tested_entries)} of {len(entries)} declared administrator entries"
        + (f" (tested from {', '.join(sorted(tested_hosts))})" if tested_hosts else "")
        + (
            f", newest test {'today' if days == 0 else f'{days} days ago'}"
            if days is not None
            else f", no test in the last {lookback} days"
        )
    )
    return {
        **head,
        **({"could_not_read": could_not} if could_not else {}),
        "summary": summary,
        "paths": paths,
        "test_next": test_next,
        "cannot_test": cannot_test,
    }


def _label_run(run: _Run, hidden: Set[str]) -> str:
    ident = _run_id(run, hidden)
    if ident.get("engagement_id"):
        return f"engagement {ident['engagement_id']}"
    return f"run {ident['run_id']}" if ident.get("run_id") else "a restricted run"


def technique_ids(techniques: Iterable[str]) -> List[str]:
    """The ids given, upper-cased, in order, once each; a bad id is refused."""
    out = []
    for raw in techniques:
        for t in str(raw).split(","):
            t = t.strip().upper()
            if not t:
                continue
            if not TECHNIQUE_ID.match(t):
                raise ValueError(
                    f"{t!r} is not an ATT&CK or ATLAS technique id "
                    "(T1234, T1234.001, AML.T0051 or AML.T0051.000)"
                )
            if t not in out:
                out.append(t)
    return out


async def by_layer(
    report: Dict[str, Any],
    scope: str = "all",
    techniques: Optional[Iterable[str]] = None,
    run_id: Optional[str] = None,
    with_emulated: bool = False,
    episodes: Optional[List[Dict[str, Any]]] = None,
    since: Optional[datetime] = None,
    crown_jewel: Optional[str] = None,
    flaws: bool = True,
    attempts: bool = True,
) -> Dict[str, Any]:
    """The map by layer for ``scope`` or the ``techniques`` given, from
    ``report`` (``coverage()``) and the window's compose emulation runs, plus
    ``run_id`` (the calling agent's own run) scored as it stands though unfinished.
    ``with_emulated`` widens scope all by every technique emulated in the window
    that no map row already counts, the body a Day 1 record keeps. ``episodes``
    replaces the window's read: one engagement's episode is its own result;
    ``since`` (naive UTC) reaches the findings read back further than the window.
    ``crown_jewel`` (a declared name) adds ``crown_jewel``: its declared paths,
    read from the same runs and reads (#6437), and its ``weak_points`` (#6525;
    ``flaws`` False when the reader lacks findings.read); with none, nothing
    more is read. ``attempts`` False (a Day 1 record) leaves real_attempts out."""
    from core.detections.inventory import caught
    from core.memory.learning_episodes import (
        emulation_as_it_stands,
        emulation_episodes,
    )

    wanted = technique_ids(techniques or ())
    if wanted:
        scope = "techniques"
    elif scope not in SCOPES:
        raise ValueError(f"scope must be one of {', '.join(SCOPES)}")
    head: Dict[str, Any] = {"scope": scope}
    if scope == "intel":
        from core.detections.gap_run import recent_intel

        try:
            intel = await recent_intel()
        except Exception as exc:  # noqa: BLE001 -- read as not connected
            logger.warning("Coverage by layer: threat intel not read: %s", exc)
            intel = {}
        if not intel:
            return {
                **head,
                "intel": {"connected": False},
                "note": "No threat intelligence is connected (OpenCTI is off, not "
                "set up or not answering), so there are no techniques to answer for.",
                "source": LAYER_SOURCE,
            }
        head["intel"] = {"connected": True, "named_by": intel}
        wanted = sorted(intel)
    end = datetime.now(timezone.utc)
    error = None
    # What a path read says it could not read; the map is read as before.
    unread: Optional[List[str]] = [] if crown_jewel else None
    if episodes is None:
        try:
            episodes = await emulation_episodes(
                end - timedelta(days=caught.LOOKBACK_DAYS), end, unread
            )
        except Exception as exc:  # noqa: BLE001 -- every layer reads not checked
            episodes, error = [], f"the emulation runs could not be read: {exc}"
    live = None
    if run_id and not any(e["investigation_id"] == run_id for e in episodes):
        try:  # a run that just finished is already in the window, once
            mine = await emulation_as_it_stands(run_id)
        except Exception as exc:  # noqa: BLE001 -- the window reads without it
            logger.warning("Coverage by layer: run %s not read: %s", run_id, exc)
            mine = None
            if unread is not None:
                unread.append(f"your own run {run_id} could not be read: {exc}")
        if mine:
            episodes, live = [*episodes, mine], run_id
    runs = _runs(episodes, live)
    if scope == "emulated":
        wanted = sorted({t for r in runs for t in r.techniques})
    elif scope == "all":
        wanted = [row["technique"] for row in report["techniques"]]
        if with_emulated:
            emulated = sorted({t.strip().upper() for r in runs for t in r.techniques})
            wanted += [t for t in emulated if not any(_toward(t, w) for w in wanted)]
    window = utcnow() - timedelta(days=caught.LOOKBACK_DAYS)
    since = min(window, since) if since else window
    body = await asyncio.to_thread(
        _by_layer, report, wanted, runs, error, since, crown_jewel, unread, attempts
    )
    jewel = body.get("crown_jewel")
    if jewel and jewel.get("found"):
        from core.detections.inventory import weak_points

        try:
            jewel["weak_points"] = await asyncio.to_thread(
                weak_points.read, jewel, flaws, asyncio.get_running_loop()
            )
        except Exception as exc:  # noqa: BLE001 -- said, the paths still read
            logger.warning("Crown jewel weak points not read: %s", exc)
            jewel["weak_points_not_read"] = f"the weak points could not be read: {exc}"
    return {**head, **body, "source": LAYER_SOURCE}


def withhold_runs(body: Any, session: Any = None) -> Any:
    """A copy of a kept by-layer body for this reader: each run id it names
    (cell evidence, newest and older runs, unknown steps, emulation.set_aside)
    that the reader cannot read (``run_hidden``) reads ``run_id: null,
    restricted: true``, as ``_run_evidence`` writes it. A failed check
    withholds every id. Each rule's ``stale`` is judged now, against the
    ``caught_max_days`` in force, not as kept."""
    from core.detections.inventory import caught as caught_check
    from core.detections.inventory.rollout_limits import read_limits
    from core.workflows.workflow_run_service import run_hidden

    max_days: Optional[int] = None

    ids: Set[str] = set()

    def collect(node: Any) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("run_id"), str):
                ids.add(node["run_id"])
            for value in node.values():
                collect(value)
        elif isinstance(node, list):
            for value in node:
                collect(value)

    collect(body)
    hidden = set()
    if ids:
        try:
            if session is not None:
                # A savepoint, so a failed check leaves the caller's session usable.
                with session.begin_nested():
                    hidden = {r for r in ids if run_hidden(session, r)}
            else:
                with get_db_manager().session_scope() as own:
                    hidden = {r for r in ids if run_hidden(own, r)}
        except Exception as exc:  # noqa: BLE001 -- withheld, not shown
            logger.warning("Kept by-layer body: run ids not checked: %s", exc)
            hidden = ids

    def copy(node: Any) -> Any:
        if isinstance(node, dict):
            nonlocal max_days
            out = {k: copy(v) for k, v in node.items()}
            if "rule_id" in out and "caught_at" in out:  # a layer's rule evidence
                if max_days is None:
                    max_days = read_limits().caught_max_days
                stored = {"result": out.get("caught"), "at": out["caught_at"]}
                out["stale"] = caught_check.stale(stored, max_days)
            if out.get("run_id") in hidden:
                out.update(run_id=None, restricted=True)
            return out
        if isinstance(node, list):
            return [copy(v) for v in node]
        return node

    return copy(body)


def _narrowed(body: Dict[str, Any], wanted: Optional[Set[str]]) -> Dict[str, Any]:
    """``body`` with only the technique rows in ``wanted`` (all when None)."""
    if wanted is None:
        return body
    rows = [r for r in body.get("techniques") or [] if r.get("technique") in wanted]
    return {**body, "techniques": rows}


def _kept(record_id: Optional[str], compare_to: Optional[str]) -> Dict[str, Any]:
    from core.reporting.day1 import kept_layers

    return {r: kept_layers(r) for r in (record_id, compare_to) if r}


async def read(
    layers: bool = False,
    scope: str = "all",
    techniques: Optional[Iterable[str]] = None,
    run_id: Optional[str] = None,
    compare_to: Optional[str] = None,
    record_id: Optional[str] = None,
    history: bool = False,
    crown_jewel: Optional[str] = None,
    flaws: bool = True,
) -> Dict[str, Any]:
    """``coverage()``, with ``by_layer`` added only when asked for (``layers``,
    a scope other than all, a techniques list, a crown jewel, or any of the
    three below). ``crown_jewel`` adds ``by_layer.crown_jewel``, its declared
    paths (#6437) and its weak_points (#6525); the caller checks who may read
    names first, and passes ``flaws`` False for a reader without findings.read. A
    bad id raises ValueError before anything is read. ``run_id`` is the calling
    agent's unfinished run, read into ``by_layer``; only the agents' own tool
    passes one.

    ``record_id`` makes ``by_layer`` that Day 1 record's kept body instead of
    the live read (narrowed by ``techniques``; scope must stay all).
    ``compare_to`` adds ``comparison``: that older record's kept body against
    the newer side, cell by cell. ``history`` adds each technique's state per
    layer in the newest kept records. Scope all reads with every technique
    emulated in the window whenever it is compared or has history, as kept
    bodies do. A record id that is unknown, not a Day 1 record, or keeps no
    by-layer body raises KeptRecordError (``status`` 404 or 400). Run ids in a kept body are
    re-checked for the reader."""
    from core.reporting.day1 import KeptRecordError, layers_comparison, layers_history

    techniques = technique_ids(techniques or ())
    if record_id and scope != "all":
        raise KeptRecordError(
            "record_id reads a kept body: narrow it with techniques, not scope"
        )
    kept = await asyncio.to_thread(_kept, record_id, compare_to)
    report = await asyncio.to_thread(coverage)
    if not (
        layers
        or scope != "all"
        or techniques
        or compare_to
        or record_id
        or history
        or crown_jewel
    ):
        return report
    if crown_jewel and record_id:
        raise KeptRecordError(
            "record_id reads a kept body, which keeps no crown-jewel path: "
            "read the path live"
        )
    wanted = set(techniques) if techniques else None
    if record_id:
        newer = kept[record_id]
        body = {
            **await asyncio.to_thread(withhold_runs, _narrowed(newer["body"], wanted)),
            "record": {
                "record_id": newer["record_id"],
                "recorded_at": newer["recorded_at"],
            },
        }
    else:
        body = await by_layer(
            report,
            scope,
            techniques,
            run_id,
            with_emulated=bool(compare_to or history),
            crown_jewel=crown_jewel,
            flaws=flaws,
        )
    rows = [r["technique"] for r in body.get("techniques") or []]
    if compare_to:
        older = kept[compare_to]
        # A narrower newer side is compared on its own techniques only.
        narrow = wanted or (None if body.get("scope", "all") == "all" else set(rows))
        result = layers_comparison(
            {**body, "techniques": body.get("techniques") or []},
            _narrowed(older["body"], narrow),
        )
        body["comparison"] = {
            "newer": body.get("record") or {"live": True},
            "older": {
                "record_id": older["record_id"],
                "recorded_at": older["recorded_at"],
            },
            **result,
        }
    if history:
        body["history"] = await asyncio.to_thread(layers_history, techniques or rows)
    report["by_layer"] = body
    return report
