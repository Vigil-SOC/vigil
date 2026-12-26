"""One crown jewel's weak points, in a fixed order (#6525, #6536, epic #6521).

A read over reads that already exist: the crown jewel view's own path rows
(``coverage._crown_jewel``), the newest Day 1 record's site items and stored
site traffic section (``site_report.latest``) and the KEV store's rows per
source (``kev_hosts``).
Nothing is stored, scored, alerted or started. Missing evidence is said, never
read as good news.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# The fixed order; never a setting (epic decision 5).
COMBINED = "combined"
NEW_ADMIN = "new_undeclared_admin"
SENSOR = "sensor"
FLAW = "flaw"
PROVEN = "proven_weakness"
CLOUD = "failing_cloud_control"
NOT_CAUGHT = "tested_not_caught"
STANDING_ADMIN = "standing_undeclared_admin"
SECOND_HOP = "second_hop_blind_spot"
NOT_TESTED = "not_tested"
ORDER = [
    {
        "kind": COMBINED,
        "label": "a silent sensor or known-exploited flaw on the crown jewel, "
        "with undeclared admin access to it",
    },
    {"kind": NEW_ADMIN, "label": "new undeclared admin access"},
    {"kind": SENSOR, "label": "silent sensor or declared blind spot"},
    {"kind": FLAW, "label": "known-exploited flaw"},
    {"kind": PROVEN, "label": "weakness a test proved exploitable"},
    {"kind": CLOUD, "label": "failing cloud control"},
    {"kind": NOT_CAUGHT, "label": "tested and not caught"},
    {"kind": STANDING_ADMIN, "label": "standing undeclared admin access"},
    {"kind": SECOND_HOP, "label": "declared blind spot in a second-hop zone"},
    {"kind": NOT_TESTED, "label": "not tested in the last 30 days, or not checked"},
]
ROUTES = ("crown_jewel", "administrator", "dependency", "zone")
TRAFFIC_WHAT = (
    "combined items, undeclared admin access and blind spots in second-hop zones"
)
NOT_READ = (
    "internet exposure, privileged accounts, MFA and backups are not read by this list"
)
NONE_FOUND = "none found on the routes Vigil checks"
UNVERIFIED = "unverified: sensor silent"
NO_OWNER = "no owner"
OWNERS_UNREAD = "owners not read"
NEEDS = "needs findings.read"
BY_ADDRESS = "flaws not checked: declared by address or account"
NOT_ALERTED = "this failure never arrived in Vigil as an alert"
NO_OPEN_CASE = "its alert arrived, but is marked noise or on no open case"
_BLIND = "not checked: a declared blind spot covers it"
_NOT_CAUGHT = (
    "missed",
    "partly_caught",
    "alert_seen_technique_not_matched",
    "seen_at_tactic_level",
)
_STRONG = ("caught", "prevented")
# The Day 1 site module's own words for a line's change (#6517, SiteItems.tsx).
CHANGE_WORDS = {
    "new": "new: not seen on any earlier kept day",
    "first_seen_partial": "first seen, but earlier days were not all read",
    "not_compared": "not compared: an end was declared differently on a kept day",
    "nothing_to_compare": "nothing earlier to compare with",
}
_LINK_SOURCE = (
    "source",
    "days",
    "change",
    "first_day",
    "first_kept",
    "first_seen",
    "last_seen",
)
CANNOT_TELL = "Vigil cannot tell which of {}'s hosts the access reached"
SOURCE = (
    "The routes are the crown jewel, its administered_by entries, its "
    "depends_on entries, and the declared zones the newest Day 1 record's site "
    "traffic saw reaching it over admin-type access; no other link is inferred, "
    "and a dependency gets the sensor, flaw, proven weakness and cloud control "
    "kinds only. Kinds "
    "in a fixed "
    "order: (1) a silent sensor or known-exploited flaw on the crown jewel, "
    "together with undeclared admin access to it: one item that replaces and "
    "names what it combines, formed from a flaw only for a findings.read "
    "reader; (2) new undeclared admin access, in the site module's own words "
    "(new, or first seen but earlier days were not all read); (3) a silent "
    "sensor or declared blind spot (the newest Day 1 record with the site "
    "module, its date beside it; silent is not heard from within 7 days, or "
    "never heard from in that record); (4) a known-exploited flaw (the KEV "
    "store's rows per source matched through host: selectors only, ransomware "
    "first, then newest added); (5) a weakness a test proved exploitable (the "
    "stored weaknesses not closed whose target a host: or agent: selector "
    "names, read now; reopened, proven, unknown, blocked, then fixed, then the "
    "oldest first proven; its next step its Case, when it has one); (6) a "
    "failing cloud control (each tool bound "
    "to failing_controls, under its own label, on each selector of a kind it "
    "reads, read live: a literal one exactly, one whose only * is last by "
    "prefix where the tool takes one; worst severity first, then a resource an "
    "open Finding from another source names; its next step the case of that "
    "failure's alert, when one arrived); (7) tested and not "
    "caught (this view's own path rows); (8) standing undeclared admin access; "
    "(9) a count of declared blind spots on the zone end of an admin line to the "
    "crown jewel; (10) a count of "
    "techniques not tested in the last 30 days or not checked, with reasons, "
    "never read as missed. The traffic kinds read the stored traffic section of "
    "that same Day 1 record, never a traffic store: each source's days stay "
    "apart and are never added, and no machine is named, because the record "
    "keeps none. Within a kind: the crown jewel, administrators, dependencies, "
    "zones, then newest evidence. Nothing here is a score, an alert or a case, "
    "and nothing is started."
)


def _when(stamp: Optional[str]) -> str:
    """A stored stamp as a reader reads it: 2026-12-08 18:13 UTC."""
    try:
        return f"{datetime.fromisoformat(str(stamp).replace('Z', '+00:00')):%Y-%m-%d %H:%M} UTC"
    except ValueError:
        return str(stamp)


def _route_rank(route: str) -> int:
    return ROUTES.index(route)


def _newest_first(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Two stable sorts: newest evidence first, then route order on top.
    items = sorted(items, key=lambda i: i.get("at") or "", reverse=True)
    return sorted(items, key=lambda i: _route_rank(i["route"]))


def _owners(found: Optional[List[str]]) -> Any:
    if found is None:
        return OWNERS_UNREAD
    return found or NO_OWNER


def _plain(selectors: List[str]) -> List[str]:
    # Plain keys only; a pattern or range is left for the person to name.
    return [s for s in selectors if "*" not in s and not s.startswith("cidr:")]


def _hunt(route: str, entry: str, jewel: str, selectors: List[str]) -> Dict[str, Any]:
    """A hunt on the entry, offered and never started: the SIEM may still hold its logs."""
    whose = (
        "crown jewel" if route == "crown_jewel" else f"{route} of crown jewel {jewel}"
    )
    return {
        "hunt": {
            "hypothesis": f"Someone reached {entry} ({whose}) without being seen.",
            "subjects": _plain(selectors),
        }
    }


# --- kind 1: the Day 1 site items -------------------------------------------


def _day1() -> Tuple[Optional[dict], bool, Optional[Exception]]:
    """The newest Day 1 record with the site module, read once so the sensor and
    traffic kinds carry one ``recorded_at``; whether the module is off; the error."""
    from core.reporting.checks import SITE
    from core.reporting.enablement import disabled_module_ids
    from core.reporting.site_report import latest

    try:
        return latest(), SITE.id in disabled_module_ids(), None
    except Exception as exc:  # noqa: BLE001 - said, never read as heard from
        return None, False, exc


def _sensor(
    jewel: Dict[str, Any],
    routes: List[Tuple[str, str, List[str]]],
    not_checked: list,
    day1: Tuple[Optional[dict], bool, Optional[Exception]],
) -> Tuple[List[dict], List[dict], Dict[Tuple[str, str], Any], set, Dict[str, Any]]:
    """Sensor items, heard-from strengths, each entry's Day 1 owners, the silent
    entries and the source line."""
    from core.reporting.site_report import MATCHED, NOT_EVALUATED, NOT_OBSERVED

    items: List[dict] = []
    strengths: List[dict] = []
    owners: Dict[Tuple[str, str], Any] = {}
    silent: set = set()
    record, off, exc = day1
    if exc is not None:
        not_checked.append(
            {
                "kind": SENSOR,
                "what": "sensor state",
                "since": None,
                "reason": f"the Day 1 record could not be read: {exc}",
            }
        )
        return (
            items,
            strengths,
            owners,
            silent,
            {"source": "day1_site", "read_at": None, "state": "could not be read"},
        )
    when = record["recorded_at"] if record else None
    line = {"source": "day1_site", "read_at": when}
    if off:
        not_checked.append(
            {
                "kind": SENSOR,
                "what": "sensor state",
                "since": when,
                "reason": "the Day 1 site module is switched off",
            }
        )
        return items, strengths, owners, silent, {**line, "state": "switched off"}
    if record is None:
        not_checked.append(
            {
                "kind": SENSOR,
                "what": "sensor state",
                "since": None,
                "reason": "no Day 1 record has run the site module",
            }
        )
        return items, strengths, owners, silent, {**line, "state": "never read"}
    listed = (record.get("evidence") or {}).get("items")
    if not listed:
        not_checked.append(
            {
                "kind": SENSOR,
                "what": "sensor state",
                "since": when,
                "reason": "the newest Day 1 record holds no site items",
            }
        )
        return items, strengths, owners, silent, {**line, "state": "no items"}
    name = jewel["name"]
    for route, entry, _sel in routes:
        found = next(
            (
                i
                for i in listed
                if i.get("kind") == route
                and i.get("name") == name
                and (route == "crown_jewel" or i.get("selector") == entry)
            ),
            None,
        )
        if found is None:
            not_checked.append(
                {
                    "kind": SENSOR,
                    "route": route,
                    "entry": entry,
                    "since": when,
                    "reason": f"not in the Day 1 record of {_when(when)}: declared after it",
                }
            )
            continue
        if route != "crown_jewel":
            owners[(route, entry)] = found.get("owners")
        state = found.get("state")
        base = {
            "route": route,
            "entry": entry,
            "source": f"Day 1 site module ({found.get('source') or 'no source'})",
            "record_at": when,
        }
        if state == MATCHED and found.get("seen"):
            strengths.append(
                {
                    **base,
                    "kind": "heard_from",
                    "at": found.get("heard_at"),
                    "evidence": f"heard from at {_when(found.get('heard_at'))}",
                }
            )
        elif state == MATCHED:
            heard = found.get("heard_at")
            silent.add(entry)
            items.append(
                {
                    **base,
                    "kind": SENSOR,
                    "at": heard or when,
                    "at_means": "silent since" if heard else "record date",
                    "evidence": "not heard from within 7 days"
                    + (
                        f"; last heard {_when(heard)}"
                        if heard
                        else "; never heard from"
                    )
                    + f", in the record of {_when(when)}",
                }
            )
        elif state == NOT_OBSERVED:
            silent.add(entry)
            items.append(
                {
                    **base,
                    "kind": SENSOR,
                    "at": when,
                    "at_means": "record date",
                    "evidence": f"never heard from in the record of {_when(when)}",
                }
            )
        elif state == NOT_EVALUATED and str(found.get("reason", "")).startswith(_BLIND):
            silent.add(entry)
            items.append(
                {
                    **base,
                    "kind": SENSOR,
                    "blind_spot": True,
                    "at": when,
                    "at_means": "record date",
                    "evidence": f"{found['reason'].removeprefix('not checked: ')}, in the record of {_when(when)}",
                }
            )
        else:
            not_checked.append(
                {
                    "kind": SENSOR,
                    "route": route,
                    "entry": entry,
                    "since": when,
                    "reason": found.get("reason") or "not evaluated",
                }
            )
    return items, strengths, owners, silent, {**line, "state": "read"}


# --- kind 2: the KEV store ---------------------------------------------------


def _flaws(
    routes: List[Tuple[str, str, List[str]]], allowed: bool, not_checked: list
) -> Tuple[List[dict], List[Dict[str, Any]]]:
    """Flaw items matched through host: selectors only, as kev_hosts._rank matches."""
    from core import kev, site
    from core.integrations.kev_rows import DETECTED
    from core.memory.entity_keys import normalise_key
    from core.reporting import kev_hosts as kh
    from core.reporting.checks import KEV
    from core.reporting.enablement import disabled_module_ids
    from core.storage.unit_of_work import unit_of_work

    hosts = {(r, e): [s for s in sel if s.startswith("host:")] for r, e, sel in routes}
    if not allowed:
        # No count, as the known-exploited list says it.
        not_checked.append(
            {
                "kind": FLAW,
                "what": "known-exploited flaws",
                "since": None,
                "reason": NEEDS,
            }
        )
        return [], [{"source": "kev", "read_at": None, "state": NEEDS}]
    for (route, entry), mine in hosts.items():
        if not mine:
            not_checked.append(
                {
                    "kind": FLAW,
                    "route": route,
                    "entry": entry,
                    "since": None,
                    "reason": BY_ADDRESS,
                }
            )
    items: List[dict] = []
    lines: List[Dict[str, Any]] = []
    try:
        set_up = [s for s in kh.SOURCES if kh._set_up(s)]
        off = KEV.id in disabled_module_ids()
        if not set_up:
            not_checked.append(
                {
                    "kind": FLAW,
                    "what": "known-exploited flaws",
                    "since": None,
                    "reason": kh.NO_SOURCE,
                }
            )
            return [], [{"source": "kev", "read_at": None, "state": "never read"}]
        with unit_of_work() as session:
            every = kh.states(session)
            copy = None if off else kev.effective(session)
            now = datetime.fromisoformat(kh._now(session))
            for source in set_up:
                label = kh.SOURCES[source]
                state = every.get(source) or {}
                done = state.get("complete_at")
                since = kh._z(done) if done else None
                why = (
                    kh.OFF
                    if copy is None
                    else (
                        kh.NOT_READ
                        if done is None
                        else kh._unserved(session, source, state, copy, now)
                    )
                )
                lines.append(
                    {
                        "source": f"kev.{source}",
                        "label": f"{label} KEV",
                        "read_at": since,
                        "state": why or "read",
                    }
                )
                if why:
                    not_checked.append(
                        {
                            "kind": FLAW,
                            "what": f"{label} KEV",
                            "since": since,
                            "reason": why,
                        }
                    )
                    continue
                by_id = {e["cveID"]: e for e in copy["vulnerabilities"]}
                named = kev.named(copy)
                found: Dict[Tuple[str, str, str], set] = {}
                for cve, vendor_state, host, _short in kh._rows(session, source, copy):
                    if vendor_state != DETECTED:
                        continue
                    key = normalise_key(f"host:{host}")
                    for (route, entry), mine in hosts.items():
                        if any(site.selector_matches(s, key) for s in mine):
                            found.setdefault((route, entry, host), set()).add(cve)
                for (route, entry, host), cves in found.items():
                    # Ransomware-Known first, then most recently added, as _rank orders them.
                    ordered = sorted(
                        cves, key=lambda c: (by_id[c]["dateAdded"], c), reverse=True
                    )
                    ordered.sort(
                        key=lambda c: by_id[c]["knownRansomwareCampaignUse"] != "Known"
                    )
                    items.append(
                        {
                            "kind": FLAW,
                            "route": route,
                            "entry": entry,
                            "host": host,
                            "source": f"{label} KEV",
                            "at": since,
                            "at_means": "last read",
                            "ransomware": any(
                                by_id[c]["knownRansomwareCampaignUse"] == "Known"
                                for c in cves
                            ),
                            "added": by_id[ordered[0]]["dateAdded"],
                            "entries": [
                                {
                                    "cve": c,
                                    "ransomware": by_id[c]["knownRansomwareCampaignUse"]
                                    == "Known",
                                    "added": by_id[c]["dateAdded"],
                                    # Only while a catalog beside CISA's is held.
                                    **(
                                        {
                                            "listed_by": kev.listed_by(by_id[c]),
                                            "ransomware_use": kev.ransomware_use(
                                                by_id[c]
                                            ),
                                        }
                                        if named
                                        else {}
                                    ),
                                }
                                for c in ordered
                            ],
                            "evidence": f"{kh._n(len(ordered), 'KEV entry', 'KEV entries')} on {host}",
                            **(
                                {"unverified_source": kh._UNVERIFIED[source]}
                                if source in kh._UNVERIFIED
                                else {}
                            ),
                        }
                    )
    except Exception as exc:  # noqa: BLE001 - said, never read as no flaw
        logger.error("Weak points: KEV rows not read: %s", type(exc).__name__)
        not_checked.append(
            {
                "kind": FLAW,
                "what": "known-exploited flaws",
                "since": None,
                "reason": f"KEV results could not be read: {type(exc).__name__}",
            }
        )
        return [], [
            *lines,
            {"source": "kev", "read_at": None, "state": "could not be read"},
        ]
    items.sort(key=lambda i: i["added"], reverse=True)
    items.sort(key=lambda i: (_route_rank(i["route"]), not i["ransomware"]))
    return items, lines


# --- proven weaknesses: what a weakness_test tool proved (#7381, #7384) ------

# Within a route: reopened first, fixed last; closed is never listed.
_STATE_ORDER = ("reopened", "proven", "unknown", "blocked", "fixed")
_ON_TARGET = ("host", "agent")


def _target_selector_key(target: str) -> Optional[str]:
    """A stored target as an Entity Key a host: or agent: selector matches."""
    from core.response.emulation import AGENT_KEY, target_key

    key = target_key(target)
    if not key:
        return None
    return key if key.startswith(AGENT_KEY) else f"host:{key}"


def _proven(
    routes: List[Tuple[str, str, List[str]]], allowed: bool, not_checked: list
) -> Tuple[List[dict], List[Dict[str, Any]]]:
    """One item per (route, stored weakness not closed) whose target a host: or
    agent: selector of the route names; one read for every route. Nothing stored."""
    from sqlalchemy import text

    from core import site
    from core.auth.permissions import may_read_case
    from core.detections.weakness_retests import ceiling_hold, due_since
    from core.detections.weaknesses import _iso
    from core.integrations import bindings
    from core.storage.models import Case
    from core.storage.unit_of_work import unit_of_work
    from core.time import utcnow

    what = "proven weaknesses"
    if not allowed:
        not_checked.append(
            {"kind": PROVEN, "what": what, "since": None, "reason": NEEDS}
        )
        return [], [
            {
                "source": "weaknesses",
                "label": "Proven weaknesses",
                "read_at": None,
                "state": NEEDS,
            }
        ]
    wanted = [
        (route, entry, s.lower())
        for route, entry, sel in routes
        for s in sel
        if s.partition(":")[0] in _ON_TARGET
    ]
    try:
        tools = sorted(b.tool for b in bindings.tools_for(bindings.WEAKNESS_TEST))
        bound = (
            f"bound test tools: {', '.join(tools)}"
            if tools
            else "no tool is bound to weakness_test"
        )
        now = f"{utcnow().isoformat(timespec='seconds')}Z"
        rows: List[Any] = []
        cases: Dict[str, Dict[str, Any]] = {}
        retest_due: Dict[str, str] = {}
        if wanted:
            # Narrowed in SQL by exact value or the text before a selector's first *;
            # each row is then matched to its routes as the selector reads.
            exact, prefixes = set(), set()
            for _r, _e, s in wanted:
                kind, _, value = s.partition(":")
                head = f"{kind}:" if kind == "agent" else ""
                if "*" in value:
                    pre = (head + value.split("*", 1)[0]).replace("\\", "\\\\")
                    prefixes.add(pre.replace("%", "\\%").replace("_", "\\_") + "%")
                else:
                    exact.add(head + value)
            with unit_of_work() as session:
                rows = (
                    session.execute(
                        text("""
                        SELECT id, tool, weakness_id, target, title, change, state,
                               history, case_id, first_proven_at, act_ids,
                               last_tested_at, updated_at
                        FROM public.weaknesses
                        WHERE state <> 'closed'
                          AND (lower(target) = ANY(:exact)
                               OR lower(target) LIKE ANY(:prefixes))
                    """),
                        {"exact": list(exact), "prefixes": list(prefixes)},
                    )
                    .mappings()
                    .all()
                )
                # Retest due and held at the ceiling (#7432): read as the pass reads
                # it. Unread, the line is left off; the weakness is still listed.
                for r in rows:
                    try:
                        if r["act_ids"] and due_since(session, dict(r)):
                            hold = ceiling_hold(r["tool"], r["target"], r["case_id"])
                            if hold:
                                retest_due[r["id"]] = hold
                    except Exception as exc:  # noqa: BLE001
                        session.rollback()
                        logger.error(
                            "Weak points: retest of %s not read: %s",
                            r["id"],
                            type(exc).__name__,
                        )
                ids = {r["case_id"] for r in rows if r["case_id"]}
                for case in (
                    session.query(Case).filter(Case.case_id.in_(ids)) if ids else []
                ):
                    # A Case the reader cannot read is withheld, as _alerts does.
                    cases[case.case_id] = (
                        {"case_id": case.case_id, "title": case.title}
                        if may_read_case(case)
                        else {"case_id": None, "restricted": True}
                    )
    except Exception as exc:  # noqa: BLE001 - said, never read as none proven
        logger.error("Weak points: weaknesses not read: %s", type(exc).__name__)
        not_checked.append(
            {
                "kind": PROVEN,
                "what": what,
                "since": None,
                "reason": f"stored weaknesses could not be read: {type(exc).__name__}",
            }
        )
        return [], [
            {
                "source": "weaknesses",
                "label": "Proven weaknesses",
                "read_at": None,
                "state": "could not be read",
            }
        ]
    items: List[dict] = []
    for r in rows:
        key = _target_selector_key(r["target"])
        if key is None:
            continue
        history = r["history"] if isinstance(r["history"], list) else []
        last = history[-1] if history and isinstance(history[-1], dict) else {}
        first = _iso(r["first_proven_at"])
        seen = set()
        for route, entry, s in wanted:
            if (route, entry) in seen or not site.selector_matches(s, key):
                continue
            seen.add((route, entry))
            items.append(
                {
                    "kind": PROVEN,
                    "id": r["id"],
                    "route": route,
                    "entry": entry,
                    "selector": s,
                    "target": r["target"],
                    "weakness_id": r["weakness_id"],
                    "title": r["title"],
                    "state": r["state"],
                    "state_at": last.get("at"),
                    "state_source": last.get("source"),
                    "first_proven_at": first,
                    "tool": r["tool"],
                    "source": r["tool"],
                    "at": last.get("at") or first,
                    "at_means": r["state"] if last.get("at") else "first proven",
                    "evidence": f"Proven exploitable on {r['target']}; "
                    f"the tool's id for it is {r['weakness_id']}",
                    **({"change": r["change"]} if r["change"] else {}),
                    **(
                        {"retest_due": retest_due[r["id"]]}
                        if r["id"] in retest_due
                        else {}
                    ),
                    **(
                        {"next": {"case": cases[r["case_id"]]}}
                        if r["case_id"] in cases
                        else {}
                    ),
                }
            )
    items.sort(
        key=lambda i: (
            _route_rank(i["route"]),
            (
                _STATE_ORDER.index(i["state"])
                if i["state"] in _STATE_ORDER
                else len(_STATE_ORDER)
            ),
            i["first_proven_at"] or "",
        )
    )
    return items, [
        {
            "source": "weaknesses",
            "label": "Proven weaknesses",
            "read_at": now,
            "state": f"read; {bound}",
        }
    ]


# --- failing cloud controls: every bound tool, read live (#6586, #6709) ------

# How a pattern names what it reads, by key kind.
_NOUN = {"arn": "ARN", "gcp_resource": "resource name", "azure_resource": "resource ID"}


def _read_of(selector: str) -> Tuple[Optional[str], bool]:
    """The value to read and whether by prefix; None for a pattern that cannot be read."""
    value = selector.partition(":")[2]
    if "*" not in value:
        return value, False
    if value.count("*") == 1 and value.endswith("*") and len(value) > 1:
        return value, True
    return None, False


def _alerts(
    session, alert_ids: List[str]
) -> Tuple[Dict[str, Dict[str, Any]], set, set]:
    """Each alert ID's open case, from its stored alert (a case the reader
    cannot read is withheld, as a run on one is), the IDs with any stored
    alert, and those alerts' data sources."""
    from core.auth.permissions import may_read_case
    from core.cases.case_status import CLOSED
    from core.storage.models import Case, Finding, case_findings

    if not alert_ids:
        return {}, set(), set()
    rows = (
        session.query(Finding.external_id, Case)
        .join(case_findings, case_findings.c.finding_id == Finding.finding_id)
        .join(Case, Case.case_id == case_findings.c.case_id)
        .filter(
            Finding.external_id.in_(alert_ids),
            Finding.noise_marked_at.is_(None),
            Case.status != CLOSED,
        )
        .order_by(Case.created_at.desc())
    )
    found = session.query(Finding.external_id, Finding.data_source).filter(
        Finding.external_id.in_(alert_ids)
    )
    stored, sources = set(), set()
    for ext, source in found:
        stored.add(ext)
        if source:
            sources.add(source)
    out: Dict[str, Dict[str, Any]] = {}
    for ext, case in rows:
        if may_read_case(case):
            if not out.get(ext, {}).get("case_id"):
                out[ext] = {"case_id": case.case_id, "title": case.title}
        else:
            out.setdefault(ext, {"case_id": None, "restricted": True})
    return out, stored, sources


def _named(
    session, resource: str, own: set, sources: set, prefixes: set = frozenset()
) -> bool:
    """Whether an open Finding from a source other than the tool's names the
    resource: not one of the tool's own alerts (``own``, or an ID starting with
    one of its ``prefixes``), not from the data source its stored alerts came
    from (``sources``), not noise-marked, and not linked only to closed cases."""
    from sqlalchemy import Text, and_, cast, exists, func, or_

    from core.cases.case_status import CLOSED
    from core.storage.models import Case, Finding, case_findings

    linked = case_findings.c.finding_id == Finding.finding_id
    other = [
        ~func.coalesce(column, "").in_(list(values))
        for column, values in (
            (Finding.external_id, own),
            (Finding.data_source, sources),
        )
        if values
    ]
    other += [
        ~func.coalesce(column, "").startswith(p, autoescape=True)
        for p in prefixes
        for column in (Finding.finding_id, Finding.external_id)
    ]
    return bool(
        session.query(
            exists().where(
                Finding.noise_marked_at.is_(None),
                *other,
                # A whole JSON string, so a longer name never reads as this one.
                cast(Finding.entity_context, Text).contains(
                    f'"{resource}"', autoescape=True
                ),
                or_(
                    ~exists().where(linked),
                    exists().where(
                        and_(
                            linked,
                            Case.case_id == case_findings.c.case_id,
                            Case.status != CLOSED,
                        )
                    ),
                ),
            )
        ).scalar()
    )


def _cloud(
    routes: List[Tuple[str, str, List[str]]],
    allowed: bool,
    not_checked: list,
    loop: Any = None,
) -> Tuple[List[dict], List[Dict[str, Any]]]:
    """One item per (bound tool, resource, control) failing on a selector of a
    route whose kind a tool's controls part reads, read live; nothing stored.
    One sources line per bound tool. A tool whose integration is not set up is
    no source; with none set up, the not-checked line names them all."""
    from core.integrations import bindings, entity_facts
    from core.integrations.kev_rows import NotRead
    from core.storage.unit_of_work import unit_of_work
    from core.time import utcnow

    unread: Optional[str] = None
    try:
        found = entity_facts.control_sources()
    except Exception as exc:  # noqa: BLE001 - said, never read as none failing
        logger.error("Weak points: controls tools not read: %s", type(exc).__name__)
        found, unread = [], f"could not be read: {type(exc).__name__}"
    what = (
        "failing " + " and ".join(dict.fromkeys(s.label for s in found)) + " controls"
        if found
        else "failing cloud controls"
    )

    def line(src) -> Dict[str, Any]:
        return {"source": src.tool, "label": src.label}

    if not allowed:
        not_checked.append(
            {"kind": CLOUD, "what": what, "since": None, "reason": NEEDS}
        )
        return [], [{**line(s), "read_at": None, "state": NEEDS} for s in found]
    if unread or not found:
        not_checked.append(
            {
                "kind": CLOUD,
                "what": what,
                "since": None,
                "reason": unread or "no tool is bound to read failing controls",
            }
        )
        return [], []
    items: List[dict] = []
    lines: List[Dict[str, Any]] = []
    off: List[str] = []
    for src in found:
        kinds = src.part["kinds"]
        wanted: List[Tuple[str, str, str, str, bool]] = []
        for route, entry, sel in routes:
            for s in sel:
                kind = s.partition(":")[0]
                if kind not in kinds:
                    continue
                value, prefix = _read_of(s)
                noun = _NOUN.get(kind, f"{kind}: value")
                gap = {"kind": CLOUD, "route": route, "entry": entry, "since": None}
                if value is None:
                    not_checked.append(
                        {
                            **gap,
                            "reason": f"the pattern {s} is not read: only a literal "
                            f"{noun} or one whose only * is last can be asked of "
                            f"{src.label}",
                        }
                    )
                elif prefix and not src.part["prefix"]:
                    not_checked.append(
                        {
                            **gap,
                            "reason": f"the pattern {s} is not read: {src.label} "
                            f"is asked for a literal {noun} only",
                        }
                    )
                else:
                    wanted.append((route, entry, s, value, prefix))
        if not wanted:
            shown = ", ".join(f"{k}:" for k in kinds)
            lines.append(
                {**line(src), "read_at": None, "state": f"no {shown} selector to read"}
            )
            continue
        try:
            values = list(dict.fromkeys(v for *_, v, _p in wanted))
            reads = entity_facts.read_controls_blocking(
                src, values, entity_facts.DEFAULTS.budget_seconds * 6, loop
            )
            if reads is None:
                off.append(src.label)
                lines.append({**line(src), "read_at": None, "state": "not set up"})
                continue
            now = f"{utcnow().isoformat(timespec='seconds')}Z"
            mine: List[dict] = []
            failed = 0
            for route, entry, s, value, prefix in wanted:
                read = reads.get(value) or NotRead("not read")
                gap = {"kind": CLOUD, "route": route, "entry": entry, "since": None}
                if not isinstance(read, entity_facts.ControlsRead):
                    failed += 1
                    not_checked.append({**gap, "reason": f"{s}: {read.reason}"})
                    continue
                if read.more:
                    not_checked.append(
                        {
                            **gap,
                            "since": now,
                            "reason": f"{s}: {read.more} more failing "
                            "controls not shown",
                        }
                    )
                if read.paged:
                    not_checked.append(
                        {
                            **gap,
                            "since": now,
                            "reason": f"{s}: {src.label} held a further page "
                            "this read did not take",
                        }
                    )
                for r in read.rows:
                    mine.append(
                        {
                            "kind": CLOUD,
                            "route": route,
                            "entry": entry,
                            "selector": s,
                            "resource": r["resource"],
                            "control": r["id"],
                            "title": r["title"],
                            "severity": r["severity"],
                            "remediation_url": r["remediation_url"],
                            "alert": r["alert_id"],
                            "source": src.label,
                            "at": now,
                            "at_means": "read now",
                            "evidence": f"{r['id'] or 'no control ID'} "
                            f"({r['severity'] or 'no severity'}) failing on "
                            f"{r['resource']}: {r['title']}",
                            **(
                                {"unverified_source": src.part["unverified"]}
                                if src.part["unverified"]
                                else {}
                            ),
                        }
                    )
            own = {i["alert"] for i in mine if i["alert"]}
            # The text every alert ID of the tool starts with, where it says.
            prefixes = {
                r.said["alerts"]
                for r in reads.values()
                if isinstance(r, entity_facts.ControlsRead) and r.said.get("alerts")
            }
            with unit_of_work() as session:
                cases, stored, sources = _alerts(session, list(own))
                named = {
                    a: _named(session, a, own, sources, prefixes)
                    for a in {i["resource"] for i in mine}
                }
            for i in mine:
                ext = i.pop("alert")
                i["named_by_open_finding"] = named[i["resource"]]
                if not ext:
                    i["not_alerted"] = (
                        f"{src.label}'s findings are not matched to alerts"
                    )
                elif ext in cases:
                    i["next"] = {"case": cases[ext]}
                else:
                    i["not_alerted"] = NO_OPEN_CASE if ext in stored else NOT_ALERTED
            items.extend(mine)
            state = (
                "read"
                if not failed
                else f"{len(wanted) - failed} of {len(wanted)} selectors read"
            )
            lines.append(
                {
                    **line(src),
                    "read_at": now if failed < len(wanted) else None,
                    "state": state,
                }
            )
        except Exception as exc:  # noqa: BLE001 - said, never read as none failing
            logger.error(
                "Weak points: %s controls not read: %s", src.label, type(exc).__name__
            )
            not_checked.append(
                {
                    "kind": CLOUD,
                    "what": f"failing {src.label} controls",
                    "since": None,
                    "reason": f"could not be read: {type(exc).__name__}",
                }
            )
            lines.append({**line(src), "read_at": None, "state": "could not be read"})
    if off and len(off) == len(found):
        # No posture tool set up: name the integrations that would fill this.
        words = entity_facts.controls_words(" and ".join(dict.fromkeys(off)))["off"]
        if len(set(off)) > 1:
            words = words.replace(" is not set up", " are not set up")
        not_checked.append(
            {"kind": CLOUD, "what": what, "since": None, "reason": words}
        )
    items.sort(
        key=lambda i: (
            _route_rank(i["route"]),
            bindings.severity_rank(i["severity"]),
            not i["named_by_open_finding"],
            i["resource"],
            i["control"],
            i["source"],
        )
    )
    return items, lines


# --- kinds 3 and 4, and strengths: the view's own path rows ----------------


def _newest(steps: List[Dict[str, Any]], results=None) -> Optional[str]:
    times = [
        s["started_at"]
        for s in steps
        if s.get("started_at") and (results is None or s.get("result") in results)
    ]
    return max(times) if times else None


def _paths(
    body: Dict[str, Any], could_not: str
) -> Tuple[List[dict], List[dict], List[dict]]:
    tests = {(t["entry"], t["technique"]): t for t in body.get("test_next") or []}
    first = {
        (c["entry"], c["technique"]): c["must_change"]
        for c in body.get("cannot_test") or []
    }
    missed, untested, strong = [], [], []
    for path in body.get("paths") or []:
        entry = path["entry"]
        for row in path["techniques"]:
            state, steps = row["state"], row.get("steps") or []
            key = (entry, row["technique"])
            base = {
                "route": "administrator",
                "entry": entry,
                "technique": row["technique"],
                "state": state,
            }
            if state in _NOT_CAUGHT:
                at = _newest(steps)
                missed.append(
                    {
                        **base,
                        "kind": NOT_CAUGHT,
                        "source": "compose emulation runs, this view's path rows",
                        "at": at,
                        "at_means": "tested on",
                        "hosts": {"from": path["sources"], "to": path["targets"]},
                        **({"reason": row["reason"]} if row.get("reason") else {}),
                        **({"next": {"test": tests[key]}} if key in tests else {}),
                        **({"must_change": first[key]} if key in first else {}),
                    }
                )
            elif state == "not_checked" and row.get("reason") != could_not:
                untested.append(
                    {
                        **base,
                        "kind": NOT_TESTED,
                        "reason": row.get("reason"),
                        **({"next": {"test": tests[key]}} if key in tests else {}),
                        **({"must_change": first[key]} if key in first else {}),
                    }
                )
            elif state in _STRONG:
                good = [s for s in steps if s.get("result") in _STRONG]
                strong.append(
                    {
                        **base,
                        "kind": "tested_and_caught",
                        "route": "administrator",
                        "hosts": sorted(
                            {
                                h
                                for s in good
                                for h in (s.get("source"), s.get("target"))
                                if h
                            }
                        ),
                        "at": _newest(good),
                        **(
                            {
                                "stale": "stale, retest",
                                "stale_since": row["stale"]["caught_at"],
                            }
                            if row.get("stale")
                            else {}
                        ),
                    }
                )
    return missed, untested, strong


# --- kinds 1, 2, 6 and 7: the same record's stored site traffic (#6536) -----


def _traffic_unread(record, off, exc) -> Optional[str]:
    """Why the record's traffic section cannot be read for this list, or None."""
    if exc is not None:
        return f"the Day 1 record could not be read: {exc}"
    if off:
        return "the Day 1 site module is switched off"
    if record is None:
        return "no Day 1 record has run the site module"
    section = (record.get("evidence") or {}).get("traffic")
    if not section:
        return f"the Day 1 record of {_when(record['recorded_at'])} holds no site traffic section"
    if section.get("not_checked"):
        return str(section["not_checked"]).removeprefix("not checked: ")
    if not any(s.get("read") for s in section.get("sources") or []):
        w = section.get("window") or {}
        return (
            f"no source read site traffic on any of the {w.get('days')} days "
            f"from {w.get('first')} to {w.get('last')}"
        )
    return None


def _zone_hunt(frm: str, service: str, jewel: str, selectors: List[str], why: str):
    """A hunt from a line's from end: a declared zone goes in as the hunt's zone
    scope (#5212); any other end hunts on the crown jewel alone."""
    zone = frm.partition(":")[2] if frm.startswith("zone:") else None
    hunt: Dict[str, Any] = {
        "hypothesis": f"Someone {'in zone ' + zone if zone else 'from ' + frm} "
        f"reached crown jewel {jewel} over {service}: {why}.",
        "subjects": _plain(selectors),
    }
    if zone:
        hunt["zone"] = zone
    return {"hunt": hunt}


def _traffic(
    jewel: Dict[str, Any],
    row: Dict[str, Any],
    day1: Tuple[Optional[dict], bool, Optional[Exception]],
    not_checked: list,
) -> Tuple[Optional[List[dict]], List[dict], Dict[Tuple[str, str], Any], List[dict]]:
    """The undeclared admin lines to the crown jewel (None when traffic was not
    read), second-hop blind spot items, each from end's owners and the source
    lines. Reads only the record's stored ``traffic`` section."""
    from core.reporting.site_report import _spots_for

    record, off, exc = day1
    when = record["recorded_at"] if record else None
    why = _traffic_unread(record, off, exc)
    if why:
        not_checked.append(
            {"kind": "traffic", "what": TRAFFIC_WHAT, "since": when, "reason": why}
        )
        return None, [], {}, [{"source": "traffic", "read_at": when, "state": why}]
    evidence = record.get("evidence") or {}
    section = evidence["traffic"]
    w = section.get("window") or {}
    lines_out: List[dict] = []
    for s in section.get("sources") or []:
        parts = [
            f"read {s.get('read')} of {s.get('of')} days, {w.get('first')} to {w.get('last')}"
        ]
        if s.get("first_pass_only"):
            parts.append(f"{s['first_pass_only']} first pass only")
        parts += [f"not read {n}: {r}" for r, n in (s.get("not_read") or {}).items()]
        lines_out.append(
            {
                "source": f"traffic.{s['source']}",
                "label": f"Site traffic, {s['source']}",
                "read_at": when,
                "state": "; ".join(parts),
            }
        )
    if section.get("left_out"):
        not_checked.append(
            {
                "kind": "traffic",
                "what": "link lines left out of the Day 1 record",
                "since": when,
                "reason": f"{section['left_out']} link lines past the first "
                f"{len(section.get('links') or [])} were left out; this crown "
                "jewel's lines could be among them",
            }
        )

    name = jewel["name"]
    selectors = list(jewel.get("selectors") or [])
    zone_items = {
        f"zone:{i.get('name')}": i
        for i in evidence.get("items") or []
        if i.get("kind") == "zone"
    }
    on_jewel = set(_spots_for((f"crown_jewel:{name}",), row))
    undeclared: List[dict] = []
    hops: Dict[Tuple[str, str], List[str]] = {}
    owners: Dict[Tuple[str, str], Any] = {}
    for line in section.get("links") or []:
        if line.get("to") != f"crown_jewel:{name}" or not line.get("admin"):
            continue
        frm, service = line["from"], line["service"]
        if frm.startswith("zone:"):
            owners[("zone", frm)] = (zone_items.get(frm) or {}).get("owners")
            # A blind spot on the zone end only; one on the crown jewel is the sensor kind.
            stored = set(line.get("blind_spots") or [])
            for spot in sorted(stored & set(_spots_for((frm,), row)) - on_jewel):
                hops.setdefault((frm, spot), []).append(service)
        else:
            owners[("zone", frm)] = (
                []
            )  # internet or undeclared: no file declares an owner
        # A link declared not expected (#7206) is no cover either; "fails" is
        # set only on admin lines nothing covers.
        state = line.get("state")
        if state != "undeclared" and not (state == "not_expected" and "fails" in line):
            continue
        sources = line.get("sources") or []
        change = line.get("change")
        firsts = [s["first_day"] for s in sources if s.get("first_day")]
        lasts = [s["last_seen"] for s in sources if s.get("last_seen")]
        undeclared.append(
            {
                "route": "zone",
                "entry": frm,
                "to": line["to"],
                "service": service,
                "evidence": f"{'not expected' if line['state'] == 'not_expected' else 'undeclared'} "
                f"admin-type access from {frm} over {service}",
                "source": "Day 1 site traffic",
                "record_at": when,
                # Each source's days and first and last seen, kept apart, never summed.
                "sources": [
                    {k: v for k, v in src.items() if k in _LINK_SOURCE}
                    for src in sources
                ],
                **({"change": change} if change else {}),
                **(
                    {"change_words": CHANGE_WORDS[change]}
                    if change in CHANGE_WORDS
                    else {}
                ),
                **({"may_overlap": True} if line.get("may_overlap") else {}),
                **({"why": line["why"]} if line.get("why") else {}),
                **({"first_day": min(firsts)} if firsts else {}),
                **({"last_seen": max(lasts)} if lasts else {}),
            }
        )
    second_hop = [
        {
            "kind": SECOND_HOP,
            "route": "zone",
            "entry": frm,
            "spot": spot,
            "services": services,
            "evidence": f"declared blind spot {spot} on {frm}, which reached "
            f"{name} over {', '.join(services)}",
            "source": "Day 1 site traffic",
            "at": when,
            "at_means": "record date",
            "record_at": when,
            "next": _zone_hunt(
                frm,
                services[0],
                name,
                selectors,
                "a declared blind spot there means no sensor saw who",
            ),
        }
        for (frm, spot), services in hops.items()
    ]
    return undeclared, second_hop, owners, lines_out


def read(body: Dict[str, Any], flaws: bool = True, loop: Any = None) -> Dict[str, Any]:
    """``weak_points`` for a found crown jewel's view ``body``. ``flaws`` False
    when the reader lacks findings.read: that kind reads its need, no count.
    ``loop``: the event loop the MCP client lives on, for the cloud controls read."""
    from core import site
    from core.detections.inventory.coverage import COULD_NOT_READ, PATH_RELATION

    not_checked: List[Dict[str, Any]] = [
        {"kind": "paths", "what": "the paths", "since": None, "reason": c}
        for c in body.get("could_not_read") or []
    ]
    try:
        row = site.applied_site(strict=True)
        jewel = next(
            j
            for j in (row.get("items") or {}).get("crown_jewels") or []
            if j.get("name") == body["name"]
        )
    except Exception as exc:  # noqa: BLE001 - nothing listed is read as found
        return {
            "order": ORDER,
            "items": [],
            "second_hop": {"count": 0, "items": []},
            "not_tested": {"count": 0, "items": []},
            "strengths": [],
            "sources": [],
            "not_checked": [
                *not_checked,
                {
                    "kind": "site",
                    "what": "the declared site",
                    "since": None,
                    "reason": f"could not be read: {exc}",
                },
            ],
            "not_read": NOT_READ,
            "source": SOURCE,
        }
    routes: List[Tuple[str, str, List[str]]] = [
        ("crown_jewel", jewel["name"], list(jewel.get("selectors") or []))
    ]
    routes += [("administrator", e, [e]) for e in jewel.get(PATH_RELATION) or []]
    routes += [("dependency", e, [e]) for e in jewel.get("depends_on") or []]

    # One record for the sensor and the traffic kinds, so both carry one recorded_at.
    record = _day1()
    sensor, heard, entry_owners, silent, day1 = _sensor(
        jewel, routes, not_checked, record
    )
    flaw, kev_lines = _flaws(routes, flaws, not_checked)
    proven, proven_lines = _proven(routes, flaws, not_checked)
    cloud, cloud_lines = _cloud(routes, flaws, not_checked, loop)
    missed, untested, strong = _paths(body, COULD_NOT_READ)
    undeclared, second_hop, zone_owners, traffic_lines = _traffic(
        jewel, row, record, not_checked
    )
    entry_owners.update(zone_owners)

    # The crown jewel's owners as site_view resolves them; an entry's from its Day 1 item.
    try:
        view = site.site_view(row, report=False, proposal=False)
        listed = next(
            j for j in view.get("crown_jewels") or [] if j.get("name") == jewel["name"]
        )
        jewel_owners: Optional[List[str]] = [
            o["resolved"] for o in listed.get("owners") or [] if o.get("resolved")
        ]
    except Exception:  # noqa: BLE001 - said as not read, never as no owner
        jewel_owners = None
    selectors = {(r, e): s for r, e, s in routes}

    def finish(item: Dict[str, Any]) -> Dict[str, Any]:
        route, entry = item["route"], item["entry"]
        item["owners"] = _owners(
            jewel_owners if route == "crown_jewel" else entry_owners.get((route, entry))
        )
        # A silent entry's other items, and a path whose target (the crown jewel) is silent.
        on_path = item["kind"] in (NOT_CAUGHT, NOT_TESTED, "tested_and_caught")
        # A control a posture tool reports does not hang on a sensor.
        # Nor does a weakness a test proved.
        if item["kind"] not in (SENSOR, COMBINED, CLOUD, PROVEN) and (
            entry in silent or (on_path and jewel["name"] in silent)
        ):
            item["unverified"] = UNVERIFIED
        if item["kind"] in (SENSOR, FLAW, NOT_CAUGHT) and "must_change" not in item:
            # The site may have changed since the path read: the entry is its own selector.
            subjects = selectors.get((route, entry), [entry])
            item.setdefault("next", _hunt(route, entry, jewel["name"], subjects))
        return item

    name = jewel["name"]
    jewel_sel = selectors[("crown_jewel", name)]
    # The crown jewel's file and line, as its Day 1 item carries them.
    j1 = next(
        (
            i
            for i in ((record[0] or {}).get("evidence") or {}).get("items") or []
            if i.get("kind") == "crown_jewel" and i.get("name") == name
        ),
        jewel,
    )
    new_admin: List[dict] = []
    standing: List[dict] = []
    for line in undeclared or []:
        frm, service = line["entry"], line["service"]
        if line.get("change") in ("new", "first_seen_partial"):
            new_admin.append(
                {
                    **line,
                    "kind": NEW_ADMIN,
                    "at": line.get("first_day"),
                    "at_means": "first seen",
                    "next": _zone_hunt(
                        frm,
                        service,
                        name,
                        jewel_sel,
                        "admin-type access nobody declared",
                    ),
                }
            )
        else:
            standing.append(
                {
                    **line,
                    "kind": STANDING_ADMIN,
                    "at": line.get("last_seen") or line["record_at"],
                    "at_means": "last seen" if line.get("last_seen") else "record date",
                    "next": {
                        "declare": {
                            "file": j1.get("file"),
                            "line": j1.get("line"),
                            "what": f"declare it on {name}: add the administrator "
                            f"to administered_by, or an expected link from {frm} "
                            f"naming {service}",
                        },
                        **_zone_hunt(
                            frm,
                            service,
                            name,
                            jewel_sel,
                            "admin-type access nobody declared",
                        ),
                    },
                }
            )

    # Kind 1: the crown jewel's own silent sensor or flaw (a flaw only reaches
    # here with findings.read) together with undeclared admin access to it.
    own = [
        i
        for i in [*sensor, *flaw]
        if i["route"] == "crown_jewel" and not i.get("blind_spot")
    ]
    lines = [*new_admin, *standing]
    combined: List[dict] = []
    if own and lines:
        parts = [*own, *lines]
        first = own[0]
        combined.append(
            {
                "kind": COMBINED,
                "route": "crown_jewel",
                "entry": name,
                "combines": [
                    {
                        k: p[k]
                        for k in (
                            "kind",
                            "route",
                            "entry",
                            "evidence",
                            "source",
                            "at",
                            "at_means",
                            "service",
                            "change_words",
                            "why",
                            "may_overlap",
                            "sources",
                            "entries",
                            "ransomware",
                        )
                        if k in p
                    }
                    for p in parts
                ],
                "evidence": "; ".join(
                    (
                        (
                            "silent sensor: "
                            if p["kind"] == SENSOR
                            else "known-exploited flaw: "
                        )
                        if p in own
                        else ""
                    )
                    + p["evidence"]
                    for p in parts
                ),
                "cannot_tell": CANNOT_TELL.format(name),
                "source": ", ".join(dict.fromkeys(p["source"] for p in parts)),
                "at": first.get("at"),
                "at_means": first.get("at_means"),
                "record_at": record[0]["recorded_at"] if record[0] else None,
                "next": {
                    "hunt": {
                        "hypothesis": f"Someone reached {name} (crown jewel) over "
                        f"admin-type access nobody declared, from "
                        f"{', '.join(dict.fromkeys(x['entry'] for x in lines))}, "
                        + (
                            "while its sensor was silent."
                            if first["kind"] == SENSOR
                            else "while it carried a known-exploited flaw."
                        ),
                        "subjects": _plain(jewel_sel),
                    }
                },
            }
        )
        # The combined item replaces what it names.
        sensor = [i for i in sensor if i not in own]
        flaw = [i for i in flaw if i not in own]
        new_admin = standing = []

    items = [
        finish(i)
        for i in [
            *combined,
            *_newest_first(new_admin),
            *_newest_first(sensor),
            *flaw,
            *proven,
            *cloud,
            *_newest_first(missed),
            *_newest_first(standing),
        ]
    ]
    second_hop = [finish(i) for i in _newest_first(second_hop)]
    untested = [finish(i) for i in untested]
    paths_line = {
        "source": "paths",
        "read_at": "live",
        "state": "read now, last 30 days of compose emulation runs",
    }
    out: Dict[str, Any] = {
        "order": ORDER,
        "items": items,
        "second_hop": {"count": len(second_hop), "items": second_hop},
        "not_tested": {"count": len(untested), "items": untested},
        "strengths": [finish(i) for i in _newest_first(strong)] + _newest_first(heard),
        "sources": [
            day1,
            *kev_lines,
            *proven_lines,
            *cloud_lines,
            paths_line,
            *traffic_lines,
        ],
        "not_checked": not_checked,
        "not_read": NOT_READ,
        "source": SOURCE,
    }
    if not items and not second_hop:
        out["none_found"] = NONE_FOUND
    return out
