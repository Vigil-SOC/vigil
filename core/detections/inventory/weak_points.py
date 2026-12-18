"""One crown jewel's weak points, in a fixed order (#6525, epic #6521).

A read over reads that already exist: the crown jewel view's own path rows
(``coverage._crown_jewel``), the newest Day 1 record's site items
(``site_report.latest``) and the KEV store's rows per source (``kev_hosts``).
Nothing is stored, scored, alerted or started. Missing evidence is said, never
read as good news.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# The fixed order; never a setting (epic decision 5).
SENSOR = "sensor"
FLAW = "flaw"
NOT_CAUGHT = "tested_not_caught"
NOT_TESTED = "not_tested"
ORDER = [
    {"kind": SENSOR, "label": "silent sensor or declared blind spot"},
    {"kind": FLAW, "label": "known-exploited flaw"},
    {"kind": NOT_CAUGHT, "label": "tested and not caught"},
    {"kind": NOT_TESTED, "label": "not tested in the last 30 days, or not checked"},
]
ROUTES = ("crown_jewel", "administrator", "dependency")
TRAFFIC = "not checked yet: traffic is not read"
NOT_READ = (
    "internet exposure, privileged accounts, MFA and backups are not read by this list"
)
NONE_FOUND = "none found on the routes Vigil checks"
UNVERIFIED = "unverified: sensor silent"
NO_OWNER = "no owner"
OWNERS_UNREAD = "owners not read"
NEEDS = "needs findings.read"
BY_ADDRESS = "flaws not checked: declared by address or account"
_BLIND = "not checked: a declared blind spot covers it"
_NOT_CAUGHT = (
    "missed",
    "partly_caught",
    "alert_seen_technique_not_matched",
    "seen_at_tactic_level",
)
_STRONG = ("caught", "prevented")
SOURCE = (
    "The routes are the crown jewel, its administered_by entries and its "
    "depends_on entries; no other link is inferred, and a dependency gets the "
    "sensor and flaw kinds only. Kinds in a fixed order: a silent sensor or "
    "declared blind spot (the newest Day 1 record with the site module, its "
    "date beside it; silent is not heard from within 7 days, or never heard "
    "from in that record); a known-exploited flaw (the KEV store's rows per "
    "source matched through host: selectors only, ransomware first, then newest "
    "added); tested and not caught (this view's own path rows); then a count of "
    "techniques not tested in the last 30 days or not checked, with reasons, "
    "never read as missed. Within a kind: the crown jewel, administrators, "
    "dependencies, then newest evidence. Nothing here is a score, an alert or a "
    "case, and nothing is started."
)


def _when(stamp: Optional[str]) -> str:
    """A stored stamp as a reader reads it: 2026-12-08 18:13 UTC."""
    try:
        return f"{datetime.fromisoformat(str(stamp).replace('Z', '+00:00')):%Y-%m-%d %H:%M} UTC"
    except ValueError:
        return str(stamp)


def _route_rank(route: str) -> int:
    return ROUTES.index(route)


def _newest_first(
    items: List[Dict[str, Any]], extra=lambda i: ()
) -> List[Dict[str, Any]]:
    # Two stable sorts: newest evidence first, then route order on top.
    items = sorted(items, key=lambda i: i.get("at") or "", reverse=True)
    return sorted(items, key=lambda i: (_route_rank(i["route"]), *extra(i)))


def _owners(found: Optional[List[str]]) -> Any:
    if found is None:
        return OWNERS_UNREAD
    return found or NO_OWNER


def _hunt(route: str, entry: str, jewel: str, selectors: List[str]) -> Dict[str, Any]:
    """A hunt on the entry, offered and never started: the SIEM may still hold its logs."""
    whose = (
        "crown jewel" if route == "crown_jewel" else f"{route} of crown jewel {jewel}"
    )
    return {
        "hunt": {
            "hypothesis": f"Someone reached {entry} ({whose}) without being seen.",
            # Plain keys only; a pattern or range is left for the person to name.
            "subjects": [
                s for s in selectors if "*" not in s and not s.startswith("cidr:")
            ],
        }
    }


# --- kind 1: the Day 1 site items -------------------------------------------


def _sensor(
    jewel: Dict[str, Any], routes: List[Tuple[str, str, List[str]]], not_checked: list
) -> Tuple[List[dict], List[dict], Dict[Tuple[str, str], Any], set, Dict[str, Any]]:
    """Sensor items, heard-from strengths, each entry's Day 1 owners, the silent
    entries and the source line."""
    from core.reporting.checks import SITE
    from core.reporting.enablement import disabled_module_ids
    from core.reporting.site_report import MATCHED, NOT_EVALUATED, NOT_OBSERVED, latest

    items: List[dict] = []
    strengths: List[dict] = []
    owners: Dict[Tuple[str, str], Any] = {}
    silent: set = set()
    try:
        record = latest()
        off = SITE.id in disabled_module_ids()
    except Exception as exc:  # noqa: BLE001 - said, never read as heard from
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


def read(body: Dict[str, Any], flaws: bool = True) -> Dict[str, Any]:
    """``weak_points`` for a found crown jewel's view ``body``. ``flaws`` False
    when the reader lacks findings.read: that kind reads its need, no count."""
    from core import site
    from core.detections.inventory.coverage import COULD_NOT_READ, PATH_RELATION

    not_checked: List[Dict[str, Any]] = [
        {
            "kind": "traffic",
            "what": "undeclared access and second-hop zones",
            "since": None,
            "reason": TRAFFIC,
        }
    ]
    not_checked += [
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

    sensor, heard, entry_owners, silent, day1 = _sensor(jewel, routes, not_checked)
    flaw, kev_lines = _flaws(routes, flaws, not_checked)
    missed, untested, strong = _paths(body, COULD_NOT_READ)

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
        if item["kind"] != SENSOR and (
            entry in silent or (on_path and jewel["name"] in silent)
        ):
            item["unverified"] = UNVERIFIED
        if item["kind"] in (SENSOR, FLAW, NOT_CAUGHT) and "must_change" not in item:
            # The site may have changed since the path read: the entry is its own selector.
            subjects = selectors.get((route, entry), [entry])
            item.setdefault("next", _hunt(route, entry, jewel["name"], subjects))
        return item

    items = [finish(i) for i in [*_newest_first(sensor), *flaw, *_newest_first(missed)]]
    untested = [finish(i) for i in untested]
    paths_line = {
        "source": "paths",
        "read_at": "live",
        "state": "read now, last 30 days of compose emulation runs",
    }
    out: Dict[str, Any] = {
        "order": ORDER,
        "items": items,
        "not_tested": {"count": len(untested), "items": untested},
        "strengths": [finish(i) for i in _newest_first(strong)] + _newest_first(heard),
        "sources": [
            day1,
            *kev_lines,
            paths_line,
            {"source": "traffic", "read_at": None, "state": TRAFFIC},
        ],
        "not_checked": not_checked,
        "not_read": NOT_READ,
        "source": SOURCE,
    }
    if not items:
        out["none_found"] = NONE_FOUND
    return out
