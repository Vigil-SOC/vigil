"""Declared decoys (#6353): ``decoys/*.md`` in the declared directory.

The parser, the ``decoys.applied`` row the daemon writes, the tie of a decoy
read to one declared decoy, and the coverage read. Decoys are kept out of
``site.applied`` on purpose (#6350 decision 1): every reader of the site, the
site agent included, would otherwise see them. Nothing here reaches recall, a
hunt's opening context or a model call.

Each file's YAML front matter holds one list, ``decoys``; an entry has
``name``, ``kind``, ``place``, ``reported_by``, an optional
``identified_by`` and an optional ``bait``:

- ``kind``: free text; :data:`KIND_NAMES` are the preferred names.
- ``place``: a zone, crown jewel, role or declared agent by name, or a
  selector (``core.site.parse_selector``).
- ``reported_by``: a push source (``http-push-<label>``) or a rule name, as
  the decoy lead list matches them.
- ``identified_by``: selectors naming the value in a finding that identifies
  this decoy (a token label, a decoy host).
- ``bait``: the name of a planted value, one the site placed in one place and
  nobody can guess (#7592). Decoys with the same ``bait`` are one bait, and
  readers of it join one Case. Vigil holds no value and does not check the
  claim. A planted decoy needs ``identified_by`` or must be the only decoy of
  its ``reported_by``: a read not tied to one decoy links nobody.

There is no field for a decoy's value. A refusal anywhere, or a named place
the applied site does not declare, rejects the whole revision with file and
line; the last applied decoys stay.
"""

from __future__ import annotations

import logging
import re
import time
from datetime import timedelta
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from core.frontmatter import (
    FrontmatterError,
    frontmatter_alias_line,
    frontmatter_node,
    split_frontmatter,
)
from core.intent import IntentRejected
from core.site import (
    OT_ROLE,
    _mapping,
    declared,
    parse_selector,
    selector_matches,
    selectors_overlap,
)

logger = logging.getLogger(__name__)

DECOYS_APPLIED_KEY = "decoys.applied"
DECOYS_DIR_NAME = "decoys"
# The ceiling on one revision, and the confirmation window. Constants on purpose.
MAX_DECOYS_BYTES = 256 * 1024
MAX_DECOYS = 500
CONFIRM_DAYS = 90

FIELDS = {
    "name": True,
    "kind": True,
    "place": True,
    "reported_by": True,
    "identified_by": False,
    "bait": False,
}
KIND_NAMES = ("credential", "record", "network_service", "ot_device", "agent_tool")
# Site lists a place may name, and the word a refusal uses.
PLACE_LISTS = {
    "zones": "zone",
    "crown_jewels": "crown jewel",
    "roles": "role",
    "agents": "agent",
}

CONFIRMED = "confirmed"
NOT_CONFIRMED = "not_confirmed"
NOT_ON_LIST = "reporter_not_on_lead_list"
NOTHING_DECLARED = "Nothing is declared: VIGIL_INTENT_DIR is not set"

DecoyRejected = IntentRejected  # file, line, reason

_EMPTY_FRONT = re.compile(r"\A---[ \t]*\r?\n---[ \t]*(\r?\n|\Z)")


# --- Parser ------------------------------------------------------------------


def _parse_file(name: str, content: str) -> List[Dict[str, Any]]:
    try:
        front, _ = split_frontmatter(content)
    except FrontmatterError as exc:
        problem = getattr(exc.__cause__, "problem", None)
        raise DecoyRejected(
            name, exc.line, f"invalid YAML: {problem}" if problem else str(exc)
        ) from exc
    if front is None:
        if not _EMPTY_FRONT.match(content):
            raise DecoyRejected(name, 1, "no YAML front matter")
        return []
    alias = frontmatter_alias_line(content)
    if alias:
        raise DecoyRejected(name, alias, "YAML anchors and aliases are not allowed")
    root, first = frontmatter_node(content)

    def line(node: Any) -> int:
        return first + node.start_mark.line if node is not None else first

    def refuse_duplicates(node: Any) -> None:
        if isinstance(node, yaml.MappingNode):
            seen: set = set()
            for key_node, value_node in node.value:
                if key_node.value in seen:
                    raise DecoyRejected(
                        name, line(key_node), f"duplicate key {key_node.value!r}"
                    )
                seen.add(key_node.value)
                refuse_duplicates(value_node)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                refuse_duplicates(child)

    refuse_duplicates(root)
    keys = _mapping(root)
    for key in front:
        if key != "decoys":
            raise DecoyRejected(
                name,
                line(keys.get(str(key), (None,))[0]),
                f"unknown key {key!r}; expected decoys",
            )
    key_node, list_node = keys.get("decoys", (None, None))
    entries = front.get("decoys")
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise DecoyRejected(name, line(key_node), "decoys must be a list")
    out: List[Dict[str, Any]] = []
    for index, entry in enumerate(entries):
        entry_node = list_node.value[index]
        at = line(entry_node)
        if not isinstance(entry, dict):
            raise DecoyRejected(name, at, f"decoys[{index}] must be a mapping")
        entry_keys = _mapping(entry_node)
        item: Dict[str, Any] = {}
        for field, value in entry.items():
            field_key, field_value = entry_keys.get(str(field), (None, None))
            where = line(field_key or entry_node)
            if field not in FIELDS:
                # "value", "secret", "token": a decoy's value is never declared.
                raise DecoyRejected(
                    name,
                    where,
                    f"decoys: unknown key {field!r}; expected one of "
                    f"{', '.join(FIELDS)} (a decoy's value is not declared)",
                )
            if field == "identified_by":
                if not isinstance(value, list) or not value:
                    raise DecoyRejected(
                        name, where, "decoys.identified_by must be a non-empty list"
                    )
                selectors = []
                for i, raw in enumerate(value):
                    sel_at = line(field_value.value[i])
                    if not isinstance(raw, str):
                        raise DecoyRejected(
                            name, sel_at, f"selector {raw!r} is not a string"
                        )
                    try:
                        selectors.append(parse_selector(raw))
                    except ValueError as exc:
                        raise DecoyRejected(name, sel_at, str(exc)) from None
                item[field] = list(dict.fromkeys(selectors))
                continue
            if not isinstance(value, str) or not value.strip():
                raise DecoyRejected(
                    name, where, f"decoys.{field}: {value!r} is not text"
                )
            item[field] = value.strip()
        missing = [f for f, required in FIELDS.items() if required and f not in item]
        if missing:
            raise DecoyRejected(
                name, at, f"decoys[{index}] is missing {', '.join(missing)}"
            )
        # A place is a selector when it parses as one, else a declared name.
        try:
            item["place_selector"] = parse_selector(item["place"])
        except ValueError:
            pass
        out.append({**item, "file": name, "line": at})
    return out


def parse_decoys(files: Sequence[Tuple[str, str]]) -> List[Dict[str, Any]]:
    """Every decoy of one revision, or :class:`DecoyRejected` for all of it.

    ``files`` is ``(decoys/<file>.md, text)`` in name order. Named places are
    checked against the applied site by :func:`check_places`, not here.
    """
    size = sum(len(text.encode("utf-8")) for _, text in files)
    if size > MAX_DECOYS_BYTES:
        raise DecoyRejected(
            DECOYS_DIR_NAME,
            1,
            f"{size} bytes is over the ceiling of {MAX_DECOYS_BYTES} bytes",
        )
    decoys: List[Dict[str, Any]] = []
    seen: Dict[str, Dict[str, Any]] = {}
    for name, text in files:
        for decoy in _parse_file(name, text):
            if decoy["name"] in seen:
                first = seen[decoy["name"]]
                raise DecoyRejected(
                    decoy["file"],
                    decoy["line"],
                    f"decoy {decoy['name']!r} is already declared at "
                    f"{first['file']}:{first['line']}",
                )
            seen[decoy["name"]] = decoy
            decoys.append(decoy)
    # A planted decoy is tied by its selectors, or by being its reporter's only one.
    per_reporter: Dict[str, int] = {}
    for d in decoys:
        reporter = d["reported_by"].lower()
        per_reporter[reporter] = per_reporter.get(reporter, 0) + 1
    for d in decoys:
        if (
            d.get("bait")
            and not d.get("identified_by")
            and per_reporter[d["reported_by"].lower()] > 1
        ):
            raise DecoyRejected(
                d["file"],
                d["line"],
                f"decoy {d['name']!r} is a planted bait with no identified_by, "
                f"and {d['reported_by']!r} reports other decoys: a read of it "
                "could not be tied to it",
            )
    if len(decoys) > MAX_DECOYS:
        raise DecoyRejected(
            DECOYS_DIR_NAME,
            1,
            f"{len(decoys)} decoys is over the ceiling of {MAX_DECOYS}",
        )
    return decoys


def check_places(decoys: Sequence[Dict[str, Any]], site: Dict[str, Any]) -> None:
    """Refuse a decoy whose place is a name the applied site does not declare."""
    items = (site.get("items") or {}) if declared(site) else {}
    names = {n.get("name") for kind in PLACE_LISTS for n in items.get(kind) or []}
    for decoy in decoys:
        if "place_selector" in decoy or decoy["place"] in names:
            continue
        raise DecoyRejected(
            decoy["file"],
            decoy["line"],
            f"decoy {decoy['name']!r} is placed at {decoy['place']!r}, which "
            + (
                "is no zone, crown jewel, role or agent the applied site declares"
                if declared(site)
                else "names no selector, and no site is declared"
            ),
        )


# --- The applied row ---------------------------------------------------------

_APPLIED_TTL_SECONDS = 10.0
_applied_cache: Tuple[float, Dict[str, Any]] = (float("-inf"), {})


def applied_decoys(*, fresh: bool = False) -> Dict[str, Any]:
    """The ``decoys.applied`` row through a short cache; ``{}`` when absent.
    A failed read keeps the last value read."""
    global _applied_cache
    now = time.monotonic()
    at, value = _applied_cache
    if fresh or now - at >= _APPLIED_TTL_SECONDS:
        try:
            from core.storage.config_service import get_config_service

            row = get_config_service().read_system_config(DECOYS_APPLIED_KEY)
            value = row if isinstance(row, dict) else {}
        except Exception as exc:  # noqa: BLE001
            logger.debug("decoys.applied not read; keeping last: %s", exc)
        _applied_cache = (now, value)
    return value


# --- Tying a read to a decoy (#6350 decision 12) -----------------------------


def _reports(decoy: Dict[str, Any], by: str, value: str) -> bool:
    """A decoy's ``reported_by`` is this lead entry: a source exactly, a rule
    name ignoring case, as ``insider_lead._entry`` matches them."""
    reporter = str(decoy.get("reported_by") or "")
    return reporter == value if by == "source" else reporter.lower() == value.lower()


def tie(finding: Dict[str, Any], entry: Dict[str, str]) -> Optional[str]:
    """The declared decoy a decoy lead's read is of, or None.

    One decoy on the entry's reporter whose ``identified_by`` matches one of
    the finding's Entity Keys; else the only decoy on that reporter when it has
    no ``identified_by``. Two matching is no tie: the read counts under its
    source, as today.
    """
    from core.memory.entity_keys import finding_entity_keys

    if entry.get("kind") != "decoy":
        return None
    mine = [
        d
        for d in applied_decoys().get("decoys") or []
        if _reports(d, entry["by"], entry["value"])
    ]
    if not mine:
        return None
    keys = finding_entity_keys([finding])
    hit = [
        d
        for d in mine
        if any(
            selector_matches(s, k) for s in d.get("identified_by") or [] for k in keys
        )
    ]
    if len(hit) == 1:
        return hit[0]["name"]
    if not hit and len(mine) == 1 and not mine[0].get("identified_by"):
        return mine[0]["name"]
    return None


def bait_of(name: Optional[str]) -> Optional[str]:
    """The ``bait`` of the declared decoy ``name``; None for none."""
    for d in (applied_decoys().get("decoys") or []) if name else []:
        if d.get("name") == name:
            return d.get("bait") or None
    return None


def sharing_bait(bait: str) -> List[str]:
    """Names of the declared decoys planted as ``bait``."""
    return [
        d["name"] for d in applied_decoys().get("decoys") or [] if d.get("bait") == bait
    ]


def identified_by(name: Optional[str]) -> List[str]:
    """The ``identified_by`` selectors of the declared decoy ``name``; none for
    no name or a decoy no longer declared."""
    for d in (applied_decoys().get("decoys") or []) if name else []:
        if d.get("name") == name:
            return list(d.get("identified_by") or [])
    return []


# --- Test reads (#6350 decision 7) -------------------------------------------

TESTS_KEY = "decoys.tests"
TESTS_KEPT = 5  # newest per decoy
TEST_MINUTES = 60
TEST_MAX_MINUTES = 24 * 60
OPEN, PASSED, FAILED = "open", "passed", "failed"
TEST_READ = "test read"
READER_KINDS = ("agent", "user", "ip")
PERSON_MUST_TEST = (
    "A person must do this: a test names a reader whose reads of the decoy start "
    "no hunt for its window, so a token with no person behind it may not schedule one"
)
READER_MUST_TEST = "Only a reader of the decoy lead list may schedule a decoy test"


class TestRefused(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def stamp(at: Any) -> str:
    """A naive-UTC datetime as test windows store it; fixed width, so two
    stamps compare as text."""
    return at.isoformat(timespec="microseconds") + "Z"


def _now() -> str:
    from core.time import utcnow

    return stamp(utcnow())


def _with_tests(change: Any = None, user_id: str = "system") -> Dict[str, List]:
    """Read the ``decoys.tests`` row under a row lock, mark each open window
    that has ended ``failed``, apply ``change(tests, now)`` (it mutates, and
    returns whether it did), and write back when anything changed. Returns
    ``{decoy: [test, newest first]}``. Raises on a failed read or write."""
    from sqlalchemy import select

    from core.storage.config_service import get_config_service
    from core.storage.models import SystemConfig
    from core.storage.unit_of_work import unit_of_work

    now = _now()
    with unit_of_work() as session:
        row = session.scalar(
            select(SystemConfig).where(SystemConfig.key == TESTS_KEY).with_for_update()
        )
        value = row.value if row is not None and isinstance(row.value, dict) else {}
        tests = {
            str(k): [dict(t) for t in v if isinstance(t, dict)]
            for k, v in (value.get("tests") or {}).items()
            if isinstance(v, list)
        }
        changed = False
        for t in (t for held in tests.values() for t in held):
            if t.get("state") == OPEN and str(t.get("ends_at") or "") <= now:
                t["state"] = FAILED
                changed = True
        if change is not None and change(tests, now):
            changed = True
        if changed:
            tests = {name: held[:TESTS_KEPT] for name, held in tests.items()}
            saved = get_config_service(user_id=user_id).set_system_config(
                key=TESTS_KEY,
                value={"tests": tests},
                description="Decoy test reads, newest few per decoy",
                config_type="workflows",
                change_reason="Decoy tests",
                session=session,
            )
            if not saved and change is not None:
                raise RuntimeError("Could not save the decoy tests")
            if not saved:
                # Only ended windows to record: a read still answers, and the
                # next read or write records them.
                logger.warning("decoys.tests: ended windows not recorded")
                session.rollback()
    return tests


def schedule_test(decoy: str, reader: str, minutes: int = TEST_MINUTES) -> Dict:
    """Open a test window on one declared decoy for one named reader key.

    Only a person who reads the decoy lead list may; ``TestRefused`` says why
    not. The window starts now and lasts ``minutes``, at most 24 hours. The
    console route and the /mcp tool both call this.
    """
    from core.auth.permissions import acting_person
    from core.memory.entity_keys import entity_key
    from core.time import utcnow
    from core.workflows.hypothesis_subjects import subject_refusal
    from core.workflows.insider_lead import _is_reader, leads

    person = acting_person()
    if person is None:
        raise TestRefused(403, PERSON_MUST_TEST)
    if not _is_reader("decoy", leads("decoy")):
        raise TestRefused(403, READER_MUST_TEST)
    if not isinstance(minutes, int) or not 1 <= minutes <= TEST_MAX_MINUTES:
        raise TestRefused(
            400,
            f"A test window is 1 to {TEST_MAX_MINUTES} minutes (24 hours), not "
            f"{minutes}: the named reader's reads start no hunt while it is open",
        )
    names = {d.get("name") for d in applied_decoys(fresh=True).get("decoys") or []}
    if decoy not in names:
        raise TestRefused(404, f"{decoy!r} is not a declared decoy")
    kind, _, value = str(reader or "").strip().partition(":")
    key = entity_key(kind, value)
    if kind.strip().lower() not in READER_KINDS or not key:
        raise TestRefused(
            400,
            f"{reader!r} is not one agent:, user: or ip: key; a test names its reader",
        )
    if (why := subject_refusal(key)) is not None:
        raise TestRefused(400, f"{key}: {why}")
    if any(selector_matches(s, key) for s in identified_by(decoy)):
        raise TestRefused(
            400, f"{key} identifies {decoy} itself, so it is never a read's subject"
        )
    test = {
        "decoy": decoy,
        "reader": key,
        "starts_at": _now(),
        "ends_at": stamp(utcnow() + timedelta(minutes=minutes)),
        "state": OPEN,
        "scheduled_by": person,
    }

    def add(tests: Dict[str, List], now: str) -> bool:
        tests[decoy] = [test, *tests.get(decoy, [])]
        return True

    _with_tests(add, user_id=person)
    return test


def test_read(
    decoy: Optional[str], keys: Sequence[str], at: Optional[str] = None
) -> Optional[Dict]:
    """The test a read of ``decoy`` is, or None: a window on it that names one
    of ``keys`` as its reader and holds ``at``, when the read reached Vigil
    (``stamp`` form; now when not given). Judged by ``at``, not by when the
    daemon gets to it, so a read held queued past its window's end, or retried,
    is still the test read it was. It records the test ``passed``. A read with
    no tied decoy is never a test read."""
    if not decoy:
        return None
    hit: List[Dict] = []

    def mark(tests: Dict[str, List], now: str) -> bool:
        when = at or now
        for t in tests.get(decoy, []):
            if t.get("reader") in keys and str(t.get("starts_at") or "") <= when < str(
                t.get("ends_at") or ""
            ):
                hit.append(t)
                if t.get("state") != PASSED:
                    # A window marked failed before its in-window read was
                    # handled passes after all.
                    t["state"], t["passed_at"] = PASSED, when
                    return True
                return False
        return False

    _with_tests(mark)
    return hit[0] if hit else None


def _last_reads(
    names: Iterable[str], tests: Optional[Dict[str, List]] = None
) -> Dict[str, str]:
    """Name -> when its newest tied read or passed test landed, inside
    :data:`CONFIRM_DAYS`.

    From ``lead`` Case activity, intake rows' ``payload.lead`` (a test read's
    row among them) and passed tests, read as the built-in reader: only the
    yes/no reaches a caller, and only a decoy reader. A failed test confirms
    nothing.
    """
    from sqlalchemy import select

    from core.auth.permissions import builtin_reader
    from core.storage.models import Case
    from core.storage.models import IntakeTrigger as T
    from core.storage.unit_of_work import unit_of_work
    from core.time import utcnow

    names = set(names)
    if not names:
        return {}
    since = utcnow() - timedelta(days=CONFIRM_DAYS)
    stamp = since.isoformat() + "Z"
    out: Dict[str, str] = {}

    def seen(name: Any, at: str) -> None:
        if name in names and at >= stamp and at > out.get(name, ""):
            out[name] = at

    with builtin_reader(), unit_of_work() as session:
        for (activities,) in session.execute(
            select(Case.activities).where(
                Case.activities.contains(
                    [{"activity_type": "lead", "details": {"kind": "decoy"}}]
                )
            )
        ):
            for a in activities or []:
                if isinstance(a, dict) and a.get("activity_type") == "lead":
                    d = a.get("details")
                    if isinstance(d, dict):
                        seen(d.get("decoy"), str(a.get("timestamp") or ""))
        decoy = T.payload["lead"]["decoy"].astext
        for name, at in session.execute(
            select(decoy, T.created_at).where(
                decoy.in_(sorted(names)), T.created_at >= since
            )
        ):
            seen(name, at.isoformat() + "Z")  # stored as naive UTC
    for name, held in (tests if tests is not None else _with_tests()).items():
        for t in held:
            if t.get("state") == PASSED:
                seen(name, str(t.get("passed_at") or ""))
    return out


# --- Reads past a push source's cap (#7593) ----------------------------------

UNREAD_KEY = "decoys.unread"
UNREAD_NOTE = (
    "Reads of each decoy that reached a push source past its hourly cap and the "
    "decoy's allowance of five readers an hour. The posts were not kept, and "
    "Vigil does not know how many different readers sent them."
)


def note_unread(counts: Dict[str, Dict[str, Any]]) -> None:
    """Add ``{decoy: {reads, first, last}}`` to the ``decoys.unread`` row under
    a row lock, keeping the ``MAX_DECOYS`` decoys read last. Raises on a
    failed read or write."""
    from sqlalchemy import select

    from core.storage.config_service import get_config_service
    from core.storage.models import SystemConfig
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        row = session.scalar(
            select(SystemConfig).where(SystemConfig.key == UNREAD_KEY).with_for_update()
        )
        value = row.value if row is not None and isinstance(row.value, dict) else {}
        held = {
            str(k): dict(v)
            for k, v in (value.get("decoys") or {}).items()
            if isinstance(v, dict)
        }
        for name, c in counts.items():
            h = held.get(name) or {"reads": 0, "first": c["first"], "last": c["last"]}
            held[name] = {
                "reads": int(h.get("reads") or 0) + c["reads"],
                "first": min(str(h["first"]), c["first"]),
                "last": max(str(h["last"]), c["last"]),
            }
        newest = sorted(held.items(), key=lambda kv: kv[1]["last"], reverse=True)
        if not get_config_service().set_system_config(
            key=UNREAD_KEY,
            value={"decoys": dict(newest[:MAX_DECOYS]), "note": UNREAD_NOTE},
            description="Decoy reads past a push source's cap, counted and not kept",
            config_type="workflows",
            change_reason="Decoy reads past the push cap",
            session=session,
        ):
            raise RuntimeError("Could not save the decoy reads past the cap")


def unread(session: Any, since: str = "") -> Dict[str, Dict[str, Any]]:
    """``{decoy: {reads, first, last}}`` from ``decoys.unread``, those last read
    at or after ``since`` (a ``stamp``), each with ``UNREAD_NOTE``."""
    from sqlalchemy import select

    from core.storage.models import SystemConfig

    value = session.scalar(
        select(SystemConfig.value).where(SystemConfig.key == UNREAD_KEY)
    )
    held = (value or {}).get("decoys") if isinstance(value, dict) else None
    return {
        str(name): {
            "reads": int(c.get("reads") or 0),
            "first": c.get("first"),
            "last": c.get("last"),
            "note": UNREAD_NOTE,
        }
        for name, c in (held or {}).items()
        if isinstance(c, dict) and str(c.get("last") or "") >= since
    }


# --- Coverage ----------------------------------------------------------------

# A suggestion's kind -> the worked example that fits, and where it is.
EXAMPLES = {
    "credential": ("Canarytokens", "docs/http-push.md#canarytokens-self-hosted"),
    "record": ("Canarytokens", "docs/http-push.md#canarytokens-self-hosted"),
    # Not HoneyMCP: its push names no agent or address, so its read hunts nothing.
    "agent_tool": (
        "a decoy MCP tool via the SIEM",
        "docs/decoys.md#a-decoy-tool-in-an-agents-tool-list",
    ),
    "network_service": ("OpenCanary", "docs/examples/opencanary.md"),
    "ot_device": ("Conpot", "docs/decoys.md#conpot-an-ot-decoy"),
}


def _suggest(relation: str, where: str, ot: bool = False) -> Dict[str, Any]:
    """One kind and place for an uncovered path (#6350 decision 3). No model."""
    kind, place = {
        "administered_by": (
            "credential",
            f"among the accounts that administer {where}",
        ),
        "depends_on": ("record", f"in what {where} depends on"),
        "zone": ("ot_device" if ot else "network_service", f"in zone {where}"),
        "agent": ("agent_tool", f"in the tool list of agent {where}"),
    }[relation]
    example, doc = EXAMPLES[kind]
    return {"kind": kind, "place": place, "example": example, "doc": doc}


def decoy_on(
    d: Dict[str, Any],
    items: Dict[str, Any],
    zone: Optional[str] = None,
    selectors: Sequence[str] = (),
) -> bool:
    """Whether decoy ``d``'s declared place is in ``zone`` or overlaps any of
    ``selectors``, against the site's ``items``. A place is a selector, or a
    zone, crown jewel, role or agent by name: its selectors, and the zone it
    names (a crown jewel's own zone included). :func:`coverage` and the decoy
    step rule both place decoys here."""
    if "place_selector" in d:
        sels, zones = [d["place_selector"]], set()
    else:
        sels, zones = [], set()
        for kind in PLACE_LISTS:
            # The last declared item of a name, as a name lookup would keep it.
            item = next(
                (
                    i
                    for i in reversed(items.get(kind) or [])
                    if i.get("name") == d["place"]
                ),
                None,
            )
            if item:
                sels += item.get("selectors") or []
                zones |= {d["place"]} if kind == "zones" else set()
                # A decoy at a crown jewel sits in the jewel's zone.
                if kind == "crown_jewels" and item.get("zone"):
                    zones.add(item["zone"])
    if zone and zone in zones:
        return True
    zone_sels = [
        s
        for z in items.get("zones") or []
        if zone and z.get("name") == zone
        for s in z.get("selectors") or []
    ]
    return any(selectors_overlap(a, b) for a in sels for b in [*selectors, *zone_sels])


def coverage() -> Dict[str, Any]:
    """Where the declared decoys are, against the declared site, read as the caller.

    Per crown jewel its three paths (``zone``, ``depends_on``,
    ``administered_by``), each ``covered`` by a confirmed decoy, ``uncovered``
    with a suggestion, or ``not_declared``; then each zone and declared agent.
    A decoy is confirmed by a read tied to it in :data:`CONFIRM_DAYS`, unless
    its reporter is not on the decoy lead list. Only a decoy reader sees names,
    places and kinds; anyone else gets ``counts``. No declared site: nothing.
    The console route and the /mcp tool both return this.
    """
    from core.site import applied_site
    from core.workflows.insider_lead import _is_reader, leads

    site = applied_site(fresh=True)
    if not declared(site):
        return {"site_declared": False}
    row = applied_decoys(fresh=True)
    decoys = list(row.get("decoys") or [])
    lead_row = leads("decoy")
    tests = _with_tests()
    reads = _last_reads((d["name"] for d in decoys), tests)
    rules = {r.lower() for r in lead_row["rule_names"]}
    items = site.get("items") or {}
    roles = items.get("roles") or []

    shown: List[Dict[str, Any]] = []
    for d in decoys:
        reporter = d.get("reported_by") or ""
        on_list = reporter in lead_row["sources"] or reporter.lower() in rules
        state = (
            NOT_ON_LIST
            if not on_list
            else CONFIRMED if d["name"] in reads else NOT_CONFIRMED
        )
        shown.append(
            {
                **d,
                "state": state,
                "last_read": reads.get(d["name"]),
                "latest_test": (tests.get(d["name"]) or [None])[0],
            }
        )

    def on(hit: Any) -> Dict[str, List[str]]:
        found = [d for d in shown if hit(d)]
        return {
            "decoys": [d["name"] for d in found if d["state"] == CONFIRMED],
            "unconfirmed": [d["name"] for d in found if d["state"] != CONFIRMED],
        }

    zone_sels = {z["name"]: z.get("selectors") or [] for z in items.get("zones") or []}

    def overlaps(d: Dict[str, Any], selectors: Sequence[str]) -> bool:
        return decoy_on(d, items, selectors=selectors)

    def in_zone(zone: str) -> Any:
        return lambda d: decoy_on(d, items, zone=zone)

    def path(relation: str, where: str, hit: Any, ot: bool = False) -> Dict[str, Any]:
        held = on(hit)
        covered = bool(held["decoys"])
        return {
            "relation": relation,
            "state": "covered" if covered else "uncovered",
            **held,
            "suggestion": None if covered else _suggest(relation, where, ot),
        }

    def has_ot(zone: str) -> bool:
        return any(
            OT_ROLE.search(str(r.get("name") or ""))
            and any(
                selectors_overlap(a, b)
                for a in r.get("selectors") or []
                for b in zone_sels.get(zone, [])
            )
            for r in roles
        )

    jewels = []
    for j in items.get("crown_jewels") or []:
        paths = []
        zone = j.get("zone")
        paths.append(
            path("zone", zone, in_zone(zone), has_ot(zone))
            if zone
            else {"relation": "zone", "state": "not_declared"}
        )
        for relation in ("depends_on", "administered_by"):
            sels = j.get(relation) or []
            paths.append(
                path(relation, j["name"], lambda d, s=sels: overlaps(d, s))
                if sels
                else {"relation": relation, "state": "not_declared"}
            )
        jewels.append({"name": j["name"], "zone": zone, "paths": paths})
    zone_rows = [
        {
            "name": z["name"],
            **path("zone", z["name"], in_zone(z["name"]), has_ot(z["name"])),
        }
        for z in items.get("zones") or []
    ]
    agents = [
        {
            "name": a["name"],
            # A place naming the agent resolves to its selectors in place_of.
            **path(
                "agent", a["name"], lambda d, a=a: overlaps(d, a.get("selectors") or [])
            ),
        }
        for a in items.get("agents") or []
    ]
    counts = {
        "decoys": len(shown),
        "confirmed": sum(d["state"] == CONFIRMED for d in shown),
        "uncovered_paths": sum(
            p["state"] == "uncovered" for j in jewels for p in j["paths"]
        ),
        # No path covered, a jewel with no declared path included. The Day 1
        # Report reads this, so it is the same for every caller.
        "uncovered_crown_jewels": sum(
            not any(p["state"] == "covered" for p in j["paths"]) for j in jewels
        ),
    }
    base = {
        "site_declared": True,
        "decoys_declared": bool(decoys),
        "counts": counts,
        "confirm_days": CONFIRM_DAYS,
    }
    if not _is_reader("decoy", lead_row):
        return {**base, "reader": False}
    return {
        **base,
        "reader": True,
        "revision": row.get("revision"),
        "state": row.get("state") or "none",
        "reason": row.get("reason") or NOTHING_DECLARED,
        "rejected": row.get("rejected"),
        "decoys": [
            {
                k: v
                for k, v in d.items()
                if not k.startswith("_") and k != "place_selector"
            }
            for d in shown
        ],
        "crown_jewels": jewels,
        "zones": zone_rows,
        "agents": agents,
        "kind_names": list(KIND_NAMES),
        "test_minutes": TEST_MINUTES,
        "test_max_minutes": TEST_MAX_MINUTES,
    }


# ---------------------------------------------------------------------------
# Recent decoy reads, for the agent that links Cases by time and order (#7594)
# ---------------------------------------------------------------------------

# How far back the list goes: the time a person's reversal holds an act (#7590
# decision 10); agents that attack together act in hours.
RECENT_READS_DAYS = 7
RECENT_READS_MAX = 500
READER_MUST_LIST = (
    "Only a reader of the decoy lead list, or a run on a restricted decoy Case, "
    "may list recent decoy reads"
)


def _decoy_case(session: Any, case_id: str) -> bool:
    """A restricted Case with a ``lead`` entry tied to a decoy."""
    from core.auth.permissions import case_restricted
    from core.storage.models import Case

    case = session.get(Case, case_id) if case_id else None
    return (
        case is not None
        and case_restricted(case)
        and any(
            isinstance(a, dict)
            and a.get("activity_type") == "lead"
            and isinstance(a.get("details"), dict)
            and a["details"].get("decoy")
            for a in case.activities or []
        )
    )


def _may_list_reads(session: Any) -> bool:
    """A person on the decoy lead list, or a run whose own Case is a decoy Case.
    The built-in reader's pass for a run no person started stops here."""
    from core.auth.permissions import current_case_reader
    from core.auth.tool_principal import current_claims
    from core.workflows.insider_lead import _is_reader, leads

    claims = current_claims()
    if claims is not None and not claims.person_id:
        if not claims.run_id:
            return False
        from core.workflows.run_bridge_router import _origin_case

        return _decoy_case(session, _origin_case(claims.run_id))
    if current_case_reader().builtin:
        return False
    return _is_reader("decoy", leads("decoy"))


def recent_reads() -> Dict[str, Any]:
    """The decoy reads of the last ``RECENT_READS_DAYS`` days, oldest first: each
    with its reader keys, decoy, time and Case, from the ``lead`` entries on
    decoy Cases. ``TestRefused`` 403 for a caller that may not list them. No
    rule relates them: the agent reading the list judges time and order.
    ``past_cap``: per decoy last read in those days, the reads past a push
    source's cap that were counted and not kept (``UNREAD_NOTE``); not readers."""
    from datetime import datetime

    from sqlalchemy import select

    from core.auth.permissions import builtin_reader, case_read_clause
    from core.storage.database_data_service import DatabaseDataService
    from core.storage.models import Case
    from core.storage.unit_of_work import unit_of_work
    from core.time import utcnow
    from core.workflows.insider_lead import decoy_subjects

    cutoff = utcnow() - timedelta(days=RECENT_READS_DAYS)
    reads: List[Dict[str, Any]] = []
    with unit_of_work() as session:
        if not _may_list_reads(session):
            raise TestRefused(403, READER_MUST_LIST)
        past_cap = unread(session, stamp(cutoff))
        rows = session.execute(
            select(Case.case_id, Case.activities, case_read_clause()).where(
                Case.activities.contains([{"activity_type": "lead"}])
            )
        ).all()
    for case_id, activities, readable in rows:
        for a in activities or []:
            # A merge's copy (``from_case_id``) is the same read again.
            if not isinstance(a, dict) or a.get("activity_type") != "lead":
                continue
            if a.get("from_case_id"):
                continue
            d = a.get("details")
            if not isinstance(d, dict) or not d.get("decoy"):
                continue
            try:
                at = datetime.fromisoformat(str(a.get("timestamp")).rstrip("Z"))
            except ValueError:
                continue
            if at.tzinfo is None and at >= cutoff:
                reads.append(
                    {
                        "at": stamp(at),
                        "decoy": d["decoy"],
                        "readers": d.get("readers"),
                        "finding_id": d.get("finding_id"),
                        # A Case the caller can't read gives no id.
                        "case_id": case_id if readable else None,
                        **({} if readable else {"case": "not_shown_to_you"}),
                    }
                )
    reads.sort(key=lambda r: r["at"])
    total = len(reads)
    reads = reads[-RECENT_READS_MAX:]
    # Entries written before they carried ``readers``: who the read's finding names.
    service = DatabaseDataService()
    with builtin_reader():
        for r in reads:
            if not isinstance(r["readers"], list):
                finding = r["finding_id"] and service.get_finding(r["finding_id"])
                r["readers"] = (
                    decoy_subjects(finding, decoy=r["decoy"]) if finding else []
                )
    return {
        "days": RECENT_READS_DAYS,
        "count": total,
        **({"more_than": RECENT_READS_MAX} if total > RECENT_READS_MAX else {}),
        "reads": reads,
        "past_cap": past_cap,
    }
