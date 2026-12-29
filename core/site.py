"""The declared site (#5209): ``site/*.md`` in the declared directory.

The single home of the Declared Site. The strict parser, the one Selector
matcher every reader calls, owner resolution against active teams, and the
cached read of the ``site.applied`` row the daemon writes all live here;
readers import from this module and keep no second model of the site.

Each file's YAML front matter may hold these lists:

- ``zones``: ``name``, ``selectors``, ``description``, ``level`` (#7206) -- the
  zone's Purdue level, one of 0, 1, 2, 3, 3.5 (the industrial DMZ), 4 or 5,
  written as a YAML number or a quoted string and kept as a string (``"3.5"``).
  Kept only when declared. A crown jewel's level is its ``zone``'s.
- ``crown_jewels``: ``name``, ``mission``, ``selectors``, ``zone``, ``why``,
  ``depends_on``, ``administered_by`` (#5839) -- what the crown jewel rests on
  and who administers it, as selectors. Read only by :func:`jewel_relations`,
  for ranking and Declared rows; :func:`match`, :func:`crown_jewel` and the
  hold read ``selectors`` alone.
- ``owners``: ``selectors``, ``team``. Here alone a selector may also be
  ``data_source:<siem>:<source>`` (#6776): a SIEM data source as Sees stores it
  (``elastic``, ``splunk`` or ``wazuh``), so a stopped source's rule health item
  names its team (``docs/site-owners.md``).
- ``blind_spots``: ``selectors``, ``what`` (what Vigil cannot see there)
- ``telemetry``: ``name``, ``covers`` (#5291) -- telemetry this site carries
  beyond the shipped hunt ``data_domains``. Hunts may file evidence under the
  name and it grades as telemetry. The name becomes a ``source_system`` value,
  so it matches ``TELEMETRY_NAME``, is declared once, and is neither
  ``undeclared`` nor a name already graded ``not_evidence``.
- ``agents``: ``name``, ``selectors`` (``agent:`` only), ``identities``
  (``user:`` only), ``mcp_servers`` (``url:``/``host:`` only) (#5660) -- the
  AI agents the site sanctions, what they act as and what they call. Only
  ``selectors`` is matched; ``identities`` and ``mcp_servers`` are what an
  agent is allowed, not what it is. ``grants`` (#5807) is a list of text
  patterns, not selectors: the grants the agent is sanctioned to hold, matched
  whole and ignoring case with ``*`` the only wildcard against what its
  identities hold (:func:`grant_differences`). Absent, nothing is compared;
  ``[]``, no grants are expected.
- ``roles``: ``name``, ``selectors``, ``also`` (the names a system of record
  uses for it), ``description`` (#5839) -- what an entity is. Every role an
  entity matches applies. Preferred names, with their MITRE D3FEND class, ship
  in ``core/site_roles.yaml`` (:func:`role_names`); any other name is accepted.

- ``links``: ``from``, ``to``, ``service``, ``expected`` (#6517) -- an expected
  link between two ends, each ``zone:<name>``, ``crown_jewel:<name>``,
  ``administrators:<crown jewel>`` or ``internet``, over an admin-type service
  name, a port, or ``any``. Read only by the Day 1 Report's site traffic
  section; it describes what should be there and forbids nothing.
  ``expected: false`` (#7206) says people say the link should not be there:
  only a person can state it, it is never cover, and the report ranks it first
  when seen. Kept only when false; two links with the same ends and service
  that differ on it refuse the revision.
- ``subjects``: ``name``, ``selectors``, ``not``, ``why`` (#6581) -- keys that
  name one subject. ``selectors`` (two or more) are linked to each other, and
  ``not`` keys are a split: no stated Entity Link may join a selector to one.
  Both are exact Entity Keys: no ``*``, ``cidr:`` or ``agent:``. Read only by
  ``core.memory.entity_links.linked``; :func:`match` leaves them out.
- ``repositories``: ``name``, ``git_url``, ``selectors``, ``subdirectory``,
  ``github_enterprise`` (#6587) -- the repository that holds a resource's
  infrastructure as code. A drafted cloud fix opens its pull request on the one
  repository whose selectors match the resource's key (:func:`repositories_for`).
  ``github_enterprise`` is ``true`` for a GitHub Enterprise Server host; any
  other host but github.com gets a ticket instead.
- ``do_not_share``: ``selectors``, ``why`` (#6958) -- values that must never
  leave Vigil. The case indicator exports (JSON, CSV, STIX) leave out an
  indicator whose value matches and empty a field that names one
  (``core.cases.case_ioc_service.withhold``). Alerting, Jira, Slack/Teams and
  lookups are unaffected. :func:`match` returns them; readers that place an
  entity skip them by kind.

A Selector is ``cidr:<range>`` (matches ``ip:`` keys) or an Entity Key whose
type is in ``ENTITY_KEY_TYPES``, normalised as ``normalise_key`` mints it,
where ``*`` in the value matches any run of characters. No other wildcard and
no regex. Anything else refuses the whole revision with file and line.
``data_source:`` is no Entity Key: it never matches or overlaps one, and outside
``owners.selectors`` it is refused.
"""

from __future__ import annotations

import functools
import ipaddress
import logging
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from core.frontmatter import (
    FrontmatterError,
    frontmatter_alias_line,
    frontmatter_node,
    split_frontmatter,
)
from core.intent import IntentRejected
from core.memory.entity_keys import entity_key, finding_entity_keys, normalise_key
from core.memory.recall_contract import ENTITY_KEY_TYPES

logger = logging.getLogger(__name__)

SITE_APPLIED_KEY = "site.applied"
SITE_DIR_NAME = "site"
# The ceiling on one revision. Constants on purpose: no setting, no env var.
MAX_SITE_BYTES = 512 * 1024
MAX_SITE_ITEMS = 2000

# Per list: field -> required. SELECTOR_LISTS fields are lists of selectors,
# the rest strings.
KINDS: Dict[str, Dict[str, bool]] = {
    "zones": {"name": True, "selectors": True, "description": False, "level": False},
    "crown_jewels": {
        "name": True,
        "mission": True,
        "selectors": True,
        "zone": False,
        "why": False,
        "depends_on": False,
        "administered_by": False,
    },
    "owners": {"selectors": True, "team": True},
    "blind_spots": {"selectors": True, "what": True},
    "telemetry": {"name": True, "covers": True},
    "agents": {
        "name": True,
        "selectors": True,
        "identities": False,
        "mcp_servers": False,
        "grants": False,
    },
    "roles": {"name": True, "selectors": True, "also": False, "description": False},
    "links": {"from": True, "to": True, "service": True, "expected": False},
    "repositories": {
        "name": True,
        "git_url": True,
        "selectors": True,
        "subdirectory": False,
        "github_enterprise": False,
    },
    "subjects": {"name": True, "selectors": True, "not": False, "why": False},
    "do_not_share": {"selectors": True, "why": True},
}
SELECTOR_LISTS = (
    "selectors",
    "identities",
    "mcp_servers",
    "depends_on",
    "administered_by",
    "not",
)
# Lists of plain text: no selector parsing, no kinds.
TEXT_LISTS = ("grants", "also")
# A crown jewel's relations (#5839): field -> how Declared rows name it.
JEWEL_RELATIONS = {
    "depends_on": "crown jewel dependency",
    "administered_by": "crown jewel administrator",
}
ROLES_FILE = Path(__file__).with_name("site_roles.yaml")
# (list, field) -> the selector kinds it may hold; absent means any.
SELECTOR_KINDS: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("agents", "selectors"): ("agent",),
    ("agents", "identities"): ("user",),
    ("agents", "mcp_servers"): ("url", "host"),
    # A subject's keys are exact (#6581): never an agent, never a range.
    ("subjects", "selectors"): tuple(k for k in ENTITY_KEY_TYPES if k != "agent"),
    ("subjects", "not"): tuple(k for k in ENTITY_KEY_TYPES if k != "agent"),
}

# A telemetry name is a source_system value other code joins on.
TELEMETRY_NAME = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

NOTHING_DECLARED = "Nothing is declared: VIGIL_INTENT_DIR is not set"

# The SIEMs a data_source: selector may name: the ones Sees searches.
DATA_SOURCE_SIEMS = ("elastic", "splunk", "wazuh")

SiteRejected = IntentRejected  # same shape: file, line, reason

_EMPTY_FRONT = re.compile(r"\A---[ \t]*\r?\n---[ \t]*(\r?\n|\Z)")
# A role whose name marks operational technology: OTController, ot-plc, SCADA...
OT_ROLE = re.compile(r"^OT[A-Z][a-z]|^ot[_\- ]|(?i:scada|plc)")


def empty_items() -> Dict[str, List[Dict[str, Any]]]:
    return {kind: [] for kind in KINDS}


# --- Selectors ---------------------------------------------------------------


def data_source_key(siem: str, source: str) -> str:
    """``data_source:<siem>:<source>``, trimmed and case-folded: a data_source:
    selector's stored form, and the key a source's owners are matched on."""
    return f"data_source:{siem.strip().lower()}:{source.strip().lower()}"


def parse_selector(raw: str, *, data_source: bool = False) -> str:
    """The stored form of a selector; ``ValueError`` names why it is refused.
    ``data_source:`` is refused unless ``data_source`` (owners.selectors alone)."""
    kind, sep, value = raw.strip().partition(":")
    kind = kind.strip().lower()
    if not sep or not value.strip():
        raise ValueError(f"selector {raw!r} is not <kind>:<value>")
    if kind == "data_source":
        if not data_source:
            raise ValueError(
                f"selector {raw!r}: data_source: is allowed only in owners.selectors"
            )
        # Split on the first colon only: a source may hold colons, spaces, commas.
        siem, sep, source = value.partition(":")
        if siem.strip().lower() not in DATA_SOURCE_SIEMS or not source.strip():
            raise ValueError(
                f"selector {raw!r} is not data_source:<siem>:<source>, <siem> one "
                f"of {', '.join(DATA_SOURCE_SIEMS)}"
            )
        return data_source_key(siem, source)
    if kind == "cidr":
        try:
            return f"cidr:{ipaddress.ip_network(value.strip(), strict=False)}"
        except ValueError as exc:
            raise ValueError(f"selector {raw!r}: {exc}") from None
    if kind not in ENTITY_KEY_TYPES:
        raise ValueError(
            f"selector {raw!r}: kind {kind!r} is not cidr or an Entity Key type "
            f"({', '.join(ENTITY_KEY_TYPES)})"
        )
    key = normalise_key(raw)
    if not key.partition(":")[2]:
        raise ValueError(f"selector {raw!r} has no value")
    return key


@functools.lru_cache(maxsize=4096)
def _network(value: str) -> ipaddress._BaseNetwork:
    return ipaddress.ip_network(value, strict=False)


@functools.lru_cache(maxsize=4096)
def _pattern(value: str) -> "re.Pattern[str]":
    # ``*`` is the only wildcard; everything else is literal.
    return re.compile(".*".join(map(re.escape, value.split("*"))), re.DOTALL)


def selector_matches(selector: str, key: str) -> bool:
    """Whether a stored-form selector matches one normalised Entity Key."""
    kind, _, value = selector.partition(":")
    key_kind, _, key_value = key.partition(":")
    if kind == "cidr":
        if key_kind != "ip":
            return False
        try:
            return ipaddress.ip_address(key_value) in _network(value)
        except ValueError:
            return False
    if kind != key_kind:
        return False
    if "*" in value:
        return _pattern(value).fullmatch(key_value) is not None
    return value == key_value


def selectors_overlap(a: str, b: str) -> bool:
    """Whether two selectors can name the same entity, as far as Python can tell.

    Identical strings, overlapping ranges, a range holding an ``ip:`` key, or a
    pattern matching a plain key. Two different patterns never overlap here.
    """
    if a == b:
        return True
    ka, kb = a.partition(":")[0], b.partition(":")[0]
    if ka == kb == "cidr":
        na, nb = _network(a[5:]), _network(b[5:])
        return na.version == nb.version and na.overlaps(nb)
    for one, other in ((a, b), (b, a)):
        value = other.partition(":")[2]
        if other.partition(":")[0] != "cidr" and "*" not in value:
            if selector_matches(one, other):
                return True
    return False


# --- Parser ------------------------------------------------------------------


def _mapping(node: Any) -> Dict[str, Tuple[Any, Any]]:
    """Key -> (key node, value node) of a composed mapping node."""
    if not isinstance(node, yaml.MappingNode):
        return {}
    return {str(k.value): (k, v) for k, v in node.value}


def _parse_file(name: str, content: str) -> Dict[str, List[Dict[str, Any]]]:
    try:
        front, _ = split_frontmatter(content)
    except FrontmatterError as exc:
        problem = getattr(exc.__cause__, "problem", None)
        raise SiteRejected(
            name, exc.line, f"invalid YAML: {problem}" if problem else str(exc)
        ) from exc
    if front is None:
        if not _EMPTY_FRONT.match(content):
            raise SiteRejected(name, 1, "no YAML front matter")
        front = {}  # "---" then "---": declares nothing
    # Aliases would let a small file expand past the ceiling, and merge keys
    # would leave values with no line of their own; refuse both.
    alias = frontmatter_alias_line(content)
    if alias:
        raise SiteRejected(name, alias, "YAML anchors and aliases are not allowed")
    root, first = frontmatter_node(content)

    def line(node: Any) -> int:
        return first + node.start_mark.line if node is not None else first

    def refuse_duplicates(node: Any) -> None:
        # safe_load keeps the last of two equal keys; a strict parser says so.
        if isinstance(node, yaml.MappingNode):
            seen: set = set()
            for key_node, value_node in node.value:
                if key_node.value in seen:
                    raise SiteRejected(
                        name, line(key_node), f"duplicate key {key_node.value!r}"
                    )
                seen.add(key_node.value)
                refuse_duplicates(value_node)
        elif isinstance(node, yaml.SequenceNode):
            for child in node.value:
                refuse_duplicates(child)

    refuse_duplicates(root)
    keys = _mapping(root)

    items = empty_items()
    for kind, entries in front.items():
        key_node, list_node = keys.get(str(kind), (None, None))
        if kind not in KINDS:
            raise SiteRejected(
                name,
                line(key_node),
                f"unknown key {kind!r}; expected one of {', '.join(KINDS)}",
            )
        if entries is None:
            continue
        if not isinstance(entries, list):
            raise SiteRejected(name, line(key_node), f"{kind} must be a list")
        fields = KINDS[kind]
        for index, entry in enumerate(entries):
            entry_node = list_node.value[index]
            at = line(entry_node)
            if not isinstance(entry, dict):
                raise SiteRejected(name, at, f"{kind}[{index}] must be a mapping")
            entry_keys = _mapping(entry_node)
            item: Dict[str, Any] = {}
            for field, value in entry.items():
                field_key, field_value = entry_keys.get(str(field), (None, None))
                where = line(field_key or entry_node)
                if field not in fields:
                    raise SiteRejected(
                        name,
                        where,
                        f"{kind}: unknown key {field!r}; expected one of "
                        f"{', '.join(fields)}",
                    )
                if field in SELECTOR_LISTS:
                    # An optional list may be empty: "none expected".
                    if not isinstance(value, list) or (fields[field] and not value):
                        raise SiteRejected(
                            name,
                            where,
                            f"{kind}.{field} must be a "
                            f"{'non-empty ' if fields[field] else ''}list",
                        )
                    allowed = SELECTOR_KINDS.get((kind, field))
                    selectors = []
                    for i, raw in enumerate(value):
                        sel_at = line(field_value.value[i])
                        if not isinstance(raw, str):
                            raise SiteRejected(
                                name, sel_at, f"selector {raw!r} is not a string"
                            )
                        try:
                            parsed = parse_selector(
                                raw,
                                data_source=(kind, field) == ("owners", "selectors"),
                            )
                        except ValueError as exc:
                            raise SiteRejected(name, sel_at, str(exc)) from None
                        if kind == "subjects" and (
                            "*" in parsed or parsed.startswith(("cidr:", "agent:"))
                        ):
                            raise SiteRejected(
                                name,
                                sel_at,
                                f"subjects.{field}: {raw!r} is not an exact Entity "
                                "Key (no *, cidr: or agent:)",
                            )
                        if allowed and parsed.partition(":")[0] not in allowed:
                            raise SiteRejected(
                                name,
                                sel_at,
                                f"{kind}.{field}: selector {raw!r} is not "
                                + " or ".join(f"{k}:" for k in allowed),
                            )
                        selectors.append(parsed)
                    item[field] = list(dict.fromkeys(selectors))
                elif field == "github_enterprise":
                    if not isinstance(value, bool):
                        raise SiteRejected(
                            name,
                            where,
                            f"{kind}.{field}: {value!r} is not true or false",
                        )
                    item[field] = value
                elif (kind, field) == ("zones", "level"):
                    try:
                        item[field] = _level(value)
                    except ValueError as exc:
                        raise SiteRejected(name, where, f"zones.level: {exc}") from None
                elif (kind, field) == ("links", "expected"):
                    if not isinstance(value, bool):
                        raise SiteRejected(
                            name,
                            where,
                            f"links.expected: {value!r} is not true or false",
                        )
                    if not value:  # the default is not kept on the item
                        item[field] = False
                elif kind == "links":
                    try:
                        item[field] = _link_value(field, value)
                    except ValueError as exc:
                        raise SiteRejected(
                            name, where, f"links.{field}: {exc}"
                        ) from None
                elif field in TEXT_LISTS:
                    if not isinstance(value, list):
                        raise SiteRejected(
                            name, where, f"{kind}.{field} must be a list"
                        )
                    texts: Dict[str, str] = {}  # matched ignoring case
                    for i, raw in enumerate(value):
                        if not isinstance(raw, str) or not raw.strip():
                            raise SiteRejected(
                                name,
                                line(field_value.value[i]),
                                f"{kind}.{field}: {raw!r} is not text",
                            )
                        texts.setdefault(raw.strip().lower(), raw.strip())
                    item[field] = list(texts.values())
                else:
                    if not isinstance(value, str) or not value.strip():
                        raise SiteRejected(
                            name, where, f"{kind}.{field}: {value!r} is not text"
                        )
                    item[field] = value.strip()
            missing = [
                f for f, required in fields.items() if required and f not in item
            ]
            if missing:
                raise SiteRejected(
                    name, at, f"{kind}[{index}] is missing {', '.join(missing)}"
                )
            if kind == "telemetry":
                _check_telemetry(name, at, item["name"])
            if kind == "repositories":
                _check_repository(name, at, item)
            if kind == "subjects":
                if len(item["selectors"]) < 2:
                    raise SiteRejected(
                        name, at, "subjects.selectors needs two or more keys to link"
                    )
                if both := set(item["selectors"]) & set(item.get("not") or []):
                    raise SiteRejected(
                        name,
                        at,
                        f"subjects: {sorted(both)[0]} is in both selectors and not",
                    )
            items[kind].append({**item, "file": name, "line": at})
    return items


LINK_ENDS = ("zone", "crown_jewel", "administrators")
# Purdue levels a zone may state (#7206); 3.5 is the industrial DMZ.
LEVELS = ("0", "1", "2", "3", "3.5", "4", "5")


def _level(value: Any) -> str:
    """A zone's level as one of ``LEVELS``: 3.5, 3.50 and "3.5" are all "3.5"."""
    # bool is an int in Python: refuse it before the number check.
    if not isinstance(value, bool) and isinstance(value, (int, float, str)):
        try:
            number = float(str(value).strip())
        except ValueError:
            number = None
        if number is not None:
            text = f"{number:g}"
            if text in LEVELS:
                return text
    raise ValueError(f"{value!r} is not one of {', '.join(LEVELS)}")


def _link_value(field: str, value: Any) -> Any:
    """A link's end as ``<kind>:<name>`` or ``internet``; its service as a port,
    an admin-type name, or ``any``. Names are resolved in :func:`parse_site`."""
    if field == "service":
        from core.site_traffic import ADMIN_PORTS

        if isinstance(value, str) and value.strip().isdigit():
            value = int(value.strip())
        if isinstance(value, int) and not isinstance(value, bool):
            if 0 < value < 65536:
                return value
            raise ValueError(f"port {value} is not 1 to 65535")
        names = sorted(set(ADMIN_PORTS.values()))
        if isinstance(value, str) and value.strip().lower() in (*names, "any"):
            return value.strip().lower()
        raise ValueError(f"{value!r} is not a port, any, or one of {', '.join(names)}")
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{value!r} is not text")
    raw = value.strip()
    if raw.lower() == "internet":
        return "internet"
    kind, sep, end = raw.partition(":")
    kind = kind.strip().lower()
    if not sep or kind not in LINK_ENDS or not end.strip():
        raise ValueError(
            f"{raw!r} is not internet, zone:<name>, crown_jewel:<name> or "
            "administrators:<crown jewel>"
        )
    return f"{kind}:{end.strip()}"


def _where_at(item: Dict[str, Any]) -> str:
    return f"{item['file']}:{item['line']}"


def _check_links(items: Dict[str, List[Dict[str, Any]]]) -> None:
    """Each link end names exactly one declared item; an end to itself is refused."""
    zones = {z["name"] for z in items["zones"]}
    stated: Dict[tuple, Dict[str, Any]] = {}  # (from, to, service) -> first link
    jewels: Dict[str, List[Dict[str, Any]]] = {}
    for j in items["crown_jewels"]:
        jewels.setdefault(j["name"], []).append(j)
    for link in items["links"]:
        for field in ("from", "to"):
            kind, _, end = link[field].partition(":")
            if kind == "zone" and end not in zones:
                problem = f"zone {end!r}, which no file declares"
            elif kind in ("crown_jewel", "administrators") and end not in jewels:
                problem = f"crown jewel {end!r}, which no file declares"
            elif kind in ("crown_jewel", "administrators") and len(jewels[end]) > 1:
                where = " and ".join(_where_at(j) for j in jewels[end][:2])
                problem = f"{end!r}, which fits two crown jewels, at {where}"
            else:
                continue
            raise SiteRejected(
                link["file"], link["line"], f"links.{field} names {problem}"
            )
        # The read counts administrators only toward their own crown jewel.
        admins = [f for f in ("from", "to") if link[f].startswith("administrators:")]
        jewel = link["from"].partition(":")[2]
        if admins and (admins != ["from"] or link["to"] != f"crown_jewel:{jewel}"):
            raise SiteRejected(
                link["file"],
                link["line"],
                "links: administrators:<crown jewel> is only a from end, with "
                "crown_jewel:<that crown jewel> as the to end",
            )
        if link["from"] == link["to"]:
            raise SiteRejected(
                link["file"],
                link["line"],
                f"links: {link['from']} to itself is not a link",
            )
        # One link cannot be both expected and not expected.
        other = stated.setdefault((link["from"], link["to"], link["service"]), link)
        if other.get("expected", True) != link.get("expected", True):
            raise SiteRejected(
                link["file"],
                link["line"],
                f"links: {link['from']} to {link['to']} over {link['service']} is "
                f"declared both expected and not expected; the other is at "
                f"{_where_at(other)}",
            )


def _check_repository(file: str, at: int, item: Dict[str, Any]) -> None:
    """A repository names one repo, and a subdirectory that stays inside it."""
    from core.detections.detection_rules_service import (
        _repo_key,
        deploy_subdirectory_refused,
    )

    if _repo_key(item["git_url"]).count("/") < 2:
        raise SiteRejected(
            file, at, f"repositories: {item['git_url']!r} names no owner/repo"
        )
    why = deploy_subdirectory_refused(item)
    if why:
        raise SiteRejected(file, at, f"repositories: {why}")


def _check_telemetry(file: str, at: int, telemetry: str) -> None:
    # Lazy: source_tier reads the applied site back through this module.
    from core.memory.source_tier import InvestigationKind, SourceTier, shipped_tier

    if not TELEMETRY_NAME.match(telemetry):
        raise SiteRejected(
            file,
            at,
            f"telemetry name {telemetry!r} must match {TELEMETRY_NAME.pattern}",
        )
    if telemetry == "undeclared":
        raise SiteRejected(
            file, at, "telemetry name 'undeclared' is reserved for unvouched sources"
        )
    # The shipped maps only: the site lookup can only grade telemetry, and
    # reading it here would put a database read in the parser.
    if shipped_tier(telemetry, InvestigationKind.HUNT) is SourceTier.NOT_EVIDENCE:
        raise SiteRejected(
            file,
            at,
            f"telemetry name {telemetry!r} is a source Vigil grades not_evidence",
        )


def parse_site(files: Sequence[Tuple[str, str]]) -> Dict[str, List[Dict[str, Any]]]:
    """All items of one revision, or :class:`SiteRejected` for the whole of it.

    ``files`` is ``(name, text)`` in name order, ``name`` as ``site/<file>.md``.
    """
    size = sum(len(text.encode("utf-8")) for _, text in files)
    if size > MAX_SITE_BYTES:
        raise SiteRejected(
            SITE_DIR_NAME,
            1,
            f"{size} bytes is over the ceiling of {MAX_SITE_BYTES} bytes",
        )
    items = empty_items()
    for name, text in files:
        for kind, found in _parse_file(name, text).items():
            items[kind].extend(found)
    count = sum(len(v) for v in items.values())
    if count > MAX_SITE_ITEMS:
        raise SiteRejected(
            SITE_DIR_NAME, 1, f"{count} items is over the ceiling of {MAX_SITE_ITEMS}"
        )
    # A zone, telemetry name, agent or subject is declared once.
    named: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for kind, word in (
        ("zones", "zone"),
        ("telemetry", "telemetry"),
        ("agents", "agent"),
        ("repositories", "repository"),
        ("subjects", "subject"),
    ):
        seen = named.setdefault(kind, {})
        for entry in items[kind]:
            if entry["name"] in seen:
                first = seen[entry["name"]]
                raise SiteRejected(
                    entry["file"],
                    entry["line"],
                    f"{word} {entry['name']!r} is already declared at "
                    f"{first['file']}:{first['line']}",
                )
            seen[entry["name"]] = entry
    zones = named["zones"]
    for jewel in items["crown_jewels"]:
        if "zone" in jewel and jewel["zone"] not in zones:
            raise SiteRejected(
                jewel["file"],
                jewel["line"],
                f"crown jewel {jewel['name']!r} names zone {jewel['zone']!r}, "
                "which no file declares",
            )
    _check_links(items)
    return items


# --- The applied row ---------------------------------------------------------

_APPLIED_TTL_SECONDS = 10.0
# (read at, value, whether any read in this process has succeeded)
_applied_cache: Tuple[float, Dict[str, Any], bool] = (float("-inf"), {}, False)


class SiteUnreadable(Exception):
    """``site.applied`` could not be read and no earlier read is kept."""


def applied_site(*, fresh: bool = False, strict: bool = False) -> Dict[str, Any]:
    """The ``site.applied`` row through a short cache; ``{}`` when absent.

    Every process re-reads it at most every 10 s, so an applied revision
    reaches each backend replica without a restart. A failed read keeps the
    last value read. ``strict`` raises :class:`SiteUnreadable` when no read has
    succeeded yet, so a hold can tell "unread" from "no row".
    """
    global _applied_cache
    now = time.monotonic()
    at, value, ok = _applied_cache
    if fresh or now - at >= _APPLIED_TTL_SECONDS:
        try:
            from core.storage.config_service import get_config_service

            row = get_config_service().read_system_config(SITE_APPLIED_KEY)
            value, ok = (row if isinstance(row, dict) else {}), True
        except Exception as exc:  # noqa: BLE001
            logger.debug("site.applied not read; keeping last: %s", exc)
        _applied_cache = (now, value, ok)
    if strict and not ok:
        raise SiteUnreadable("site.applied could not be read")
    return value


def declared(row: Optional[Dict[str, Any]] = None) -> bool:
    """A revision is applied: from the declared directory, or a console apply
    (``console:<proposal id>``, no directory). A cleared row has no revision."""
    row = applied_site() if row is None else row
    return bool(row.get("revision"))


def match(
    keys: Iterable[str], row: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    """Every declared item a selector of which matches one of ``keys``.

    The one matcher every reader calls. Keys are normalised here; each match
    carries the key, the list it is from (``kind``), the selector, the item
    with its file and line, and the revision. Overlaps all apply.
    """
    row = applied_site() if row is None else row
    if not declared(row):
        return []
    items = row.get("items") or {}
    revision = row.get("revision")
    found: List[Dict[str, Any]] = []
    for key in dict.fromkeys(normalise_key(str(k)) for k in keys):
        if not key or key.startswith("data_source:"):
            continue  # a data source is no entity: its owners are health_inbox's
        for kind in KINDS:
            if kind == "subjects":
                continue  # read by entity_links.linked alone
            for item in items.get(kind) or []:
                selector = next(
                    (
                        s
                        for s in item.get("selectors") or []
                        if selector_matches(s, key)
                    ),
                    None,
                )
                if selector:
                    found.append(
                        {
                            "key": key,
                            "kind": kind,
                            "selector": selector,
                            "revision": revision,
                            **item,
                        }
                    )
    return found


def repositories_for(
    key: str, row: Optional[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    """Each declared repository whose selectors match ``key`` (#6587). Fixed
    code picks from this: none is a ticket, two or more refuse the draft."""
    return [m for m in match([key], row) if m["kind"] == "repositories"]


# --- Crown jewels a value names (#5227) --------------------------------------


def _value_keys(value: str) -> Tuple[List[str], Optional[str]]:
    """The Entity Keys a bare value is tried as, and its ``cidr:`` form if a range."""
    value = value.strip()
    if not value:
        return [], None
    kind = value.partition(":")[0].lower()
    keys = [normalise_key(value)] if kind in ENTITY_KEY_TYPES else []
    keys += [normalise_key(f"host:{value}"), normalise_key(f"user:{value}")]
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return keys, None
    if net.num_addresses == 1:
        return keys + [normalise_key(f"ip:{net.network_address}")], None
    return keys, f"cidr:{net}"


def crown_jewel(
    values: Iterable[str],
    row: Optional[Dict[str, Any]] = None,
    *,
    exact: bool = False,
) -> Optional[Dict[str, Any]]:
    """The first declared crown jewel one of ``values`` names, with its revision.

    A value is an Entity Key or a bare string, tried as a host, a user and,
    when it parses, an address; a range names a crown jewel whose ``ip:`` or
    ``cidr:`` selector it overlaps; ``matched_by`` is the selector that matched.
    ``exact`` skips selectors holding ``*``, so a name chosen to fit a pattern
    does not count (a grant's rating).
    """
    row = applied_site() if row is None else row
    if not declared(row):
        return None
    jewels = (row.get("items") or {}).get("crown_jewels") or []
    for value in dict.fromkeys(str(v) for v in values if isinstance(v, str)):
        keys, cidr = _value_keys(value)
        for jewel in jewels:
            selectors = [
                s for s in jewel.get("selectors") or [] if not (exact and "*" in s)
            ]
            selector = next(
                (s for s in selectors for k in keys if k and selector_matches(s, k)),
                None,
            ) or next(
                (
                    s
                    for s in selectors
                    if cidr
                    and s.startswith(("cidr:", "ip:"))
                    and selectors_overlap(s, cidr)
                ),
                None,
            )
            if selector:
                return {
                    **jewel,
                    "value": value,
                    "matched_by": selector,
                    "revision": row.get("revision"),
                }
    return None


def has_levels(row: Optional[Dict[str, Any]] = None) -> bool:
    """A declared zone states a Purdue level: the site is OT, so ``/`` lands on
    the Site map (#7209)."""
    row = applied_site() if row is None else row
    zones = ((row.get("items") or {}).get("zones") or []) if declared(row) else []
    return any(z.get("level") for z in zones)


def ot_roles(row: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """The declared roles whose name marks operational technology (#7205)."""
    row = applied_site() if row is None else row
    if not declared(row):
        return []
    roles = (row.get("items") or {}).get("roles") or []
    return [r for r in roles if OT_ROLE.search(str(r.get("name") or ""))]


def ot_role(
    values: Iterable[str],
    row: Optional[Dict[str, Any]] = None,
    *,
    exact: bool = False,
) -> Optional[Dict[str, Any]]:
    """The first declared OT role one of ``values`` names, with its revision.

    Matched as :func:`crown_jewel` matches, over :func:`ot_roles`' selectors.
    """
    row = applied_site() if row is None else row
    return _role_naming(values, ot_roles(row), row, exact=exact)


# Shipped role names whose address many people share (#7597): a mark on it
# moves each of them, so it waits for a person.
SHARED_EXIT_ROLES = ("ProxyServer", "VPNServer", "Router", "Firewall")


def shared_exit_role(
    values: Iterable[str],
    row: Optional[Dict[str, Any]] = None,
    *,
    exact: bool = False,
) -> Optional[Dict[str, Any]]:
    """The first declared proxy, VPN, router or firewall role one of ``values``
    names, with its revision, matched as :func:`ot_role` matches."""
    row = applied_site() if row is None else row
    if not declared(row):
        return None
    roles = [
        r
        for r in (row.get("items") or {}).get("roles") or []
        if r.get("name") in SHARED_EXIT_ROLES
    ]
    return _role_naming(values, roles, row, exact=exact)


def _role_naming(
    values: Iterable[str],
    roles: List[Dict[str, Any]],
    row: Dict[str, Any],
    *,
    exact: bool,
) -> Optional[Dict[str, Any]]:
    for value in dict.fromkeys(str(v) for v in values if isinstance(v, str)):
        keys, cidr = _value_keys(value)
        for role in roles:
            selectors = [
                s for s in role.get("selectors") or [] if not (exact and "*" in s)
            ]
            selector = next(
                (s for s in selectors for k in keys if k and selector_matches(s, k)),
                None,
            ) or next(
                (
                    s
                    for s in selectors
                    if cidr
                    and s.startswith(("cidr:", "ip:"))
                    and selectors_overlap(s, cidr)
                ),
                None,
            )
            if selector:
                return {
                    **role,
                    "value": value,
                    "matched_by": selector,
                    "revision": row.get("revision"),
                }
    return None


# --- Roles and crown-jewel relations (#5839) ---------------------------------


@functools.lru_cache(maxsize=1)
def role_names() -> Tuple[Dict[str, str], ...]:
    """The shipped preferred role names, each ``{name, d3fend}``."""
    doc = yaml.safe_load(ROLES_FILE.read_text()) or {}
    return tuple(
        {"name": str(r["name"]), "d3fend": str(r["d3fend"])}
        for r in doc.get("roles") or []
    )


def role_class(name: Optional[str]) -> Optional[str]:
    """The D3FEND class identifier of a shipped role name, else None."""
    return next((r["d3fend"] for r in role_names() if r["name"] == name), None)


def jewel_relations(
    keys: Iterable[str],
    row: Optional[Dict[str, Any]] = None,
    *,
    every: bool = False,
) -> List[Dict[str, Any]]:
    """Each crown jewel whose ``depends_on`` or ``administered_by`` matches one
    of ``keys``, shaped as :func:`match` shapes a match plus ``relation``.
    ``every`` gives one match per matching entry, not only the first.

    The only reader of those fields: ranking, Declared rows and the coverage
    map's crown-jewel path read (#6437), which counts a host once for each
    administrator entry it matches. The hold and :func:`crown_jewel` stay on a
    crown jewel's own selectors.
    """
    row = applied_site() if row is None else row
    if not declared(row):
        return []
    jewels = (row.get("items") or {}).get("crown_jewels") or []
    found: List[Dict[str, Any]] = []
    for key in dict.fromkeys(normalise_key(str(k)) for k in keys):
        if not key:
            continue
        for jewel in jewels:
            for relation in JEWEL_RELATIONS:
                matching = [
                    s for s in jewel.get(relation) or [] if selector_matches(s, key)
                ]
                for selector in matching if every else matching[:1]:
                    found.append(
                        {
                            "key": key,
                            "kind": "crown_jewels",
                            "relation": relation,
                            "selector": selector,
                            "revision": row.get("revision"),
                            **jewel,
                        }
                    )
    return found


# --- Owners, resolved when read ----------------------------------------------


def _active_teams() -> Dict[str, Dict[str, str]]:
    """Lower-cased name -> ``{team_id, name}`` of every non-archived team."""
    from sqlalchemy import select

    from core.storage.models import Team
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        rows = session.execute(
            select(Team.team_id, Team.name).where(Team.archived_at.is_(None))
        ).all()
    return {name.lower(): {"team_id": tid, "name": name} for tid, name in rows}


def resolve_owner(
    owner: Dict[str, Any], teams: Dict[str, Dict[str, str]]
) -> Dict[str, Any]:
    team = teams.get(str(owner.get("team", "")).lower())
    if team:
        return {**owner, "team_id": team["team_id"], "resolved": team["name"]}
    return {**owner, "unassigned": f"no team named {owner.get('team')}"}


def site_view(
    row: Optional[Dict[str, Any]] = None,
    *,
    report: bool = True,
    proposal: bool = True,
) -> Dict[str, Any]:
    """The applied site, the agents read, the open proposal and the site questions.

    The proposal and the questions are ``core/site_proposal.py``'s; the agents
    read is :func:`agents_read`. A failure in any leaves it out and the site
    still reads; a failed agents read keeps the declared agents, stateless, and
    says so in ``agents_unread``. ``proposal`` False skips all three, for a
    caller that wants only the items and their owners.
    """
    row = applied_site(fresh=True) if row is None else row
    view = _site_items_view(row, report=report)
    if not proposal:
        return view
    from core import site_proposal

    extra: Dict[str, Any] = {"proposal": None, "site_questions": []}
    for field, read in (
        ("agents", lambda: agents_read(view, row)),
        ("proposal", lambda: site_proposal.proposal_view(row)),
        ("site_questions", lambda: site_proposal.site_questions(view, row)),
    ):
        try:
            if field == "agents":
                (
                    extra["agents"],
                    extra["agents_dropped"],
                    extra["grants_unread"],
                ) = read()
            else:
                extra[field] = read()
        except Exception as exc:  # noqa: BLE001 - the site still reads
            logger.error("site %s not read: %s", field, type(exc).__name__)
            if field == "agents":
                extra["agents_unread"] = "Agents could not be read"
    return {**view, **extra}


def _site_items_view(row: Dict[str, Any], *, report: bool) -> Dict[str, Any]:
    """``GET /api/config/site`` and the /mcp ``get_site_context`` tool.

    Owners resolve now, against active teams ignoring case, so a team created
    after the commit names its items with no new commit. Each zone and crown
    jewel lists the owners whose selectors overlap its own. ``report`` adds the
    latest Day 1 Report's site checks and evidence; both callers already
    require platform.read, the module's permission.
    """
    latest = None
    if report:
        try:
            from core.reporting.site_report import latest as latest_report

            latest = latest_report()
        except Exception as exc:  # noqa: BLE001 - the site still reads
            logger.error("site report not read: %s", type(exc).__name__)
    base = {
        "directory": row.get("directory"),
        "declared": declared(row),
        "revision": row.get("revision"),
        "state": row.get("state") or "none",
        "reason": row.get("reason") or NOTHING_DECLARED,
        "hash": row.get("hash"),
        "applied_at": row.get("applied_at"),
        "rejected": row.get("rejected"),
        "files": row.get("files") or [],
        "report": latest,
    }
    items = row.get("items") or {}
    if not base["declared"]:
        return {
            **base,
            "state": "none",
            "files": [],
            **empty_items(),
            "role_names": list(role_names()),
        }
    teams = _active_teams() if items.get("owners") else {}
    owners = [resolve_owner(o, teams) for o in items.get("owners") or []]

    def owned(item: Dict[str, Any]) -> Dict[str, Any]:
        mine = [
            {
                k: o[k]
                for k in ("team", "team_id", "resolved", "unassigned", "file", "line")
                if k in o
            }
            for o in owners
            if any(
                selectors_overlap(a, b)
                for a in item.get("selectors") or []
                for b in o.get("selectors") or []
            )
        ]
        return {**item, "owners": mine}

    return {
        **base,
        "zones": [owned(z) for z in items.get("zones") or []],
        "crown_jewels": [owned(j) for j in items.get("crown_jewels") or []],
        "owners": owners,
        "blind_spots": list(items.get("blind_spots") or []),
        "telemetry": list(items.get("telemetry") or []),
        "agents": [owned(a) for a in items.get("agents") or []],
        "roles": list(items.get("roles") or []),
        "links": list(items.get("links") or []),
        "repositories": list(items.get("repositories") or []),
        "subjects": list(items.get("subjects") or []),
        "do_not_share": list(items.get("do_not_share") or []),
        "role_names": list(role_names()),
    }


# --- Agents: declared and sighted (#5660) ------------------------------------

# Undeclared agents listed, the latest seen first; the rest are counted.
MAX_UNDECLARED_AGENTS = 100
# Open Finding ids listed on one agent; all are counted.
MAX_AGENT_FINDINGS = 10
SEEN, UNOBSERVED, UNDECLARED = "seen", "unobserved", "undeclared"


def _agent_reads() -> Tuple[Dict[str, Tuple[Any, Any]], List[Tuple[str, List[str]]]]:
    """Each sighted ``agent:`` key's first and last seen, and each open
    Finding's id with the ``agent:`` keys its ``entity_context.agents`` names.

    A restricted case's memory is left out as site questions leave it
    (``_OFFERED``), and so is a Finding whose only cases are restricted.
    """
    from sqlalchemy import text

    from core.memory.recall import _OFFERED, _RESTRICTED_CASE
    from core.storage.connection import get_db_manager

    offered = _OFFERED.format(alias="episodic_sightings")
    with get_db_manager().session_scope() as session:
        sighted = session.execute(
            text(f"""
                SELECT entity_key, min(first_seen), max(last_seen)
                FROM episodic_sightings
                WHERE entity_key LIKE 'agent:%' AND {offered}
                GROUP BY entity_key
            """),
            {"own_case": None},
        ).all()
        # Open: not dropped, and on no case or on one case both not closed and
        # not restricted, so one open only through a restricted case stays out.
        found = session.execute(text(f"""
                SELECT f.finding_id, f.entity_context->'agents'
                FROM findings AS f
                WHERE f.noise_marked_at IS NULL
                  AND jsonb_typeof(f.entity_context->'agents') = 'array'
                  AND (NOT EXISTS (
                        SELECT 1 FROM case_findings AS cf
                        WHERE cf.finding_id = f.finding_id)
                    OR EXISTS (
                        SELECT 1 FROM case_findings AS cf
                        JOIN cases AS rc ON rc.case_id = cf.case_id
                        WHERE cf.finding_id = f.finding_id
                          AND rc.status <> 'closed'
                          AND NOT {_RESTRICTED_CASE}))
                ORDER BY f.created_at DESC, f.finding_id
            """)).all()
    keys = {k: (first, last) for k, first, last in sighted}
    findings = [
        (fid, [entity_key("agent", str(v)) for v in names if v is not None])
        for fid, names in found
        if isinstance(names, list)
    ]
    return keys, findings


def _grant_matches(pattern: str, grant: str) -> bool:
    return _pattern(pattern.lower()).fullmatch(grant.lower()) is not None


def grant_differences(
    patterns: Optional[Sequence[str]], held: Dict[str, Dict[str, Any]]
) -> Dict[str, Dict[str, List[str]]]:
    """Per source, a declared agent's ``grants`` patterns against what it holds.

    ``held``: source -> ``grants`` (held, as the source states them),
    ``not_read`` (the parts the source names as not read), ``fields`` (the
    labels its fact read marks as grants) and ``labels`` (every label it
    declares), and ``unread`` (identities of the agent it holds no read of).
    Out: ``granted_not_declared``, grants no pattern matches, and
    ``declared_not_granted``, patterns matching no grant, listed only when
    nothing could hide one: no identity unread, and no ``not read`` entry naming
    a grant field or naming no field the read declares. Patterns match whole, ignoring case, ``*`` the only
    wildcard. ``patterns`` None (the field absent) compares nothing: ``{}``.
    """
    if patterns is None:
        return {}
    out: Dict[str, Dict[str, List[str]]] = {}
    for source, h in held.items():
        grants = h.get("grants") or []
        harmless = {x.lower() for x in h.get("labels") or []} - {
            x.lower() for x in h.get("fields") or []
        }
        hidden = bool(h.get("unread")) or any(
            n.lower() not in harmless for n in h.get("not_read") or []
        )
        out[source] = {
            "granted_not_declared": [
                g for g in grants if not any(_grant_matches(p, g) for p in patterns)
            ],
            "declared_not_granted": (
                []
                if hidden
                else [
                    p for p in patterns if not any(_grant_matches(p, g) for g in grants)
                ]
            ),
        }
    return out


def _texts(value: Any) -> List[str]:
    """A held field as a list of strings: a fact read keeps a list or one value."""
    if value in (None, "", [], {}):
        return []
    values = value if isinstance(value, list) else [value]
    return [str(v) for v in values if v not in (None, "")]


NO_GRANT_SOURCE = "no source marks grant fields"
NO_LITERAL_IDENTITY = "no literal user: identity is declared"
# Per identity, the fact read labels shown beside its grants (#6579), when the
# source's read declares them; absent from a row, or named not read, is None.
IDENTITY_DETAILS = ("owners", "last sign-in", "last rotated", "next expiry")


def _identity_details(facts: Dict[str, Any], labels: set) -> Dict[str, Any]:
    refused = {n.lower() for n in _texts(facts.get("not read"))}
    return {
        fl: (None if fl in refused else _texts(facts.get(fl)) or None)
        for fl in IDENTITY_DETAILS
        if fl in labels
    }


def _shared_identities(agents: List[Dict[str, Any]]) -> None:
    """Per declared agent, its literal identities another declared agent also
    lists, and which (#6579), in place; from the declarations alone."""
    listed: Dict[str, List[str]] = {}
    for a in agents:
        for i in dict.fromkeys(a.get("identities") or []):
            if "*" not in i:
                listed.setdefault(i, []).append(a["name"])
    for a in agents:
        a["shared_identities"] = {
            i: [n for n in listed[i] if n != a["name"]]
            for i in dict.fromkeys(a.get("identities") or [])
            if "*" not in i and len(listed[i]) > 1
        }


def _grant_reach(agents: List[Dict[str, Any]]) -> None:
    """Add each declared agent's held grants per source (#5807), in place.

    From unexpired caseless ``entity_facts`` rows of its literal ``user:``
    identities (one query for every agent), the fields each source's fact read
    marks as ``grants``. ``reach`` lists, per source, the grants with
    ``fetched_at``, ``held_by`` (per grant, its field and the identities
    holding it), the ``not read`` parts, the identities with no read,
    ``identity_details`` (per identity read, :data:`IDENTITY_DETAILS`) and
    :func:`grant_differences`; or ``unobserved`` with the reason: the source's
    latest failure on the trail
    (``entity_facts.read_trail``, as ``held`` reads it), else not read. With no
    grant source or no literal identity, ``grants_unobserved`` says so instead.
    """
    from datetime import timedelta

    from sqlalchemy import bindparam, text

    from core.integrations import entity_facts
    from core.storage.connection import get_db_manager
    from core.time import utcnow

    marked = [s for s in entity_facts.sources() if s.facts.get("grants")]
    keys = sorted(
        {i for a in agents for i in a.get("identities") or [] if "*" not in i}
    )
    rows: List[Any] = []
    trail: Dict[str, Dict[str, Any]] = {}
    if marked and keys:
        limits = entity_facts.read_limits()
        now = utcnow()
        with get_db_manager().session_scope() as session:
            rows = session.execute(
                text("""
                    SELECT entity_key, source, facts, fetched_at
                    FROM public.entity_facts
                    WHERE case_id IS NULL AND expires_at > :now
                      AND entity_key IN :keys AND source IN :sources
                """).bindparams(
                    bindparam("keys", expanding=True),
                    bindparam("sources", expanding=True),
                ),
                {"now": now, "keys": keys, "sources": [s.server for s in marked]},
            ).all()
            trail = entity_facts.read_trail(
                session, now - timedelta(hours=limits.ttl_hours)
            )
    by_key: Dict[Tuple[str, str], Tuple[Dict[str, Any], Any]] = {
        (k, src): (facts if isinstance(facts, dict) else {}, at)
        for k, src, facts, at in rows
    }
    for agent in agents:
        agent["reach"] = []
        mine = [i for i in agent.get("identities") or [] if "*" not in i]
        if not marked or not mine:
            agent["grants_unobserved"] = (
                NO_GRANT_SOURCE if not marked else NO_LITERAL_IDENTITY
            )
            continue
        for source in marked:
            fields = source.facts["grants"]
            found = [
                (i, *by_key[(i, source.server)])
                for i in mine
                if (i, source.server) in by_key
            ]
            entry: Dict[str, Any] = {"source": source.server, "label": source.label}
            if not found:
                failure = (trail.get(source.server) or {}).get("failure")
                entry["unobserved"] = (
                    f"last failure: {failure['reason']} at "
                    f"{failure['at']:%Y-%m-%d %H:%M} UTC"
                    if failure
                    else (
                        "not read: no hunt has sighted the agent"
                        if agent.get("state") == UNOBSERVED
                        else "not read since a hunt sighted the agent"
                    )
                )
                agent["reach"].append(entry)
                continue
            grants = list(
                dict.fromkeys(
                    g for _, f, _ in found for fl in fields for g in _texts(f.get(fl))
                )
            )
            # Per grant, the field it was read from and the identities holding it.
            held: Dict[str, Dict[str, Any]] = {}
            for i, f, _ in found:
                for fl in fields:
                    for g in _texts(f.get(fl)):
                        h = held.setdefault(g, {"field": fl, "identities": []})
                        if i not in h["identities"]:
                            h["identities"].append(i)
            not_read = list(
                dict.fromkeys(n for _, f, _ in found for n in _texts(f.get("not read")))
            )
            unread = [i for i in mine if (i, source.server) not in by_key]
            labels = {
                fl
                for calls in source.facts["kinds"].values()
                for c in calls
                for fl in c["fields"]
            }
            details = {i: _identity_details(f, labels) for i, f, _ in found}
            diff = grant_differences(
                agent.get("grants"),
                {
                    source.server: {
                        "grants": grants,
                        "not_read": not_read,
                        "fields": fields,
                        "labels": labels,
                        "unread": unread,
                    }
                },
            ).get(source.server, {})
            entry.update(
                identities=[i for i, _, _ in found],
                identities_unread=unread,
                # The reach is no fresher than its oldest read.
                fetched_at=min(at for _, _, at in found).isoformat(),
                grants=grants,
                held_by=held,
                not_read=not_read,
                identity_details={i: d for i, d in details.items() if d},
                **diff,
            )
            agent["reach"].append(entry)


def agents_read(
    view: Dict[str, Any], row: Dict[str, Any]
) -> Tuple[List[Dict[str, Any]], int, Optional[str]]:
    """Every agent the site declares or a kept Sighting carries, and how many
    undeclared agents were dropped past :data:`MAX_UNDECLARED_AGENTS`.

    ``seen``: declared and sighted. ``unobserved``: declared with no Sighting,
    never shown as clean. ``undeclared``: a sighted ``agent:`` key no declared
    agent's ``selectors`` match. Each has its owners, first and last seen and
    open Findings. Computed from what is kept: it starts no hunt and queries no
    SIEM. Matching is :func:`selector_matches`, in Python, never SQL.

    Each declared agent also carries its held grants (:func:`_grant_reach`). If
    that part fails the rest stands, and the third value says why.
    """
    sighted, findings = _agent_reads()
    owners = view.get("owners") or []

    def owners_of(key: str) -> List[Dict[str, Any]]:
        # A declared agent's owners are resolved in _site_items_view already.
        return [
            {
                k: o[k]
                for k in ("team", "team_id", "resolved", "unassigned", "file", "line")
                if k in o
            }
            for o in owners
            if any(selector_matches(s, key) for s in o.get("selectors") or [])
        ]

    def facts(keys: List[str], hit: Any) -> Dict[str, Any]:
        seen = [sighted[k] for k in keys]
        ids = [fid for fid, named in findings if any(hit(n) for n in named)]
        return {
            "keys": keys,
            "first_seen": min((f for f, _ in seen), default=None),
            "last_seen": max((last for _, last in seen), default=None),
            "open_findings": len(ids),
            "finding_ids": ids[:MAX_AGENT_FINDINGS],
        }

    out: List[Dict[str, Any]] = []
    covered: set = set()
    for agent in view.get("agents") or []:
        selectors = agent.get("selectors") or []

        def hit(key: str, selectors: List[str] = selectors) -> bool:
            return any(selector_matches(s, key) for s in selectors)

        keys = sorted(k for k in sighted if hit(k))
        covered.update(keys)
        out.append(
            {
                **agent,
                "state": SEEN if keys else UNOBSERVED,
                **facts(keys, hit),
            }
        )
    loose = sorted(
        (k for k in sighted if k not in covered),
        key=lambda k: (sighted[k][1], k),
        reverse=True,
    )
    declared = [a for a in out if a["state"] != UNDECLARED]
    _shared_identities(declared)
    grants_unread = None
    try:
        _grant_reach(declared)
    except Exception as exc:  # noqa: BLE001 - the agents read still stands
        logger.error("agent grants not read: %s", type(exc).__name__)
        for a in out:
            a.pop("reach", None)
            a.pop("grants_unobserved", None)
        grants_unread = "Grants could not be read"
    for key in loose[:MAX_UNDECLARED_AGENTS]:
        out.append(
            {
                "name": key.partition(":")[2],
                "state": UNDECLARED,
                "owners": owners_of(key),
                **facts([key], lambda n, key=key: n == key),
            }
        )
    for entry in out:
        for field in ("first_seen", "last_seen"):
            if entry[field] is not None:
                entry[field] = entry[field].isoformat()
    return out, max(0, len(loose) - MAX_UNDECLARED_AGENTS), grants_unread


# --- Zone hunts (#5212) ------------------------------------------------------


class UnknownZone(ValueError):
    """No declared zone has this name; the message names the declared zones."""


def declared_zone(name: str, row: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The declared zone named ``name``; :class:`UnknownZone` names the declared zones."""
    row = applied_site(fresh=True) if row is None else row
    if not declared(row):
        raise UnknownZone(f"zone {name!r}: no site is declared, so no zone is")
    zones = (row.get("items") or {}).get("zones") or []
    zone = next((z for z in zones if z.get("name") == name), None)
    if zone is None:
        known = ", ".join(z["name"] for z in zones) or "none"
        raise UnknownZone(
            f"zone {name!r} is not declared in revision {row.get('revision')} "
            f"(declared: {known})"
        )
    return zone


# --- Placing work in zones (#7207) --------------------------------------------


def target_keys(value: str) -> List[str]:
    """The Entity Keys a bare value (a containment's target) is tried as."""
    return _value_keys(value)[0]


def place(
    items: Iterable[Tuple[str, Iterable[str]]],
    row: Optional[Dict[str, Any]] = None,
) -> Dict[str, List[str]]:
    """Each declared zone's ids, from ``(id, entity keys)`` pairs through :func:`match`.

    The one placement the Site map read and the Cases and Triage ``zone=``
    filters share: a case or an alert by its findings' entity keys, a contained
    machine by its target's. An id in two zones is in each. Nothing is stored.
    """
    row = applied_site() if row is None else row
    out: Dict[str, List[str]] = {
        z["name"]: [] for z in (row.get("items") or {}).get("zones") or []
    }
    for item_id, keys in items:
        names = {m["name"] for m in match(keys, row) if m["kind"] == "zones"}
        for name in names:
            out[name].append(item_id)
    return out


def finding_keys(entity_context: Any) -> List[str]:
    """A finding's Entity Keys, from its stored entity context."""
    return finding_entity_keys([{"entity_context": entity_context}])


def zone_findings(name: str, read: Callable[[], Iterable[Tuple[str, Any]]]) -> set:
    """The ids of the findings ``read`` returns, as (id, entity context), that
    :func:`place` puts in zone ``name``: the Cases and Triage ``zone=`` filter.
    :class:`UnknownZone` is raised before anything is read."""
    row = applied_site(fresh=True)
    declared_zone(name, row)
    pairs = ((fid, finding_keys(context)) for fid, context in read())
    return set(place(pairs, row)[name])


def resolve_zone(name: str, row: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The zone a hunt starts on, as its job request carries it.

    Name, selectors, file, line and revision, and the blind spots a selector of
    which overlaps one of the zone's (``selectors_overlap``). ``ValueError`` names
    why it is refused: no site declared, or no zone by that name.
    """
    row = applied_site(fresh=True) if row is None else row
    if not declared(row):
        raise ValueError(
            f"zone {name!r}: no site is declared, so there is no zone to hunt on"
        )
    items = row.get("items") or {}
    zone = declared_zone(name, row)
    selectors = list(zone.get("selectors") or [])
    revision = row.get("revision")
    blind = [
        {
            "what": spot.get("what"),
            "selectors": spot.get("selectors") or [],
            "file": spot.get("file"),
            "line": spot.get("line"),
            "revision": revision,
        }
        for spot in items.get("blind_spots") or []
        if any(
            selectors_overlap(a, b)
            for a in selectors
            for b in spot.get("selectors") or []
        )
    ]
    return {
        "name": zone["name"],
        "selectors": selectors,
        "file": zone.get("file"),
        "line": zone.get("line"),
        "revision": revision,
        "blind_spots": blind,
    }
