"""STIX/TAXII threat-feed ingestion for every integration that declares a feed.

The poller in `services/daemon/threat_feed_poller.py` calls into this module
on its configured interval. A TAXII fetch that fails raises, so the poller
leaves that collection's watermark where it is.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

import requests.auth

from core.memory.entity_keys import entity_key, text_entity_keys
from core.memory.recall_contract import ENTITY_KEY_TYPES
from core.storage.defang import defang, trim_edges
from core.time import utcnow
from core.workflows.hypothesis_subjects import subject_refusal

logger = logging.getLogger(__name__)


# Map STIX 2.1 indicator pattern prefixes to our normalized indicator_type.
_STIX_TO_VIGIL_TYPE: Dict[str, str] = {
    "ipv4-addr:value": "ip",
    "ipv6-addr:value": "ip",
    "domain-name:value": "domain",
    "url:value": "url",
    "file:hashes.MD5": "hash_md5",
    "file:hashes.'SHA-1'": "hash_sha1",
    "file:hashes.'SHA-256'": "hash_sha256",
    "email-addr:value": "email",
}


# Types matched without regard to case or defanging. URL paths and email local
# parts are case-significant, so those stay as the feed wrote them.
FOLDED_INDICATOR_TYPES = frozenset(
    {"ip", "domain", "hash_md5", "hash_sha1", "hash_sha256"}
)


def normalize_indicator_value(indicator_type: str, value: str) -> str:
    """The stored and looked-up form: Vigil's defang rule, then case-folded."""
    if indicator_type not in FOLDED_INDICATOR_TYPES:
        return value
    return defang(trim_edges(value)).lower()


_STIX_TOKEN = re.compile(
    r"'(?P<value>(?:[^'\\]|\\.)*)(?P<closed>'?)"
    r"|[\w-]+(?::[\w-]+(?:\.(?:[\w-]+|'[\w-]+'))*)?"
    r"|[!<>]?="
    r"|\S",
    re.S,
)
_STIX_ESCAPE = re.compile(r"\\(.)", re.S)


@dataclass
class NormalizedIndicator:
    indicator_type: str
    indicator_value: str
    source: str
    collection_id: Optional[str]
    confidence: Optional[float]
    threat_level: Optional[str]
    labels: List[str]
    valid_from: Optional[datetime]
    valid_until: Optional[datetime]
    raw_stix: Dict[str, Any]


def parse_stix_indicator(
    obj: Dict[str, Any], source: str, collection_id: Optional[str]
) -> List[NormalizedIndicator]:
    """Parse a STIX 2.1 ``indicator`` SDO into zero or more NormalizedIndicators.

    A single STIX pattern can contain multiple atomic observables (e.g. an OR
    of several IPs); we emit one NormalizedIndicator per atomic match.
    """
    if obj.get("type") != "indicator":
        return []

    pattern = obj.get("pattern", "")
    if not pattern:
        return []

    out: List[NormalizedIndicator] = []
    confidence = obj.get("confidence")
    threat_level = _confidence_to_level(confidence)
    labels = list(obj.get("labels") or [])
    valid_from = _parse_dt(obj.get("valid_from"))
    valid_until = _parse_dt(obj.get("valid_until"))
    if obj.get("revoked"):
        # Stored as expired so it stops matching; upsert overwrites
        # valid_until, so a republished revocation expires an existing row.
        revoked_at = min(
            t for t in (utcnow(), _parse_dt(obj.get("modified"))) if t is not None
        )
        valid_until = min(valid_until, revoked_at) if valid_until else revoked_at

    for vigil_type, value in _extract_observables(pattern):
        value = normalize_indicator_value(vigil_type, value)
        if not value:
            continue
        out.append(
            NormalizedIndicator(
                indicator_type=vigil_type,
                indicator_value=value,
                source=source,
                collection_id=collection_id,
                confidence=float(confidence) if confidence is not None else None,
                threat_level=threat_level,
                labels=labels,
                valid_from=valid_from,
                valid_until=valid_until,
                raw_stix=obj,
            )
        )
    return out


def _extract_observables(pattern: str) -> Iterable[Tuple[str, str]]:
    """(vigil_type, value) for each ``path = 'value'`` comparison in a STIX 2.1 pattern."""
    tokens = list(_STIX_TOKEN.finditer(pattern))
    for path, op, literal in zip(tokens, tokens[1:], tokens[2:]):
        if op[0] != "=" or not literal["closed"] or not literal["value"]:
            continue
        vigil_type = _STIX_TO_VIGIL_TYPE.get(path[0])
        if not vigil_type:
            logger.debug("Skipping unrecognized STIX pattern key: %s", path[0])
            continue
        yield vigil_type, _STIX_ESCAPE.sub(r"\1", literal["value"])


# ---------------------------------------------------------------------------
# Operator-dropped reports: STIX bundle or plain text -> Entity Keys + T-IDs
# ---------------------------------------------------------------------------

# An ATT&CK id (the shape core/detections/tools.py scans rules with) or an ATLAS one.
# The lookbehind keeps AML.T0051.000 from also reading as T0051.000.
_TECHNIQUE_ID = re.compile(r"\b(?:AML\.T|(?<!AML\.)T)\d{4}(?:\.\d{3})?\b", re.ASCII)
_TECHNIQUE_SOURCES = ("mitre-attack", "mitre-atlas")

# `_STIX_TO_VIGIL_TYPE` speaks the threat_indicators vocabulary, which splits
# hashes by algorithm; Entity Keys have one `hash` type. `entity_key()` does not
# check the type, so an unmapped `hash_md5:...` would mint a key no Verdict
# ever matches.
_INDICATOR_TO_ENTITY_TYPE: Dict[str, str] = {
    "ip": "ip",
    "domain": "domain",
    "url": "url",
    "email": "email",
    "hash_md5": "hash",
    "hash_sha1": "hash",
    "hash_sha256": "hash",
}
_UNMAPPED = set(_STIX_TO_VIGIL_TYPE.values()) - set(_INDICATOR_TO_ENTITY_TYPE)
_OFF_VOCABULARY = set(_INDICATOR_TO_ENTITY_TYPE.values()) - set(ENTITY_KEY_TYPES)
if _UNMAPPED or _OFF_VOCABULARY:
    raise ImportError(
        f"STIX indicator types {sorted(_UNMAPPED)} map onto no Entity Key type and "
        f"{sorted(_OFF_VOCABULARY)} are outside ENTITY_KEY_TYPES"
    )


def _ordered_unique(values: Iterable[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _stix_objects(text: str) -> Optional[List[Dict[str, Any]]]:
    """The objects of a STIX bundle, or None when the text is not one.

    A list holding no objects at all (``["seen 8.8.8.8"]``) is not a bundle
    either, and falls through to the text scan like any other JSON.
    """
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):  # deeply nested garbage recurses
        return None
    if isinstance(data, dict):
        data = data.get("objects")
    if not isinstance(data, list):
        return None
    objects = [obj for obj in data if isinstance(obj, dict)]
    return objects or None


def _attack_pattern_ids(obj: Dict[str, Any]) -> Iterable[str]:
    for ref in obj.get("external_references") or []:
        if (
            not isinstance(ref, dict)
            or ref.get("source_name") not in _TECHNIQUE_SOURCES
        ):
            continue
        external_id = str(ref.get("external_id") or "")
        if _TECHNIQUE_ID.fullmatch(external_id):
            yield external_id


def parse_report(text: str) -> Dict[str, List[str]]:
    """Entity Keys and ATT&CK / ATLAS technique ids from a STIX bundle or a text report.

    A bundle is a JSON list of objects or ``{"objects": [...]}``. Anything else
    — unparseable JSON, JSON of another shape — is scanned as plain text with
    the hunt extractor's patterns. Never raises: empty in, empty lists out.
    """
    if not isinstance(text, str) or not text.strip():
        return {"entity_keys": [], "techniques": []}

    objects = _stix_objects(text)
    if objects is None:
        return {
            "entity_keys": text_entity_keys(text),
            "techniques": _ordered_unique(_TECHNIQUE_ID.findall(text)),
        }

    keys: List[str] = []
    techniques: List[str] = []
    for obj in objects:
        kind = obj.get("type")
        if kind == "indicator":
            for vigil_type, value in _extract_observables(
                str(obj.get("pattern") or "")
            ):
                entity_type = _INDICATOR_TO_ENTITY_TYPE.get(vigil_type)
                if entity_type:
                    keys.append(entity_key(entity_type, value))
        elif kind == "attack-pattern":
            techniques.extend(_attack_pattern_ids(obj))
    return {
        "entity_keys": _ordered_unique(keys),
        "techniques": _ordered_unique(techniques),
    }


def _parse_dt(value: Any) -> Optional[datetime]:
    if not value:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    # Converted before it is made naive: the columns hold UTC, and dropping an
    # offset unconverted moves valid_until by that many hours.
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def _confidence_to_level(confidence: Optional[Any]) -> Optional[str]:
    if confidence is None:
        return None
    try:
        c = float(confidence)
    except (TypeError, ValueError):
        return None
    if c >= 90:
        return "critical"
    if c >= 75:
        return "high"
    if c >= 50:
        return "medium"
    if c >= 25:
        return "low"
    return "info"


# ---------------------------------------------------------------------------
# TAXII 2.1 fetch
# ---------------------------------------------------------------------------


class _BearerAuth(requests.auth.AuthBase):
    def __init__(self, token: str):
        self.token = token

    def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
        r.headers["Authorization"] = f"Bearer {self.token}"
        return r


def pin_taxii_session(
    session: Any,
    verify: Union[bool, str] = True,
    proxies: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
) -> None:
    """Send verify, proxies and timeout with every request on a taxii2client session.

    Per request, not on the session: ``requests`` lets ``REQUESTS_CA_BUNDLE``
    and ``HTTPS_PROXY`` override a session's own verify and proxies. Every
    request, redirect hops included, is refused when its URL resolves to a
    disallowed address: API root URLs come from the server, not the operator.
    """
    from core.platform.url_safety import refuse_destination

    send = session.send

    def guarded_send(request: Any, **kwargs: Any) -> Any:
        refuse_destination(request.url)
        return send(request, **kwargs)

    session.send = guarded_send

    pinned: Dict[str, Any] = {}
    if verify is not True:
        pinned["verify"] = verify
    if proxies:
        pinned["proxies"] = proxies
    if timeout:
        pinned["timeout"] = timeout
    if not pinned:
        return
    request = session.request

    def pinned_request(method: str, url: str, **kwargs: Any) -> Any:
        for name, value in pinned.items():
            kwargs.setdefault(name, value)
        return request(method, url, **kwargs)

    session.request = pinned_request


def fetch_taxii_collection(
    server_url: str,
    collection_id: str,
    api_token: str,
    source: str,
    since: Optional[datetime] = None,
    verify: Union[bool, str] = True,
    proxies: Optional[Dict[str, str]] = None,
) -> List[NormalizedIndicator]:
    """Pull a single TAXII 2.1 collection and return normalized indicators.

    ``verify`` (True, False or a CA bundle path) and ``proxies`` go to
    ``requests`` as they are; the defaults change nothing.

    A transport, auth, discovery, or missing-collection failure raises. The
    poller already isolates each collection, and a raised error leaves that
    collection's watermark on the last good poll. An empty envelope is a real
    answer and returns []. A missing taxii2-client wheel raises too: it is in
    requirements.txt, so its absence is a broken deploy, not an empty feed.
    """
    from taxii2client.v21 import Server  # type: ignore[import-untyped]

    server = Server(server_url, auth=_BearerAuth(api_token))
    pin_taxii_session(server._conn.session, verify=verify, proxies=proxies)
    collection = None
    for api_root in server.api_roots:
        # Each API root opens its own session; its collections share it.
        pin_taxii_session(api_root._conn.session, verify=verify, proxies=proxies)
        for c in api_root.collections:
            if c.id == collection_id:
                collection = c
                break
        if collection:
            break
    if collection is None:
        raise LookupError(
            f"Collection {collection_id} not found on TAXII server {server_url}"
        )
    params: Dict[str, Any] = {}
    if since:
        params["added_after"] = since.isoformat() + "Z"
    envelope = collection.get_objects(**params)
    objects: List[Any] = list(envelope.get("objects") or [])
    while envelope.get("more"):
        envelope = collection.get_objects(next=envelope["next"], **params)
        objects.extend(envelope.get("objects") or [])

    out: List[NormalizedIndicator] = []
    malformed = 0
    first_error: Optional[Exception] = None
    for obj in objects:
        try:
            out.extend(
                parse_stix_indicator(obj, source=source, collection_id=collection_id)
            )
        except Exception as e:  # noqa: BLE001
            malformed += 1
            first_error = first_error or e
    if malformed:
        # Not held against the watermark: a malformed object stays malformed on
        # re-pull, so holding it would re-fetch the same objects every poll.
        logger.warning(
            "Collection %s: %d malformed of %d STIX objects skipped (first: %s)",
            collection_id,
            malformed,
            len(objects),
            first_error,
        )
    return out


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------


def upsert_indicators(indicators: List[NormalizedIndicator]) -> Dict[str, int]:
    """Upsert normalized indicators into the threat_indicators table.

    Returns inserted/updated/skipped counters. A row that fails is rolled back
    alone and counted in ``skipped``; the other rows still commit.
    """
    if not indicators:
        return {"inserted": 0, "updated": 0, "skipped": 0}

    try:
        from core.storage.connection import get_db_manager
        from core.storage.models import ThreatIndicator
    except Exception as e:  # noqa: BLE001
        logger.error("Cannot import DB manager / ThreatIndicator: %s", e)
        return {"inserted": 0, "updated": 0, "skipped": len(indicators)}

    db = get_db_manager()
    inserted = 0
    updated = 0
    skipped = 0
    now = utcnow()
    first_error: Optional[Tuple[str, Exception]] = None
    with db.session_scope() as session:
        for ind in indicators:
            try:
                # Normalised here too, so any re-published spelling finds its row.
                value = normalize_indicator_value(
                    ind.indicator_type, ind.indicator_value
                )
                # A savepoint per row, flushed inside it: a flush-time error
                # (constraint, oversized value) rolls back only this row instead
                # of poisoning the session and failing the whole commit.
                with session.begin_nested():
                    existing = (
                        session.query(ThreatIndicator)
                        .filter_by(
                            source=ind.source,
                            indicator_type=ind.indicator_type,
                            indicator_value=value,
                        )
                        .one_or_none()
                    )
                    if existing is None:
                        session.add(
                            ThreatIndicator(
                                indicator_type=ind.indicator_type,
                                indicator_value=value,
                                source=ind.source,
                                collection_id=ind.collection_id,
                                confidence=ind.confidence,
                                threat_level=ind.threat_level,
                                labels=ind.labels,
                                valid_from=ind.valid_from,
                                valid_until=ind.valid_until,
                                raw_stix=ind.raw_stix,
                                first_seen=now,
                                last_seen=now,
                            )
                        )
                    else:
                        existing.last_seen = now
                        if ind.confidence is not None:
                            existing.confidence = ind.confidence
                        if ind.threat_level:
                            existing.threat_level = ind.threat_level
                        if ind.labels:
                            existing.labels = ind.labels
                        # Unconditional: a re-published indicator with no
                        # valid_until no longer expires, and keeping the old
                        # past date would hide a hit the feed still reports.
                        existing.valid_until = ind.valid_until
                        if ind.raw_stix:
                            existing.raw_stix = ind.raw_stix
                if existing is None:
                    inserted += 1
                else:
                    updated += 1
            except Exception as e:  # noqa: BLE001
                logger.debug(
                    "Failed to upsert indicator %s/%s: %s",
                    ind.indicator_type,
                    ind.indicator_value,
                    e,
                )
                first_error = first_error or (
                    f"{ind.indicator_type}/{ind.indicator_value}",
                    e,
                )
                skipped += 1
    if skipped:
        logger.warning(
            "Failed to upsert %d of %d indicators (first: %s: %s)",
            skipped,
            len(indicators),
            *first_error,
        )
    return {"inserted": inserted, "updated": updated, "skipped": skipped}


def _unexpired_clause(now: datetime):
    """Live rows: no expiry, or a window that has not closed."""
    from core.storage.models import ThreatIndicator

    return (ThreatIndicator.valid_until.is_(None)) | (ThreatIndicator.valid_until > now)


def lookup_indicators(
    indicator_type: str, values: List[str]
) -> Dict[str, Dict[str, Any]]:
    """Look up a batch of currently-valid indicator values.

    Matches on the normalised form, but keys the answer by each value exactly as
    the caller passed it. Expired rows (``valid_until`` in the past) are
    omitted. A NULL expiry is live. Raises when storage is unavailable: a
    lookup that could not run is not an answer that nothing matched (#4612).
    """
    if not values:
        return {}
    from core.storage.connection import get_db_manager
    from core.storage.models import ThreatIndicator
    from core.storage.schemas import ThreatIndicatorSchema

    asked: Dict[str, List[str]] = {}
    for value in values:
        asked.setdefault(normalize_indicator_value(indicator_type, value), []).append(
            value
        )
    db = get_db_manager()
    out: Dict[str, Dict[str, Any]] = {}
    now = utcnow()
    with db.session_scope() as session:
        rows = (
            session.query(ThreatIndicator)
            .filter(ThreatIndicator.indicator_type == indicator_type)
            .filter(ThreatIndicator.indicator_value.in_(list(asked)))
            .filter(_unexpired_clause(now))
            .all()
        )
        for row in rows:
            for value in asked.get(row.indicator_value, ()):
                out.setdefault(value, ThreatIndicatorSchema.dump(row))
    return out


# Characters of a STIX description kept on a finding's match.
MATCH_DESCRIPTION_CHARS = 400
# Where OpenCTI's TAXII export carries its own (internal) id on an object.
_OPENCTI_EXTENSION = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"
# The id shape OpenCTIService.get_related accepts; anything else is not kept.
_OPENCTI_ID = re.compile(r"^[A-Za-z0-9_\-]{8,80}$")


def match_details(stix: Any, source: Optional[str]) -> Dict[str, Any]:
    """The fields of one STIX object a finding's match keeps: its name, STIX id,
    clipped description, confidence and labels, and, for an OpenCTI feed, the
    OpenCTI id. A missing field is left out, never blanked."""
    if not isinstance(stix, dict):
        return {}
    out: Dict[str, Any] = {}
    for key, field in (("name", "name"), ("stix_id", "id")):
        if isinstance(stix.get(field), str) and stix[field].strip():
            out[key] = stix[field].strip()
    description = stix.get("description")
    if isinstance(description, str) and description.strip():
        description = description.strip()
        if len(description) > MATCH_DESCRIPTION_CHARS:
            description = description[:MATCH_DESCRIPTION_CHARS].rstrip() + "…"
        out["description"] = description
    confidence = stix.get("confidence")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        out["confidence"] = float(confidence)
    labels = stix.get("labels")
    labels = (
        [x for x in labels if isinstance(x, str) and x]
        if isinstance(labels, list)
        else []
    )
    if labels:
        out["labels"] = labels
    if source == "opencti":
        # The feed's own data: any shape can arrive, so each level is checked.
        extensions = stix.get("extensions")
        ext = (
            extensions.get(_OPENCTI_EXTENSION) if isinstance(extensions, dict) else None
        )
        for opencti_id in (
            ext.get("id") if isinstance(ext, dict) else None,
            stix.get("x_opencti_id"),
        ):
            if isinstance(opencti_id, str) and _OPENCTI_ID.match(opencti_id):
                out["opencti_id"] = opencti_id
                break
    return out


def raw_stix_by_id(ids: Iterable[int]) -> Dict[int, Any]:
    """``raw_stix`` of the given ``threat_indicators`` rows, by row id. For the
    daemon's match step only: the agents' lookup answer stays without it."""
    ids = [i for i in ids if isinstance(i, int)]
    if not ids:
        return {}
    from core.storage.connection import get_db_manager
    from core.storage.models import ThreatIndicator

    with get_db_manager().session_scope() as session:
        rows = (
            session.query(ThreatIndicator.id, ThreatIndicator.raw_stix)
            .filter(ThreatIndicator.id.in_(ids))
            .all()
        )
        return {row.id: row.raw_stix for row in rows}


# ---------------------------------------------------------------------------
# Hunt proposals from recent feed rows (#905). Proposes; never starts a hunt.
# ---------------------------------------------------------------------------

# How many recent rows one call classifies. A code constant, not a setting: the
# cap bounds the per-key coverage reads, and a feed poll rarely upserts more.
RECENT_INDICATOR_LIMIT = 200


def _recent_indicators(limit: int) -> List[Dict[str, Any]]:
    """The newest ``threat_indicators`` rows by ``last_seen``, dumped, each with
    its STIX object's ``modified`` (else ``created``) as ``object_time``."""
    try:
        from core.storage.connection import get_db_manager
        from core.storage.models import ThreatIndicator
        from core.storage.schemas import ThreatIndicatorSchema
    except Exception as e:  # noqa: BLE001
        logger.debug("ThreatIndicator read unavailable: %s", e)
        return []
    db = get_db_manager()
    now = utcnow()
    with db.session_scope() as session:
        rows = (
            session.query(ThreatIndicator)
            .filter(_unexpired_clause(now))
            .order_by(ThreatIndicator.last_seen.desc(), ThreatIndicator.id.desc())
            .limit(limit)
            .all()
        )
        out = []
        for row in rows:
            stix = row.raw_stix if isinstance(row.raw_stix, dict) else {}
            object_time = stix.get("modified") or stix.get("created")
            out.append({**ThreatIndicatorSchema.dump(row), "object_time": object_time})
        return out


# Unreadable keys already logged by this process: an indicator the feed does
# not re-publish keeps first_seen == last_seen, and every poll re-reads it.
_logged_unreadable: set = set()


def _note_unreadable(key: str, row: Dict[str, Any], why: str) -> None:
    """Log a feed key left out of the hunt, once, when its indicator first arrives."""
    if row.get("first_seen") != row.get("last_seen") or key in _logged_unreadable:
        return
    _logged_unreadable.add(key)
    logger.info(
        "feed indicator %s from %s not offered to a hunt: %s",
        key,
        row.get("source"),
        why,
    )


def propose_hunts_from_recent_indicators(
    limit: int = RECENT_INDICATOR_LIMIT,
) -> Dict[str, Any]:
    """Recent feed indicators nobody has hunted, each with an executable proposal.

    The second caller of ``check_coverage`` (epic #886, decision 9): read the
    rows the poller upserted, mint one Entity Key per row, and ask the same
    classifier ``check_hunt_coverage`` uses. Classified per key, not per
    batch -- one in-flight hunt would otherwise make every indicator
    ``running``. Rows whose key is ``running`` or ``concluded`` (covered by a
    recent coverage entry, #5294) are counted and omitted; types with no Entity
    Key type are skipped rather than minted off-vocabulary. A key the subject
    rule refuses is counted under ``refused`` and logged with its reason.

    A ``concluded`` key whose newest STIX object time postdates the check
    covering it, with no reopen inside its window (``reopen_for``), is proposed
    with a ``reopen`` field and counted under ``reopened``. Read-only: the
    caller that puts it on a hunt writes the reopen entry. Nothing here opens a
    hunt.
    """
    # Deferred: hunt_coverage imports parse_report from this module.
    from core.memory.hunt_coverage import _at, check_coverage, reopen_for

    limit = max(1, min(int(limit), RECENT_INDICATOR_LIMIT))
    rows = _recent_indicators(limit)
    counts = {
        "read": len(rows),
        "skipped": 0,
        "refused": 0,
        "running": 0,
        "concluded": 0,
        "reopened": 0,
    }
    # One question per key (the same IOC from two feeds is one), first row
    # kept; its object time is the newest across every row read for the key.
    by_key: Dict[str, Dict[str, Any]] = {}
    newest: Dict[str, tuple] = {}
    for row in rows:
        entity_type = _INDICATOR_TO_ENTITY_TYPE.get(str(row.get("indicator_type")))
        # entity_key() answers "" for a value that defangs to nothing.
        key = entity_key(entity_type or "", str(row.get("indicator_value") or ""))
        if not key:
            counts["skipped"] += 1
            continue
        # A key the start would refuse (#5668): counted apart from `skipped`, left
        # out and not covered, so it is offered once the feed publishes it readable.
        if (why := subject_refusal(key)) is not None:
            counts["refused"] += 1
            _note_unreadable(key, row, why)
            continue
        by_key.setdefault(key, row)
        at = _at(row.get("object_time"))
        if at is not None and (key not in newest or at > newest[key][0]):
            newest[key] = (at, row.get("source"))

    proposals: List[Dict[str, Any]] = []
    for key, row in by_key.items():
        coverage = check_coverage(entity_keys=[key])
        status = coverage["status"]
        reopen = None
        if status == "concluded" and key in newest:
            at, source = newest[key]
            covering = reopen_for(key, coverage["coverage"][0]["entries"], at)
            if covering is not None:
                reopen = {
                    "source": source,
                    "object_time": at.isoformat().replace("+00:00", "Z"),
                    "postdates": covering,
                }
        if status != "uncovered" and reopen is None:
            counts[status] += 1
            continue
        if reopen is not None:
            counts["reopened"] += 1
        proposal = {
            "entity_key": key,
            "indicator": {
                "indicator_type": row.get("indicator_type"),
                "indicator_value": row.get("indicator_value"),
                "source": row.get("source"),
                "last_seen": row.get("last_seen"),  # ISO text: dump is json-mode
            },
            "proposal": coverage["proposal"],
            "execute": coverage["execute"],
        }
        if reopen is not None:
            proposal["reopen"] = reopen
        proposals.append(proposal)
    return {"limit": limit, "checked": len(by_key), **counts, "proposals": proposals}
