"""Run a Wazuh overlay rule in shadow as a search over ``wazuh-archives-*``.

Wazuh matches a rule on the manager as each event is decoded; Vigil can only
search what the indexer stored. The archive holds every event after decoding
(it exists only when the customer sets ``logall_json``), so a rule's matchable
conditions on decoded fields become an OpenSearch query over it. The indexer's
template (wazuh-template.json) maps these fields as keyword; ``full_log`` is
analysed text. Types and case rules are read from Wazuh v4.9.0
(analysisd/rules.c, os_regex), checked with wazuh-logtest on 4.9.2:

==================  =========  ==========  ====================================
element             Wazuh type case        archive field and query
==================  =========  ==========  ====================================
``decoded_as``      name       sensitive   ``decoder.name`` term
``program_name``    osmatch    insensitive ``predecoder.program_name``
``location``        osmatch    insensitive ``location``
``id`` ``status``   osmatch    insensitive ``data.<name>``
``url`` ``protocol``
``srcport``
``dstport``
``user``            osmatch    insensitive ``data.dstuser`` when the event has
                                           one, else ``data.srcuser``
``action``          string     sensitive   ``data.action`` term, exact
``srcip`` ``dstip`` ip list    n/a         ``data.srcip`` / ``data.dstip``
                                           term, one IPv4 address
``field name=x``    osregex    insensitive ``data.x``; only a value osregex and
                                           osmatch read alike (see below)
``field type=       osmatch    insensitive ``data.x``
osmatch``
==================  =========  ==========  ====================================

An osmatch value is a literal, ``^`` / ``$`` anchoring its ends, ``|`` between
alternatives, found anywhere in the value, case-folded over ASCII only. On a
keyword field that is a term, prefix or wildcard query with ``case_insensitive``
(OpenSearch folds Unicode, so a pattern with a non-ASCII character is refused).
An untyped ``<field>`` is osregex: only ``^literal$``, ``^literal``,
``literal$`` or ``literal`` with no regex metacharacter is read, as osmatch.
All conditions are ANDed.

Anything that cannot be reproduced faithfully is refused with its reason, and a
refused rule is not validated: it has no passing runs and never promotes itself.
That is every ``if_*`` / ``same_*`` / ``different_*`` link (they need another
rule to have matched), ``frequency`` / ``timeframe`` (a count needs an
aggregation per correlated key), ``<list>``, geoip, ``<hostname>`` (the syslog
host or the agent name, the archive keeps both), ``<match>`` / ``<regex>`` /
``<pcre2>`` on ``full_log`` (analysed text: a substring, anchor or regex cannot
be reproduced exactly), a ``type`` other than the element's own, osregex with
metacharacters, negation, CIDR and IPv6 addresses (the archive keeps the
decoded text), escapes in a value, and any element not listed.

Against a Wazuh 5 manager no XML copy is translated: 5.x doesn't run XML rules,
so rollout writes those copies' runs and Sees as ``wazuh.V5_XML``.

A Wazuh 5 copy is a Wazuh 5 Sigma rule in YAML (the content-manager's form,
``wazuh-indexer-plugins`` ``docs/ref/modules/ruleset-management/rules.md`` at
v5.0.0): ``metadata.title``, ``status``, ``level`` as a word, ``logsource``
whose ``product`` is the title of an integration, and a ``detection`` over
Wazuh Common Schema fields. Its form is read by shape (``is_sigma``).
``translate_v5`` makes its detection a query over ``wazuh-events-v5*``, whose
fields are the rule's own (both are WCS); rollout runs it over the streams its
integration's detector reads, with ``replay``'s condition parser.
Wazuh 5 compares strings case-sensitively, so the query does too. Translated:
equality, lists, ``contains`` / ``startswith`` / ``endswith`` / ``all`` and
Sigma's ``*`` / ``?`` on keyword fields, a plain number, boolean or single
address on a field of that type, and ``and`` / ``or`` / ``not`` / ``1 of`` /
``all of``. Refused with its reason: keyword lists (Wazuh looks in every
indexed field), ``re``, every other modifier, null, analysed text, a field
the stream doesn't map, and anything unknown.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

import yaml

from core.detections import replay, wazuh_xml
from core.detections.engineering import sigma_text
from core.detections.inventory import wazuh

ARCHIVES = "wazuh-archives-*"
CANT = "can't validate: "
ARCHIVES_OFF = f"{CANT}archives off ({ARCHIVES} has no events in the last 7 days)"
EVENTS_OFF = f"{CANT}no {wazuh.EVENTS} index on the indexer"
V4_SIGMA = (
    "a Wazuh 5 (YAML) copy can't run here: this Wazuh manager is 4.x and runs XML rules"
)
# Wazuh 5.0.0 gives a custom integration no detector: a rule promoted to custom
# would never fire, so Vigil writes none (#6727).
V5_UNWRITTEN = (
    "Vigil doesn't write rules to Wazuh 5 yet: Wazuh 5.0 runs no detector over a "
    "rule promoted to its custom space, so a written copy would never fire"
)
STATUSES = ("stable", "experimental", "test", "deprecated", "unsupported")
LEVELS = ("informational", "low", "medium", "high", "critical")
# Field types a value is compared on exactly; any other is refused.
_KEYWORD = {"keyword", "constant_keyword", "wildcard"}
_NUMBER = {
    "long", "integer", "short", "byte", "double", "float", "half_float",
    "scaled_float", "unsigned_long",
}  # fmt: skip
_TRANSLATED = replay._MODIFIERS - {"re"}

_DECODER = "decoder.name"
# Wazuh folds ASCII case in osmatch; OpenSearch's keyword queries are exact unless told.
_FOLD = {"case_insensitive": True}
_OSMATCH = {
    "program_name": "predecoder.program_name",
    "location": "location",
    **{
        t: f"data.{t}"
        for t in ("id", "status", "protocol", "url", "srcport", "dstport")
    },
}
_ADDRESS = {"srcip": "data.srcip", "dstip": "data.dstip"}
# What osregex reads as itself: none of its operators, nor ``.`` and ``<`` it also knows.
_PLAIN = re.compile(r"\^?[^\\()|^$+*?\[\]{}.&<]+\$?")
# Elements that say nothing about which events match.
_INERT = {"description", "group", "mitre", "info", "options", "example"}
_LINKS = re.compile(r"if_(sid|group|level|matched_\w+)|(same|different)_\w+")
_FIELD_NAME = re.compile(r"[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*")


@dataclass
class Translation:
    query: Optional[Dict[str, Any]] = None
    reasons: List[str] = field(default_factory=list)

    @property
    def why(self) -> Optional[str]:
        """The stored reason when the rule cannot be validated, else None."""
        return CANT + "; ".join(self.reasons) if self.reasons else None


def _osmatch(path: str, value: str) -> Dict[str, Any]:
    """One osmatch value on a keyword field; ValueError with the reason."""
    if value.startswith("!"):
        raise ValueError("negation isn't reproduced")
    if "\\" in value:
        raise ValueError("an escape in a value isn't reproduced")
    if not value.isascii():
        raise ValueError("a non-ASCII value isn't folded as Wazuh folds it")
    clauses = []
    for alt in value.split("|"):
        head, tail = alt.startswith("^"), alt.endswith("$") and len(alt) > 1
        body = alt[head : len(alt) - tail]
        if not body or any(c in body for c in "^$"):
            raise ValueError("an anchor inside a value isn't reproduced")
        if head and tail:
            clauses.append({"term": {path: {"value": body, **_FOLD}}})
        elif head:
            clauses.append({"prefix": {path: {"value": body, **_FOLD}}})
        else:
            safe = re.sub(r"([\\*?])", r"\\\1", body)
            value = f"*{safe}" if tail else f"*{safe}*"
            clauses.append({"wildcard": {path: {"value": value, **_FOLD}}})
    if len(clauses) == 1:
        return clauses[0]
    return {"bool": {"should": clauses, "minimum_should_match": 1}}


def _user(value: str) -> Dict[str, Any]:
    """Wazuh matches ``<user>`` on the event's dstuser, else its srcuser."""
    return {
        "bool": {
            "should": [
                {"bool": {"filter": [_osmatch("data.dstuser", value)]}},
                {
                    "bool": {
                        "filter": [_osmatch("data.srcuser", value)],
                        "must_not": [{"exists": {"field": "data.dstuser"}}],
                    }
                },
            ],
            "minimum_should_match": 1,
        }
    }


def _address(path: str, value: str) -> Dict[str, Any]:
    if value.startswith("!"):
        raise ValueError("negation isn't reproduced")
    if "/" in value:
        raise ValueError("a CIDR range isn't exact on a keyword field")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError(f"{value!r} is not one address") from None
    if ip.version != 4:
        raise ValueError("an IPv6 address isn't normalised in the archive")
    return {"term": {path: value}}


def translate(text: str) -> Translation:
    """The archive query for the one Wazuh rule in ``text``, or why it has none."""
    try:
        rule = wazuh_xml.parse(text)
    except wazuh_xml.NotARule as exc:
        return Translation(reasons=[str(exc)])
    reasons: List[str] = []

    def refuse(why: str) -> None:
        if why not in reasons:
            reasons.append(why)

    for attr in ("frequency", "timeframe"):
        if rule.get(attr) is not None:
            refuse(f"{attr} needs an aggregation per correlated key")
    if rule.get("ignore") is not None:
        refuse("ignore suppresses by time after an earlier match")
    if (rule.get("overwrite") or "").strip().lower() == "yes":
        refuse("overwrite inherits the overwritten rule's parents")
    filters: List[Dict[str, Any]] = []
    for node in rule:
        tag = node.tag
        if tag in _INERT:
            continue
        value = (node.text or "").strip()
        if (node.get("negate") or "").strip().lower() == "yes":
            refuse(f"negate on <{tag}> isn't reproduced")
            continue
        if _LINKS.fullmatch(tag):
            refuse(f"<{tag}> depends on another rule having matched")
            continue
        if tag in ("match", "regex", "pcre2"):
            refuse(f"<{tag}> on full_log isn't exact")
            continue
        if tag == "list":
            refuse("<list> lookups aren't in the archive")
            continue
        if tag == "hostname":
            refuse("<hostname> is the syslog host or the agent name: two fields")
            continue
        if tag not in (*_OSMATCH, *_ADDRESS, "user", "action", "decoded_as", "field"):
            refuse(f"<{tag}> isn't translated")
            continue
        if not value:
            refuse(f"<{tag}> is empty")
            continue
        kind = (node.get("type") or "").strip().lower()
        try:
            if tag == "decoded_as":
                filters.append({"term": {_DECODER: value}})
            elif tag in _ADDRESS:
                filters.append(_address(_ADDRESS[tag], value))
            elif tag == "action":
                if kind:
                    raise ValueError(f"a {kind} <action> isn't reproduced")
                filters.append({"term": {"data.action": value}})  # a string compare
            elif tag == "field":
                name = (node.get("name") or "").strip()
                if not _FIELD_NAME.fullmatch(name):
                    raise ValueError(f"field name {name!r} isn't translated")
                if kind not in ("", "osmatch"):
                    raise ValueError(f"a {kind} <field> isn't reproduced")
                if not kind and not _PLAIN.fullmatch(value):
                    raise ValueError("osregex isn't translated faithfully")
                filters.append(_osmatch(f"data.{name}", value))
            else:
                if kind not in ("", "osmatch"):
                    raise ValueError(f"a {kind} <{tag}> isn't reproduced")
                filters.append(
                    _user(value) if tag == "user" else _osmatch(_OSMATCH[tag], value)
                )
        except ValueError as exc:
            refuse(f"<{tag}>: {exc}")
    if not filters and not reasons:
        refuse("no condition on a decoded field: it would match every event")
    if reasons:
        return Translation(reasons=reasons)
    return Translation(query={"bool": {"filter": filters}})


def is_sigma(text: str) -> bool:
    """Whether a Wazuh copy is the Wazuh 5 (YAML) form rather than 4.x XML."""
    return not text.lstrip("\ufeff \t\r\n").startswith("<")


def rule_v5(text: str) -> Dict[str, Any]:
    """The Wazuh 5 rule mapping in ``text``; ValueError says why there is none."""
    if unsafe := sigma_text.unsafe_because(text):
        raise ValueError(unsafe)
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"not valid YAML: {exc}") from None
    if not isinstance(doc, dict):
        raise ValueError("not a YAML mapping")
    return doc


def form_problem(doc: Dict[str, Any]) -> Optional[str]:
    """What keeps ``doc`` from being a Wazuh 5 Sigma rule, or None."""
    meta = doc.get("metadata")
    if not isinstance(meta, dict) or not str(meta.get("title") or "").strip():
        return "metadata.title is required (Wazuh 5 keeps the title under metadata)"
    if "title" in doc:
        return "title goes under metadata, not at the top level"
    if doc.get("status") not in STATUSES:
        return f"status must be one of {', '.join(STATUSES)}, not {doc.get('status')!r}"
    if doc.get("level") not in LEVELS:
        return f"level must be one of {', '.join(LEVELS)}, not {doc.get('level')!r}"
    if "enabled" in doc and not isinstance(doc["enabled"], bool):
        return "enabled must be true or false"
    if not isinstance(doc.get("logsource"), dict) or not product(doc):
        return "logsource.product is required: the title of the integration it runs on"
    detection = doc.get("detection")
    if not isinstance(detection, dict) or not detection.get("condition"):
        return "detection needs its selections and a condition"
    return None


def product(doc: Mapping[str, Any]) -> str:
    logsource = doc.get("logsource")
    value = logsource.get("product") if isinstance(logsource, dict) else None
    return value.strip() if isinstance(value, str) else ""


def detection_fields(doc: Mapping[str, Any]) -> List[str]:
    """The field names the detection's selections compare, without modifiers."""
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        return []
    found: List[str] = []
    for name, body in detection.items():
        if name == "condition":
            continue
        for part in body if isinstance(body, list) else [body]:
            if isinstance(part, dict):
                found += [str(k).split("|")[0] for k in part]
    return [f for f in dict.fromkeys(found) if f]


def _any_of(parts: List[Dict[str, Any]]) -> Dict[str, Any]:
    if len(parts) == 1:
        return parts[0]
    return {"bool": {"should": parts, "minimum_should_match": 1}}


def _all_of(parts: List[Dict[str, Any]]) -> Dict[str, Any]:
    return parts[0] if len(parts) == 1 else {"bool": {"filter": parts}}


def _negate(inner: Dict[str, Any]) -> Dict[str, Any]:
    return {"bool": {"must_not": [inner]}}


def _keyword(path: str, value: str, mods: List[str]) -> Dict[str, Any]:
    """A Sigma string on a keyword field: ``*`` / ``?`` wildcards, ``\\`` escapes,
    compared case-sensitively as Wazuh 5 compares it."""
    literal: List[str] = []
    pattern: List[str] = []
    wild, i = False, 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            ch, i = value[i + 1], i + 2
            literal.append(ch)
            pattern.append("\\" + ch)
            continue
        if ch in "*?":
            wild = True
            pattern.append(ch)
        else:
            literal.append(ch)
            pattern.append("\\\\" if ch == "\\" else ch)
        i += 1
    if "startswith" in mods and "endswith" in mods:
        raise ValueError(f"|startswith with |endswith on {path} isn't translated")
    head = "contains" in mods or "endswith" in mods
    tail = "contains" in mods or "startswith" in mods
    if not wild and not head and not tail:
        return {"term": {path: {"value": "".join(literal)}}}
    if not wild and tail and not head:
        return {"prefix": {path: {"value": "".join(literal)}}}
    glob = ("*" if head else "") + "".join(pattern) + ("*" if tail else "")
    return {"wildcard": {path: {"value": glob}}}


def _value(path: str, kind: str, mods: List[str], value: Any) -> Dict[str, Any]:
    if value is None or isinstance(value, (dict, list)):
        raise ValueError(f"value {value!r} on {path} isn't translated")
    matching = [m for m in mods if m != "all"]
    if kind in _KEYWORD:
        if isinstance(value, bool):
            raise ValueError(f"a boolean on keyword field {path} isn't exact")
        return _keyword(path, str(value), matching)
    if matching:
        raise ValueError(f"|{matching[0]} on {kind} field {path} isn't exact")
    if (
        kind in _NUMBER
        and isinstance(value, (int, float))
        and not isinstance(value, bool)
    ):
        return {"term": {path: value}}
    if kind == "boolean" and isinstance(value, bool):
        return {"term": {path: value}}
    if kind == "ip" and isinstance(value, str) and "/" not in value:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError(f"{value!r} on {path} is not one address") from None
        return {"term": {path: value}}
    if kind == "ip":
        raise ValueError(f"{value!r} on ip field {path} isn't one address")
    if kind in ("text", "match_only_text"):
        raise ValueError(f"{path} is analysed text, which can't be matched exactly")
    raise ValueError(f"{value!r} on {kind} field {path} isn't exact")


def _field(key: str, value: Any, types: Mapping[str, List[str]]) -> Dict[str, Any]:
    path, *mods = key.split("|")
    if not path:
        raise ValueError(f"field {key!r} has no name")
    if "re" in mods:
        raise ValueError(f"|re on {path} isn't translated")
    unknown = [m for m in mods if m not in _TRANSLATED]
    if unknown:
        raise ValueError(f"modifier |{unknown[0]} on {path} isn't translated")
    kinds = types.get(path) or []
    if not kinds:
        raise ValueError(f"{path} is not a field of {wazuh.EVENTS}")
    if len(kinds) > 1:
        raise ValueError(
            f"{path} is mapped as {' and '.join(kinds)} across {wazuh.EVENTS}"
        )
    if kinds[0] in ("text", "match_only_text"):
        raise ValueError(f"{path} is analysed text, which can't be matched exactly")
    if kinds[0].endswith("(not indexed)"):
        raise ValueError(f"{path} isn't indexed, so it can't be searched")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise ValueError(f"{path} has an empty value list")
    clauses = [_value(path, kinds[0], mods, v) for v in values]
    return _all_of(clauses) if "all" in mods else _any_of(clauses)


def _selection(name: str, body: Any, types: Mapping[str, List[str]]) -> Dict[str, Any]:
    if isinstance(body, dict) and body:
        return _all_of([_field(str(k), v, types) for k, v in body.items()])
    if isinstance(body, list) and body and all(isinstance(b, dict) for b in body):
        return _any_of([_selection(name, b, types) for b in body])
    if isinstance(body, (list, str, int, float)):
        raise ValueError(
            "a keyword list is matched on every indexed field: not reproduced"
        )
    raise ValueError("is not a map or a list of maps")


def translate_v5(text: str, types: Mapping[str, List[str]]) -> Translation:
    """The ``wazuh-events-v5*`` query for the Wazuh 5 rule in ``text``, or why it
    has none. ``types``: each detection field's mapped types (field caps); the
    caller picks the streams (its integration's detector sources) and the time
    window."""
    try:
        doc = rule_v5(text)
    except ValueError as exc:
        return Translation(reasons=[str(exc)])
    if why := form_problem(doc):
        return Translation(reasons=[why])
    detection = doc["detection"]
    if "timeframe" in detection:
        return Translation(reasons=["timeframe needs an aggregation"])
    condition = detection["condition"]
    if isinstance(condition, list):
        condition = " or ".join(f"({c})" for c in condition)
    if not isinstance(condition, str) or "|" in condition:
        return Translation(reasons=[f"condition {condition!r} isn't translated"])
    reasons: List[str] = []
    selections: Dict[str, Any] = {}
    for name, body in detection.items():
        if name == "condition":
            continue
        try:
            selections[str(name)] = _selection(str(name), body, types)
        except ValueError as exc:
            reasons.append(f"{name}: {exc}")
    if reasons:
        return Translation(reasons=reasons)
    try:
        query = replay._ConditionParser(
            condition, selections, _any_of, _all_of, _negate
        ).parse()
    except replay._Unevaluable as exc:
        return Translation(reasons=[str(exc)])
    return Translation(query=query)
