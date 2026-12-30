"""Read every rule file of one configured detection source.

A reader returns the whole list or raises: sync marks whatever a list leaves out
as removed, so a source that cannot be read must not come back short. A file
that does not parse is not a rule and is skipped, as the in-memory loader did.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tomllib

# Serialises a rule wazuh_xml.parse() already read; parses nothing itself.
import xml.etree.ElementTree as ET  # nosec B405
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import yaml

from core.detections import seclang, wazuh_xml
from core.detections.engineering import sigma_text
from core.detections.gaps import TACTICS, normalize_label
from core.detections.inventory.record import RuleRecord
from core.threat_intel.mitre_lookup import ID_SHAPE, TECHNIQUE_IN_TEXT

logger = logging.getLogger(__name__)

# The C build of SafeLoader when present: same safe subset, much faster.
_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

# ``id = "T1219"`` (or ``"AML.T0051"``) under [[rule.threat.technique]] and its
# subtechnique tables.
ELASTIC_TECHNIQUE_ID = re.compile(
    rf'^id\s*=\s*"({TECHNIQUE_IN_TEXT.pattern})"', re.MULTILINE
)
# A repo Sigma ``atlas.aml.t0051.000`` tag.
SIGMA_ATLAS_TAG = re.compile(rf"^atlas\.aml\.({ID_SHAPE})$", re.I)
# A ``Mitre Atlas: AML.T0051`` rule tag (Kibana, Elastic toml); a bare ``T0051``
# there is ATLAS's too.
ATLAS_TAG = re.compile(rf"^\s*mitre\s+atlas\s*:\s*(?:AML\.)?({ID_SHAPE})\s*$", re.I)
# A Splunk ``mitre_atlas`` annotation value: AML.T0051, or a bare T0051.
ATLAS_ANNOTATION = re.compile(rf"^\s*(?:AML\.)?({ID_SHAPE})\s*$", re.I)
ELASTIC_TACTIC_NAME = re.compile(
    r'^\[rule\.threat\.tactic\]\s*^id\s*=\s*"[^"]*"\s*^name\s*=\s*"([^"]+)"',
    re.MULTILINE,
)

# Kibana rule fields (the same keys as a repo toml's [rule]) that change what
# fires or how loud it is, besides the query.
ELASTIC_LOGIC_KEYS = (
    "language",
    "type",
    "index",
    "data_view_id",
    "filters",
    "severity",
    "risk_score",
    "threshold",
    "new_terms_fields",
    "history_window_start",
    "threat_query",
    "threat_mapping",
    "threat_index",
    "machine_learning_job_id",
    "anomaly_threshold",
    "from",
    "interval",
    "timestamp_override",
)

# The files each format reads; KQL repos also carry these two docs. Sigma
# rules ship as .yml and .yaml alike; a YAML file that holds no ``detection``
# or ``correlation`` is skipped by _yaml_doc, so a Sentinel .yaml beside them
# never reads as Sigma. detection_rules_service builds its map from this one.
FORMAT_SUFFIXES = {
    "sigma": (".yml", ".yaml"),
    "splunk": (".yml",),
    "elastic": (".toml",),
    "kql": (".yaml", ".md", ".kql"),
    "wazuh": (".xml",),
    "falco": (".yaml", ".yml"),
    "tetragon": (".yaml", ".yml"),
    "seclang": (".conf",),
    # A .conf reads as SecLang only when it holds a SecRule or SecAction.
    "auto": (".yml", ".yaml", ".toml", ".md", ".kql", ".xml", ".conf"),
}
KQL_SKIPPED_DOCS = ("readme.md", "detectiontemplate.md")


class SourceUnreadable(Exception):
    """The source could not be read in full; sync leaves its rules alone."""


def _json_safe(value: Any) -> Any:
    # YAML dates and the like, as JSONB will hold them.
    return json.loads(json.dumps(value, default=str))


def _dump(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except TypeError:  # keys of mixed types cannot be sorted
        return json.dumps(value, default=str)


def _techniques(named: Any) -> List[str]:
    if not isinstance(named, list):
        return []
    return list(dict.fromkeys(t.upper() for t in named if isinstance(t, str)))


def atlas_ids(named: Any, pattern: "re.Pattern[str]" = ATLAS_TAG) -> List[str]:
    """``AML.T...`` ids from ATLAS tags or annotations; a bare T id is ATLAS's."""
    if not isinstance(named, list):
        return []
    return [
        f"AML.{m.group(1).upper()}"
        for m in (pattern.match(t) for t in named if isinstance(t, str))
        if m
    ]


def _tactics(names: Any) -> List[str]:
    if not isinstance(names, list):
        return []
    # Sentinel writes PascalCase ("CommandAndControl"): split it into words first.
    return sorted(
        {
            normalize_label(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name))
            for name in names
            if isinstance(name, str)
        }
        & TACTICS
    )


def _sigma(doc: Dict[str, Any], rel: str) -> RuleRecord:
    tags = doc.get("tags") or []
    correlation = doc.get("correlation")
    logic = {"level": doc.get("level"), "logsource": doc.get("logsource")}
    if correlation is not None:
        # A correlation over other rules, not a detection of its own.
        kind = correlation.get("type") if isinstance(correlation, dict) else None
        logic["correlation"] = kind or True
    return RuleRecord(
        native_key=str(doc.get("id") or rel),
        name=str(doc.get("title") or doc.get("name") or rel),
        language="sigma",
        path=rel,
        query=_dump(doc.get("detection") if correlation is None else correlation),
        techniques=_techniques(
            [
                tag.replace("attack.", "")
                for tag in tags
                if isinstance(tag, str) and tag.startswith("attack.t")
            ]
            + atlas_ids(tags, SIGMA_ATLAS_TAG)
        ),
        tactics=_tactics(
            [
                tag[len("attack.") :]
                for tag in tags
                if isinstance(tag, str) and tag.startswith("attack.")
            ]
        ),
        logic=logic,
        content=_json_safe(doc),
    )


def _splunk(doc: Dict[str, Any], rel: str) -> RuleRecord:
    # ESCU moved this to the top level; older clones keep it under tags.
    tags = doc.get("tags")
    nested = tags.get("mitre_attack_id") if isinstance(tags, dict) else None
    return RuleRecord(
        native_key=str(doc.get("id") or rel),
        name=str(doc.get("name") or doc.get("title") or rel),
        language="splunk",
        path=rel,
        query=str(doc.get("search") or ""),
        techniques=_techniques(doc.get("mitre_attack_id") or nested or []),
        logic={"type": doc.get("type"), "instance": doc.get("instance")},
        content=_json_safe(doc),
    )


def _elastic(text: str, rel: str) -> RuleRecord:
    try:
        rule = tomllib.loads(text).get("rule")
    except tomllib.TOMLDecodeError:
        rule = None
    if not isinstance(rule, dict):
        # Still a rule file: fingerprint the text, key it by path.
        rule = {}
    content: Dict[str, Any] = {"_content": text}
    for key in ("name", "description"):
        if isinstance(rule.get(key), str):
            content[key] = rule[key]
    return RuleRecord(
        native_key=str(rule.get("rule_id") or rel),
        name=str(rule.get("name") or Path(rel).stem),
        language="elastic",
        path=rel,
        query=str(rule.get("query") or ("" if rule else text)),
        techniques=_techniques(
            ELASTIC_TECHNIQUE_ID.findall(text) + atlas_ids(rule.get("tags"))
        ),
        tactics=_tactics(ELASTIC_TACTIC_NAME.findall(text)),
        logic={k: rule.get(k) for k in ELASTIC_LOGIC_KEYS},
        content=_json_safe(content),
    )


def _wazuh_record(
    rule: ET.Element, enclosing: List[str], rel: str, content: str
) -> Optional[RuleRecord]:
    """One Wazuh rule keyed by its id, as the number the manager reads it as."""
    raw = wazuh_xml.rule_id(rule)
    if raw is None:
        return None
    number = wazuh_xml.number(raw)
    key = raw if number is None else str(number)
    level = rule.get("level")
    return RuleRecord(
        native_key=key,
        name=wazuh_xml.description(rule) or key,
        language="wazuh",
        path=rel,
        query=ET.tostring(rule, encoding="unicode").strip(),
        techniques=wazuh_xml.techniques(rule),
        logic={
            "level": int(level) if level and level.strip().isdigit() else level,
            "groups": wazuh_xml.groups(rule, enclosing),
            "if_sid": (rule.findtext("if_sid") or "").strip() or None,
        },
        content={"_content": content, "description": wazuh_xml.description(rule)},
    )


def _wazuh(text: str, rel: str) -> Optional[RuleRecord]:
    """A file holding one Wazuh rule, as written; None for anything else
    (a ruleset file of many rules, or XML that is no rule)."""
    try:
        rules = wazuh_xml.parse_all(text)
    except wazuh_xml.NotARule:
        return None
    if len(rules) != 1:
        return None
    rule, enclosing = rules[0]
    return _wazuh_record(rule, enclosing, rel, text)


def wazuh_records(text: str, rel: str) -> List[RuleRecord]:
    """Every rule in a Wazuh rule file. A file of one rule reads as _wazuh();
    each rule of a ruleset file (a local_rules.xml) as its own XML, all at
    the file's path. A decoder or other well-formed XML file holds none; text
    that is no XML raises NotARule, for read_source() to report."""
    rules = wazuh_xml.parse_all(text)
    if len(rules) == 1:
        rule, enclosing = rules[0]
        one = _wazuh_record(rule, enclosing, rel, text)
        return [one] if one else []
    found = (
        _wazuh_record(rule, enclosing, rel, ET.tostring(rule, encoding="unicode"))
        for rule, enclosing in rules
    )
    return [record for record in found if record]


def _wazuh5_shaped(doc: Dict[str, Any], rel: str) -> bool:
    """A Wazuh 5 Sigma rule under a ``wazuh/`` folder: ``metadata.title`` in place
    of Sigma's top-level ``title``, with ``logsource`` and ``detection``."""
    meta = doc.get("metadata")
    return (
        rel.split("/", 1)[0] == "wazuh"
        and isinstance(meta, dict)
        and "title" in meta
        and "title" not in doc
        and "logsource" in doc
        and "detection" in doc
    )


def _mitre_ids(block: Any) -> List[str]:
    """Ids of one Wazuh 5 ``mitre`` category: ``{id: [...]}``, ``[{id: ...}]`` or ``[...]``."""
    if isinstance(block, dict):
        block = block.get("id")
    items = block if isinstance(block, list) else [block]
    ids = [i.get("id") if isinstance(i, dict) else i for i in items]
    return [i for i in ids if isinstance(i, str) and i]


def _wazuh5(doc: Dict[str, Any], rel: str, text: str) -> RuleRecord:
    """A Wazuh copy in Wazuh 5's Sigma form, kept as written for rollout to read."""
    mitre = doc.get("mitre") if isinstance(doc.get("mitre"), dict) else {}
    tags = [t for t in doc.get("tags") or [] if isinstance(t, str)]
    tactic = mitre.get("tactic")
    if isinstance(tactic, dict):
        names = tactic.get("name")
    else:
        names = [t.get("name") for t in tactic or [] if isinstance(t, dict)]
    return RuleRecord(
        native_key=str(doc.get("id") or rel),
        name=str(doc["metadata"].get("title") or rel),
        language="wazuh",
        path=rel,
        query=_dump(doc.get("detection")),
        techniques=_techniques(
            _mitre_ids(mitre.get("technique"))
            + _mitre_ids(mitre.get("subtechnique"))
            + [t[len("attack.") :] for t in tags if t.startswith("attack.t")]
        ),
        tactics=_tactics(
            (names if isinstance(names, list) else [names])
            + [t[len("attack.") :] for t in tags if t.startswith("attack.")]
        ),
        logic={
            "level": doc.get("level"),
            "status": doc.get("status"),
            "logsource": doc.get("logsource"),
        },
        content={**_json_safe(doc), "_content": text},
    )


def _kql_yaml(doc: Dict[str, Any], rel: str) -> RuleRecord:
    return RuleRecord(
        native_key=str(doc.get("id") or rel),
        name=str(doc.get("title") or doc.get("name") or rel),
        language="kql",
        path=rel,
        query=str(doc.get("query") or ""),
        # Sentinel analytics name them relevantTechniques; Bert-JanP, mitre.
        techniques=_techniques(doc.get("relevantTechniques") or doc.get("mitre") or []),
        tactics=_tactics(doc.get("tactics") or []),
        content=_json_safe(doc),
    )


MD_FENCE = re.compile(
    r"^[ \t]*```[ \t]*(\w*)[^\n]*\n(.*?)^[ \t]*```", re.MULTILINE | re.DOTALL
)


def _kql_markdown(text: str, rel: str) -> Optional[RuleRecord]:
    """A Hunting-Queries-Detection-Rules page: a title, a technique table, KQL blocks."""
    path = Path(rel)
    title_match = re.search(r"^#\s+(.+)", text, re.MULTILINE)
    title = title_match.group(1).strip() if title_match else path.stem
    desc_match = re.search(
        r"####\s+Description\s*\n(.*?)(?=\n####|\n##|\n```|\Z)", text, re.DOTALL
    )
    # A KQL/kusto fence, or an untagged one holding a pipeline; a page with
    # neither (a README, a changelog, notes) holds no query and is no rule.
    blocks = [
        body
        for tag, body in MD_FENCE.findall(text)
        if tag.lower() in ("kql", "kusto")
        or (not tag and re.search(r"^\s*\|", body, re.MULTILINE))
    ]
    query = "\n---\n".join(block.strip() for block in blocks)
    if not query:
        return None
    techniques = sorted(set(TECHNIQUE_IN_TEXT.findall(text)))
    return RuleRecord(
        native_key=rel,
        name=title,
        language="kql",
        path=rel,
        query=query,
        techniques=_techniques(techniques),
        content={
            "title": title,
            "name": title,
            "description": desc_match.group(1).strip() if desc_match else "",
            "query": query,
            "category": path.parent.name if len(path.parts) > 1 else "General",
            "mitre": techniques,
        },
    )


def _kql_file(text: str, rel: str) -> Optional[RuleRecord]:
    if not text.strip():
        return None
    return RuleRecord(
        native_key=rel,
        name=Path(rel).stem,
        language="kql",
        path=rel,
        query=text,
        techniques=_techniques(sorted(set(TECHNIQUE_IN_TEXT.findall(text)))),
        content={"query": text},
    )


def _deep_merge(base: Dict[str, Any], over: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


_TETRAGON_HOOKS = ("kprobes", "tracepoints", "uprobes", "lsmhooks")
_TETRAGON_ENFORCING = frozenset({"Sigkill", "Override", "NotifyEnforcer"})
_FALCO_LOGIC_KEYS = ("priority", "output", "enabled", "exceptions", "source")


def _is_falco_list(doc: Any) -> bool:
    return isinstance(doc, list) and any(
        isinstance(item, dict) and "rule" in item for item in doc
    )


def _falco_item(item: Dict[str, Any], rel: str) -> RuleRecord:
    """One Falco ``- rule:`` item. Malformed items stay as records for lint to fail."""
    raw_name = item.get("rule")
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else rel
    raw_tags = item.get("tags")
    tags = (
        [t for t in raw_tags if isinstance(t, str)]
        if isinstance(raw_tags, list)
        else []
    )
    techniques = _techniques(
        [m for tag in tags for m in TECHNIQUE_IN_TEXT.findall(tag.upper())]
    )
    tactics = _tactics(
        [tag[len("mitre_") :] for tag in tags if tag.lower().startswith("mitre_")]
    )
    return RuleRecord(
        native_key=name,
        name=name,
        language="falco",
        path=rel,
        query=str(item.get("condition") or ""),
        techniques=techniques,
        tactics=tactics,
        logic={k: item.get(k) for k in _FALCO_LOGIC_KEYS},
        content=_json_safe(item),
    )


def _falco_records(doc: List[Any], rel: str) -> List[RuleRecord]:
    records = [
        _falco_item(item, rel)
        for item in doc
        if isinstance(item, dict) and "rule" in item
    ]
    if len(records) == 1:
        # A one-rule file (an overlay copy) ships whole: a change to the macros or
        # lists beside it changes what the sensor runs, so it is a new version.
        records[0].logic["with"] = _json_safe(
            [i for i in doc if isinstance(i, dict) and "rule" not in i]
        )
    return records


def _tetragon_enforcing(spec: Any) -> bool:
    if not isinstance(spec, dict):
        return False
    for hook_key in _TETRAGON_HOOKS:
        hooks = spec.get(hook_key)
        if not isinstance(hooks, list):
            continue
        for hook in hooks:
            selectors = hook.get("selectors") if isinstance(hook, dict) else None
            if not isinstance(selectors, list):
                continue
            for sel in selectors:
                actions = sel.get("matchActions") if isinstance(sel, dict) else None
                if not isinstance(actions, list):
                    continue
                for act in actions:
                    if (
                        isinstance(act, dict)
                        and isinstance(act.get("action"), str)
                        and act["action"] in _TETRAGON_ENFORCING
                    ):
                        return True
    return False


def _tetragon_shaped(doc: Dict[str, Any], strict: bool) -> bool:
    kind = doc.get("kind")
    api_version = doc.get("apiVersion")
    is_tp = isinstance(kind, str) and kind.startswith("TracingPolicy")
    group, sep, _ = (
        api_version.partition("/") if isinstance(api_version, str) else ("", "", "")
    )
    is_cilium = sep == "/" and group == "cilium.io"
    return (is_tp and is_cilium) if strict else (is_tp or is_cilium)


def _tetragon(doc: Dict[str, Any], rel: str) -> RuleRecord:
    """One Tetragon TracingPolicy or TracingPolicyNamespaced document."""
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    raw_name = meta.get("name")
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else rel
    raw_ns = meta.get("namespace")
    ns = raw_ns.strip() if isinstance(raw_ns, str) and raw_ns.strip() else ""
    kind = doc.get("kind")
    native_key = f"{ns}/{name}" if kind == "TracingPolicyNamespaced" and ns else name
    annotations = (
        meta.get("annotations") if isinstance(meta.get("annotations"), dict) else {}
    )
    techniques = _techniques(
        [
            m
            for val in annotations.values()
            if isinstance(val, str)
            for m in TECHNIQUE_IN_TEXT.findall(val.upper())
        ]
    )
    spec = doc.get("spec")
    return RuleRecord(
        native_key=native_key,
        name=name,
        language="tetragon",
        path=rel,
        query=_dump(spec or {}),
        techniques=techniques,
        logic={
            "kind": kind,
            "apiVersion": doc.get("apiVersion"),
            "enforcing": _tetragon_enforcing(spec),
        },
        content=_json_safe(doc),
    )


def seclang_records(text: str, rel: str) -> List[RuleRecord]:
    """Every SecLang rule in a .conf, keyed by its ``id`` (#7679). A rule with none is
    still listed, by path, for lint to fail; other directives are skipped. A file of
    one rule keeps its whole text, so a Vigil copy's lint sees every directive in it."""
    rules, others = seclang.parse(text)
    records = []
    for n, rule in enumerate(rules, start=1):
        rid = (rule.value("id") or "").strip()
        tags = rule.values("tag")
        records.append(
            RuleRecord(
                native_key=rid or f"{rel}#{n}",
                name=rule.value("msg") or (f"SecLang rule {rid}" if rid else rel),
                language="seclang",
                path=rel,
                query=rule.text,
                techniques=_techniques(
                    [m for t in tags for m in TECHNIQUE_IN_TEXT.findall(t.upper())]
                ),
                logic={
                    "phase": rule.value("phase"),
                    "action": rule.disruptive,
                    "severity": rule.value("severity"),
                },
                content={
                    "_content": text if len(rules) == 1 else rule.text,
                    "msg": rule.value("msg"),
                    "tags": tags,
                    # What else its file holds: a copy's lint reads the whole file.
                    "file_rules": len(rules),
                    "file_others": others,
                },
            )
        )
    if len(records) == 1:
        # A one-rule file (an overlay copy) ships whole: what is beside it is its version too.
        records[0].logic["with"] = others
    return records


def _yaml_doc(fmt: str, doc: Dict[str, Any], rel: str) -> Optional[RuleRecord]:
    """The rule one YAML document holds, or None when it holds no query."""
    if fmt == "auto":
        if _tetragon_shaped(doc, strict=True):
            fmt = "tetragon"
        elif "detection" in doc or "correlation" in doc:
            fmt = "sigma"
        elif "search" in doc:
            fmt = "splunk"
        elif "query" in doc:
            fmt = "kql"
        else:
            return None
    if fmt == "falco":
        return None  # Falco files are top-level lists handled in _yaml_records.
    if fmt == "tetragon":
        return _tetragon(doc, rel) if _tetragon_shaped(doc, strict=False) else None
    if fmt == "sigma" and "detection" not in doc and "correlation" not in doc:
        return None
    if fmt == "splunk" and "search" not in doc:
        return None
    if fmt == "kql" and "query" not in doc:
        return None
    parsers: Dict[str, Callable[[Dict[str, Any], str], RuleRecord]] = {
        "sigma": _sigma,
        "splunk": _splunk,
        "kql": _kql_yaml,
    }
    return parsers[fmt](doc, rel)


def parse_file(fmt: str, path: Path, rel: str, text: str) -> List[RuleRecord]:
    """The rules a file holds under ``fmt``: one per YAML document, at most one
    for any other file (a Wazuh ruleset file reads through wazuh_records())."""
    suffix = path.suffix
    if suffix == ".conf":
        # Under auto, a .conf holding no rule directive is some other config, not a rule.
        if fmt not in ("seclang", "auto") or not seclang.HOLDS_RULES.search(text):
            return []
        return seclang_records(text, rel)
    if suffix == ".toml":
        return [_elastic(text, rel)]
    if suffix == ".md":
        if path.name.lower() in KQL_SKIPPED_DOCS:
            return []
        one = _kql_markdown(text, rel)
    elif suffix == ".kql":
        one = _kql_file(text, rel)
    elif suffix == ".xml":
        one = _wazuh(text, rel)
    else:
        return _yaml_records(fmt, text, rel)
    return [one] if one else []


def _yaml_records(fmt: str, text: str, rel: str) -> List[RuleRecord]:
    # Aliases and deep nesting expand without bound when serialized; refuse
    # before the loader runs (#6602).
    if unsafe := sigma_text.unsafe_because(text):
        raise ValueError(f"{rel}: {unsafe}")
    docs = list(yaml.load_all(text, Loader=_YAML_LOADER))  # nosec B506
    if fmt == "falco":
        return [
            r for doc in docs if isinstance(doc, list) for r in _falco_records(doc, rel)
        ]
    if len(docs) == 1 and fmt == "auto" and _is_falco_list(docs[0]):
        return _falco_records(docs[0], rel)
    if len(docs) == 1 and fmt == "auto" and isinstance(docs[0], dict):
        # Read by shape: a Wazuh 5 rule in wazuh/ is a wazuh copy, not a Sigma one.
        if _wazuh5_shaped(docs[0], rel):
            return [_wazuh5(docs[0], rel, text)]
    if len(docs) == 1:
        one = _yaml_doc(fmt, docs[0], rel) if isinstance(docs[0], dict) else None
        return [one] if one else []
    # A Sigma collection: an ``action: global`` document is merged into the
    # documents after it; each other document is its own rule.
    records: List[RuleRecord] = []
    base: Dict[str, Any] = {}
    for n, doc in enumerate(docs, start=1):
        if fmt == "auto" and _is_falco_list(doc):
            records.extend(_falco_records(doc, rel))
            continue
        if not isinstance(doc, dict):
            continue
        action = doc.get("action")
        own = {k: v for k, v in doc.items() if k != "action"}
        if action == "global":
            base = _deep_merge(base, own)
            continue
        if action == "reset":
            base = {}
            continue
        record = _yaml_doc(fmt, _deep_merge(base, own), rel)
        if record:
            if record.language != "tetragon":
                # Keyed by its own id: one inherited from the global document is shared.
                record.native_key = str(own.get("id") or f"{rel}#{n}")
            records.append(record)
    return records


def _raise(error: OSError) -> None:
    raise error


def _files(root: Path, suffixes: tuple) -> List[Path]:
    # os.walk, not rglob: rglob skips a directory it cannot open, which would
    # read as every rule under it deleted.
    found: List[Path] = []
    for directory, subdirs, files in os.walk(root, onerror=_raise):
        subdirs[:] = [d for d in subdirs if d != ".git"]
        found.extend(Path(directory, f) for f in files if Path(f).suffix in suffixes)
    return sorted(found)


# Vigil's own source: the rules it drafts, as plain files the customer owns.
OVERLAY_ID = "overlay"


def source_name(source: Dict[str, Any]) -> str:
    return f"repo:{source['id']}"


OVERLAY_SOURCE = source_name({"id": OVERLAY_ID})


def read_source(source: Dict[str, Any], root: Path) -> List[RuleRecord]:
    """Every rule under ``root`` (the source's rules directory), keys unique."""
    if not root.is_dir():
        raise SourceUnreadable(f"{root} is not a directory")
    fmt = source.get("format") or "auto"
    records: List[RuleRecord] = []
    keys: set = set()
    for path in rule_files(root, fmt):
        rel = path.relative_to(root).as_posix()
        # An OSError is not a bad file: it fails the whole source.
        raw = path.read_bytes()
        try:
            found = read_file(fmt, path, rel, raw)
        except Exception as exc:  # noqa: BLE001 -- a malformed file is not a rule
            logger.warning(
                "detection rules: %s not read, no rules listed: %s", rel, exc
            )
            found = []
        for record in found:
            # Two rules with one id stay two rows: the first by path keeps the id.
            if record.native_key in keys:
                logger.warning(
                    "detection rules: %s repeats id %s; keyed by path",
                    rel,
                    record.native_key,
                )
                key, n = f"{record.native_key}@{rel}", 1
                # A file of many rules can repeat one id more than once.
                while key in keys:
                    n += 1
                    key = f"{record.native_key}@{rel}#{n}"
                record.native_key = key
            keys.add(record.native_key)
            records.append(record)
    return records


def rule_files(root: Path, fmt: str) -> List[Path]:
    """The files under ``root`` a source of ``fmt`` reads, sorted; .git skipped.
    Under auto, a .conf counts only when it holds a SecLang rule directive."""
    found = _files(root, FORMAT_SUFFIXES.get(fmt, FORMAT_SUFFIXES["auto"]))
    if fmt in ("seclang", "auto"):
        found = [
            p
            for p in found
            if p.suffix != ".conf"
            or seclang.HOLDS_RULES.search(p.read_bytes().decode("utf-8", "replace"))
        ]
    return found


def read_file(fmt: str, path: Path, rel: str, raw: bytes) -> List[RuleRecord]:
    """The rules one file's bytes hold; raises when the file does not parse."""
    # Postgres text cannot hold NUL, so such a file is not stored.
    return [] if b"\x00" in raw else _records(fmt, path, rel, raw)


def _records(fmt: str, path: Path, rel: str, raw: bytes) -> List[RuleRecord]:
    """The rules a file holds: many in a Wazuh ruleset file or a YAML collection."""
    text = raw.decode("utf-8")
    if path.suffix == ".xml":
        return wazuh_records(text, rel)
    return parse_file(fmt, path, rel, text)
