"""Save a drafted rule into Vigil's overlay source, then sync that source (#3723).

The overlay is a plain directory under the State Directory, read like any
local source in format 'auto': one file per copy, ``splunk/<id>.yml`` (ESCU
YAML), ``elastic/<id>.toml`` (detection-rules TOML), ``sigma/<id>.yml``,
``wazuh/<id>.xml`` (one Wazuh 4.x rule, its id in Wazuh's custom range) or, on a
Wazuh 5 manager, ``wazuh/<id>.yml`` (one Wazuh 5 Sigma rule, a uuid id, its
product an integration the install has and every detection field one of
``wazuh-events-v5*``'s, checked on the indexer before anything is written) or
``defender/<id>.yaml`` (KQL YAML run on Defender XDR's Advanced Hunting, saved
only while microsoft-defender is configured) or ``sentinel/<id>.yaml`` (the same
KQL YAML, run on the Sentinel workspace's Log Analytics, saved only while
azure-sentinel is configured) or ``falco/<id>.yaml`` (one Falco rule, its macros
and lists beside it) or ``tetragon/<id>.yaml`` (one Tetragon tracing policy) or
``seclang/<id>.conf`` (one SecLang request rule, run by the site's web edge, #7679).
A Falco, Tetragon or SecLang copy is a runtime copy (#7551): its sensor or edge
runs it, never Vigil, so it is linted and kept but never replayed, and a save may hold one with
no SIEM copy. Every
copy is parsed with the inventory readers, and the Sigma form and each Splunk
and Elastic query linted, before any file is written; one bad part writes nothing. A copy keeps the id it
carries, so a change to a rule lands on that rule as a new version; a copy
without one gets a fresh uuid. The sync appends the 'shadow' stage rows, and for each copy's new version one
``detections.rule_saved`` trail entry naming who saved it (#4097), in the same
transaction. A copy saved unchanged makes no version and no entry. A version
with no such entry was first seen by the sync alone: a file put in the folder.

A redraft saved under a new id is a new rule. When the daily gaps run raised the
gap a save answers again, the save's copies replace the ones Vigil drafted for
that gap's technique before (``proposals.replaced_copies``): each copy's new
version names the earlier copies of its language on its ``detections.rule_saved``
entry and, for a staged copy (Splunk, Elastic, Wazuh), on its stage row
(``proof['replaces']``), so a replaced staged copy can be read forward to its
successor. A Sigma copy has no stage rows: its link is on the trail entry only.
Code makes the link, never the model.

Evidence passed with the save is replayed on the Sigma form before anything is
written (#3755); the result lands as ``checks.replay`` on the Sigma version.
Events named by id are read from the SIEM instead, and each Splunk and Elastic
copy is run on them too (#4212, ``save_proof``); each copy's own result lands as
its version's ``checks.replay``, with ``source: siem``.

Exceptions passed per copy (#3794) are stored apart from the files once the
sync has the copies; the replay counts a ruled-out event that a Sigma exception
(passed, or already on the Sigma copy) matches as excluded.

A copy proven on named events keeps up to five of them whole (#6769,
``proof_events``). In the transaction that stores the exceptions, each such copy's
kept events are replaced and a baseline ``kept`` pass (no exception applied) is
recorded; then every saved copy with kept events is checked against its
exceptions (``checks['kept']``), so an exception passed in the same save that
drops every one opens a flag at once.
"""

from __future__ import annotations

import logging
import os
import re
import tomllib
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml
from sqlalchemy import select, update

from core.detections import exceptions as excepts
from core.detections import proof_events, save_proof
from core.detections import wazuh_xml as wxml
from core.detections.detection_rules_service import DetectionRulesService
from core.detections.engineering import sigma_text
from core.detections.inventory import (
    readers,
    rollout,
    splunk,
    sync,
    wazuh,
    wazuh_shadow,
)
from core.detections.inventory.record import RuleRecord, fingerprint
from core.detections.lint import lint_record, lint_sigma
from core.detections.replay import replay_sigma
from core.integrations.splunk.client import _stage_refusal, side_effect_refusal
from core.secrets import OVERLAY_WRITE_REFUSED_DETAIL, state_dir_ephemeral
from core.storage.connection import get_db_manager
from core.storage.models import (
    DetectionRule,
    DetectionRuleStage,
    DetectionRuleVersion,
)

logger = logging.getLogger(__name__)

# Copy slot (its language, but for a Sentinel copy): (overlay subdirectory, file suffix).
LAYOUT = {
    "splunk": ("splunk", ".yml"),
    "elastic": ("elastic", ".toml"),
    "sigma": ("sigma", ".yml"),
    "wazuh": ("wazuh", ".xml"),
    # A Defender XDR copy: KQL YAML (id, name, query, relevantTechniques). The
    # folder is the only record of its target; rollout runs it on Advanced Hunting.
    "kql": ("defender", ".yaml"),
    # The same KQL YAML, for a Sentinel workspace: its folder is its target.
    "sentinel": ("sentinel", ".yaml"),
    # Runtime copies: a Falco rules file (one rule), a Tetragon tracing policy and a
    # SecLang request rule, keyed by its id: action (seclang/<id>.conf).
    "falco": ("falco", ".yaml"),
    "tetragon": ("tetragon", ".yaml"),
    "seclang": ("seclang", ".conf"),
}
RUNTIME = sync.RUNTIME_LANGUAGES
# A slot that is not its copy's language: a Sentinel copy is KQL.
SLOT_LANGUAGE = {"sentinel": "kql"}


def language_of(slot: str) -> str:
    return SLOT_LANGUAGE.get(slot, slot)


def slot_of(language: str, path: Optional[str]) -> Optional[str]:
    """A saved copy's slot: a KQL copy's is its folder's (defender/ or sentinel/), and
    None outside both."""
    if language != "kql":
        return language
    folder = Path(path or "").parts[:1]
    return next(
        (
            s
            for s, (f, _) in LAYOUT.items()
            if (f,) == folder and language_of(s) == "kql"
        ),
        None,
    )


# The [rule] header line, with any comment or CR after it.
_RULE_TABLE = re.compile(r"^[ \t]*\[[ \t]*rule[ \t]*\][^\n]*$", re.MULTILINE)
# A leading YAML document marker: the id goes under it, not above.
_YAML_START = re.compile(r"\A(?:[ \t]*(?:#[^\n]*)?\n)*---[^\n]*\n")
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")


class Refused(ValueError):
    def __init__(self, message: str, **detail: Any):
        super().__init__(message)
        self.detail = detail


class NotSaved(Exception):
    """An all-or-nothing save that failed after writing; ``undone`` says whether
    the overlay and its rules were put back, ``removed`` that its copies had
    been synced and are now removed rules."""

    def __init__(self, reason: str, undone: bool = True, removed: bool = False):
        super().__init__(reason)
        self.undone = undone
        # Copies of the save are held as removed rules, marked as a failed import's.
        self.removed = removed


def _undo(
    service: Any, root: str, before: List[Tuple[str, Optional[str]]], keys: List[str]
) -> Tuple[bool, bool]:
    """Put the files written back as they were and sync the overlay again, so any
    copy of ``keys`` a sync took in (this save's own, or another run's between the
    write and the fault) is removed, marked as removed by a failed import.

    (True when that worked, True when copies of ``keys`` now sit as removed rules.)
    """
    ok = True
    try:
        for rel, text in reversed(before):
            path = Path(DetectionRulesService._under(root, rel))
            if text is None:
                path.unlink(missing_ok=True)
            else:
                _write(root, rel, text)
        report = sync._sync_one(
            service, service.overlay_source(), failed_import=set(keys)
        )
        if report.error:
            raise RuntimeError(report.error)
    except Exception:  # noqa: BLE001 -- judged below by what the rules say
        logger.exception("Overlay save: undoing a failed save failed")
        ok = False
    statuses = _mark_failed_import(keys)
    # A sync that faulted before it kept anything left no copy to remove: the
    # undo worked unless a copy is still active.
    ok = ok or (not any(st != "removed" for st in statuses))
    return ok, bool(statuses)


def _mark_failed_import(keys: List[str]) -> List[str]:
    """Mark every removed copy of ``keys`` as a failed import's, whoever removed it
    (a sync that ran between the undo's file restore and its own sync removes them
    unmarked). Safe: an import is refused while a copy of its keys is held, so a
    removed one is either marked already or was removed since this import began.
    Returns the statuses of the copies there are."""
    with get_db_manager().session_scope() as session:
        rows = session.execute(
            select(DetectionRule.status, DetectionRuleVersion)
            .join(
                DetectionRuleVersion,
                (DetectionRuleVersion.rule_id == DetectionRule.id)
                & (DetectionRuleVersion.version == DetectionRule.latest_version),
            )
            .where(
                DetectionRule.source == readers.OVERLAY_SOURCE,
                DetectionRule.native_key.in_(keys),
            )
        ).all()
        for status, version in rows:
            if status == "removed" and sync.IMPORT_FAILED not in (version.checks or {}):
                version.checks = {
                    **(version.checks or {}),
                    sync.IMPORT_FAILED: {"at": datetime.now(timezone.utc).isoformat()},
                }
        return [status for status, _ in rows]


def _yaml_of(language: str, text: str) -> Any:
    if unsafe := sigma_text.unsafe_because(text):
        raise Refused(f"{language} copy is refused: {unsafe}")
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise Refused(f"{language} copy is not valid YAML: {exc}") from exc


def _runtime_with_id(language: str, text: str) -> str:
    """A Falco copy holding exactly one rule, or a Tetragon policy, named: its id is
    the rule name or the policy's metadata.name, which the sensor reads, so a fresh
    copy gets a name rather than an id key the sensor would reject."""
    doc = _yaml_of(language, text)
    fresh = f"vigil-{uuid.uuid4()}"
    if language == "falco":
        if not isinstance(doc, list):
            raise Refused("falco copy must be a Falco rules file: a YAML list")
        rules = [i for i in doc if isinstance(i, dict) and "rule" in i]
        if len(rules) != 1:
            raise Refused(
                f"falco copy holds {len(rules)} rules: save exactly one rule per "
                "copy (its macros and lists may come with it)"
            )
        name = rules[0]["rule"]
        if isinstance(name, str) and name.strip():
            return text
        if name not in (None, ""):
            raise Refused("falco copy's rule name must be text")
        rules[0]["rule"] = fresh
    else:
        if not isinstance(doc, dict):
            raise Refused("tetragon copy must be one TracingPolicy YAML document")
        meta = doc.get("metadata")
        if meta is not None and not isinstance(meta, dict):
            raise Refused("tetragon copy's metadata must be a mapping")
        name = (meta or {}).get("name")
        if isinstance(name, str) and name.strip():
            return text
        doc["metadata"] = {**(meta or {}), "name": fresh}
    # No YAML round trip keeps the layout; only a fresh copy is written anew.
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def _with_id(language: str, text: str) -> str:
    """``text`` with a fresh native id when it carries none."""
    if language == "seclang":
        # No id range is Vigil's, so none is made up: the author picks one (lint says so).
        return text
    if language in RUNTIME:
        return _runtime_with_id(language, text)
    fresh = str(uuid.uuid4())
    if language == "elastic":
        try:
            rule = tomllib.loads(text).get("rule")
        except tomllib.TOMLDecodeError as exc:
            raise Refused(f"elastic copy is not valid TOML: {exc}") from exc
        if not isinstance(rule, dict):
            raise Refused("elastic copy has no [rule] table")
        if rule.get("rule_id"):
            return text
        # No TOML writer in the stdlib: the id goes on the line under [rule].
        return _RULE_TABLE.sub(lambda m: f'{m.group(0)}\nrule_id = "{fresh}"', text, 1)
    if unsafe := sigma_text.unsafe_because(text):
        raise Refused(f"{language} copy is refused: {unsafe}")
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise Refused(f"{language} copy is not valid YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise Refused(f"{language} copy must be a YAML mapping")
    if doc.get("id"):
        return text
    if "id" in doc:
        raise Refused(f"{language} copy has an empty id: give one, or leave it out")
    start = _YAML_START.match(text)
    at = start.end() if start else 0
    return f"{text[:at]}id: {fresh}\n{text[at:]}"


def _wazuh_ids(session: Any) -> Tuple[set, set]:
    """(ids the Wazuh manager has loaded, as the inventory read them; ids the
    overlay's own Wazuh copies hold)."""
    rows = session.execute(
        select(DetectionRule.source, DetectionRule.native_key).where(
            DetectionRule.status != "removed",
            (DetectionRule.source == "wazuh")
            | (
                (DetectionRule.source == readers.OVERLAY_SOURCE)
                & (DetectionRule.language == "wazuh")
            ),
        )
    ).all()
    loaded = {key for source, key in rows if source == "wazuh"}
    own = {key for source, key in rows if source == readers.OVERLAY_SOURCE}
    return loaded, own


def _wazuh_with_id(text: str) -> str:
    """``text`` with an id in Wazuh's custom range that no other rule holds.

    A given id must be in the range, and not one the manager has loaded unless
    it is this overlay copy's own (a rule Vigil deployed is loaded under its id).
    With none, the lowest free id is set.
    """
    try:
        rule = wxml.parse(text)
    except wxml.NotARule as exc:
        raise Refused(f"wazuh copy is refused: {exc}") from exc
    first, last = wxml.CUSTOM_IDS[0], wxml.CUSTOM_IDS[-1]
    with get_db_manager().session_scope() as session:
        loaded, own = _wazuh_ids(session)
    # Compared as the numbers the manager reads ids as ("0100001" is 100001).
    loaded_ids = {n for n in map(wxml.number, loaded) if n is not None}
    own_ids = {n for n in map(wxml.number, own) if n is not None}
    given = wxml.rule_id(rule)
    if given is None:
        taken = loaded_ids | own_ids
        free = next((i for i in wxml.CUSTOM_IDS if i not in taken), None)
        if free is None:
            raise Refused(f"no free Wazuh rule id is left in {first}-{last}")
        return wxml.with_id(text, free)
    number = wxml.custom_id(given)
    if number is None:
        raise Refused(
            f"wazuh copy's id {given} is outside Wazuh's range for custom rules "
            f"({first}-{last}, written in ASCII digits with no leading zero): "
            "use one in it, or leave the id out"
        )
    if number in loaded_ids and number not in own_ids:
        raise Refused(
            f"wazuh copy's id {given} is a rule the Wazuh manager already loaded: "
            "use another, or leave the id out"
        )
    return text


def _seclang_unheld(key: str) -> None:
    """Refuse a SecLang copy whose id another inventory source holds: the edge loads
    one rule per id, so a duplicate stops it loading. Vigil's own copy may keep its id,
    and so may its own file merged into the SecLang deploy target.
    """
    from core.detections.detection_rules_service import (
        read_deploy_target,
        read_saved_sources,
    )

    try:
        target = read_deploy_target("seclang")
    except Exception:  # noqa: BLE001 -- unread: every other source's id counts
        target = None
    deployed = readers.source_name(target) if target else None
    with get_db_manager().session_scope() as session:
        own = session.scalar(
            select(DetectionRule.path).where(
                DetectionRule.source == readers.OVERLAY_SOURCE,
                DetectionRule.native_key == key,
            )
        )
        rows = session.execute(
            select(DetectionRule.source, DetectionRule.name, DetectionRule.path).where(
                DetectionRule.language == "seclang",
                DetectionRule.native_key == key,
                DetectionRule.source != readers.OVERLAY_SOURCE,
                DetectionRule.status != "removed",
            )
        ).all()
    # The deploy PR adds the copy under its overlay file name (rollout._deploy_file).
    own_file = Path(own).name if own else f"{_UNSAFE.sub('_', key).lstrip('.')}.conf"
    held = next(
        (
            r
            for r in rows
            if not (r.source == deployed and Path(r.path or "").name == own_file)
        ),
        None,
    )
    if held is not None:
        try:  # the library's own name, as Settings lists it
            names = {
                readers.source_name(s): s.get("name") for s in read_saved_sources()
            }
        except Exception:  # noqa: BLE001 -- its inventory key still names it
            names = {}
        where = names.get(held.source) or held.source
        raise Refused(
            f"seclang copy's id {key} is held by rule source {where} "
            f"({held.source}, rule {held.name!r}): "
            "the edge would refuse to load both; use an id no other rule holds"
        )


def _layout(slot: str, text: str) -> Tuple[str, str]:
    """(folder, suffix) of a copy: a Wazuh 5 copy is YAML, a 4.x one XML; a KQL copy's
    folder is its slot's (defender/ or sentinel/), never its language's alone."""
    if slot == "wazuh" and wazuh_shadow.is_sigma(text):
        return "wazuh", ".yml"
    return LAYOUT[slot]


def wazuh5_refusal(text: str, v5: bool) -> Optional[str]:
    """Why a Wazuh 5 (YAML) copy can't be kept, or None: it needs a 5.x manager,
    the form, a product that is an integration of the install, and only fields
    ``wazuh-events-v5*`` maps. The indexer reads are metadata, no search."""
    import asyncio

    from core.detections.inventory import kibana, wazuh_sees

    if not v5:
        return wazuh_shadow.V4_SIGMA
    try:
        doc = wazuh_shadow.rule_v5(text)
    except ValueError as exc:
        return f"wazuh copy is not a Wazuh 5 rule: {exc}"
    if why := wazuh_shadow.form_problem(doc):
        return f"wazuh copy: {why}"
    product = wazuh_shadow.product(doc)
    try:
        titles = wazuh.integration_titles()
    except (wazuh.NotRead, ValueError) as exc:
        return f"wazuh copy's product {product!r} can't be checked: {exc}"
    if product not in titles:
        return (
            f"wazuh copy's product {product!r} is not an integration of this "
            "Wazuh 5 install: use the title of the integration whose events it reads"
        )
    fields = wazuh_shadow.detection_fields(doc)
    why, config = wazuh_sees.indexer()
    if why:
        return f"wazuh copy's fields can't be checked: {why}"

    async def _types() -> Dict[str, List[str]]:
        service = kibana.service_of(config)
        try:
            return await service.field_types(wazuh.EVENTS, fields)
        finally:
            await service.close()

    try:
        types = asyncio.run(_types()) if fields else {}
    except Exception as exc:  # noqa: BLE001 -- the save is refused with why
        first = (str(exc).splitlines() or [""])[0]
        return f"wazuh copy's fields can't be checked on {wazuh.EVENTS}: {first}"
    unknown = [f for f in fields if not set(types.get(f) or []) - {"object", "nested"}]
    if unknown:
        return (
            f"wazuh copy names {', '.join(unknown)}, not a field of "
            f"{wazuh.EVENTS}: Wazuh 5 rules use Wazuh Common Schema fields only"
        )
    return None


def splunk_refusal(text: str) -> Optional[str]:
    """Why a Splunk copy's ``search`` is refused against its Splunk instance's
    macro definitions, or None when it has no macro call or Splunk can't be read.
    Called before locks because reading macros may make a Splunk HTTP call."""
    if not text or not text.strip():
        return None
    doc = sigma_text.parse(text)
    if not isinstance(doc, dict):
        return None
    query = doc.get("search")
    if not isinstance(query, str) or "`" not in query:
        return None
    instance = rollout.splunk_instance(doc)  # its macros are that Splunk's
    if "instance" in doc and instance is None:
        return None
    config = rollout._splunk_config(instance)
    if config is None:
        return None
    macros = splunk.service_of(config, instance or splunk.SOURCE)._macro_entries()
    if macros is None:
        return None
    if why := side_effect_refusal(query, macros):
        return f"splunk copy is refused: {why.removeprefix('Refused: ')}"
    return None


def _parse(slot: str, text: str) -> RuleRecord:
    """The copy as the overlay's own reader will see it, its path in its slot's folder;
    Refused unless it reads as the slot's language."""
    language = language_of(slot)
    folder, suffix = _layout(slot, text)
    rel = f"{folder}/draft{suffix}"
    try:
        records = readers.parse_file("auto", Path(rel), rel, text)
    except Exception as exc:  # noqa: BLE001 -- whatever the reader rejects
        raise Refused(f"{language} copy does not parse: {exc}") from exc
    if len(records) > 1:
        raise Refused(f"{language} copy reads as {len(records)} rules, not one")
    record = records[0] if records else None
    if record is None or record.language != language:
        found = record.language if record else "no rule"
        raise Refused(f"{language} copy reads as {found}")
    # A runtime copy's missing condition or hooks are lint's to name.
    if language not in ("sigma", *RUNTIME) and not record.query.strip():
        raise Refused(f"{language} copy has no query")
    if record.native_key == rel:
        raise Refused(f"{language} copy's id could not be read or set")
    return record


def _wanted(
    given: Optional[Dict[str, Any]], copies: Dict[str, str]
) -> Dict[str, List[Tuple[Dict[str, Any], str, Any]]]:
    """Exceptions per copy language as (match, note, finding ids); Refused when one is malformed."""
    if not given:
        return {}
    if not isinstance(given, dict):
        raise Refused(
            "exceptions must be an object keyed by copy: splunk, elastic, sigma"
        )
    out = {}
    for language, items in given.items():
        if language not in copies:
            raise Refused(f"exceptions name a {language} copy that is not being saved")
        if language == "wazuh" or language in RUNTIME:
            # Exceptions drop hits Vigil fetches; a Wazuh copy's are archive counts
            # only, and a runtime copy's hits are its sensor's.
            raise Refused(f"exceptions are not kept for a {language} copy")
        if not isinstance(items, list):
            raise Refused(f"{language} exceptions must be a list")
        try:
            parsed = []
            for item in items:
                body = item if isinstance(item, dict) else {}
                match, note = excepts.checked(body.get("match"), body.get("note"))
                parsed.append((match, note, body.get("finding_ids")))
            out[language] = parsed
        except ValueError as exc:
            raise Refused(f"{language} exception: {exc}") from exc
    return out


def _sigma_matches(
    key: Optional[str], given: List[Tuple[Dict, str, Any]]
) -> List[Dict]:
    """The Sigma copy's active exceptions, stored and given."""
    stored: List[Dict] = []
    if key:
        with get_db_manager().session_scope() as session:
            rid = session.scalar(
                select(DetectionRule.id).where(
                    DetectionRule.source == readers.OVERLAY_SOURCE,
                    DetectionRule.native_key == key,
                )
            )
        if rid is not None:
            stored = [m for _, m in excepts.active([rid]).get(rid, [])]
    return stored + [m for m, _, _ids in given]


def _evidence(
    sigma: Optional[str],
    proven: Optional[list],
    ruled_out: Optional[list],
    excepted: Optional[List[Dict]] = None,
) -> Dict[str, Any]:
    """``checks.replay`` for the Sigma form; Refused when the evidence does not hold it up."""
    if not proven and not ruled_out:
        return {"result": "not_run"}
    if not sigma:
        raise Refused(
            "events were passed, but there is no sigma form to replay them on"
        )
    excepted = excepted or []

    def hit(e: Any) -> bool:
        return any(excepts.matches(m, e) for m in excepted)

    if any(hit(e) for e in proven or []):
        raise Refused(
            "a proven event matches an exception: the rule would never alert on it"
        )
    left_out = [e for e in ruled_out or [] if hit(e)]
    ruled_out = [e for e in ruled_out or [] if not hit(e)]
    replay = replay_sigma(sigma, proven or [], ruled_out)
    replay["ruled_out_excepted"] = len(left_out)
    if not replay["evaluated"]:
        raise Refused(
            f"sigma form could not be replayed: {replay['reason']}", replay=replay
        )
    if replay["ruled_out_matched"]:
        raise Refused("sigma form matched a ruled-out event", replay=replay)
    if not replay["matched"]:
        raise Refused("sigma form matched no proven event", replay=replay)
    return {
        "result": "pass",
        **replay,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "proven_events": len(proven or []),
        "ruled_out_events": len(ruled_out or []),
    }


def _record_replay(key: str, replay: Dict[str, Any]) -> None:
    """Merge ``replay`` into the checks of the copy's latest version."""
    with get_db_manager().session_scope() as session:
        rule = session.execute(
            select(DetectionRule.id, DetectionRule.latest_version).where(
                DetectionRule.source == readers.OVERLAY_SOURCE,
                DetectionRule.native_key == key,
            )
        ).first()
        if rule is None:
            return
        version = (DetectionRuleVersion.rule_id == rule.id) & (
            DetectionRuleVersion.version == rule.latest_version
        )
        checks = session.scalar(select(DetectionRuleVersion.checks).where(version))
        # A re-save without events leaves an unchanged version's earlier replay standing.
        if replay["result"] == "not_run" and (checks or {}).get("replay"):
            return
        session.execute(
            update(DetectionRuleVersion)
            .where(version)
            .values(checks={**(checks or {}), "replay": replay})
        )


def _check_splunk_instance(text: str) -> None:
    """Refuse a Splunk copy whose top-level ``instance`` is not a connected Splunk instance."""
    from core.integrations import integration_bridge_service

    doc = yaml.safe_load(text)
    if not isinstance(doc, dict) or "instance" not in doc:
        return
    connected = sorted(
        iid
        for iid, base in integration_bridge_service.instances().items()
        if base == "splunk"
    )
    value = doc["instance"]
    if isinstance(value, str) and value and value in connected:
        return
    have = ", ".join(connected) if connected else "none"
    raise Refused(
        f"splunk copy's instance {value!r} is not a connected Splunk instance "
        f"(connected Splunk instances: {have}); leave the instance key out for the base Splunk"
    )


def _prepare(copies: Dict[str, str]) -> List[Tuple[str, str, RuleRecord]]:
    if not (
        {"splunk", "elastic", "wazuh", "kql", "sentinel", *RUNTIME} & copies.keys()
    ):
        raise Refused(
            "a rule needs a splunk, an elastic, a wazuh, a defender, a sentinel, "
            "a falco, a tetragon or a seclang copy"
        )
    from core.detections.engineering import siem_replay

    # Vigil runs each KQL copy on its own target only: with none to run on, nothing would.
    if "kql" in copies and not siem_replay._defender_ready():
        raise Refused(
            "defender copy is refused: microsoft-defender is not enabled with its "
            "credentials, so Vigil could not run it"
        )
    if "sentinel" in copies and not siem_replay._sentinel_ready():
        raise Refused(
            "sentinel copy is refused: azure-sentinel is not enabled with its "
            "credentials and workspace, so Vigil could not run it"
        )
    prepared = []
    for slot, text in copies.items():
        language = language_of(slot)
        if language == "wazuh" and wazuh_shadow.is_sigma(text):
            # A Wazuh 5 copy keeps a uuid: the custom numeric range is 4.x's.
            text = _with_id(language, text)
            if why := wazuh_shadow.form_problem(wazuh_shadow.rule_v5(text)):
                raise Refused(f"wazuh copy: {why}")
        elif language == "wazuh":
            text = _wazuh_with_id(text)
        else:
            text = _with_id(slot, text)
        if language == "splunk":
            _check_splunk_instance(text)
        if language == "elastic":
            # Vigil runs the copy itself (rollout): only languages it can run.
            why = rollout.runnable(tomllib.loads(text).get("rule") or {})
            if why:
                raise Refused(f"elastic copy is refused: {why}")
        record = _parse(slot, text)
        if language == "splunk":
            if why := _stage_refusal(record.query, macro_calls="`" in record.query):
                raise Refused(
                    f"splunk copy is refused: {why.removeprefix('Refused: ')}"
                )
        if language == "tetragon" and (record.logic or {}).get("enforcing"):
            # Shadow is observe mode: enforce is held back (#7544).
            raise Refused(
                "tetragon copy enforces (a Sigkill, Override or NotifyEnforcer "
                "action): Vigil keeps tracing policies in observe mode only"
            )
        if language in sync.LINTED_LANGUAGES:
            lint = lint_record(record, copy=True)
            if lint and not lint["passed"]:
                raise Refused(
                    f"{language} copy fails lint: {lint.get('rewrite_guidance')}",
                    lint=lint,
                )
        if language == "seclang":
            _seclang_unheld(record.native_key)
        prepared.append((slot, text, record))
    if "sigma" in copies:
        lint = lint_sigma(rule_yaml=copies["sigma"])
        if not lint.get("passed"):
            raise Refused(
                f"sigma form fails lint: {lint.get('rewrite_guidance') or lint.get('error')}",
                lint=lint,
            )
    keys = [record.native_key for _, _, record in prepared]
    if len(set(keys)) != len(keys):
        raise Refused("each copy needs its own id")
    return prepared


def _targets(
    root: str, prepared: List[Tuple[str, str, RuleRecord]]
) -> List[Tuple[str, str]]:
    """(file, text) per copy: where the overlay last held it, else a new file.

    Refused when an id already names another kind of copy, or a new file would
    land on one already there: either would turn an existing rule off.
    """
    keys = [record.native_key for _, _, record in prepared]
    with get_db_manager().session_scope() as session:
        stored = {
            key: (language, path)
            for key, language, path in session.execute(
                select(
                    DetectionRule.native_key, DetectionRule.language, DetectionRule.path
                ).where(
                    DetectionRule.source == readers.OVERLAY_SOURCE,
                    DetectionRule.native_key.in_(keys),
                )
            ).all()
        }
    targets = []
    for slot, text, record in prepared:
        language = language_of(slot)
        held, path = stored.get(record.native_key, (language, None))
        # _parse put the record in its slot's folder: a KQL copy's target.
        folder, suffix = str(Path(record.path).parent), Path(record.path).suffix
        if held != language:
            raise Refused(f"id {record.native_key} already names a {held} copy")
        moved = language == "kql" and Path(path or folder).parts[0] != folder
        if path and (Path(path).suffix != suffix or moved):
            raise Refused(
                f"id {record.native_key} already names a {held} copy as {path}"
            )
        if not path:
            name = _UNSAFE.sub("_", record.native_key).lstrip(".") or "rule"
            path = f"{folder}/{name}{suffix}"
            if Path(root, path).exists():
                raise Refused(f"{path} already holds another rule")
        targets.append((path, text))
    return targets


def _write(root: str, rel: str, text: str) -> None:
    target = Path(DetectionRulesService._under(root, rel))
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, target)


def _saved(keys: List[str]) -> List[Dict[str, Any]]:
    with get_db_manager().session_scope() as session:
        rules = session.scalars(
            select(DetectionRule).where(
                DetectionRule.source == readers.OVERLAY_SOURCE,
                DetectionRule.native_key.in_(keys),
            )
        ).all()
        stages = dict(
            session.execute(
                select(DetectionRuleStage.rule_id, DetectionRuleStage.stage)
                .distinct(DetectionRuleStage.rule_id)
                .where(DetectionRuleStage.rule_id.in_([r.id for r in rules]))
                .order_by(DetectionRuleStage.rule_id, DetectionRuleStage.id.desc())
            ).all()
        )
        by_key = {
            rule.native_key: {
                "rule_id": rule.id,
                "id": rule.native_key,
                "source": rule.language,
                "title": rule.name,
                "file_path": rule.path,
                "status": rule.status,
                "version": rule.latest_version,
                "stage": stages.get(rule.id),
            }
            for rule in rules
        }
    return [by_key[key] for key in keys if key in by_key]


def _rule_id(session: Any, key: str) -> Optional[int]:
    return session.scalar(
        select(DetectionRule.id).where(
            DetectionRule.source == readers.OVERLAY_SOURCE,
            DetectionRule.native_key == key,
        )
    )


def _add_exceptions(
    prepared: List[Tuple[str, str, RuleRecord]],
    wanted: Dict[str, List[Tuple[Dict[str, Any], str, Any]]],
    kept: Dict[str, save_proof.Kept],
) -> List[Dict[str, Any]]:
    """In one transaction, per saved copy: replace its kept events with this
    save's proof and record a baseline ``kept`` pass, store the exceptions given
    for it (attributed to the caller), then check its kept events against them."""
    who = excepts._who() if wanted else None
    added = []
    with get_db_manager().session_scope() as session:
        for slot, _, record in prepared:
            rid = _rule_id(session, record.native_key)
            if rid is None:
                continue
            if record.native_key in kept:
                events, too_large = kept[record.native_key]
                proof_events.replace(session, rid, events)
                if events:
                    proof_events.check(session, rid, True, too_large)
            if wanted.get(slot):
                added += excepts.add_many(session, rid, wanted[slot], who)
            too_large = kept.get(record.native_key, (None, None))[1]
            proof_events.check(session, rid, too_large=too_large)
    return added


def _author() -> Dict[str, Any]:
    """Who is saving, from the call's signed claims, never an argument the model gave."""
    from core.cases.agent_closure import CALLER_UNAUTHENTICATED, actor, run_agent

    who = actor()
    agent_id, run_id = run_agent()
    if agent_id or run_id:
        by = "agent"  # a run's tool call, headless or in a person's chat
    elif who != CALLER_UNAUTHENTICATED:
        by = "person"  # a signed-in caller outside any run
    else:
        by = "unknown"
    return {
        "actor": sync.trail_actor(who),
        "by": by,
        "agent_id": agent_id,
        "run_id": run_id,
    }


def _replaced(
    author: Dict[str, Any], prepared: List[Tuple[str, str, RuleRecord]]
) -> Dict[str, List[int]]:
    """Each copy's native key and the earlier gap drafts' copies it replaces.

    Only a record: a lookup that fails is logged and the save goes ahead unlinked.
    """
    if not author["run_id"]:
        return {}
    from core.detections.engineering import proposals

    try:
        return proposals.replaced_copies(
            author["run_id"],
            [
                {
                    "language": language_of(slot),
                    "native_key": record.native_key,
                    "techniques": list(record.techniques),
                }
                for slot, _, record in prepared
            ],
        )
    except Exception:  # noqa: BLE001 -- the save stands without the link
        logger.exception("Overlay save: finding the drafts this one replaces failed")
        return {}


def _answer_gaps(
    author: Dict[str, Any],
    prepared: List[Tuple[str, str, RuleRecord]],
    saved: List[Dict[str, Any]],
) -> List[str]:
    """Attach the saved copies to the gaps the daily gaps run handed this run, if any.

    The rules are saved already: a record that fails is logged, not the save's answer.
    """
    from core.detections.engineering import proposals

    rule_ids = {row["id"]: row["rule_id"] for row in saved}
    copies = [
        {
            "rule_id": rule_ids[record.native_key],
            "language": language_of(slot),
            "path": record.path,  # a KQL copy's folder names its target
            "native_key": record.native_key,
            "techniques": list(record.techniques),
            "text": text,
        }
        for slot, text, record in prepared
        if record.native_key in rule_ids
    ]
    try:
        return proposals.attach_saved(
            author["run_id"],
            author["agent_id"] or author["actor"] or author["run_id"],
            copies,
        )
    except Exception:  # noqa: BLE001 -- the save stands without the record
        logger.exception("Overlay save: recording the gaps run's rule failed")
        return []


def save_rule(
    splunk_yaml: Optional[str] = None,
    elastic_toml: Optional[str] = None,
    sigma_yaml: Optional[str] = None,
    proven_events: Optional[list] = None,
    ruled_out_events: Optional[list] = None,
    exceptions: Optional[Dict[str, Any]] = None,
    wazuh_xml: Optional[str] = None,
    all_or_nothing: bool = False,
    defender_yaml: Optional[str] = None,
    sentinel_yaml: Optional[str] = None,
    proven_event_ids: Optional[Dict[str, Any]] = None,
    attack_started_at: Optional[str] = None,
    attack_ended_at: Optional[str] = None,
    falco_yaml: Optional[str] = None,
    tetragon_yaml: Optional[str] = None,
    seclang_conf: Optional[str] = None,
) -> Dict[str, Any]:
    """Write each copy into the overlay and sync it; refuse the lot if any part fails.

    With ``proven_event_ids``, Vigil reads those events from the SIEM and proves
    the Sigma form and each Splunk and Elastic copy on them first (``save_proof``);
    each copy's result is its version's ``checks.replay``.

    With ``all_or_nothing``, a fault after the first file is written (a write, the
    sync, the replay record or the exceptions) is undone before it is raised as
    ``NotSaved``: the files written are put back as they were and the overlay is
    synced again, so no copy is left active without its exceptions. A copy that
    leaves is marked as removed by a failed import, and the same skill can be
    imported again.

    ``defender_yaml`` is a Defender copy as KQL YAML, saved as ``defender/<id>.yaml``;
    ``sentinel_yaml`` a Sentinel one, saved as ``sentinel/<id>.yaml``. The proposal's
    Shadow step passes them; the agent tool does not.

    ``falco_yaml`` is one Falco rule (a rules file, macros and lists allowed) and
    ``tetragon_yaml`` one Tetragon tracing policy, saved as ``falco/<name>.yaml`` and
    ``tetragon/<name>.yaml``: linted, never replayed, offered to the site's rule repo
    by a deploy PR while in shadow or live. ``seclang_conf`` is one SecLang request
    rule (``pass`` only, an id no other source holds), saved as ``seclang/<id>.conf``
    for the site's web edge to run in observe."""
    # A per-pod State Directory: an overlay only this pod knows has its rules
    # marked removed by every other pod's sync, so nothing is written.
    if state_dir_ephemeral():
        return {"error": OVERLAY_WRITE_REFUSED_DETAIL, "saved": []}
    copies = {
        language: text
        for language, text in (
            ("splunk", splunk_yaml),
            ("elastic", elastic_toml),
            ("sigma", sigma_yaml),
            ("wazuh", wazuh_xml),
            ("kql", defender_yaml),
            ("sentinel", sentinel_yaml),
            ("falco", falco_yaml),
            ("tetragon", tetragon_yaml),
            ("seclang", seclang_conf),
        )
        if text and text.strip()
    }
    v5 = "wazuh" in copies and wazuh.is_v5()
    try:
        if "wazuh" in copies and wazuh_shadow.is_sigma(copies["wazuh"]):
            # Asked of the manager and indexer before anything is written.
            if why := wazuh5_refusal(copies["wazuh"], v5):
                raise Refused(why)
        if "splunk" in copies:
            if why := splunk_refusal(copies["splunk"]):
                raise Refused(why)
        prepared = _prepare(copies)
        wanted = _wanted(exceptions, copies)
        sigma_key = next(
            (r.native_key for lang, _, r in prepared if lang == "sigma"), None
        )
        sigma_excepted = _sigma_matches(sigma_key, wanted.get("sigma", []))
        replay = _evidence(
            copies.get("sigma"),
            proven_events,
            ruled_out_events,
            sigma_excepted,
        )
        proof, kept = (
            save_proof.prove(
                # A runtime copy is proven by emulation on its sensor, never a replay.
                [p for p in prepared if p[0] not in RUNTIME],
                copies.get("sigma"),
                proven_event_ids,
                attack_started_at,
                attack_ended_at,
                sigma_excepted,
            )
            if proven_event_ids is not None
            else ({}, {})
        )
    except (Refused, save_proof.Refused) as exc:
        return {"error": str(exc), "saved": [], **exc.detail}
    keys = [record.native_key for _, _, record in prepared]
    # Under the sync lock: a running sync must not read a half-saved overlay.
    with sync._sync_lock():
        service = DetectionRulesService()
        source = service.overlay_source()
        try:
            targets = _targets(source["local_path"], prepared)
        except Refused as exc:
            return {"error": str(exc), "saved": []}
        root = source["local_path"]
        before: List[Tuple[str, Optional[str]]] = []
        try:
            for rel, text in targets:
                path = Path(DetectionRulesService._under(root, rel))
                before.append(
                    (rel, path.read_text(encoding="utf-8") if path.exists() else None)
                )
                _write(root, rel, text)
            source = service.overlay_source()  # recounted with the new files
            author = _author()
            saves = sync.Saves(
                author,
                {record.native_key: fingerprint(record) for _, _, record in prepared},
                _replaced(author, prepared),
            )
            report = sync._sync_one(service, source, saves)
            if report.error and all_or_nothing:
                # The sync is one transaction: nothing of it was kept.
                raise NotSaved(f"the overlay sync failed: {report.error}")
            if not report.error:
                if sigma_key and sigma_key not in proof:
                    _record_replay(sigma_key, replay)
                for key, check in proof.items():
                    _record_replay(key, check)
            added = [] if report.error else _add_exceptions(prepared, wanted, kept)
        except Exception as exc:
            if not all_or_nothing:
                raise
            undone, removed = _undo(service, root, before, keys)
            reason = exc.args[0] if isinstance(exc, NotSaved) else type(exc).__name__
            raise NotSaved(reason, undone=undone, removed=removed) from exc
    saved = _saved(keys)
    result: Dict[str, Any] = {"saved": saved, "sync": asdict(report)}
    if added:
        result["exceptions"] = added
    if author["run_id"] and saved and not report.error:
        answered = _answer_gaps(author, prepared, saved)
        if answered:
            result["gap_proposals"] = answered
    if v5 and not wazuh_shadow.is_sigma(copies["wazuh"]):
        # Saved for the repo, but shadow, the sandbox and rollout won't check it.
        result["wazuh"] = wazuh.V5_XML
    if report.error:
        result["error"] = f"written, but the overlay sync failed: {report.error}"
    return result
