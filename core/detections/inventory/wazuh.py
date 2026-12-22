"""Read every rule the Wazuh manager has loaded, and whether each one runs.

Credentials are the ``wazuh`` integration's. On 4.x only ``GET /rules`` is
called: nothing is written to the manager. A rule the manager loaded runs on
every event it decodes, so its Runs is ``pass``; a rule excluded in ossec.conf
is ``disabled`` and has none.

Wazuh 5 has no ``GET /rules``: its rules are documents in
``wazuh-threatintel-rules*`` on the indexer, read with the integration's
indexer credential. Only the spaces the engine runs count (``standard``, the
stock ruleset, and ``custom``); ``draft`` and ``test`` don't run. A rule's
key is ``document.id``, the ``wazuh.rule.id`` its findings carry. Rules are
read-only on 5.x, and its rules aren't XML: Vigil's XML features say so
(``V5_XML``) instead of running.
"""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Tuple

import httpx

from core.detections.inventory.readers import _techniques
from core.detections.inventory.record import RuleRecord

SOURCE = "wazuh"

# Where local rules live; an overwrite="yes" rule there replaces the ruleset copy.
_LOCAL_DIR = "etc/"

RULES_INDEX = "wazuh-threatintel-rules*"
INTEGRATIONS_INDEX = "wazuh-threatintel-integrations*"
FINDINGS = "wazuh-findings-v5-*"
EVENTS = "wazuh-events-v5*"
# The field of a wazuh-events-v5* event naming its integration: the title of the
# integration whose decoders read it (``system-auth``), its metadata.title, and a
# rule's ``logsource.product`` when that is the same one.
INTEGRATION_FIELD = "wazuh.integration.name"
RUNNING_SPACES = ("standard", "custom")
V5_XML = "not checked: Wazuh 5 doesn't run XML rules"
V5_NO_API = "Wazuh 5's manager API no longer has {}"
_PAGE = 1000
# api_url -> (monotonic time asked, major version or None): one GET / per sweep.
_majors: Dict[str, Tuple[float, Optional[int]]] = {}
_majors_lock = threading.Lock()
_HOLD_S, _HOLD_FAILED_S = 600.0, 60.0


class NotRead(Exception):
    """The source is skipped, not failed: the message says why."""


def manager_major(config: Optional[Mapping[str, Any]] = None) -> Optional[int]:
    """The ``wazuh`` integration's manager major version (5 on Wazuh 5), or None
    when it isn't set up or can't be asked. Held 10 minutes per manager."""
    from core.integrations._base.config import missing, resolve
    from core.integrations.wazuh.client import WazuhError, major_version
    from core.integrations.wazuh.descriptor import WAZUH, WAZUH_REQUIRED
    from core.integrations.wazuh.vulnerabilities import manager_version

    try:
        if config is None:
            from core.config import load_integrations_config

            if WAZUH.id not in load_integrations_config()["enabled_integrations"]:
                return None
            config = resolve(WAZUH)
        if missing(config, *WAZUH_REQUIRED):
            return None
    except Exception:  # noqa: BLE001 -- no readable config: not 5.x as far as known
        return None
    url = str(config["api_url"])
    with _majors_lock:
        held = _majors.get(url)
        if held and time.monotonic() - held[0] < (
            _HOLD_S if held[1] is not None else _HOLD_FAILED_S
        ):
            return held[1]
    try:
        parsed = major_version(manager_version(dict(config)))
        major = parsed[0] if parsed else None
    except (WazuhError, OSError):
        # A blip keeps the version last read: a 5.x manager stays 5.x.
        major = held[1] if held else None
    with _majors_lock:
        _majors[url] = (time.monotonic(), major)
    return major


def is_v5(config: Optional[Mapping[str, Any]] = None) -> bool:
    major = manager_major(config)
    return major is not None and major >= 5


def mitre_ids(value: Any) -> List[str]:
    """``mitre.technique.id`` and the like: a list of ids, or one."""
    value = value if isinstance(value, list) else [value]
    return [v for v in value if isinstance(v, str) and v]


def record_of_v5(doc: Mapping[str, Any]) -> RuleRecord:
    """A Wazuh 5 rule document (``_source``) as the inventory holds it."""
    from core.detections.inventory.readers import _tactics

    rule = doc.get("document") or {}
    key = str(rule["id"])
    meta = rule.get("metadata") or {}
    # Live 5.0.0 stores MITRE under ``mitre``; its mapping names ``threat``.
    mitre = rule.get("mitre") or rule.get("threat") or {}
    enabled = rule.get("enabled") is not False
    space = (doc.get("space") or {}).get("name")
    return RuleRecord(
        native_key=key,
        name=str(meta.get("title") or key),
        language="wazuh",
        path=f"{space}/{key}" if space else key,
        techniques=_techniques(
            mitre_ids((mitre.get("technique") or {}).get("id"))
            + mitre_ids((mitre.get("subtechnique") or {}).get("id"))
        ),
        tactics=_tactics(mitre_ids((mitre.get("tactic") or {}).get("name"))),
        logic={
            "detection": rule.get("detection"),
            "logsource": rule.get("logsource"),
            "level": rule.get("level"),
        },
        content={**rule, "space": space},
        status="active" if enabled else "disabled",
        runs=(
            {"result": "pass", "reason": f"in Wazuh 5's {space} space"}
            if enabled
            else None
        ),
    )


def read_rules_v5(config: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Every rule document in a space the engine runs, paged past 10,000; raises
    NotRead without the indexer credential, ValueError when the read fails."""
    from core.integrations._base.config import missing
    from core.integrations.wazuh.descriptor import WAZUH_INDEXER
    from core.integrations.wazuh.vulnerabilities import NO_INDEXER, indexer_client

    if missing(config, *WAZUH_INDEXER):
        raise NotRead(f"Wazuh 5 keeps its rules on the indexer: {NO_INDEXER}")
    body: Dict[str, Any] = {
        "size": _PAGE,
        "track_total_hits": True,
        "query": {"terms": {"space.name": list(RUNNING_SPACES)}},
        # space.name breaks ties, so a page edge never splits one id's documents.
        "sort": [{"document.id": "asc"}, {"space.name": "asc"}],
    }
    docs: List[Dict[str, Any]] = []
    total = None
    try:
        with indexer_client(dict(config)) as client:
            while True:
                res = client.post(f"/{RULES_INDEX}/_search", json=body)
                if res.status_code in (401, 403):
                    raise ValueError(
                        f"the Wazuh indexer user can't read {RULES_INDEX} "
                        f"(HTTP {res.status_code})"
                    )
                if res.status_code != 200:
                    raise ValueError(
                        f"reading {RULES_INDEX} answered HTTP {res.status_code}"
                    )
                found = res.json()
                if (found.get("_shards") or {}).get("failed") or found.get("timed_out"):
                    raise ValueError(f"{RULES_INDEX} answered for only some shards")
                hits = found["hits"]
                total = hits["total"]["value"] if total is None else total
                docs += [h["_source"] for h in hits["hits"]]
                if len(hits["hits"]) < _PAGE:
                    break
                body["search_after"] = hits["hits"][-1]["sort"]
    except httpx.HTTPError as exc:
        raise ValueError(
            f"the Wazuh indexer could not be reached ({type(exc).__name__})"
        ) from None
    if len(docs) < total:
        raise ValueError(f"Wazuh 5 listed {len(docs)} of {total} rules")
    return docs


class Integration(NamedTuple):
    """An integration Wazuh 5 runs: its document id, its space, and the event
    streams its detector reads (``document.detector.source``; none when it names
    none)."""

    id: str
    space: str
    sources: Tuple[str, ...]


def integration_titles() -> Dict[str, Integration]:
    """Each integration in a space Wazuh 5 runs, by title, read from the indexer
    with the ``wazuh`` integration's indexer credential; metadata, no search
    budget. A rule runs over every event in its integration's detector streams,
    not on events carrying its title. When a title is in both spaces, the one
    whose detector names streams wins, then ``custom``. Raises NotRead when that
    credential isn't set, ValueError when the read fails."""
    from core.integrations._base.config import missing, resolve
    from core.integrations._base.search_params import validate_index
    from core.integrations.wazuh.descriptor import WAZUH, WAZUH_INDEXER
    from core.integrations.wazuh.vulnerabilities import NO_INDEXER, indexer_client

    config = resolve(WAZUH)
    if missing(config, *WAZUH_INDEXER):
        raise NotRead(f"Wazuh 5 keeps its integrations on the indexer: {NO_INDEXER}")
    body = {
        "size": _PAGE,
        "_source": [
            "document.id",
            "document.metadata.title",
            "document.detector.source",
            "space.name",
        ],
        "query": {"terms": {"space.name": list(RUNNING_SPACES)}},
    }
    try:
        with indexer_client(dict(config)) as client:
            res = client.post(f"/{INTEGRATIONS_INDEX}/_search", json=body)
    except httpx.HTTPError as exc:
        raise ValueError(
            f"the Wazuh indexer could not be reached ({type(exc).__name__})"
        ) from None
    if res.status_code != 200:
        raise ValueError(
            f"reading {INTEGRATIONS_INDEX} answered HTTP {res.status_code}"
        )
    try:
        hits = res.json()["hits"]["hits"]
    except (ValueError, KeyError, TypeError):
        raise ValueError(
            f"{INTEGRATIONS_INDEX} answered in a shape Vigil can't read"
        ) from None
    if len(hits) >= _PAGE:
        raise ValueError(f"{INTEGRATIONS_INDEX} holds more integrations than one read")
    found: Dict[str, Integration] = {}
    for hit in hits:
        source = hit.get("_source") or {}
        doc = source.get("document") or {}
        title = (doc.get("metadata") or {}).get("title")
        if not isinstance(title, str):
            continue
        streams = (doc.get("detector") or {}).get("source")
        streams = streams if isinstance(streams, list) else []
        sources = []
        for name in streams:
            try:  # searched as given: a plain index name, never an exclusion
                if not str(name).startswith("-"):
                    sources.append(validate_index(name))
            except ValueError:
                continue
        found_now = Integration(
            id=str(doc.get("id") or hit.get("_id") or ""),
            space=str((source.get("space") or {}).get("name") or ""),
            sources=tuple(sorted(set(sources))),
        )
        held = found.get(title)
        rank = (bool(found_now.sources), found_now.space == "custom")
        if held is None or rank > (bool(held.sources), held.space == "custom"):
            found[title] = found_now
    return found


def record_of(rule: Mapping[str, Any]) -> RuleRecord:
    """The rule as the manager lists it. Its mitre is technique ids only, no tactics."""
    key = str(rule["id"])
    enabled = rule.get("status") != "disabled"
    dirname, filename = rule.get("relative_dirname"), rule.get("filename")
    return RuleRecord(
        native_key=key,
        name=str(rule.get("description") or key),
        language="wazuh",
        path=f"{dirname}/{filename}" if dirname and filename else filename,
        techniques=_techniques(rule.get("mitre") or []),
        logic={"details": rule.get("details"), "level": rule.get("level")},
        content=dict(rule),
        status="active" if enabled else "disabled",
        runs={"result": "pass", "reason": "loaded by the manager"} if enabled else None,
    )


def _local(rule: Mapping[str, Any]) -> bool:
    return str(rule.get("relative_dirname") or "").startswith(_LOCAL_DIR)


def effective(rules: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One entry per id: the manager lists an overwritten rule twice; the local copy wins.

    Any other repeat (two ruleset copies, two local ones) raises, as Kibana's does.
    """
    by_id: Dict[str, Dict[str, Any]] = {}
    for rule in rules:
        key = str(rule["id"])
        held = by_id.get(key)
        if held is None:
            by_id[key] = rule
        elif _local(rule) != _local(held):
            by_id[key] = rule if _local(rule) else held
        else:
            raise ValueError(f"Wazuh lists rule {key} twice")
    return list(by_id.values())


def read_wazuh(config: Mapping[str, Any]) -> List[RuleRecord]:
    """Every rule the manager lists, or raise: a short list must not reach sync.
    On Wazuh 5, every rule its engine runs, from the indexer."""
    from core.integrations.wazuh.client import WazuhService

    if is_v5(config):
        # One record per id; a custom-space copy of an id wins over the stock one.
        by_id = {
            str((doc.get("document") or {}).get("id")): doc
            for doc in sorted(
                read_rules_v5(config),
                key=lambda d: (d.get("space") or {}).get("name") == "custom",
            )
        }
        return [record_of_v5(doc) for doc in by_id.values()]

    verify = True if config.get("verify_ssl") is None else config["verify_ssl"]
    service = WazuhService(
        api_url=config["api_url"],
        username=config["username"],
        password=config["password"],
        verify_ssl=verify,
        ca_cert_path=config.get("ca_cert_path"),
    )

    async def _list() -> List[Dict[str, Any]]:
        try:
            rules, total = await service.list_rules()
        finally:
            await service.close()
        if len(rules) < total:
            raise ValueError(f"Wazuh listed {len(rules)} of {total} rules")
        return rules

    return [record_of(rule) for rule in effective(asyncio.run(_list()))]
