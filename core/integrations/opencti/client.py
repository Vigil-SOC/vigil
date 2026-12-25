"""Client for the OpenCTI GraphQL API (``POST {url}/graphql``).

The one place Vigil calls OpenCTI: Settings' check, the MCP tool server, the
case send and the sighting writer all go through ``OpenCTIService``. Lookups are
queries. Mutations are made only with ``write_as`` set: the case send's (#6959)
organization, new indicators and the report Vigil itself created; and the
sighting writer's (#7247) sightings from a confirmed indicator to that
organization, which it creates, patches and deletes.
"""

import logging
import re
from typing import Any, Dict, List, Optional, Tuple

import httpx

from core.federation.error_kind import kind_of
from core.integrations._base.proxy import integration_proxy
from core.integrations._base.tls import tls_verify

logger = logging.getLogger(__name__)

# Every list is capped so a graph walk cannot flood an agent's context.
MAX_LIMIT = 50
# Notes (newest first) kept per object, and the characters kept of a note's text
# or a description; each cut is flagged in the result.
MAX_NOTES = 5
MAX_TEXT = 1500

# TLP 2.0, as OpenCTI ships them. No marking setting: the sender picks one.
MARKINGS = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED")
DEFAULT_MARKING = "TLP:AMBER"
# The agent's send (#6960): listed by the tool server, answered by Vigil's backend.
SHARE_TOOL = "opencti_share_case"

# OpenCTI ids are UUIDs (internal ids) or STIX ids ("indicator--<uuid>").
_ID = re.compile(r"^[A-Za-z0-9_\-]{8,80}$")

ENTITY_QUERIES = {
    "threat_actor": "threatActorsGroup",
    "intrusion_set": "intrusionSets",
    "malware": "malwares",
    "attack_pattern": "attackPatterns",
    "tool": "tools",
    "campaign": "campaigns",
    "report": "reports",
}

_OBSERVABLE_FIELDS = """
  id entity_type observable_value x_opencti_score x_opencti_description
  objectLabel { value }
  indicators(first: 10) {
    edges { node { id name pattern valid_from valid_until x_opencti_score } }
  }
"""

_ENTITY_FIELDS = """
  id entity_type name description confidence
  objectLabel { value }
"""

# Fields only some entity types have; asking another type for them fails.
# x_mitre_id is the ATT&CK technique id, as analyze_coverage takes it.
_EXTRA_ENTITY_FIELDS = {"attack_pattern": " x_mitre_id"}


# A relationship target or container object: a named entity or an observable.
_TARGET_FIELDS = """
  ... on StixDomainObject { id entity_type representative { main } }
  ... on AttackPattern { x_mitre_id }
  ... on StixCyberObservable { id entity_type observable_value }
"""


_VERSION = "query { about { version } }"
# How _query words a GraphQL error (the API answered; the query did not).
_QUERY_FAILED = "OpenCTI query failed:"
# A fact OpenCTI refused ("You are not allowed to do this"), in plain words.
_REFUSED = {
    "newest_intel": "newest intelligence: the token's role lacks Access knowledge (KNOWLEDGE)",
    "backlog": "backlog: the token's role lacks Access connectors (MODULES)",
    "version": (
        "version: the token's role lacks Manage parameters (SETTINGS_SETPARAMETERS),"
        " which Vigil does not need"
    ),
}


class OpenCTIError(Exception):
    """A failed OpenCTI call, with a message safe to show (never the token)."""

    def __init__(
        self,
        message: str,
        *,
        status_code: Optional[int] = None,
        error_kind: Optional[str] = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        # Read by kind_of: a refusal OpenCTI answers in the body, not the status.
        if error_kind:
            self.error_kind = error_kind


def _limit(value: Any) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return 10
    return max(1, min(n, MAX_LIMIT))


def _nodes(connection: Any) -> List[Dict[str, Any]]:
    edges = (connection or {}).get("edges") or []
    return [e["node"] for e in edges if isinstance(e, dict) and e.get("node")]


def _clip(obj: Dict[str, Any], key: str) -> None:
    """Cap ``obj[key]`` at MAX_TEXT, setting ``<key>_truncated`` when it was cut."""
    text = obj.get(key)
    if isinstance(text, str) and len(text) > MAX_TEXT:
        obj[key] = text[:MAX_TEXT]
        obj[f"{key}_truncated"] = True


def _note(node: Dict[str, Any]) -> Dict[str, Any]:
    note = {
        "abstract": node.get("attribute_abstract"),
        "content": node.get("content"),
        "author": (node.get("createdBy") or {}).get("name"),
        "authors": node.get("authors") or [],
        "created": node.get("created"),
        "confidence": node.get("confidence"),
    }
    _clip(note, "abstract")
    _clip(note, "content")
    return note


def _target(node: Dict[str, Any]) -> Dict[str, Any]:
    """A relationship target or container object as one shape: its id, type and
    name (a named entity's representative name, or an observable's value), and
    an attack pattern's ATT&CK id."""
    named = (node.get("representative") or {}).get("main")
    out = {
        "id": node.get("id"),
        "entity_type": node.get("entity_type"),
        "name": named if named is not None else node.get("observable_value"),
    }
    if node.get("x_mitre_id"):
        out["x_mitre_id"] = node["x_mitre_id"]
    return out


# The OpenCTI observable type an indicator's STIX pattern names.
_MAIN_OBSERVABLE = {
    "ipv4-addr": "IPv4-Addr",
    "ipv6-addr": "IPv6-Addr",
    "domain-name": "Domain-Name",
    "url": "Url",
    "file": "StixFile",
}


def _eq(key: str, value: str) -> Dict[str, Any]:
    return {
        "mode": "and",
        "filters": [{"key": [key], "values": [value]}],
        "filterGroups": [],
    }


class OpenCTIService:
    def __init__(
        self,
        url: str,
        api_token: str,
        verify_ssl: bool = True,
        ca_cert_path: Optional[str] = None,
        timeout: float = 30.0,
    ):
        self.url = url.rstrip("/")
        self.api_token = api_token
        self.verify_ssl = verify_ssl
        self.ca_cert_path = ca_cert_path or None
        self.timeout = timeout
        self._client: Optional[httpx.AsyncClient] = None

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                verify=tls_verify(self.verify_ssl, self.ca_cert_path),
                proxy=integration_proxy("opencti"),
                timeout=self.timeout,
            )
        return self._client

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()

    async def _query(
        self, query: str, variables: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        try:
            resp = await self.client.post(
                f"{self.url}/graphql",
                headers={"Authorization": f"Bearer {self.api_token}"},
                json={"query": query, "variables": variables or {}},
            )
        except httpx.HTTPError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise OpenCTIError(
                    "OpenCTI certificate not trusted; set the CA certificate "
                    "path or turn off SSL verification"
                ) from exc
            # The class name only: the message can carry the URL.
            raise OpenCTIError(
                f"OpenCTI could not be reached ({type(exc).__name__})"
            ) from exc
        except OSError as exc:  # tls_verify: an unusable CA path, which it names
            raise OpenCTIError(str(exc)) from exc
        if resp.status_code in (401, 403):
            raise OpenCTIError(
                "OpenCTI rejected the API token", status_code=resp.status_code
            )
        if resp.status_code >= 400:
            raise OpenCTIError(
                f"OpenCTI request failed (HTTP {resp.status_code})",
                status_code=resp.status_code,
            )
        try:
            body = resp.json()
        except ValueError as exc:
            raise OpenCTIError(
                "OpenCTI returned no JSON; is this the platform URL?"
            ) from exc
        errors = body.get("errors") if isinstance(body, dict) else None
        if errors:
            first = errors[0] if isinstance(errors[0], dict) else {}
            message = first.get("message", "query failed")
            code = (first.get("extensions") or {}).get("code")
            if "must be authenticated" in message.lower() or code == "AUTH_REQUIRED":
                raise OpenCTIError("OpenCTI rejected the API token", error_kind="auth")
            raise OpenCTIError(
                f"{_QUERY_FAILED} {message}",
                error_kind="auth" if code == "FORBIDDEN_ACCESS" else None,
            )
        data = body.get("data") if isinstance(body, dict) else None
        return data if isinstance(data, dict) else {}

    async def _attach_notes(self, objects: List[Dict[str, Any]]) -> None:
        """Set ``notes`` (newest MAX_NOTES), ``note_count`` and ``notes_truncated``
        on each object, in one query. The nested ``notes`` connection takes no
        ordering, so this reads the top-level one, which matches internal ids."""
        ids = [o["id"] for o in objects if o.get("id")]
        if not ids:
            return
        params = ", ".join(f"$f{i}: FilterGroup" for i in range(len(ids)))
        fields = " ".join(
            f"n{i}: notes(first: {MAX_NOTES}, orderBy: created, orderMode: desc,"
            f" filters: $f{i}) {{ pageInfo {{ globalCount }} edges {{ node {{"
            " attribute_abstract content authors created confidence"
            " createdBy { name } } } }"
            for i in range(len(ids))
        )
        variables = {
            f"f{i}": {
                "mode": "and",
                "filters": [{"key": ["objects"], "values": [oid]}],
                "filterGroups": [],
            }
            for i, oid in enumerate(ids)
        }
        data = await self._query(f"query({params}) {{ {fields} }}", variables)
        by_id = {oid: data.get(f"n{i}") or {} for i, oid in enumerate(ids)}
        for obj in objects:
            connection = by_id.get(obj.get("id")) or {}
            notes = [_note(n) for n in _nodes(connection)]
            total = (connection.get("pageInfo") or {}).get("globalCount")
            obj["notes"] = notes
            obj["note_count"] = total if isinstance(total, int) else len(notes)
            obj["notes_truncated"] = obj["note_count"] > len(notes)

    async def test_connection(self) -> Tuple[bool, str]:
        """``(ok, message)`` for Settings: who the token is, then the version if
        the role may read it (OpenCTI 7 wants SETTINGS_SETPARAMETERS for that)."""
        try:
            data = await self._query("query { me { name } }")
        except OpenCTIError as exc:
            return False, str(exc), kind_of(exc)
        if not data.get("me"):
            return False, "OpenCTI returned no user; is this the platform URL?"
        try:
            version = ((await self._query(_VERSION)).get("about") or {}).get("version")
        except OpenCTIError:
            version = None
        return True, (
            f"Connected to OpenCTI {version}" if version else "Connected to OpenCTI"
        )

    async def read_facts(self) -> Dict[str, Any]:
        """Newest intelligence, connector backlog and version, each asked for on
        its own. A fact the role may not read goes into ``missing``; any other
        error (unreachable, rejected token, a failed query) raises."""
        facts: Dict[str, Any] = {
            "version": None,
            "newest_intel_at": None,
            "queue_messages_total": None,
            "connectors": None,
            "missing": [],
        }

        async def ask(fact: str, query: str) -> Optional[Dict[str, Any]]:
            try:
                return await self._query(query)
            except OpenCTIError as exc:
                text = str(exc)
                if not (text.startswith(_QUERY_FAILED) and "not allowed" in text):
                    raise  # transport, token or OpenCTI's own error: the read failed
                facts["missing"].append({"fact": fact, "reason": _REFUSED[fact]})
                return None

        data = await ask(
            "newest_intel",
            "query { stixCoreObjects(first: 1, orderBy: created_at, orderMode: desc)"
            " { edges { node { created_at } } } }",
        )
        if data is not None:
            nodes = _nodes(data.get("stixCoreObjects"))
            facts["newest_intel_at"] = nodes[0].get("created_at") if nodes else None

        data = await ask(
            "backlog",
            "query { connectors { name active"
            " connector_queue_details { messages_number } } }",
        )
        if data is not None:
            connectors = [
                {
                    "name": c.get("name"),
                    "active": bool(c.get("active")),
                    "queue_messages": int(
                        (c.get("connector_queue_details") or {}).get("messages_number")
                        or 0
                    ),
                }
                for c in data.get("connectors") or []
                if isinstance(c, dict)
            ]
            facts["connectors"] = connectors
            facts["queue_messages_total"] = sum(c["queue_messages"] for c in connectors)

        data = await ask("version", _VERSION)
        if data is not None:
            facts["version"] = (data.get("about") or {}).get("version")
        return facts

    async def search_observable(self, value: str, limit: Any = 10) -> Dict[str, Any]:
        data = await self._query(
            "query($s: String, $n: Int) { stixCyberObservables(search: $s, first: $n)"
            " { edges { node {" + _OBSERVABLE_FIELDS + "} } } }",
            {"s": value, "n": _limit(limit)},
        )
        observables = _nodes(data.get("stixCyberObservables"))
        for obs in observables:
            obs["indicators"] = _nodes(obs.get("indicators"))
            _clip(obs, "x_opencti_description")
        # Notes say why an analyst scored it so; not read for the nested
        # indicators (opencti_get_indicator reads those).
        await self._attach_notes(observables)
        # Search is fuzzy; say which results are the exact value asked for.
        wanted = value.strip().lower()
        for obs in observables:
            obs["exact_match"] = (obs.get("observable_value") or "").lower() == wanted
        return {
            "value": value,
            "found": any(o["exact_match"] for o in observables),
            "count": len(observables),
            "observables": observables,
        }

    async def get_indicator(self, indicator_id: str) -> Dict[str, Any]:
        if not _ID.match(indicator_id or ""):
            raise OpenCTIError(f"Invalid indicator id {indicator_id!r}")
        data = await self._query(
            "query($id: String!) { indicator(id: $id) {"
            " id name description pattern pattern_type valid_from valid_until"
            " x_opencti_score confidence revoked"
            " objectLabel { value } killChainPhases { kill_chain_name phase_name }"
            " } }",
            {"id": indicator_id},
        )
        indicator = data.get("indicator")
        if not indicator:
            return {"found": False, "id": indicator_id}
        _clip(indicator, "description")
        await self._attach_notes([indicator])
        return {"found": True, "indicator": indicator}

    async def search_entities(
        self, query: str, entity_type: str, limit: Any = 10
    ) -> Dict[str, Any]:
        field = ENTITY_QUERIES.get(entity_type)
        if field is None:
            raise OpenCTIError(
                f"Unknown entity_type {entity_type!r}; use one of "
                + ", ".join(sorted(ENTITY_QUERIES))
            )
        # No query lists the newest-updated first (recent intel); a named
        # search keeps OpenCTI's relevance order.
        order = "" if query else ", orderBy: updated_at, orderMode: desc"
        data = await self._query(
            f"query($s: String, $n: Int) {{ {field}(search: $s, first: $n{order})"
            " { edges { node {"
            + _ENTITY_FIELDS
            + _EXTRA_ENTITY_FIELDS.get(entity_type, "")
            + "} } } }",
            {"s": query, "n": _limit(limit)},
        )
        entities = _nodes(data.get(field))
        return {
            "query": query,
            "entity_type": entity_type,
            "count": len(entities),
            "entities": entities,
        }

    async def get_related(self, entity_id: str, limit: Any = 20) -> Dict[str, Any]:
        if not _ID.match(entity_id or ""):
            raise OpenCTIError(f"Invalid entity id {entity_id!r}")
        # Both directions, and a container's (report, grouping, case) contents,
        # which are object refs rather than relationships, in one round trip. A
        # malware's own relationships say what it uses; who uses it, and the
        # indicators that point at it, are relationships into it.
        data = await self._query(
            "query($id: String!, $ids: [String], $n: Int) {"
            " stixCoreRelationships(fromId: $ids, first: $n) {"
            " edges { node { relationship_type confidence"
            " to {" + _TARGET_FIELDS + "} } } }"
            " incoming: stixCoreRelationships(toId: $ids, first: $n) {"
            " edges { node { relationship_type confidence"
            " from {" + _TARGET_FIELDS + "} } } }"
            " stixDomainObject(id: $id) { ... on Container { objects(first: $n) {"
            " pageInfo { globalCount }"
            " edges { node {" + _TARGET_FIELDS + "} } } } } }",
            {"id": entity_id, "ids": [entity_id], "n": _limit(limit)},
        )
        relationships = [
            {**r, "to": _target(r.get("to") or {})}
            for r in _nodes(data.get("stixCoreRelationships"))
        ]
        incoming = [
            {**r, "from": _target(r.get("from") or {})}
            for r in _nodes(data.get("incoming"))
        ]
        out: Dict[str, Any] = {
            "id": entity_id,
            "count": len(relationships),
            "relationships": relationships,
            "incoming_count": len(incoming),
            "incoming": incoming,
        }
        container = data.get("stixDomainObject") or {}
        if "objects" in container:
            # Relationships a report holds match neither fragment and come back empty.
            objects = [_target(o) for o in _nodes(container["objects"]) if o.get("id")]
            # object_count is what the container holds, not the capped page: a
            # report of 9 read with limit=3 says 9, with 3 objects listed.
            total = ((container["objects"] or {}).get("pageInfo") or {}).get(
                "globalCount"
            )
            out["object_count"] = total if isinstance(total, int) else len(objects)
            out["objects"] = objects
        return out

    async def techniques_of(self, entity_id: str, limit: int = 500) -> Dict[str, Any]:
        """The ATT&CK ids an entity uses (its relationships to attack patterns) or a
        container holds (its attack-pattern objects), read filtered to attack
        patterns so no other kind of relationship or object takes a place in the
        page. ``total`` is how many there are; more than ``limit`` were not read."""
        if not _ID.match(entity_id or ""):
            raise OpenCTIError(f"Invalid entity id {entity_id!r}")
        data = await self._query(
            "query($id: String!, $ids: [String], $n: Int, $types: [String]) {"
            " stixCoreRelationships(fromId: $ids, toTypes: $types, first: $n) {"
            " pageInfo { globalCount }"
            " edges { node { to { ... on AttackPattern { x_mitre_id } } } } }"
            " stixDomainObject(id: $id) { ... on Container {"
            " objects(first: $n, types: $types) { pageInfo { globalCount }"
            " edges { node { ... on AttackPattern { x_mitre_id } } } } } } }",
            {
                "id": entity_id,
                "ids": [entity_id],
                "n": int(limit),
                "types": ["Attack-Pattern"],
            },
        )
        ids: List[str] = []
        read = total = 0
        relationships = data.get("stixCoreRelationships")
        container = (data.get("stixDomainObject") or {}).get("objects")
        for connection, node_of in (
            (relationships, lambda n: n.get("to") or {}),
            (container, lambda n: n),
        ):
            if not connection:
                continue
            nodes = _nodes(connection)
            read += len(nodes)
            count = (connection.get("pageInfo") or {}).get("globalCount")
            total += count if isinstance(count, int) else len(nodes)
            ids += [str(node_of(n).get("x_mitre_id") or "") for n in nodes]
        return {"techniques": [i for i in ids if i], "read": read, "total": total}

    # --- The case send (#6959): Vigil changes only what it created; an
    # indicator or observable OpenCTI already holds is referenced by id.

    async def _first_id(self, field: str, key: str, value: str) -> Optional[str]:
        data = await self._query(
            f"query($f: FilterGroup) {{ {field}(first: 1, filters: $f)"
            " { edges { node { id } } } }",
            {"f": _eq(key, value)},
        )
        nodes = _nodes(data.get(field))
        return nodes[0]["id"] if nodes else None

    async def organization_id(self, name: str) -> Optional[str]:
        """The organization's id, or None when OpenCTI has none by that name."""
        return await self._first_id("organizations", "name", name)

    async def organization(self, name: str) -> str:
        """The organization's id, created when OpenCTI has none by that name."""
        found = await self.organization_id(name)
        if found:
            return found
        data = await self._query(
            "mutation($i: OrganizationAddInput!) { organizationAdd(input: $i) { id } }",
            {"i": {"name": name}},
        )
        return data["organizationAdd"]["id"]

    async def marking(self, definition: str) -> Optional[str]:
        """The id of the marking definition named so (``TLP:AMBER``), or None."""
        return await self._first_id("markingDefinitions", "definition", definition)

    async def existing(self, value: str, pattern: str) -> Optional[str]:
        """An indicator with this pattern, else an observable with this value."""
        found = await self._first_id("indicators", "pattern", pattern)
        if found:
            return found
        # Search is fuzzy: only the exact value counts. A URL's path is
        # case-sensitive; an address, domain or hash is not.
        data = await self._query(
            "query($s: String) { stixCyberObservables(search: $s, first: 20)"
            " { edges { node { id observable_value } } } }",
            {"s": value},
        )
        fold = (lambda v: v) if "://" in value else str.lower
        for obs in _nodes(data.get("stixCyberObservables")):
            if fold(obs.get("observable_value") or "") == fold(value.strip()):
                return obs["id"]
        return None

    async def add_indicator(
        self,
        value: str,
        pattern: str,
        *,
        description: Optional[str],
        created_by: str,
        markings: List[str],
    ) -> str:
        path = pattern.strip("[").split(":", 1)[0]
        data = await self._query(
            "mutation($i: IndicatorAddInput!) { indicatorAdd(input: $i) { id } }",
            {
                "i": {
                    "name": value,
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "x_opencti_main_observable_type": _MAIN_OBSERVABLE.get(
                        path, "Unknown"
                    ),
                    "description": description or "",
                    "createdBy": created_by,
                    "objectMarking": markings,
                }
            },
        )
        return data["indicatorAdd"]["id"]

    async def put_report(
        self,
        name: str,
        published: str,
        *,
        description: str,
        created_by: str,
        markings: List[str],
        objects: List[str],
    ) -> str:
        """Create the report, or add to the one OpenCTI already has for this name
        and publication date (its id derives from both), updating its description."""
        data = await self._query(
            "mutation($i: ReportAddInput!) { reportAdd(input: $i) { id } }",
            {
                "i": {
                    "name": name,
                    "published": published,
                    "description": description,
                    "report_types": ["threat-report"],
                    "createdBy": created_by,
                    "objectMarking": markings,
                    "objects": objects,
                    "update": True,
                }
            },
        )
        return data["reportAdd"]["id"]

    # --- The sighting writer (#7247): only sightings from an indicator to the
    # write_as organization are read or touched, found with both ends fixed.

    async def indicator_id(self, stix_id: str) -> Optional[str]:
        """The internal id of the indicator with this STIX id, or None."""
        data = await self._query(
            "query($id: String!) { indicator(id: $id) { id } }", {"id": stix_id}
        )
        return (data.get("indicator") or {}).get("id")

    async def sighting(self, indicator: str, organization: str) -> Optional[str]:
        """The id of the sighting from ``indicator`` to ``organization`` that the
        organization created, or None. Another author's is never taken."""
        data = await self._query(
            "query($f: StixRef, $t: StixRef) {"
            f" stixSightingRelationships(fromId: $f, toId: $t, first: {MAX_LIMIT})"
            " { edges { node { id createdBy { id } } } } }",
            {"f": indicator, "t": organization},
        )
        for node in _nodes(data.get("stixSightingRelationships")):
            if (node.get("createdBy") or {}).get("id") == organization:
                return node["id"]
        return None

    async def add_sighting(
        self, indicator: str, organization: str, count: int, first: str, last: str
    ) -> Tuple[str, Optional[int]]:
        """Create the sighting, ``createdBy`` the organization. OpenCTI may merge
        it into one it holds; returns its id and the count it now carries."""
        data = await self._query(
            "mutation($i: StixSightingRelationshipAddInput!) {"
            " stixSightingRelationshipAdd(input: $i) { id attribute_count } }",
            {
                "i": {
                    "fromId": indicator,
                    "toId": organization,
                    "createdBy": organization,
                    "attribute_count": count,
                    "first_seen": first,
                    "last_seen": last,
                }
            },
        )
        added = data["stixSightingRelationshipAdd"]
        return added["id"], added.get("attribute_count")

    async def patch_sighting(
        self, sighting: str, count: int, first: str, last: str
    ) -> None:
        await self._query(
            "mutation($id: ID!, $p: [EditInput]!) { stixSightingRelationshipEdit(id: $id)"
            " { fieldPatch(input: $p) { id } } }",
            {
                "id": sighting,
                "p": [
                    {"key": "attribute_count", "value": [str(count)]},
                    {"key": "first_seen", "value": [first]},
                    {"key": "last_seen", "value": [last]},
                ],
            },
        )

    async def delete_sighting(self, sighting: str) -> None:
        await self._query(
            "mutation($id: ID!) { stixSightingRelationshipEdit(id: $id) { delete } }",
            {"id": sighting},
        )

    def report_url(self, report_id: str) -> str:
        return f"{self.url}/dashboard/analyses/reports/{report_id}"


def configured_service(
    timeout: float = 30.0,
) -> Tuple[Optional["OpenCTIService"], tuple]:
    """A service on the stored OpenCTI settings, or the names of the fields still
    missing."""
    from core.integrations._base.config import missing, resolve
    from core.integrations.opencti.descriptor import OPENCTI, OPENCTI_REQUIRED

    config = resolve(OPENCTI)
    absent = missing(config, *OPENCTI_REQUIRED)
    if absent:
        return None, absent
    # resolve() returns every declared field; an unset verify_ssl means verify.
    verify = True if config.get("verify_ssl") is None else config["verify_ssl"]
    return (
        OpenCTIService(
            url=str(config["url"]),
            api_token=str(config["api_token"]),
            verify_ssl=bool(verify),
            ca_cert_path=config.get("ca_cert_path"),
            timeout=timeout,
        ),
        (),
    )
