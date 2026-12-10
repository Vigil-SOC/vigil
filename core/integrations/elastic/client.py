"""Elastic Security / Elasticsearch API service for SIEM integration."""

import difflib
import logging
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import quote

import httpx

from core.federation.error_kind import kind_of
from core.integrations._base.proxy import integration_proxy
from core.integrations._base.search_params import validate_index
from core.integrations._base.tls import tls_verify

logger = logging.getLogger(__name__)


def _partial(body: Dict[str, Any]) -> List[str]:
    """``index: reason`` per index whose shards failed, when others answered.

    Raises when the search timed out or no shard answered."""
    shards = body.get("_shards") or {}
    if shards.get("failed") and not shards.get("successful"):
        raise RuntimeError(f"shard failures: {shards.get('failures')}")
    if body.get("timed_out"):
        raise RuntimeError("the search timed out: its buckets are partial")
    out: Dict[str, str] = {}
    for f in shards.get("failures") or []:
        reason = f.get("reason") or {}
        text = reason.get("reason") if isinstance(reason, dict) else str(reason)
        # First sentence: Fielddata's own runs on for four more.
        text = (str(text or "shard failed").split(". ") or [""])[0]
        out.setdefault(str(f.get("index") or "an index"), text)
    if shards.get("failed") and not out:
        out["an index"] = f"{shards['failed']} shard(s) failed"
    return [f"{i}: {r}" for i, r in sorted(out.items())]


def search_failure(
    exc: Optional[BaseException], index: str, default_index: str
) -> Dict[str, Any]:
    """Why a search failed, for the agent: the status and Elasticsearch's own
    ``error.type`` / ``reason``, plus the index tried and the default.

    Shared by the Elastic and OpenSearch tools (same error body shape)."""
    if isinstance(exc, httpx.HTTPStatusError):
        resp = exc.response
        try:
            err = resp.json().get("error")
        except Exception:
            err = None
        if isinstance(err, dict) and not err.get("reason") and err.get("root_cause"):
            err = err["root_cause"][0]
        if isinstance(err, dict) and err.get("reason"):
            msg = f"{resp.status_code} {err.get('type') or 'error'}: {err['reason']}"
        elif isinstance(err, str) and err:
            msg = f"{resp.status_code}: {err}"
        else:
            msg = f"{resp.status_code} {resp.reason_phrase}: {resp.text[:300]}"
    elif exc is not None:  # connect, timeout, undecodable body
        msg = f"{type(exc).__name__}: {exc}"
    else:
        msg = "Search failed"
    return {"error": msg, "index": index, "default_index": default_index}


class ElasticService:
    """Service for interacting with Elasticsearch and Kibana Security APIs."""

    def __init__(
        self,
        elasticsearch_url: str,
        kibana_url: Optional[str] = None,
        api_key: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_ssl: bool = True,
        index_pattern: str = ".alerts-security.alerts-default",
        ca_cert_path: Optional[str] = None,
    ):
        self.elasticsearch_url = elasticsearch_url.rstrip("/")
        self.kibana_url = (kibana_url or "").rstrip("/") or None
        self.api_key = api_key
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.index_pattern = index_pattern
        self.ca_cert_path = ca_cert_path or None

        self._es_client: Optional[httpx.AsyncClient] = None
        self._kibana_client: Optional[httpx.AsyncClient] = None
        # The exception behind the last search/fetch that returned None, so a
        # caller that raises can chain it and the failure keeps its type.
        self.last_search_error: Optional[BaseException] = None

    # ------------------------------------------------------------------
    # Client lifecycle
    # ------------------------------------------------------------------

    def _build_es_client(self) -> httpx.AsyncClient:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        auth = None
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        elif self.username and self.password:
            auth = httpx.BasicAuth(self.username, self.password)
        return httpx.AsyncClient(
            base_url=self.elasticsearch_url,
            headers=headers,
            auth=auth,
            verify=tls_verify(self.verify_ssl, self.ca_cert_path),
            proxy=integration_proxy("elastic-siem"),
            timeout=30.0,
        )

    def _build_kibana_client(self) -> httpx.AsyncClient:
        if not self.kibana_url:
            raise ValueError("kibana_url is required for Kibana Security API calls")
        headers: Dict[str, str] = {
            "Content-Type": "application/json",
            "kbn-xsrf": "true",
        }
        auth = None
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        elif self.username and self.password:
            auth = httpx.BasicAuth(self.username, self.password)
        return httpx.AsyncClient(
            base_url=self.kibana_url,
            headers=headers,
            auth=auth,
            verify=tls_verify(self.verify_ssl, self.ca_cert_path),
            proxy=integration_proxy("elastic-siem"),
            timeout=30.0,
        )

    @property
    def es_client(self) -> httpx.AsyncClient:
        if self._es_client is None or self._es_client.is_closed:
            self._es_client = self._build_es_client()
        return self._es_client

    @property
    def kibana_client(self) -> httpx.AsyncClient:
        if self._kibana_client is None or self._kibana_client.is_closed:
            self._kibana_client = self._build_kibana_client()
        return self._kibana_client

    async def close(self) -> None:
        if self._es_client and not self._es_client.is_closed:
            await self._es_client.aclose()
        if self._kibana_client and not self._kibana_client.is_closed:
            await self._kibana_client.aclose()

    # ------------------------------------------------------------------
    # Connection test
    # ------------------------------------------------------------------

    async def test_connection(self) -> Tuple[bool, str]:
        """Test connectivity to Elasticsearch (and Kibana if configured)."""
        try:
            resp = await self.es_client.get("/")
            resp.raise_for_status()
            info = resp.json()
            version = info.get("version", {}).get("number", "unknown")
            cluster = info.get("cluster_name", "unknown")
            msg = f"Connected to Elasticsearch {version} (cluster: {cluster})"

            if self.kibana_url:
                kb_resp = await self.kibana_client.get("/api/status")
                kb_resp.raise_for_status()
                kb_info = kb_resp.json()
                kb_version = kb_info.get("version", {}).get("number", "unknown")
                msg += f"; Kibana {kb_version}"

            logger.info(msg)
            return True, msg

        except httpx.HTTPStatusError as exc:
            err = f"HTTP {exc.response.status_code}: {exc.response.text[:200]}"
            logger.error(f"Elastic connection test failed: {err}")
            return False, err, kind_of(exc)
        except Exception as exc:
            logger.error(f"Elastic connection test error: {exc}")
            return False, str(exc), kind_of(exc)

    # ------------------------------------------------------------------
    # Elasticsearch search
    # ------------------------------------------------------------------

    async def search(
        self,
        query: Dict[str, Any],
        index: Optional[str] = None,
        size: int = 100,
        sort: Optional[List[Dict[str, Any]]] = None,
        source: Optional[Union[List[str], bool]] = None,
        aggs: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Run an Elasticsearch query and return the raw response body.

        ``source`` limits each hit to those fields (``_source`` includes), or
        False returns no fields;
        ``aggs`` is sent as the request's aggregations. Both are omitted when None.

        A failed request returns None, but a client that cannot be built (an
        unusable CA path) or an invalid index name raises, so the caller
        reports why.
        """
        target = validate_index(index or self.index_pattern)
        body: Dict[str, Any] = {"query": query, "size": size}
        if sort:
            body["sort"] = sort
        if source is not None:
            body["_source"] = (
                source if isinstance(source, bool) else {"includes": source}
            )
        if aggs is not None:
            body["aggs"] = aggs
        client = self.es_client
        self.last_search_error = None
        try:
            resp = await client.post(f"/{target}/_search", json=body)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            logger.error(f"Elasticsearch search error: {exc}")
            self.last_search_error = exc
            return None

    async def search_by_ip(
        self, ip: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query={
                "bool": {
                    "must": [{"multi_match": {"query": ip, "fields": ["*"]}}],
                    "filter": [
                        {"range": {"@timestamp": {"gte": f"now-{int(hours)}h"}}}
                    ],
                }
            },
            index=index,
        )

    async def search_by_hash(
        self, file_hash: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query={
                "bool": {
                    "must": [{"multi_match": {"query": file_hash, "fields": ["*"]}}],
                    "filter": [
                        {"range": {"@timestamp": {"gte": f"now-{int(hours)}h"}}}
                    ],
                }
            },
            index=index,
        )

    async def search_by_username(
        self, username: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query={
                "bool": {
                    "must": [
                        {
                            "multi_match": {
                                "query": username,
                                "fields": [
                                    "user.name",
                                    "user.id",
                                    "winlog.event_data.TargetUserName",
                                    # Wazuh indexer (wazuh-alerts-4.x-*)
                                    "data.srcuser",
                                    "data.dstuser",
                                    "data.win.eventdata.targetUserName",
                                ],
                            }
                        }
                    ],
                    "filter": [
                        {"range": {"@timestamp": {"gte": f"now-{int(hours)}h"}}}
                    ],
                }
            },
            index=index,
        )

    async def search_by_hostname(
        self, hostname: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query={
                "bool": {
                    "must": [
                        {
                            "multi_match": {
                                "query": hostname,
                                "fields": [
                                    "host.name",
                                    "host.hostname",
                                    "agent.hostname",
                                    # Wazuh indexer: its pipeline drops `host`
                                    "agent.name",
                                    "data.win.system.computer",
                                ],
                            }
                        }
                    ],
                    "filter": [
                        {"range": {"@timestamp": {"gte": f"now-{int(hours)}h"}}}
                    ],
                }
            },
            index=index,
        )

    async def any_event_since(
        self, index: str, timestamp_field: str, days: int
    ) -> bool:
        """Whether ``index`` holds an event in the last ``days``: one size-0 search
        that stops at the first hit. A missing index reads as no events; any
        other failure raises."""
        resp = await self.es_client.post(
            f"/{validate_index(index)}/_search",
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
            json={
                "size": 0,
                "terminate_after": 1,
                "track_total_hits": 1,
                "query": {"range": {timestamp_field: {"gte": f"now-{int(days)}d"}}},
            },
        )
        resp.raise_for_status()
        body = resp.json()
        if (body.get("_shards") or {}).get("failed"):
            raise RuntimeError(f"shard failures: {body['_shards'].get('failures')}")
        total = (body.get("hits") or {}).get("total")
        return int(total.get("value") if isinstance(total, dict) else total or 0) > 0

    async def terms_since(
        self, index: str, fields: List[str], days: int, size: int = 10000
    ) -> Dict[str, Any]:
        """One size-0 search over the last ``days`` of ``index`` (on @timestamp)
        with a terms aggregation per field: ``{"total": hits, "failed": [index:
        reason] of indices whose shards failed, field: {"values": set, "other":
        docs past the size}}``. A missing index reads as no events; a time-out,
        or every shard failing, raises."""
        resp = await self.es_client.post(
            f"/{validate_index(index)}/_search",
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
            json={
                "size": 0,
                "track_total_hits": 1,
                "query": {"range": {"@timestamp": {"gte": f"now-{int(days)}d"}}},
                "aggs": {f: {"terms": {"field": f, "size": size}} for f in fields},
            },
        )
        resp.raise_for_status()
        body = resp.json()
        failed = _partial(body)
        total = (body.get("hits") or {}).get("total")
        out: Dict[str, Any] = {
            "total": int(total.get("value") if isinstance(total, dict) else total or 0),
            "failed": failed,
        }
        aggs = body.get("aggregations") or {}
        for f in fields:
            agg = aggs.get(f) or {}
            out[f] = {
                "values": {str(b["key"]) for b in agg.get("buckets") or []},
                "other": int(agg.get("sum_other_doc_count") or 0),
            }
        return out

    async def counts_since(
        self, index: str, queries: Dict[str, Dict[str, Any]], days: int
    ) -> Dict[str, Any]:
        """One size-0 search over the last ``days`` of ``index`` (on @timestamp)
        counting the events each named query matches: ``{"total": hits, "failed":
        as :meth:`terms_since`'s, "counts": {name: events}}``. A missing index reads
        as no events; a time-out, or every shard failing, raises."""
        resp = await self.es_client.post(
            f"/{validate_index(index)}/_search",
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
            json={
                "size": 0,
                "track_total_hits": 1,
                "query": {"range": {"@timestamp": {"gte": f"now-{int(days)}d"}}},
                "aggs": {"held": {"filters": {"filters": queries}}},
            },
        )
        resp.raise_for_status()
        body = resp.json()
        failed = _partial(body)
        total = (body.get("hits") or {}).get("total")
        hits = total.get("value") if isinstance(total, dict) else total
        buckets = ((body.get("aggregations") or {}).get("held") or {}).get("buckets")
        return {
            "total": int(hits or 0),
            "failed": failed,
            "counts": {
                name: int((buckets or {}).get(name, {}).get("doc_count") or 0)
                for name in queries
            },
        }

    # Rule queries (the overlay runner): each returns (total hits, hits as
    # documents) and raises with Elasticsearch's own reason on a failure.

    async def _rule_post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        resp = await self.es_client.post(path, json=body)
        if resp.status_code >= 400:
            try:
                error = resp.json().get("error") or {}
            except ValueError:
                error = {}
            cause = (error.get("root_cause") or [error])[0] if error else {}
            reason = cause.get("reason") if isinstance(cause, dict) else None
            raise RuntimeError(reason or f"HTTP {resp.status_code}")
        body = resp.json()
        if (body.get("_shards") or {}).get("failed"):
            raise RuntimeError(f"shard failures: {body['_shards'].get('failures')}")
        return body

    @staticmethod
    def _total(hits: Dict[str, Any], fallback: int) -> int:
        total = hits.get("total")
        if isinstance(total, dict):
            return int(total.get("value") or 0)
        return int(total) if total is not None else fallback

    async def eql_search(
        self, index: str, query: str, time_range: Dict[str, Any], size: int
    ) -> Tuple[int, List[Dict[str, Any]]]:
        """``POST /<index>/_eql/search``; a sequence comes back as one hit holding its events."""
        body = await self._rule_post(
            f"/{validate_index(index)}/_eql/search",
            {
                "query": query,
                "filter": {"range": time_range},
                "size": size,
                # The range is on the rule's timestamp field; EQL orders by it too.
                "timestamp_field": next(iter(time_range)),
            },
        )
        hits = body.get("hits") or {}
        docs = list(hits.get("events") or [])
        for seq in hits.get("sequences") or []:
            events = seq.get("events") or []
            docs.append(
                {
                    "_id": "+".join(str(e.get("_id")) for e in events),
                    "_index": ",".join(sorted({str(e.get("_index")) for e in events})),
                    "_source": {"sequence": [e.get("_source") for e in events]},
                }
            )
        return self._total(hits, len(docs)), docs

    async def esql_query(
        self, query: str, time_range: Dict[str, Any]
    ) -> Tuple[int, List[Dict[str, Any]]]:
        """``POST /_query`` with the time range as a filter; each row becomes a document."""
        body = await self._rule_post(
            "/_query", {"query": query, "filter": {"range": time_range}}
        )
        names = [c.get("name") for c in body.get("columns") or []]
        docs = []
        for row in body.get("values") or []:
            source = dict(zip(names, row))
            docs.append(
                {
                    "_id": source.pop("_id", None),
                    "_index": source.pop("_index", None),
                    "_source": source,
                }
            )
        return len(docs), docs

    async def lucene_search(
        self, index: str, query: str, time_range: Dict[str, Any], size: int
    ) -> Tuple[int, List[Dict[str, Any]]]:
        """``POST /<index>/_search`` with ``query_string``."""
        body = await self._rule_post(
            f"/{validate_index(index)}/_search",
            {
                "size": size,
                "track_total_hits": True,
                "query": {
                    "bool": {
                        "must": [{"query_string": {"query": query}}],
                        "filter": [{"range": time_range}],
                    }
                },
            },
        )
        hits = body.get("hits") or {}
        docs = list(hits.get("hits") or [])
        return self._total(hits, len(docs)), docs

    async def dsl_search(
        self,
        index: str,
        query: Dict[str, Any],
        time_range: Dict[str, Any],
        size: int,
        sort: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[int, List[Dict[str, Any]]]:
        """``POST /<index>/_search`` with a query DSL ``query``, in ``time_range``,
        in ``sort`` order when given."""
        request: Dict[str, Any] = {
            "size": size,
            "track_total_hits": True,
            "query": {"bool": {"must": [query], "filter": [{"range": time_range}]}},
        }
        if sort:
            request["sort"] = sort
        body = await self._rule_post(f"/{validate_index(index)}/_search", request)
        hits = body.get("hits") or {}
        docs = list(hits.get("hits") or [])
        return self._total(hits, len(docs)), docs

    async def alerts_per_rule_id_per_day(
        self, index: str, days: int, size: int
    ) -> Dict[str, Any]:
        """Alerts per ``rule.id`` per UTC day in ``index`` (e.g. ``wazuh-alerts-*``)
        since ``days`` - 1 days ago midnight: one size-0 search on the indexer.
        Returns the ``rules`` terms aggregation, shaped as
        :meth:`alerts_per_rule_per_day`'s plus ``failed`` (as :meth:`terms_since`'s);
        a missing index reads as no alerts, any other failure raises."""
        resp = await self.es_client.post(
            f"/{validate_index(index)}/_search",
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
            json={
                "size": 0,
                "track_total_hits": False,
                "query": {"range": {"@timestamp": {"gte": f"now-{int(days) - 1}d/d"}}},
                "aggs": {
                    "rules": {
                        "terms": {"field": "rule.id", "size": size},
                        "aggs": {
                            "days": {
                                "date_histogram": {
                                    "field": "@timestamp",
                                    "calendar_interval": "1d",
                                    "time_zone": "UTC",
                                    "min_doc_count": 1,
                                }
                            }
                        },
                    }
                },
            },
        )
        if resp.is_error:  # the indexer's own message says why, e.g. too many buckets
            raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:500]}")
        body = resp.json()
        failed = _partial(body)
        # No index matched: no aggregation, and no alerts.
        agg = (body.get("aggregations") or {}).get("rules") or {"buckets": []}
        return {**agg, "failed": failed}

    async def field_caps(self, index: str, fields: List[str]) -> set:
        """Which of ``fields`` the mapping of ``index`` has. Metadata, not a search."""
        return set(await self.field_types(index, fields))

    async def field_types(self, index: str, fields: List[str]) -> Dict[str, List[str]]:
        """Each field ``fields`` (patterns allowed) matches in ``index``, with its
        mapped types. From ``_field_caps``: no document is read."""
        resp = await self.es_client.get(
            f"/{validate_index(index)}/_field_caps",
            params={
                "fields": ",".join(fields),
                "ignore_unavailable": "true",
                "allow_no_indices": "true",
            },
        )
        resp.raise_for_status()
        caps = resp.json().get("fields") or {}
        return {name: sorted(types) for name, types in caps.items()}

    async def unreadable(self, patterns: List[str]) -> List[str]:
        """Which of ``patterns`` this user lacks ``read`` on, from
        ``_security/user/_has_privileges`` (any user may ask for itself).
        Exclusions and remote-cluster patterns are skipped. Metadata, not a
        search; raises when security is off or the call fails."""
        names = [p for p in patterns if not p.startswith("-") and ":" not in p]
        if not names:
            return []
        resp = await self.es_client.post(
            "/_security/user/_has_privileges",
            json={"index": [{"names": names, "privileges": ["read"]}]},
        )
        resp.raise_for_status()
        index = resp.json().get("index") or {}
        return [p for p in names if not (index.get(p) or {}).get("read", False)]

    async def indices_matching(
        self, index: str, expand_wildcards: Optional[str] = None
    ) -> List[str]:
        """The concrete indices ``index`` (comma-joined patterns) resolves to.

        Uses ``_field_caps``, which needs only ``read`` (``_cat/indices`` needs
        ``monitor``). Metadata, not a search. ``expand_wildcards`` (e.g.
        ``open,hidden``) overrides Elasticsearch's default of open, non-hidden.
        """
        params = {
            "fields": "@timestamp",
            "ignore_unavailable": "true",
            "allow_no_indices": "true",
        }
        if expand_wildcards:
            params["expand_wildcards"] = expand_wildcards
        resp = await self.es_client.get(
            f"/{validate_index(index)}/_field_caps", params=params
        )
        resp.raise_for_status()
        return list(resp.json().get("indices") or [])

    async def readable_patterns(self) -> List[str]:
        """The index patterns this user's roles grant ``read`` (or ``all``) on,
        from ``_security/user/_privileges`` (any user may ask for itself)."""
        resp = await self.es_client.get("/_security/user/_privileges")
        resp.raise_for_status()
        out: List[str] = []
        for grant in resp.json().get("indices") or []:
            if {"read", "all"} & set(grant.get("privileges") or []):
                names = grant.get("names") or []
                for n in [names] if isinstance(names, str) else names:
                    if n not in out:
                        out.append(n)
        return out

    async def forbidden_hint(
        self, exc: Optional[BaseException], index: str
    ) -> Optional[str]:
        """Vigil's own wording for a search 403 on a name this user can't read.

        Elasticsearch answers 403 for any name outside the user's grants
        whether or not it exists, so its "unauthorized" text misleads on a
        mistyped name. Returns None (keep Elasticsearch's text) when the error
        is something else, the name is readable, or any metadata call fails.
        """
        if not (
            isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code == 403
        ):
            return None
        try:
            err = exc.response.json().get("error") or {}
            if not isinstance(err, dict) or err.get("type") != "security_exception":
                return None
            parts = [p.strip() for p in index.split(",") if p.strip()]
            missing = await self.unreadable(parts)
            if not missing:
                return None  # some other privilege failure: keep ES's text
            patterns = await self.readable_patterns()
            # Hidden indices (alert backing indices) only resolve when asked for.
            valid = []
            for p in patterns:
                try:
                    valid.append(validate_index(p))
                except ValueError:
                    pass
            names = (
                await self.indices_matching(",".join(valid), "open,hidden")
                if valid
                else []
            )
            candidates = sorted(set(names) | {p for p in patterns if "*" not in p})
            near: List[str] = []
            for m in missing:
                for c in difflib.get_close_matches(m, candidates, n=3, cutoff=0.6):
                    if c not in near:
                        near.append(c)
        except Exception as e:
            logger.debug(f"403 hint lookup failed, keeping Elasticsearch's text: {e}")
            return None
        msg = (
            f"403: no index this user can read matches {', '.join(missing)}. "
            "Elasticsearch answers 403 for any name outside the user's grants, "
            "whether or not an index by that name exists, so the name is either "
            "wrong or not covered by the user's role."
        )
        if near:
            msg += f" Did you mean: {', '.join(near)}?"
        if patterns:
            msg += f" Readable index patterns: {', '.join(patterns)}."
        return msg

    async def get_data_view(self, data_view_id: str) -> Dict[str, Any]:
        """A Kibana data view (its ``title`` holds the index patterns). Read-only."""
        resp = await self.kibana_client.get(
            f"/api/data_views/data_view/{quote(data_view_id, safe='')}"
        )
        resp.raise_for_status()
        return resp.json().get("data_view") or {}

    async def get_indices(self) -> Optional[List[str]]:
        """List available indices, or None with the error in ``last_indices_error``."""
        client = self.es_client
        self.last_indices_error: Optional[str] = None
        try:
            resp = await client.get("/_cat/indices?format=json")
            resp.raise_for_status()
            return [idx["index"] for idx in resp.json() if "index" in idx]
        except Exception as exc:
            logger.error(f"Error listing indices: {exc}")
            self.last_indices_error = f"{type(exc).__name__}: {exc}"
            return None

    # ------------------------------------------------------------------
    # Kibana Security — Detections (alerts)
    # ------------------------------------------------------------------

    async def fetch_detection_alerts(
        self,
        query: Optional[Dict[str, Any]] = None,
        size: int = 100,
        sort_field: str = "@timestamp",
        sort_order: str = "desc",
    ) -> Optional[Dict[str, Any]]:
        """Fetch detection alerts via the Kibana Detections API."""
        body: Dict[str, Any] = {
            "query": query or {"match_all": {}},
            "size": size,
            "sort": [{sort_field: {"order": sort_order}}],
        }
        client = self.kibana_client
        self.last_search_error = None
        try:
            resp = await client.post("/api/detection_engine/signals/search", json=body)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            logger.error(f"Error fetching detection alerts: {exc}")
            self.last_search_error = exc
            return None

    async def alerts_per_rule_per_day(
        self, rule_ids: List[str], days: int, size: int
    ) -> Dict[str, Any]:
        """Alert counts per rule_id per UTC day since ``days`` - 1 days ago midnight:
        one size-0 search through Kibana's signals route, building blocks excluded.
        Returns the ``rules`` terms aggregation; any failure raises."""
        resp = await self.kibana_client.post(
            "/api/detection_engine/signals/search",
            json={
                "size": 0,
                "track_total_hits": False,
                "query": {
                    "bool": {
                        "filter": [
                            {
                                "range": {
                                    "@timestamp": {"gte": f"now-{int(days) - 1}d/d"}
                                }
                            }
                        ],
                        "must_not": [
                            {"exists": {"field": "kibana.alert.building_block_type"}}
                        ],
                    }
                },
                "aggs": {
                    "rules": {
                        "terms": {
                            "field": "kibana.alert.rule.rule_id",
                            "include": rule_ids,
                            "size": size,
                        },
                        "aggs": {
                            "days": {
                                "date_histogram": {
                                    "field": "@timestamp",
                                    "calendar_interval": "1d",
                                    "time_zone": "UTC",
                                    "min_doc_count": 1,
                                }
                            }
                        },
                    }
                },
            },
        )
        if resp.is_error:  # Kibana's own message says why, e.g. too many buckets
            raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:500]}")
        body = resp.json()
        if (body.get("_shards") or {}).get("failed"):
            raise RuntimeError(f"shard failures: {body['_shards'].get('failures')}")
        rules = (body.get("aggregations") or {}).get("rules")
        if rules is None:
            raise RuntimeError("the response has no rules aggregation")
        return rules

    async def list_detection_rules(self, per_page: int = 100) -> List[Dict[str, Any]]:
        """Every detection engine rule, paged through ``_find``. Read-only.

        Raises unless the list is whole: as many rules as the response's
        ``total``, no ``rule_id`` twice. A caller treating a short list as
        complete would read the missing rules as deleted.
        """
        rules: List[Dict[str, Any]] = []
        total: Optional[int] = None
        page = 1
        while total is None or len(rules) < total:
            resp = await self.kibana_client.get(
                "/api/detection_engine/rules/_find",
                params={
                    "page": page,
                    "per_page": per_page,
                    # created_at ascending: a rule added mid-list lands last.
                    "sort_field": "created_at",
                    "sort_order": "asc",
                },
            )
            resp.raise_for_status()
            body = resp.json()
            data = body.get("data") or []
            if total is None:
                total = int(body.get("total") or 0)
            elif int(body.get("total") or 0) != total:
                raise RuntimeError("rule count changed while paging _find")
            if not data:
                break
            rules.extend(data)
            page += 1
        if len(rules) != total:
            raise RuntimeError(f"_find listed {len(rules)} rules of total {total}")
        ids = [rule.get("rule_id") for rule in rules]
        if None in ids or len(set(ids)) != len(ids):
            raise RuntimeError("_find listed a rule_id twice, or a rule without one")
        return rules

    async def update_alert_status(
        self,
        signal_ids: List[str],
        status: str,
    ) -> int:
        """Post an alert status. Returns the HTTP status.

        Timeouts and connection errors propagate. A 4xx stays a status code
        so the caller can tell it from a transport failure.
        """
        body: Dict[str, Any] = {
            "signal_ids": signal_ids,
            "status": status,
        }
        resp = await self.kibana_client.post(
            "/api/detection_engine/signals/status", json=body
        )
        if resp.is_success:
            logger.info(f"Updated {len(signal_ids)} alerts to status '{status}'")
        else:
            logger.error("Error updating alert status: HTTP %s", resp.status_code)
        return resp.status_code

    # ------------------------------------------------------------------
    # Kibana Security — Cases
    # ------------------------------------------------------------------

    async def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        """Get a Kibana Security case by ID."""
        try:
            resp = await self.kibana_client.get(f"/api/cases/{case_id}")
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            logger.error(f"Error fetching case {case_id}: {exc}")
            return None
