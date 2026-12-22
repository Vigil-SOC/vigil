"""OpenSearch API service for SIEM integration.

OpenSearch is a fork of Elasticsearch 7.10, so the search surface used here
(``_search``, ``_cat/indices``, the query DSL) is the one the Elastic client
uses. The differences are in auth and in the SIEM layer: open-source
OpenSearch has no API-key auth (its security plugin authenticates users with
basic auth), and there is no Kibana detection engine — detections come from
the Security Analytics plugin, whose findings are ordinary documents in
``.opensearch-sap-*-findings-*`` indices and are read with plain searches.
"""

import asyncio
import hashlib
import logging
from typing import Any, Dict, List, Mapping, Optional, Tuple

import httpx

from core.federation.error_kind import kind_of
from core.integrations._base.proxy import integration_proxy
from core.integrations._base.search_params import multi_match_query, validate_index
from core.integrations._base.tls import tls_verify
from core.platform.url_safety import guard_request_async

logger = logging.getLogger(__name__)

# Where log and IOC searches look unless told otherwise: every index but the
# hidden system ones. index_pattern is the findings pattern, whose documents
# are identifiers only and carry no ``@timestamp``.
LOG_INDICES = "*,-.*"


class SigV4(httpx.Auth):
    """SigV4 for an Amazon OpenSearch Service domain (service ``es``). Each request
    takes the card's session's current frozen credentials, so they refresh."""

    requires_request_body = True

    def __init__(self, config: Mapping[str, Any], region: str):
        self.config = config
        self.region = region
        self._session: Any = None
        self._files: Any = None

    def _credentials(self) -> Any:
        from botocore.exceptions import NoCredentialsError

        from core.integrations._base import aws

        # Built on first use (it may call AWS), and again when the runner
        # replaces the shared files the base chain read.
        files = aws.chain_files()
        if self._session is None or files != self._files:
            self._session = aws.session_for(self.config, "vigil-opensearch")
            self._files = files
        creds = self._session.get_credentials()
        if creds is None:
            raise NoCredentialsError()
        return creds.get_frozen_credentials()  # refreshes (STS, CreateSession) when due

    def _sign(self, request: httpx.Request, creds: Any) -> None:
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest

        body = request.content
        # Only these are signed: a proxy may rewrite the rest.
        headers = {"X-Amz-Content-SHA256": hashlib.sha256(body).hexdigest()}
        if "Content-Type" in request.headers:
            headers["Content-Type"] = request.headers["Content-Type"]
        signed = AWSRequest(
            method=request.method, url=str(request.url), data=body, headers=headers
        )
        SigV4Auth(creds, "es", self.region).add_auth(signed)
        for name in (
            "Authorization",
            "X-Amz-Date",
            "X-Amz-Security-Token",
            "X-Amz-Content-SHA256",
        ):
            if name in signed.headers:
                request.headers[name] = signed.headers[name]

    def sync_auth_flow(self, request):
        self._sign(request, self._credentials())
        yield request

    async def async_auth_flow(self, request):
        # A refresh is a blocking AWS call.
        self._sign(request, await asyncio.to_thread(self._credentials))
        yield request


def service_for(config: Mapping[str, Any], **kwargs: Any) -> "OpenSearchService":
    """The service a resolved card describes, in its ``auth_mode``."""
    from core.integrations.opensearch.descriptor import signs

    aws_mode = signs(config)
    verify = True if config.get("verify_ssl") is None else config["verify_ssl"]
    return OpenSearchService(
        opensearch_url=config["opensearch_url"],
        dashboards_url=config.get("dashboards_url"),
        # A login saved before the card moved to an AWS mode is never sent.
        username=None if aws_mode else config.get("username"),
        password=None if aws_mode else config.get("password"),
        verify_ssl=verify,
        index_pattern=config.get("index_pattern") or ".opensearch-sap-*-findings-*",
        ca_cert_path=config.get("ca_cert_path"),
        aws_config=config,
        **kwargs,
    )


def _aws_failure(exc: BaseException) -> Optional[str]:
    """A credential failure, by AWS's error code or the exception's type, never its text."""
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

    if isinstance(exc, NoCredentialsError):
        return "No AWS credentials found on this host"
    if isinstance(exc, ClientError):
        status = (exc.response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
        code = (exc.response.get("Error") or {}).get("Code") or "no error code"
        who = {
            "AssumeRole": "AWS STS refused to assume role_arn",
            "CreateSession": "IAM Roles Anywhere refused the certificate or role",
        }.get(exc.operation_name, "AWS refused the credentials")
        return f"{who} (HTTP {status}, {code})"
    if isinstance(exc, BotoCoreError):
        return f"Could not get AWS credentials ({type(exc).__name__})"
    return None


class OpenSearchService:
    """Service for interacting with OpenSearch and OpenSearch Dashboards."""

    def __init__(
        self,
        opensearch_url: str,
        dashboards_url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        verify_ssl: bool = True,
        index_pattern: str = ".opensearch-sap-*-findings-*",
        ca_cert_path: Optional[str] = None,
        timeout: float = 30.0,
        aws_config: Optional[Mapping[str, Any]] = None,
    ):
        self.opensearch_url = opensearch_url.rstrip("/")
        self.dashboards_url = (dashboards_url or "").rstrip("/") or None
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self.index_pattern = index_pattern
        self.ca_cert_path = ca_cert_path or None
        self.timeout = timeout
        # The card when its auth_mode signs with AWS; None for Basic or no auth.
        from core.integrations.opensearch.descriptor import BASIC, auth_mode, signs

        mode = auth_mode(aws_config or {})
        if mode != BASIC and not signs(aws_config or {}):
            raise ValueError(
                f"auth_mode {mode!r} is not basic, iam_role or roles_anywhere"
            )
        self.aws_config = aws_config if mode != BASIC else None

        self._client: Optional[httpx.AsyncClient] = None
        # The exception behind the last search that returned None, so a caller
        # that raises can chain it and the failure keeps its type.
        self.last_search_error: Optional[BaseException] = None
        self._dashboards_client: Optional[httpx.AsyncClient] = None

    # ------------------------------------------------------------------
    # Client lifecycle
    # ------------------------------------------------------------------

    def _auth(self) -> Optional[httpx.BasicAuth]:
        if self.username and self.password:
            return httpx.BasicAuth(self.username, self.password)
        return None

    def _domain_auth(self) -> Optional[httpx.Auth]:
        """SigV4 in the AWS modes, else Basic (or none)."""
        if not self.aws_config:
            return self._auth()
        region = self.aws_config.get("region")
        if not region:
            raise ValueError("region is required to sign requests to the domain")
        return SigV4(self.aws_config, region)

    def _build_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.opensearch_url,
            headers={"Content-Type": "application/json"},
            auth=self._domain_auth(),
            # Never unverified TLS with AWS credentials.
            verify=tls_verify(
                self.verify_ssl or bool(self.aws_config), self.ca_cert_path
            ),
            proxy=integration_proxy("opensearch"),
            event_hooks={"request": [guard_request_async]},
            timeout=self.timeout,
        )

    def _build_dashboards_client(self) -> httpx.AsyncClient:
        if not self.dashboards_url:
            raise ValueError(
                "dashboards_url is required for OpenSearch Dashboards API calls"
            )
        return httpx.AsyncClient(
            base_url=self.dashboards_url,
            headers={"Content-Type": "application/json", "osd-xsrf": "true"},
            auth=self._auth(),
            verify=tls_verify(self.verify_ssl, self.ca_cert_path),
            proxy=integration_proxy("opensearch"),
            event_hooks={"request": [guard_request_async]},
            timeout=self.timeout,
        )

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = self._build_client()
        return self._client

    @property
    def dashboards_client(self) -> httpx.AsyncClient:
        if self._dashboards_client is None or self._dashboards_client.is_closed:
            self._dashboards_client = self._build_dashboards_client()
        return self._dashboards_client

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
        if self._dashboards_client and not self._dashboards_client.is_closed:
            await self._dashboards_client.aclose()

    # ------------------------------------------------------------------
    # Connection test
    # ------------------------------------------------------------------

    async def test_connection(self) -> Tuple[bool, str]:
        """Test connectivity to OpenSearch (and Dashboards if configured)."""
        try:
            resp = await self.client.get("/")
            resp.raise_for_status()
            info = resp.json()
            version = info.get("version", {}).get("number", "unknown")
            cluster = info.get("cluster_name", "unknown")
            msg = f"Connected to OpenSearch {version} (cluster: {cluster})"

            # Dashboards takes Basic or nothing, never the domain's AWS credentials.
            if self.dashboards_url and not self.aws_config:
                db_resp = await self.dashboards_client.get("/api/status")
                db_resp.raise_for_status()
                db_info = db_resp.json()
                db_version = db_info.get("version", {}).get("number", "unknown")
                msg += f"; OpenSearch Dashboards {db_version}"

            logger.info(msg)
            return True, msg

        except httpx.HTTPStatusError as exc:
            # A domain's refusal names the principal and its policy: the status only.
            err = f"HTTP {exc.response.status_code}"
            if not self.aws_config:
                err += f": {exc.response.text[:200]}"
            logger.error(f"OpenSearch connection test failed: {err}")
            return False, err, kind_of(exc)
        except Exception as exc:
            if self.aws_config and (why := _aws_failure(exc)):
                logger.error(f"OpenSearch connection test failed: {why}")
                return False, why, kind_of(exc)
            logger.error(f"OpenSearch connection test error: {exc}")
            return False, str(exc), kind_of(exc)

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------

    async def search(
        self,
        query: Dict[str, Any],
        index: Optional[str] = None,
        size: int = 100,
        sort: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[Dict[str, Any]]:
        """Run an OpenSearch query and return the raw response body.

        A failed request returns None, but a client that cannot be built (an
        unusable CA path) or an invalid index name raises, so the caller
        reports why.
        """
        target = validate_index(index or self.index_pattern)
        body: Dict[str, Any] = {"query": query, "size": size}
        if sort:
            body["sort"] = sort
        client = self.client
        self.last_search_error = None
        try:
            resp = await client.post(f"/{target}/_search", json=body)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            logger.error(f"OpenSearch search error: {exc}")
            self.last_search_error = exc
            return None

    async def search_by_ip(
        self, ip: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query=multi_match_query(ip, ["*"], hours),
            index=index or LOG_INDICES,
        )

    async def search_by_hash(
        self, file_hash: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query=multi_match_query(file_hash, ["*"], hours),
            index=index or LOG_INDICES,
        )

    async def search_by_username(
        self, username: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query=multi_match_query(
                username,
                ["user.name", "user.id", "winlog.event_data.TargetUserName"],
                hours,
            ),
            index=index or LOG_INDICES,
        )

    async def search_by_hostname(
        self, hostname: str, index: Optional[str] = None, hours: int = 24
    ) -> Optional[Dict[str, Any]]:
        return await self.search(
            query=multi_match_query(
                hostname,
                [
                    "host.name",
                    "host.hostname",
                    "agent.hostname",
                    "agent.name",
                    "wazuh.agent.name",  # Wazuh 5 (wazuh-findings-v5-*)
                ],
                hours,
            ),
            index=index or LOG_INDICES,
        )

    async def get_indices(self) -> Optional[List[str]]:
        """List available indices."""
        client = self.client
        try:
            resp = await client.get("/_cat/indices?format=json")
            resp.raise_for_status()
            return [idx["index"] for idx in resp.json() if "index" in idx]
        except Exception as exc:
            logger.error(f"Error listing indices: {exc}")
            return None
