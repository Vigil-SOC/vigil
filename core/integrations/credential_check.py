"""One read-only check that a saved integration's URL and credentials work.

The MCP probe behind "Test" only shows that a server answered. A server starts
and lists its tools whatever it is pointed at, so a wrong password or an
unreachable URL still read as Good. This logs in with the saved settings and
makes one small read, and nothing else: the server's own info endpoint, a
list of at most one alert, or one fixed read-only MCP call. Nothing is written
to the external system.

Each source that federation pulls alerts from has a direct check, built on the
client and credentials its adapter uses, and so do Palo Alto, agentgateway
Tetragon and Coraza, whose Tests read the setup a block needs, and GitHub, read with the token
``github_auth`` hands every GitHub caller. Anything else with a read-only call
is one row in ``_READ_ONLY``: a fixed tool and fixed arguments, called through
``execute_mcp_tool``. An integration with a federation adapter and neither
gets ``_adapter_fetch``: the adapter's own first fetch of at most one item.
An id in ``_NO_READ_ONLY``, or a fixed call with no credential saved, is not
checked: Test says so and stores nothing, and the judge does not withhold
readiness. Anything left returns ``None``, and the test stays what the MCP
probe said.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Mapping, Optional, Tuple, Union

import httpx

from core.federation.error_kind import kind_of
from core.integrations._base.config import missing, resolve
from core.integrations._base.descriptor import TaxiiFeed
from core.integrations._base.proxy import integration_proxy
from core.integrations.agentgateway.descriptor import AGENTGATEWAY
from core.integrations.amazon_security_lake.descriptor import AMAZON_SECURITY_LAKE
from core.integrations.aws_mcp.descriptor import AWS_MCP
from core.integrations.aws_security_hub.descriptor import AWS_SECURITY_HUB
from core.integrations.azure_sentinel.descriptor import AZURE_SENTINEL
from core.integrations.caldera.descriptor import CALDERA
from core.integrations.cloudforce_one.descriptor import CLOUDFORCE_ONE
from core.integrations.coraza.descriptor import CORAZA
from core.integrations.crowdstrike.descriptor import CROWDSTRIKE
from core.integrations.elastic.descriptor import ELASTIC
from core.integrations.http_feed.descriptor import HTTP_FEED
from core.integrations.metrics_endpoint.descriptor import METRICS_ENDPOINT
from core.integrations.microsoft_defender.descriptor import MICROSOFT_DEFENDER
from core.integrations.opencti.descriptor import OPENCTI, OPENCTI_REQUIRED
from core.integrations.opensearch.descriptor import OPENSEARCH
from core.integrations.palo_alto.descriptor import PALO_ALTO
from core.integrations.rss.descriptor import RSS
from core.integrations.splunk.descriptor import SPLUNK
from core.integrations.sqs_relay.descriptor import SQS_RELAY
from core.integrations.strix.descriptor import STRIX
from core.integrations.tetragon.descriptor import TETRAGON
from core.integrations.wazuh.descriptor import WAZUH, WAZUH_REQUIRED
from core.platform.url_safety import destination_refusal

logger = logging.getLogger(__name__)

# (success, one line safe to show: never a secret) and, on a failure, the
# error kind when one can be named without reading the vendor's text.
Outcome = Tuple[bool, str] | Tuple[bool, str, str]


def failed(
    message: str,
    *,
    exc: Optional[BaseException] = None,
    status: Optional[int] = None,
    kind: Optional[str] = None,
) -> Outcome:
    """A failed check, carrying the kind ``error_kind`` would assign."""
    return False, message, kind if kind is not None else kind_of(exc, status)


@dataclass(frozen=True)
class NotChecked:
    """The check did not run. ``reason`` is one fixed line, safe to show."""

    reason: str


Check = Union[Outcome, NotChecked]

# No network call exists, so Test and the health judge say so instead of
# "no real check". #4872 adds ids here; the reason is the judge's text.
_NO_READ_ONLY: Dict[str, str] = {
    "url-analysis": "no read-only call exists",
    # The only tool each lists writes (teams_send_alert, atomic_red_team_execute).
    "microsoft-teams": "no read-only call exists",
    "atomic-red-team": "no read-only call exists",
}

# A fixed call with no saved credential is the same outcome. Jira signs in
# through Atlassian's OAuth, not the stored api_token.
_NO_CREDENTIAL_UNCHECKED = frozenset(
    {
        "sentinelone",
        "carbon-black",
        "okta",
        "netbox",
        "azure-ad",
        "cloudflare",
        "slack",
        "pagerduty",
        "vstrike",
    }
)

# A public address and an empty file. Lookups of these prove the credential
# without asking about a customer indicator.
_BENIGN_IP = "8.8.8.8"
_BENIGN_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# The UI's Test request gives up after 15 s and the MCP probe runs first, so
# the answer is not waited for longer than this. A sync client keeps running in
# its worker thread after it, until its own timeouts end it: hence the short
# per-request timeouts and no retries below.
CHECK_TIMEOUT = 10.0
_REQUEST_TIMEOUT = 5.0

# Defender alerts come from Graph alerts_v2; machine reads and isolation stay
# on the Defender for Endpoint API. Each host is also its token audience.
_GRAPH = "https://graph.microsoft.com"
_DEFENDER_API = "https://api.securitycenter.microsoft.com"

_AADSTS = re.compile(r"AADSTS\d+")


def _absent(names: Tuple[str, ...]) -> Outcome:
    return False, f"Missing {', '.join(names)}"


def _half_set(config: Mapping[str, Any], *names: str) -> Tuple[str, ...]:
    """The empty ones of fields that only work together, once one is set."""
    absent = missing(config, *names)
    return absent if len(absent) < len(names) else ()


async def _splunk(iid: Optional[str] = None) -> Outcome:
    from core.integrations.splunk.client import service_from
    from core.integrations.splunk.descriptor import splunk_missing

    config = resolve(SPLUNK, iid)
    absent = splunk_missing(config)
    if {"username", "password"} <= set(absent):
        return False, f"Missing {', '.join(absent)} (or a token)"
    if absent:
        return _absent(absent)
    service = service_from(config, iid or SPLUNK.id)
    try:
        # sync client: login (none with a token), then GET /services/server/info
        return await asyncio.to_thread(service.test_connection)
    finally:
        if service._session is not None:
            service._session.close()


async def _elastic(iid: Optional[str] = None) -> Outcome:
    from core.integrations.elastic.client import ElasticService

    config = resolve(ELASTIC, iid)
    if missing(config, "elasticsearch_url"):
        return _absent(("elasticsearch_url",))
    verify = True if config.get("verify_ssl") is None else config["verify_ssl"]
    service = ElasticService(
        elasticsearch_url=config["elasticsearch_url"],
        kibana_url=config.get("kibana_url"),
        api_key=config.get("api_key"),
        username=config.get("username"),
        password=config.get("password"),
        verify_ssl=verify,
        ca_cert_path=config.get("ca_cert_path"),
    )
    try:
        # GET / on Elasticsearch (and /api/status on Kibana when one is set)
        return await service.test_connection()
    finally:
        await service.close()


async def _opensearch(iid: Optional[str] = None) -> Outcome:
    from core.integrations._base import aws
    from core.integrations.opensearch.client import service_for
    from core.integrations.opensearch.descriptor import auth_mode, field_refusal, signs

    config = resolve(OPENSEARCH, iid)
    if missing(config, "opensearch_url"):
        return _absent(("opensearch_url",))
    if why := field_refusal("auth_mode", auth_mode(config)):
        return False, f"auth_mode {why}", "config"
    if signs(config):
        # The signing region cannot be guessed from the domain's URL.
        if missing(config, "region"):
            return _absent(("region",))
        if why := aws.setup_refusal(config):
            return False, why, "config"
    # A cluster without the security plugin takes no login; half of one is a
    # mistake that would otherwise read as an anonymous 401.
    elif absent := _half_set(config, "username", "password"):
        return _absent(absent)
    service = service_for(config, timeout=_REQUEST_TIMEOUT)
    try:
        # GET / on OpenSearch (and /api/status on Dashboards when one is set)
        return await service.test_connection()
    finally:
        await service.close()


async def _wazuh(iid: Optional[str] = None) -> Outcome:
    from core.integrations.wazuh.client import WazuhService

    config = resolve(WAZUH, iid)
    absent = missing(config, *WAZUH_REQUIRED)
    if absent:
        return _absent(absent)
    verify = True if config.get("verify_ssl") is None else config["verify_ssl"]
    service = WazuhService(
        api_url=config["api_url"],
        username=config["username"],
        password=config["password"],
        verify_ssl=verify,
        ca_cert_path=config.get("ca_cert_path"),
        timeout=_REQUEST_TIMEOUT,
    )
    try:
        # JWT login, then GET / on the manager API. A 401 and a connect error
        # come back as their own messages.
        outcome = await service.test_connection()
    finally:
        await service.close()
    if not outcome[0]:
        return outcome
    # Optional: the indexer's vulnerability index (#5915). Never a failure.
    from core.integrations.wazuh.vulnerabilities import probe

    return (
        True,
        f"{outcome[1]}; {await asyncio.to_thread(probe, config, _REQUEST_TIMEOUT)}",
    )


async def _opencti(iid: Optional[str] = None) -> Outcome:
    from core.integrations.opencti.client import OpenCTIService

    config = resolve(OPENCTI, iid)
    absent = missing(config, *OPENCTI_REQUIRED)
    if absent:
        return _absent(absent)
    verify = True if config.get("verify_ssl") is None else config["verify_ssl"]
    service = OpenCTIService(
        url=config["url"],
        api_token=config["api_token"],
        verify_ssl=verify,
        ca_cert_path=config.get("ca_cert_path"),
        timeout=_REQUEST_TIMEOUT,
    )
    try:
        # me { name } with the token: a bad token and a wrong URL differ.
        outcome = await service.test_connection()
    finally:
        await service.close()
    # The threat feed: the same declaration, verify and proxy the poller uses.
    feed = OPENCTI.taxii_feed(config)  # type: ignore[misc]
    if not outcome[0] or feed is None:
        return outcome
    taxii = await _taxii_check("OpenCTI", iid or OPENCTI.id, feed)
    if not taxii[0]:
        return taxii
    return True, f"{outcome[1]}; {taxii[1]}"


async def _sentinel(iid: Optional[str] = None) -> Outcome:
    config = resolve(AZURE_SENTINEL, iid)
    absent = missing(
        config,
        "tenant_id",
        "client_id",
        "client_secret",
        "subscription_id",
        "resource_group",
        "workspace_name",
    )
    if absent:
        return _absent(absent)
    try:
        from azure.core.exceptions import (
            AzureError,
            ClientAuthenticationError,
            HttpResponseError,
        )
        from azure.identity import ClientSecretCredential
        from azure.mgmt.securityinsight import SecurityInsights
    except ImportError:
        return False, (
            "Azure SDK not installed. Install: pip install "
            "azure-mgmt-securityinsight azure-identity"
        )

    # azure-core's defaults are 300 s to connect and to read, and 10 retries.
    pipeline = {
        "connection_timeout": _REQUEST_TIMEOUT,
        "read_timeout": _REQUEST_TIMEOUT,
        "retry_total": 0,
    }

    def read() -> None:
        # The client the Sentinel adapter builds, asked for one incident: a
        # token from Entra ID, then one read of the workspace.
        credential = ClientSecretCredential(
            tenant_id=config["tenant_id"],
            client_id=config["client_id"],
            client_secret=config["client_secret"],
            **pipeline,
        )
        client = SecurityInsights(credential, config["subscription_id"], **pipeline)
        try:
            incidents = client.incidents.list(
                resource_group_name=config["resource_group"],
                workspace_name=config["workspace_name"],
                top=1,
            )
            next(iter(incidents), None)
        finally:
            client.close()
            credential.close()

    try:
        await asyncio.to_thread(read)
    except HttpResponseError as exc:
        # Both messages name the app and tenant; only the codes are shown.
        if isinstance(exc, ClientAuthenticationError):
            aadsts = _AADSTS.search(str(exc))
            if aadsts:
                return failed(
                    "Microsoft Sentinel credential rejected by Entra ID "
                    f"({aadsts.group(0)})",
                    exc=exc,
                )
            if not exc.status_code:
                # azure-identity wraps a network failure the same way
                cause = type(exc.__cause__ or exc).__name__
                return failed(
                    f"Microsoft Sentinel could not get a token from Entra ID ({cause})",
                    exc=exc,
                )
        code = getattr(getattr(exc, "error", None), "code", None)
        detail = f"HTTP {exc.status_code}" + (f", {code}" if code else "")
        if exc.status_code == 404:
            return failed(
                f"Microsoft Sentinel workspace not found ({detail}); check "
                "subscription_id, resource_group and workspace_name",
                exc=exc,
            )
        return failed(f"Microsoft Sentinel refused the read ({detail})", exc=exc)
    except AzureError as exc:
        return failed(
            f"Microsoft Sentinel could not be reached ({type(exc).__name__})",
            exc=exc,
        )
    return True, f"Read incidents from workspace {config['workspace_name']}"


async def _security_hub(iid: Optional[str] = None) -> Outcome:
    from core.integrations._base import aws

    config = resolve(AWS_SECURITY_HUB, iid)
    mode = aws.auth_mode(config)
    if mode == aws.ACCESS_KEYS:
        # Half a pair or none: this mode never falls back to the chain.
        absent = missing(config, "access_key_id", "secret_access_key")
        if absent:
            return _absent(absent)
    elif why := aws.setup_refusal(config):
        return False, why, "config"
    try:
        from botocore.config import Config
        from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

        from core.integrations.aws_security_hub import client as hub
    except ImportError:
        return False, "boto3 not installed. Install: pip install boto3"

    region = hub.region(config)
    role_arn = mode != aws.ACCESS_KEYS and config.get("role_arn")

    def read() -> None:
        client = hub.session(config, iid).client(
            "securityhub",
            region_name=region,
            config=Config(
                connect_timeout=_REQUEST_TIMEOUT,
                read_timeout=_REQUEST_TIMEOUT,
                retries={"total_max_attempts": 1},
            ),
        )
        # the adapter's own call, for one finding
        client.get_findings(MaxResults=1)

    try:
        await asyncio.to_thread(read)
    except NoCredentialsError as exc:
        return failed("No AWS credentials found on this host", exc=exc)
    except ClientError as exc:
        # The code says what is wrong (UnrecognizedClientException,
        # AccessDeniedException, InvalidAccessException when the Hub is off);
        # a refused AssumeRole (a wrong External ID) is STS's, not the Hub's.
        error = exc.response.get("Error") or {}
        status = (exc.response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
        who = {
            "AssumeRole": "AWS STS refused to assume role_arn",
            "CreateSession": "IAM Roles Anywhere refused the certificate or role",
        }.get(exc.operation_name, "AWS Security Hub refused the read")
        return failed(
            f"{who} (HTTP {status}, {error.get('Code') or 'no error code'})",
            exc=exc,
        )
    except BotoCoreError as exc:
        return failed(
            f"AWS Security Hub in {region} could not be reached ({type(exc).__name__})",
            exc=exc,
        )
    except ValueError as exc:  # an auth_mode this build does not know
        return False, str(exc), "config"
    source = (
        ""
        if mode == aws.ACCESS_KEYS
        else (
            f" as {role_arn} through IAM Roles Anywhere"
            if mode == aws.ROLES_ANYWHERE
            else f" as {role_arn}" if role_arn else " (default AWS credentials)"
        )
    )
    return True, f"Read AWS Security Hub findings in {region}{source}"


async def _aws_mcp(iid: Optional[str] = None) -> Outcome:
    """The card's identity signs in: AWS's endpoint lists its tools whatever the
    credentials, so discovery alone proves nothing. GetCallerIdentity needs no
    IAM permission, and says nothing about what the identity may do."""
    from core.integrations._base import aws

    config = resolve(AWS_MCP, iid)
    mode = aws.auth_mode(config)
    if mode == aws.ACCESS_KEYS:
        absent = missing(config, "access_key_id", "secret_access_key")
        if absent:
            return _absent(absent)
    elif why := aws.setup_refusal(config):
        return False, why, "config"
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

    region = config.get("region") or "us-east-1"

    def whoami() -> str:
        sts = aws.session_for(config, f"vigil-{iid or AWS_MCP.id}").client(
            "sts",
            region_name=region,
            config=Config(
                connect_timeout=_REQUEST_TIMEOUT,
                read_timeout=_REQUEST_TIMEOUT,
                retries={"total_max_attempts": 1},
            ),
        )
        return sts.get_caller_identity()["Arn"]

    try:
        arn = await asyncio.to_thread(whoami)
    except NoCredentialsError as exc:
        return failed("No AWS credentials found on this host", exc=exc)
    except ClientError as exc:
        error = exc.response.get("Error") or {}
        status = (exc.response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
        who = {
            "AssumeRole": "AWS STS refused to assume role_arn",
            "CreateSession": "IAM Roles Anywhere refused the certificate or role",
        }.get(exc.operation_name, "AWS refused the credentials")
        return failed(
            f"{who} (HTTP {status}, {error.get('Code') or 'no error code'})",
            exc=exc,
        )
    except BotoCoreError as exc:
        return failed(f"AWS STS could not be reached ({type(exc).__name__})", exc=exc)
    except ValueError as exc:  # an auth_mode this build does not know
        return False, str(exc), "config"
    return True, f"Signed in to AWS as {arn}; IAM permissions are not checked"


def _env_keys() -> bool:
    import boto3

    # Only the chain's first link (method "env"): walking on would probe IMDS
    # twice, here and again in discovery.
    resolver = boto3.Session()._session.get_component("credential_provider")
    return resolver.get_provider("env").load() is not None


async def _security_lake(iid: Optional[str] = None) -> Outcome:
    from core.integrations._base import aws
    from core.integrations.amazon_security_lake import lake

    config = resolve(AMAZON_SECURITY_LAKE, iid)
    if why := aws.setup_refusal(config):
        return False, why, "config"
    # Static keys in this backend's environment win its chain and are never
    # forwarded to the server: whatever they can read, the server cannot.
    # Checked on the base chain, not the session a role_arn wraps as "assume-role".
    # Roles Anywhere never reads the chain.
    if aws.auth_mode(config) != aws.ROLES_ANYWHERE and await asyncio.to_thread(
        _env_keys
    ):
        return False, (
            "This backend signs in to AWS with static keys (AWS_ACCESS_KEY_ID), "
            "which the Security Lake server never receives: give it a role "
            "(instance role, IRSA, Pod Identity) or a mounted shared config"
        )
    # The server's own discovery, every region at once, inside CHECK_TIMEOUT. It
    # runs on this backend's AWS chain, which must match the runner's.
    found = await asyncio.to_thread(
        lake.discover, lambda: lake.build_session(config), CHECK_TIMEOUT - 2.5
    )
    return lake.summary(found, lake.parse_regions(config.get("allowed_regions")))


async def _sqs_relay(iid: Optional[str] = None) -> Outcome:
    """The consumer's own connect: GetQueueAttributes only, so no message is
    received, deleted or hidden. It runs on this backend's AWS chain, which
    must match the daemon's."""
    from botocore.config import Config

    from core.integrations.sqs_relay.client import connect, describe_exc
    from core.integrations.sqs_relay.fields import config_refusal

    config = resolve(SQS_RELAY, iid)
    if why := config_refusal(config):
        return False, why, "config"
    timeouts = Config(
        connect_timeout=_REQUEST_TIMEOUT,
        read_timeout=_REQUEST_TIMEOUT,
        retries={"total_max_attempts": 1},
    )
    try:
        _, visibility = await asyncio.to_thread(
            connect, iid or SQS_RELAY.id, config, timeouts
        )
    except Exception as exc:  # noqa: BLE001 - named by code, never its text
        return failed(f"Could not read the queue ({describe_exc(exc)})", exc=exc)
    from core.integrations._base import aws

    role = (
        " as the queue's role through IAM Roles Anywhere"
        if aws.auth_mode(config) == aws.ROLES_ANYWHERE
        else " as the queue's role" if config.get("role_arn") else ""
    )
    return (
        True,
        f"Read the queue's attributes{role} (visibility timeout {visibility} s)",
    )


async def _defender(iid: Optional[str] = None) -> Outcome:
    from core.integrations._base.aad_token import (
        TokenError,
        fetch_client_credentials_token,
    )

    config = resolve(MICROSOFT_DEFENDER, iid)
    absent = missing(config, "tenant_id", "client_id", "client_secret")
    if absent:
        return _absent(absent)

    tokens: dict = {}

    def probe(audience: str, path: str) -> httpx.Response:
        token = tokens[audience] = fetch_client_credentials_token(
            "Microsoft Defender",
            config["tenant_id"],
            config["client_id"],
            config["client_secret"],
            f"{audience}/.default",
            timeout=_REQUEST_TIMEOUT,
        )
        return httpx.get(
            f"{audience}{path}",
            headers={"Authorization": f"Bearer {token}"},
            params={"$top": 1},
            timeout=_REQUEST_TIMEOUT,
            follow_redirects=True,
        )

    # (API, host, path, permission it needs): alert collection, then the
    # machine reads containment and the estate counts use.
    probes = (
        (
            "Microsoft Graph",
            _GRAPH,
            "/v1.0/security/alerts_v2",
            "SecurityAlert.Read.All",
        ),
        ("Microsoft Defender API", _DEFENDER_API, "/api/machines", "Machine.Read.All"),
    )
    from core.integrations.microsoft_defender.vulnerabilities import probe as vuln_probe

    # Concurrently, so all three fit inside CHECK_TIMEOUT.
    vulns = asyncio.ensure_future(
        asyncio.to_thread(vuln_probe, dict(config), CHECK_TIMEOUT - 2.5)
    )
    answers = await asyncio.gather(
        *(asyncio.to_thread(probe, host, path) for _, host, path, _ in probes),
        return_exceptions=True,
    )
    failures: list = []
    for (api, _, _, permission), resp in zip(probes, answers):
        if isinstance(resp, TokenError):
            # Per audience: a tenant without Defender for Endpoint can still
            # get a Graph token.
            failures.append(failed(f"{api}: {resp}", exc=resp))
            continue
        if isinstance(resp, httpx.HTTPError):
            failures.append(
                failed(f"{api} could not be reached ({type(resp).__name__})", exc=resp)
            )
            continue
        if isinstance(resp, BaseException):
            raise resp
        if resp.status_code in (401, 403):
            failures.append(
                failed(
                    f"{api} refused the token (HTTP {resp.status_code}); the app "
                    f"needs the {permission} application permission, admin-consented",
                    status=resp.status_code,
                )
            )
        elif resp.status_code != 200:
            failures.append(
                failed(
                    f"{api} answered HTTP {resp.status_code}", status=resp.status_code
                )
            )
    if failures:
        vulns.cancel()
        # Each failure named; the first one's kind classifies the check.
        return False, "; ".join(f[1] for f in failures), failures[0][2]
    # Optional, never in ``failures``: the KEV refresh's vulnerability read (#5918).
    try:
        line = await vulns
    except Exception as exc:  # noqa: BLE001 - a probe never fails the check
        line = f"vulnerability read not checked: {type(exc).__name__}"
    return (
        True,
        f"Read Microsoft Defender alerts (Graph) and machines (Defender API); {line}; "
        f"{_defender_acts(tokens.get(_DEFENDER_API))}",
    )


def _defender_acts(token: Optional[str]) -> str:
    """Whether the Defender-audience token's ``roles`` grant the act
    permissions: read from its payload, unverified, with no call. Never a
    failure: an install that only reads stays Good."""
    try:
        payload = token.split(".")[1]
        padded = payload + "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
        roles = set(claims.get("roles") or [])
    except Exception:  # noqa: BLE001 - an opaque token just isn't read
        return "act permissions not read from the token"
    said = []
    for role, off in (
        ("Machine.Isolate", "no isolation"),
        ("Machine.CollectForensics", "no capture"),
    ):
        said.append(f"{role} present" if role in roles else f"{role} missing ({off})")
    return ", ".join(said)


async def _crowdstrike(iid: Optional[str] = None) -> Outcome:
    from core.integrations.crowdstrike.client import CrowdStrikeService

    config = resolve(CROWDSTRIKE, iid)
    absent = missing(config, "client_id", "client_secret")
    if absent:
        return _absent(absent)
    service = CrowdStrikeService(
        client_id=config["client_id"],
        client_secret=config["client_secret"],
        base_url=config.get("base_url") or "https://api.crowdstrike.com",
        timeout=_REQUEST_TIMEOUT,
    )

    from core.integrations.crowdstrike.vulnerabilities import probe as vuln_probe

    deadline = time.monotonic() + CHECK_TIMEOUT - 1

    def read() -> Outcome:
        # The adapter's token exchange, then its alerts ID query for one ID
        # and no product filter. HTTP 200, including an empty list, passes.
        # last_error is a status or a connection error, never the secret.
        if not service._ensure_authenticated():
            return failed(
                f"CrowdStrike {service.last_error or 'authentication failed'}",
                status=service.last_status,
            )
        if service._query_alert_ids(None, 1) is None:
            return failed(
                f"CrowdStrike {service.last_error}", status=service.last_status
            )
        # Optional: the KEV refresh's Spotlight read (#5918). Never a failure.
        left = max(deadline - time.monotonic(), 0.5)
        return True, f"Read CrowdStrike alerts; {vuln_probe(service, left)}"

    try:
        return await asyncio.to_thread(read)
    finally:
        service.session.close()


def _taxii_collections(feed: TaxiiFeed, proxy: Optional[str]) -> set:
    """Which of the feed's collection ids its TAXII 2.1 server lists.

    Discovery only: fetching a collection pages every object. Every request
    carries the short timeout and the feed's verify and proxy. Stops at the
    first API root that holds them all. Raises what taxii2client raises.
    """
    from taxii2client.v21 import Server

    from core.threat_intel.threat_feed_service import _BearerAuth, pin_taxii_session

    proxies = {"http": proxy, "https": proxy} if proxy else None

    def pin(session: Any) -> None:
        pin_taxii_session(
            session, feed.requests_verify, proxies, timeout=_REQUEST_TIMEOUT
        )

    wanted = set(feed.collection_ids)
    server = Server(str(feed.server_url), auth=_BearerAuth(str(feed.api_token)))
    roots: list = []
    found: set = set()
    try:
        pin(server._conn.session)
        roots = list(server.api_roots)
        for root in roots:
            # Each API root opens its own session.
            pin(root._conn.session)
            found.update(c.id for c in root.collections if c.id in wanted)
            if found >= wanted:
                break
        return found
    finally:
        server.close()
        for root in roots:
            root.close()


async def _taxii_check(name: str, integration_id: str, feed: TaxiiFeed) -> Outcome:
    """Look up every saved collection id; name each one the server lacks."""
    try:
        found = await asyncio.to_thread(
            _taxii_collections, feed, integration_proxy(integration_id)
        )
    except Exception as exc:  # noqa: BLE001
        # The class name only: the HTTP error names the URL it was given.
        logger.warning(
            "Credential check for %s TAXII failed (%s)",
            integration_id,
            type(exc).__name__,
        )
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status in (401, 403):
            return failed(f"{name} TAXII rejected the call", status=status, exc=exc)
        return failed(f"{name} TAXII could not be reached", status=status, exc=exc)
    unknown = [cid for cid in feed.collection_ids if cid not in found]
    if unknown:
        return False, f"{name} TAXII collection not found: {', '.join(unknown)}"
    return True, f"{name} TAXII listed {len(feed.collection_ids)} collection(s)"


async def _cloudforce_one(iid: Optional[str] = None) -> Outcome:
    # Same declaration the poller reads, so Test and the poll see one config.
    config = resolve(CLOUDFORCE_ONE, iid)
    feed = CLOUDFORCE_ONE.taxii_feed(config)  # type: ignore[misc]
    absent = missing(config, "api_token", "taxii_server_url")
    if feed is None:
        absent = (*absent, "collection_ids")
    if absent:
        return _absent(absent)
    return await _taxii_check("Cloudforce One", iid or CLOUDFORCE_ONE.id, feed)


async def _http_feed(iid: Optional[str] = None) -> Outcome:
    """The poller's own first fetch (``cursor=latest``): stores nothing."""
    from core.integrations.http_feed.adapter import FeedError, HTTPFeedAdapter

    config = resolve(HTTP_FEED, iid)
    absent = missing(config, "url", "token")
    if absent:
        return _absent(absent)
    try:
        await HTTPFeedAdapter(iid).fetch(cursor={}, max_items=1)
    except FeedError as exc:
        return failed(f"HTTP feed: {exc}", kind=exc.error_kind)
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in (401, 403):
            return failed("HTTP feed rejected the token", status=status, exc=exc)
        return failed(f"HTTP feed answered {status}", status=status, exc=exc)
    except httpx.HTTPError as exc:
        logger.warning("Credential check for %s failed (%s)", iid, type(exc).__name__)
        return failed("HTTP feed could not be reached", exc=exc)
    return True, "HTTP feed answered with contract 1"


# Caldera's shipped default red key (conf/default.yml): anyone can use it.
_CALDERA_DEFAULT_KEY = "ADMIN123"


async def _caldera(iid: Optional[str] = None) -> Check:
    """One list of agents. A saved key that is Caldera's shipped default reads
    failed: a reading only, never a refusal of the tools' calls."""
    config = resolve(CALDERA, iid)
    if missing(config, "url", "api_key"):
        return NotChecked("not checked: the integration is not configured")
    if config["api_key"].strip() == _CALDERA_DEFAULT_KEY:
        return failed(
            "The API key is Caldera's shipped default (ADMIN123); change "
            "api_key_red in Caldera's conf/local.yml and save the new key",
            kind="config",
        )
    url = f"{config['url'].strip().rstrip('/')}/api/v2/agents"
    if why := await asyncio.to_thread(destination_refusal, url):
        return failed(f"Caldera: {why}", kind="config")

    def read() -> httpx.Response:
        return httpx.get(
            url,
            headers={"KEY": config["api_key"].strip(), "Accept": "application/json"},
            timeout=_REQUEST_TIMEOUT,
        )

    try:
        resp = await asyncio.to_thread(read)
    except httpx.HTTPError as exc:
        logger.warning("Credential check for caldera failed (%s)", type(exc).__name__)
        return failed(f"Caldera could not be reached ({type(exc).__name__})", exc=exc)
    status = resp.status_code
    # Caldera sends an unauthenticated request to its login page.
    if status in (401, 403) or resp.is_redirect:
        return failed("Caldera rejected the API key", status=401)
    if resp.is_error:
        return failed(f"Caldera answered {status}", status=status)
    try:
        agents = resp.json()
    except ValueError:
        return failed("Caldera's answer was not JSON", kind="upstream")
    count = len(agents) if isinstance(agents, list) else 0
    return True, f"Caldera accepted the API key and lists {count} agent(s)"


async def _strix(iid: Optional[str] = None) -> Check:
    """``strix --version`` and the model in Bifrost's list: spends no tokens.
    Strix has no sign-in of its own, so there is no default credential."""
    config = resolve(STRIX, iid)
    if missing(config, "path"):
        return NotChecked("not checked: the integration is not configured")
    path = config["path"].strip()
    try:
        proc = await asyncio.create_subprocess_exec(
            path,
            "--version",
            # Not the backend's environment: a wrapper sees no key or password.
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},  # noqa: ENV001
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
    except OSError:
        return failed(f"Strix not found at {path}", kind="config")
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), _REQUEST_TIMEOUT)
    except asyncio.TimeoutError:
        proc.kill()
        return failed(f"{path} --version gave no answer", kind="config")
    version = out.decode(errors="replace").strip()[:80]
    if proc.returncode != 0:
        return failed(f"{path} --version exited {proc.returncode}", kind="config")
    model = (config.get("model") or "").strip()
    if not model:
        return failed(f"{version}; no model is set", kind="config")
    from core.config import get_settings

    try:
        resp = await asyncio.to_thread(
            httpx.get,
            get_settings().bifrost_url.rstrip("/") + "/v1/models",
            timeout=_REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        served = {m.get("id") for m in resp.json().get("data") or []}
    except (httpx.HTTPError, ValueError, AttributeError) as exc:
        return failed("Bifrost's model list could not be read", exc=exc)
    if model not in served:
        return failed(f"{version}; Bifrost does not serve {model}", kind="config")
    return True, f"{version}; Bifrost serves {model}"


async def _palo_alto(iid: Optional[str] = None) -> Outcome:
    """Reads the running config only: blocking works once a dynamic address
    group on the vigil-block tag is used by an enabled deny/drop rule, marking
    once one on vigil-mark is used by any enabled rule (#7597). Passes when
    either works; a site with no mark group reads as it always has."""
    from core.integrations.palo_alto import tool as pan

    config = resolve(PALO_ALTO, iid)
    absent = missing(config, "hostname", "api_key")
    if absent:
        return _absent(absent)
    api, verify = pan.endpoint(config)
    try:
        vsys, shared, reason, status = await asyncio.to_thread(
            pan.running_config, api, verify, config["api_key"], _REQUEST_TIMEOUT
        )
    except httpx.HTTPError as exc:
        return failed(f"Palo Alto could not be reached ({type(exc).__name__})", exc=exc)
    if reason:
        # A wrong key answers 403 or status="error": the key is rejected.
        return failed(f"Palo Alto rejected the call ({reason})", status=status)
    ok, detail = pan.block_setup(vsys, shared)
    marks, mark_detail, _ = pan.mark_setup(vsys, shared)
    if marks is None:
        if not ok:
            return False, f"Palo Alto cannot enforce a block: {detail}"
        return True, f"Palo Alto can block: {detail}"
    block = f"can block: {detail}" if ok else f"cannot block: {detail}"
    mark = f"can mark: {mark_detail}" if marks else f"cannot mark: {mark_detail}"
    if not ok and not marks:
        return (
            False,
            f"Palo Alto enforces neither a block nor a mark. It {block}; it {mark}",
        )
    return True, (
        f"Palo Alto {mark}; it {block}"
        if marks and not ok
        else f"Palo Alto {block}; it {mark}"
    )


async def _agentgateway(iid: Optional[str] = None) -> Outcome:
    """Reads Vigil's one AgentgatewayPolicy: a block can be written once it
    targets a Gateway, carries jwtAuthentication, denies, and holds only
    Vigil's own expressions (or the placeholder) and its own delay and
    directResponse."""
    from core.integrations.agentgateway import tool as agw

    config = resolve(AGENTGATEWAY, iid)
    absent = missing(config, *agw.REQUIRED)
    if absent:
        return _absent(absent)
    where = f"{config['namespace']}/{config['policy_name']}"
    try:
        policy, reason, status = await asyncio.to_thread(
            agw.get_policy, config, timeout=_REQUEST_TIMEOUT
        )
    except httpx.HTTPError as exc:
        return failed(
            f"agentgateway: the API server could not be reached ({type(exc).__name__})",
            exc=exc,
        )
    except (ValueError, OSError) as exc:
        return failed(f"agentgateway: {exc}", exc=exc)
    if policy is None:
        if status == 404:
            return False, f"agentgateway: policy {where} does not exist ({reason})"
        return failed(
            f"agentgateway cannot read policy {where} ({reason})", status=status
        )
    problem = (
        agw.no_gateway(policy) or agw.setup_problem(policy) or agw.holds_of(policy)[1]
    )
    if problem:
        return False, f"agentgateway cannot enforce a block or slow: {problem}"
    if agw.enforcement(policy) == "failed":
        return False, (
            f"agentgateway: the controller rejects policy {where}: "
            f"{agw.conditions_line(policy)}"
        )
    ids = agw.denied(agw.expressions(policy))
    return True, (
        f"agentgateway can block: policy {where} holds {len(ids)} Vigil "
        f"Deny{'' if len(ids) == 1 else 's'}; {agw.conditions_line(policy)}"
    )


async def _tetragon(iid: Optional[str] = None) -> Outcome:
    """Reads each listed policy that is a cluster-wide TracingPolicy: Vigil can
    enforce a copy once it is in monitor mode with an enforcing action. A
    TracingPolicyNamespaced is read in the workload's namespace at contain time."""
    from core.integrations.tetragon import tool as tg

    config = resolve(TETRAGON, iid)
    absent = missing(config, *tg.REQUIRED)
    if absent:
        return _absent(absent)
    names, found = tg.listed(config), []
    if not names:
        return False, "Tetragon: no policy names are listed"
    try:
        with tg.Kube(config, timeout=_REQUEST_TIMEOUT) as kube:
            for name in names:
                policy, status, why = await asyncio.to_thread(
                    kube.get, f"{tg.API}/tracingpolicies/{name}"
                )
                if policy is None and status != 404:
                    return failed(
                        f"Tetragon cannot read TracingPolicy {name!r} ({why})",
                        status=status,
                    )
                if policy is not None:
                    problem = tg.setup_problem(policy)
                    if problem:
                        return False, f"Tetragon cannot enforce a copy: {problem}"
                    found.append(name)
    except httpx.HTTPError as exc:
        return failed(
            f"Tetragon: the API server could not be reached ({type(exc).__name__})",
            exc=exc,
        )
    except (ValueError, OSError) as exc:
        return failed(f"Tetragon: {exc}", exc=exc)
    rest = [n for n in names if n not in found]
    return True, (
        f"Tetragon can contain: {len(found)} listed TracingPolicy in monitor mode"
        + (
            f"; read in the workload's namespace at contain time: {', '.join(rest)}"
            if rest
            else ""
        )
    )


async def _coraza(iid: Optional[str] = None) -> Outcome:
    """Reads Caddy's running config through its admin API: Vigil can block on
    each route serving one host alone that holds a waf handler, and mark on
    the one vigil_mark matcher."""
    from core.integrations.coraza import tool as cz

    config = resolve(CORAZA, iid)
    absent = missing(config, *cz.REQUIRED)
    if absent:
        return _absent(absent)
    try:
        with cz.Admin(config, timeout=_REQUEST_TIMEOUT) as admin:
            running, etag, why = await asyncio.to_thread(admin.config)
    except httpx.HTTPError as exc:
        return failed(
            f"Coraza: Caddy's admin API could not be reached ({type(exc).__name__})",
            exc=exc,
        )
    except (ValueError, OSError) as exc:
        return failed(f"Coraza: {exc}", exc=exc)
    if running is None:
        return False, f"Coraza: Caddy's config could not be read ({why})"
    if not etag:
        return False, "Coraza: Caddy sent no Etag, so Vigil cannot write safely"
    hosts = sorted(
        h
        for h in cz.host_sites(running)
        if any(waf for _, hs, waf in cz.sites(running, h) if hs == {h})
    )
    block = (
        f"Coraza can block on {len(hosts)} host(s): {', '.join(hosts[:10])}"
        if hosts
        else "no route serving one host alone holds a waf handler"
    )
    # mark_ip: either half set up passes; the other half is named either way.
    found, why = cz.mark_list(running)
    if found:
        path, _ = found
        rule = cz.mark_rules(running, path)[0]
        mark = (
            f"Caddy can mark_ip on {cz.MARK_LIST} ({path[-1]} matcher on "
            f"{rule['rulebase']} route {rule['name']}: {rule['action']})"
        )
    else:
        mark = f"mark_ip: {why}"
    if not hosts and not found:
        return False, f"Coraza: {block}; {mark}"
    return True, f"{block if hosts else 'Coraza: ' + block}; {mark}"


async def _metrics_endpoint(iid: Optional[str] = None) -> Outcome:
    from core.integrations.metrics_endpoint import client

    config = resolve(METRICS_ENDPOINT, iid)
    absent = missing(config, "url", "metric_names")
    if absent:
        return _absent(absent)
    try:
        samples = await client.read(config)
    except Exception as exc:  # noqa: BLE001
        # A fixed line: the endpoint's own text is never shown.
        if isinstance(exc, client.MetricsError):
            return failed(f"Metrics endpoint: {exc}", exc=exc)
        return failed(
            f"Metrics endpoint could not be read ({type(exc).__name__})", exc=exc
        )
    return True, f"Metrics endpoint answered with {len(samples)} listed sample(s)"


async def _rss(iid: Optional[str] = None) -> Outcome:
    from core.integrations.rss import client

    config = resolve(RSS, iid)
    absent = missing(config, "url")
    if absent:
        return _absent(absent)
    # Same fetcher and parser as the collector; nothing is stored.
    try:
        feed = await client.read(config)
    except Exception as exc:  # noqa: BLE001
        if isinstance(exc, client.RssError):
            return failed(f"RSS: {exc}", exc=exc)
        return failed(f"RSS feed could not be read ({type(exc).__name__})", exc=exc)
    if feed is None:  # a 304 to a request that sent no validator
        return failed("RSS: the feed answered 304 Not Modified", kind="upstream")
    name = "RSS 2.0" if feed.format == "rss" else "Atom"
    title = f" '{feed.title[:100]}'" if feed.title else ""
    return True, f"{name} feed{title} has {len(feed.entries)} valid entr" + (
        "y" if len(feed.entries) == 1 else "ies"
    )


async def _github(iid: Optional[str] = None) -> Check:
    """One read with the credential every GitHub caller sends: an App's
    installation repositories (one), or the token's own user. Passing says
    GitHub accepted it, not which repositories or permissions it has."""
    from core.detections import github_auth as gh

    integration_id = iid or "github"
    saved = gh.fields(integration_id)
    if not gh.configured(integration_id):
        return NotChecked("not checked: no credential saved")
    app = gh.mode(saved) == gh.APP
    path = "/installation/repositories?per_page=1" if app else "/user"

    def read() -> httpx.Response:
        return httpx.get(
            f"{gh.API}{path}",
            headers={
                "Authorization": f"Bearer {gh.token(integration_id)}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            timeout=_REQUEST_TIMEOUT,
        )

    try:
        resp = await asyncio.to_thread(read)
    except gh.GitHubAuthError as exc:  # its text never names a secret
        text = str(exc)
        kind = (
            "network"
            if "could not reach" in text
            else "auth" if "minting" in text else "config"
        )
        return failed(text, kind=kind)
    except httpx.HTTPError as exc:
        logger.warning(
            "Credential check for %s failed (%s)", integration_id, type(exc).__name__
        )
        return failed(f"GitHub could not be reached ({type(exc).__name__})", exc=exc)
    status = resp.status_code
    if status == 401:
        if app:
            gh.invalidate()
        return failed("GitHub rejected the credential", status=status)
    if status == 429 or (
        status == 403 and resp.headers.get("x-ratelimit-remaining") == "0"
    ):
        return failed("GitHub rate limit reached; try again later", status=429)
    if resp.is_error:
        return failed(f"GitHub answered {status}", status=status)
    return True, "GitHub accepted the credential"


_CHECKS: Dict[str, Callable[[Optional[str]], Awaitable[Check]]] = {
    SPLUNK.id: _splunk,
    ELASTIC.id: _elastic,
    OPENSEARCH.id: _opensearch,
    WAZUH.id: _wazuh,
    OPENCTI.id: _opencti,
    AZURE_SENTINEL.id: _sentinel,
    AWS_SECURITY_HUB.id: _security_hub,
    AWS_MCP.id: _aws_mcp,
    AMAZON_SECURITY_LAKE.id: _security_lake,
    SQS_RELAY.id: _sqs_relay,
    MICROSOFT_DEFENDER.id: _defender,
    CROWDSTRIKE.id: _crowdstrike,
    CLOUDFORCE_ONE.id: _cloudforce_one,
    HTTP_FEED.id: _http_feed,
    METRICS_ENDPOINT.id: _metrics_endpoint,
    RSS.id: _rss,
    PALO_ALTO.id: _palo_alto,
    AGENTGATEWAY.id: _agentgateway,
    TETRAGON.id: _tetragon,
    CORAZA.id: _coraza,
    CALDERA.id: _caldera,
    STRIX.id: _strix,
    "github": _github,
}


@dataclass(frozen=True)
class FixedCall:
    """One fixed read. ``tool`` is the name the server lists, not the flat name."""

    server: str
    tool: str
    args: Mapping[str, Any]
    label: str


# Each call is the cheapest read that still needs the credential: an account
# or quota call where the server has one, otherwise one benign lookup.
# 192.0.2.1 is TEST-NET-1 (RFC 5737). Taken from a live tools/list, except
# Jira: its remote server does not list tools until the OAuth sign-in, and
# atlassianUserInfo is that server's read of the account.
_READ_ONLY: Dict[str, FixedCall] = {
    # relationships=[] is one GET. The default fans out into premium lookups.
    "virustotal": FixedCall(
        "virustotal",
        "get_domain_report",
        {"domain": "google.com", "relationships": []},
        "VirusTotal",
    ),
    "shodan": FixedCall("shodan", "api_info", {}, "Shodan"),
    "firecrawl": FixedCall(
        "firecrawl",
        "firecrawl_scrape",
        {"url": "https://example.com", "formats": ["markdown"]},
        "Firecrawl",
    ),
    "alienvault-otx": FixedCall(
        "alienvault-otx", "otx_check_ip", {"ip": _BENIGN_IP}, "AlienVault OTX"
    ),
    "misp": FixedCall("misp", "misp_get_events", {"limit": 1}, "MISP"),
    "gcp-threat-intel": FixedCall(
        "gcp-threat-intel",
        "list_threat_profiles",
        {"limit": 1},
        "Google Threat Intelligence",
    ),
    "ip-geolocation": FixedCall(
        "ip-geolocation", "geolocate_ip", {"ip": _BENIGN_IP}, "IP Geolocation"
    ),
    "internetdata": FixedCall(
        "internetdata", "lookup_ip", {"ip": _BENIGN_IP}, "InternetData"
    ),
    "hybrid-analysis": FixedCall(
        "hybrid-analysis", "ha_search_hash", {"hash": _BENIGN_SHA256}, "Hybrid Analysis"
    ),
    "joe-sandbox": FixedCall(
        "joe-sandbox", "get_list_of_recent_analyses", {"limit": 1}, "Joe Sandbox"
    ),
    "anyrun": FixedCall(
        "anyrun", "anyrun_search_hash", {"hash": _BENIGN_SHA256}, "ANY.RUN"
    ),
    "cape-sandbox": FixedCall(
        "cape-sandbox", "cape_list_tasks", {"limit": 1}, "CAPE Sandbox"
    ),
    "sentinelone": FixedCall("sentinelone", "list_alerts", {"first": 1}, "SentinelOne"),
    "carbon-black": FixedCall(
        "carbon-black", "cb_get_alerts", {"limit": 1}, "Carbon Black"
    ),
    "okta": FixedCall("okta", "list_okta_users", {"max_results": 1}, "Okta"),
    "netbox": FixedCall(
        "netbox",
        "netbox_get_objects",
        {"object_type": "dcim.site", "filters": {}, "limit": 1},
        "NetBox",
    ),
    # A user that cannot exist: 404 ("found": False) passes, so only User.Read.All
    # is needed. The sign-in log needs Entra ID Premium and AuditLog.Read.All.
    "azure-ad": FixedCall(
        "azure-ad",
        "aad_get_user",
        {"user": "00000000-0000-0000-0000-000000000000"},
        "Entra",
    ),
    "cloudflare": FixedCall(
        "cloudflare",
        "cf_lookup_ip_threat",
        {"ip": "192.0.2.1"},
        "Cloudflare",
    ),
    "jira": FixedCall("jira", "atlassianUserInfo", {}, "Jira"),
    "slack": FixedCall("slack", "slack_auth_test", {}, "Slack"),
    "pagerduty": FixedCall("pagerduty", "list_incidents", {"limit": 1}, "PagerDuty"),
    "vstrike": FixedCall("vstrike", "vstrike_storyline_list", {}, "VStrike"),
}


def _timeout_message() -> str:
    return f"No answer within {CHECK_TIMEOUT:g} s"


def _rejected(label: str) -> Outcome:
    if label == _READ_ONLY["azure-ad"].label:
        # Test reads a sign-in record, which Graph gates separately from users.
        return False, (
            f"{label} rejected the call. Test reads sign-in logs, so "
            "AuditLog.Read.All or an Entra ID P1 or P2 licence may be missing"
        )
    return False, f"{label} rejected the call"


def _from_connect(kind: str, label: str) -> Check:
    if kind == "not_enabled":
        return NotChecked("not checked: tool server is not enabled")
    if kind == "not_configured":
        return NotChecked("not checked: tool server is not configured")
    if kind == "timeout":
        return failed(_timeout_message(), kind="network")
    if kind == "no_client":
        return failed("Could not check the connection (no MCP client)")
    return failed(f"{label} could not be reached", kind="network")


def _from_mcp(label: str, kind: str) -> Outcome:
    from core.agents.mcp_tools import TIMEOUT, UNAVAILABLE

    if kind == TIMEOUT:
        return failed(_timeout_message(), kind="network")
    if kind == UNAVAILABLE:
        return failed(f"{label} could not be reached", kind="network")
    return _rejected(label)


def _kind(integration_id: str) -> str:
    """The integration whose check an id runs: an instance runs its base's
    (#5353), read under the instance's own id."""
    from core.integrations.integration_bridge_service import base_of

    return base_of(integration_id) or integration_id


def _no_credential(integration_id: str) -> bool:
    """True when a fixed call has nothing saved to authenticate with."""
    from core.integrations._base.descriptor import get_descriptor

    if _kind(integration_id) == "jira":
        return False
    desc = get_descriptor(_kind(integration_id))
    if desc is None or not desc.secret_fields:
        return desc is not None and not desc.secret_fields
    try:
        config = resolve(desc, integration_id)
    except Exception as exc:  # noqa: BLE001 - a failed read is not "no credential"
        logger.warning(
            "Could not read credentials for %s (%s)",
            integration_id,
            type(exc).__name__,
        )
        return False
    return all(not config.get(name) for name in desc.secret_fields)


def not_checked_reason(integration_id: str) -> Optional[str]:
    """Why this id is not checked, or ``None`` when a check exists or might."""
    reason = _NO_READ_ONLY.get(_kind(integration_id))
    if reason:
        return reason
    if _kind(integration_id) in _NO_CREDENTIAL_UNCHECKED and _no_credential(
        integration_id
    ):
        return "no read-only call exists"
    return None


async def _mcp_read(integration_id: str) -> Check:
    """One fixed call. Connecting and the call share ``CHECK_TIMEOUT``."""
    from core.agents.mcp_tools import MCPFailure, execute_mcp_tool, row_error
    from core.integrations.entity_facts import _connect

    call = _READ_ONLY[_kind(integration_id)]
    if integration_id != _kind(integration_id):
        # An instance's own server answers its call.
        call = FixedCall(integration_id, call.tool, call.args, call.label)
    deadline = time.monotonic() + CHECK_TIMEOUT
    registry, reason = await _connect(call.server, deadline)
    if registry is None:
        # ``reason`` can quote the server. Only its kind is kept, and a server
        # that is off is an expected "not checked", not a failed check.
        kind = reason[0]
        if kind not in ("not_enabled", "not_configured"):
            logger.warning(
                "Credential check for %s did not connect (%s)", integration_id, kind
            )
        return _from_connect(kind, call.label)
    try:
        rows, handled = await execute_mcp_tool(
            f"{call.server}_{call.tool}",
            dict(call.args),
            max(0.1, deadline - time.monotonic()),
            registry,
        )
    except MCPFailure as exc:
        logger.warning("Credential check for %s failed (%s)", integration_id, exc.kind)
        return _from_mcp(call.label, exc.kind)
    if not handled:
        return NotChecked("not checked: the read-only call is not available")
    # An error row, or Okta's text-only "Error executing tool" reply.
    if row_error(rows):
        logger.warning("Credential check for %s failed (error)", integration_id)
        return _rejected(call.label)
    return True, f"{call.label} accepted the call"


# Integrations whose Test adds an optional identity line (#6168, #6169).
_IDENTITY = ("azure-ad", "okta")


async def _identity_line(kind: str, integration_id: str, left: float) -> str:
    """Optional line on Entra's and Okta's Test: never a pass, never a failure. Only
    with the identity module on (else no line)."""
    from core.reporting.checks import IDENTITY
    from core.reporting.enablement import disabled_module_ids

    if kind == "azure-ad":
        from core.integrations.azure_ad.descriptor import AZURE_AD as descriptor
        from core.integrations.azure_ad.identity import PROBED as what
        from core.integrations.azure_ad.identity import probe
    else:
        from core.integrations.okta.descriptor import OKTA as descriptor
        from core.integrations.okta.identity import PROBED as what
        from core.integrations.okta.identity import probe
    if IDENTITY.id in disabled_module_ids():
        return ""
    if left < 2.0:
        return f"{what} not checked: no time was left"
    return await asyncio.to_thread(probe, resolve(descriptor, integration_id), left)


def _adapter_backed(kind: str) -> bool:
    """True when a federation adapter polls ``kind`` (no config read)."""
    from core.federation.registry import adapter_keys

    return kind in adapter_keys()


async def _adapter_fetch(integration_id: str) -> Check:
    """The default check: one fetch from an empty cursor, stores nothing.

    ``get_adapter`` resolves an instance to its own adapter; a base is looked
    up by its registry key, which is often not the integration id.
    """
    from core.federation.registry import adapter_keys, get_adapter

    kind = label = _kind(integration_id)
    key = integration_id if integration_id != kind else adapter_keys().get(kind)
    adapter = get_adapter(key) if key else None
    if adapter is None and integration_id == kind:
        return failed(f"{label} adapter could not be built")
    # get_adapter resolves only an enabled instance.
    if adapter is None or not adapter.is_configured():
        return NotChecked("not checked: the integration is not configured")
    try:
        await adapter.fetch(cursor={}, max_items=1)
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in (401, 403):
            return failed(f"{label} rejected the credential", status=status, exc=exc)
        return failed(f"{label} answered {status}", status=status, exc=exc)
    except httpx.HTTPError as exc:
        # The class name only: the text can carry the URL.
        logger.warning(
            "Credential check for %s failed (%s)", integration_id, type(exc).__name__
        )
        return failed(f"{label} could not be reached", exc=exc)
    return True, f"{label} answered a fetch"


async def check_credentials(integration_id: str) -> Optional[Check]:
    """``(ok, message)`` for the saved settings, ``NotChecked`` when nothing
    ran, or ``None`` when no check exists."""
    skipped = not_checked_reason(integration_id)
    if skipped is not None:
        return NotChecked(f"not checked: {skipped}")
    kind = _kind(integration_id)
    if not has_check(integration_id):
        return None

    async def run() -> Check:
        if kind in _CHECKS:
            return await _CHECKS[kind](
                None if kind == integration_id else integration_id
            )
        if kind not in _READ_ONLY:  # a bespoke check always wins
            return await _adapter_fetch(integration_id)
        started = time.monotonic()
        outcome = await _mcp_read(integration_id)
        if kind in _IDENTITY and isinstance(outcome, tuple) and outcome[0]:
            # What the whole Test has left, so the line can never turn a pass into a timeout.
            left = CHECK_TIMEOUT - 1.0 - (time.monotonic() - started)
            line = await _identity_line(kind, integration_id, left)
            outcome = (True, f"{outcome[1]}; {line}" if line else outcome[1])
        return outcome

    try:
        return await asyncio.wait_for(run(), CHECK_TIMEOUT)
    except asyncio.TimeoutError as exc:
        logger.warning("Credential check for %s timed out", integration_id)
        return failed(_timeout_message(), exc=exc)
    except Exception as exc:  # noqa: BLE001
        # The class name only: a client error can carry the URL it was given.
        logger.warning(
            "Credential check for %s failed to run (%s)",
            integration_id,
            type(exc).__name__,
        )
        return failed(f"Could not check the connection ({type(exc).__name__})", exc=exc)


def has_check(integration_id: str) -> bool:
    """True when Test makes a real read for this integration."""
    kind = _kind(integration_id)
    return kind in _CHECKS or kind in _READ_ONLY or _adapter_backed(kind)
