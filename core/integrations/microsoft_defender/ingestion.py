"""
Microsoft Defender Ingestion Service - Ingest Defender XDR alerts.

Alerts are read from Microsoft Graph ``/security/alerts_v2`` (every Defender
XDR service source except Sentinel, which the azure_sentinel integration owns).
Machine reads stay on the Defender for Endpoint API: Graph has no equivalent.
"""

import asyncio
import logging
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import httpx

from core.ingestion.siem_ingestion_service import SIEMIngestionService
from core.integrations._base.config import resolve
from core.integrations._base.config_gap import (
    report_config_complete,
    report_config_gap,
)
from core.integrations._base.ids import FINDING_ID_MAX, fit_id, instance_prefix
from core.integrations.kev_rows import retry_after
from core.integrations.microsoft_defender.descriptor import MICROSOFT_DEFENDER
from core.time import utcnow

logger = logging.getLogger(__name__)

# Neither call site passed a timeout, and requests defaulted to none.
DEFAULT_TIMEOUT = httpx.Timeout(connect=10.0, read=30.0, write=10.0, pool=5.0)

# requests followed redirects by default, httpx does not — and Microsoft's
# login endpoints redirect.
_FOLLOW_REDIRECTS = True

# Graph alerts_v2: v1.0, the Graph scope, and its maximum page size.
_GRAPH = "https://graph.microsoft.com/"
_ALERTS_URL = _GRAPH + "v1.0/security/alerts_v2"
# Advanced hunting (#5918): Graph's runHuntingQuery. Public cloud only.
_HUNTING_URL = _GRAPH + "v1.0/security/runHuntingQuery"
_GRAPH_SCOPE = _GRAPH + ".default"
_ALERTS_PAGE = 2000
# Sentinel alerts in alerts_v2 belong to the azure_sentinel integration.
_SENTINEL_SOURCE = "microsoftsentinel"

# Machines are read a page at a time. Nothing from a row is kept here.
MACHINE_PAGE = 10000
_MACHINES_URL = "https://api.securitycenter.microsoft.com/api/machines"
_MACHINES_SCOPE = "https://api.securitycenter.microsoft.com/.default"


class MachineReadError(Exception):
    """A machines read stopped. ``kind`` is the cause; the body is not kept."""

    def __init__(self, kind: str, status_code: Optional[int] = None):
        super().__init__(kind)
        self.kind = kind
        self.status_code = status_code
        # A 429's stated wait, for a caller that waits it out itself.
        self.retry_after: Optional[float] = None


def _push(bucket: List[str], value: Any) -> None:
    text = str(value).strip() if value else ""
    if text and text not in bucket:
        bucket.append(text)


# Defender's words for a process or file it stopped (#6451); detected and
# unknown values, and remediationStatus, are never read.
BLOCKED_WORDS = ("blocked", "prevented")


def _blocked(evidence: List[Any]) -> List[Dict[str, Any]]:
    """Each process or file Defender marks blocked or prevented, with its own
    device (the deviceEvidence of its mdeDeviceId) and, for a process, its start."""
    items = [e for e in evidence if isinstance(e, dict)]

    def kind(item: Dict[str, Any]) -> str:
        return str(item.get("@odata.type") or "").rsplit(".", 1)[-1]

    devices = {
        str(e["mdeDeviceId"]): e.get("deviceDnsName") or None
        for e in items
        if kind(e) == "deviceEvidence" and e.get("mdeDeviceId")
    }
    out = []
    for item in items:
        word = str(item.get("detectionStatus") or "")
        if kind(item) not in ("processEvidence", "fileEvidence"):
            continue
        if word not in BLOCKED_WORDS:
            continue
        process = kind(item) == "processEvidence"
        details = item.get("imageFile" if process else "fileDetails") or {}
        device = item.get("mdeDeviceId")
        out.append(
            {
                "source": "microsoft_defender",
                "word": word,
                "kind": "process" if process else "file",
                "program": (
                    details.get("fileName") if isinstance(details, dict) else None
                ),
                "device": devices.get(str(device)) if device else None,
                "at": (
                    _utc_iso(item.get("processCreationDateTime")) if process else None
                ),
            }
        )
    return out


def _utc_iso(value: Any) -> Optional[str]:
    """A Graph DateTimeOffset as UTC ISO-8601, or None when it does not parse."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    # Graph may send 7 fractional digits; fromisoformat takes at most 6.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _odata_time(value: datetime) -> str:
    """An OData DateTimeOffset literal in UTC; a naive value is taken as UTC."""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.replace(microsecond=0).isoformat() + "Z"


def _created(alert: Dict[str, Any]) -> datetime:
    """An alert's createdDateTime as naive UTC; unreadable sorts first.

    Parsed here, not via core.federation: ingestion must not import it.
    Python 3.11+ reads Graph's "Z" and seven fractional digits.
    """
    try:
        parsed = datetime.fromisoformat(str(alert.get("createdDateTime") or ""))
    except ValueError:
        return datetime.min
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _is_sentinel(alert: Dict[str, Any]) -> bool:
    return str(alert.get("serviceSource") or "").casefold() == _SENTINEL_SOURCE


def _graph_pages(token: str, params: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Every alert alerts_v2 lists for ``params``, following @odata.nextLink.

    Blocking. Raises on any HTTP error (429 included: the caller's cursor stays),
    and on a nextLink that repeats or leaves graph.microsoft.com.
    """
    alerts: List[Dict[str, Any]] = []
    seen = set()
    url: Optional[str] = _ALERTS_URL
    with httpx.Client(
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=DEFAULT_TIMEOUT,
        follow_redirects=_FOLLOW_REDIRECTS,
    ) as client:
        while url:
            if url in seen:
                raise RuntimeError("Graph repeated an alerts_v2 nextLink")
            if not url.startswith(_GRAPH):
                raise RuntimeError(
                    "Graph alerts_v2 nextLink is off graph.microsoft.com"
                )
            seen.add(url)
            # The nextLink carries the query; params go on the first call only.
            response = client.get(url, params=params if url == _ALERTS_URL else None)
            response.raise_for_status()
            body = response.json()
            page = body.get("value") if isinstance(body, dict) else None
            if not isinstance(page, list):
                raise RuntimeError("Graph alerts_v2 page has no value list")
            alerts.extend(a for a in page if isinstance(a, dict))
            url = body.get("@odata.nextLink")
    return alerts


class MicrosoftDefenderIngestion(SIEMIngestionService):
    """Microsoft Defender ingestion service."""

    def __init__(self, integration_id: Optional[str] = None):
        """Initialize Microsoft Defender ingestion."""
        super().__init__(integration_id)
        self.siem_name = "Microsoft Defender"
        self.config = resolve(MICROSOFT_DEFENDER, integration_id=integration_id)
        self.access_token = None  # Graph, for alerts
        self.machines_token = None  # Defender for Endpoint API, for machines

    def _get_access_token(self) -> Optional[str]:
        """
        Get OAuth2 access token for Microsoft Graph (alerts_v2).

        Returns:
            Access token, or None when credentials are not configured.

        Raises:
            Exception: when the token exchange itself fails.
        """
        try:
            tenant_id = self.config.get("tenant_id")
            client_id = self.config.get("client_id")
            client_secret = self.config.get("client_secret")

            required = {
                "tenant_id": tenant_id,
                "client_id": client_id,
                "client_secret": client_secret,
            }
            missing = [name for name, value in required.items() if not value]
            if missing:
                report_config_gap(logger, "Microsoft Defender", missing)
                return None
            report_config_complete(logger, "Microsoft Defender")

            # Get token
            token_url = (
                f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
            )
            token_data = {
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": _GRAPH_SCOPE,
                "grant_type": "client_credentials",
            }

            response = httpx.post(
                token_url,
                data=token_data,
                timeout=DEFAULT_TIMEOUT,
                follow_redirects=_FOLLOW_REDIRECTS,
            )
            response.raise_for_status()

            self.access_token = response.json()["access_token"]
            return self.access_token

        except Exception as e:
            logger.error(f"Error getting Microsoft Defender access token: {e}")
            # A failed token exchange is an outage, not missing configuration.
            raise

    def _exchange(self, scope: str, timeout: float) -> str:
        """One app-credential token for ``scope``. Logs nothing from the body.
        Raises ``MachineReadError``."""
        tenant_id = self.config.get("tenant_id")
        client_id = self.config.get("client_id")
        client_secret = self.config.get("client_secret")
        if not tenant_id or not client_id or not client_secret:
            raise MachineReadError("no_credential")
        try:
            response = httpx.post(
                f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
                data={
                    "client_id": client_id,
                    "client_secret": client_secret,
                    "scope": scope,
                    "grant_type": "client_credentials",
                },
                timeout=timeout,
                follow_redirects=_FOLLOW_REDIRECTS,
            )
        except httpx.TimeoutException as exc:
            raise MachineReadError("timeout") from exc
        except httpx.HTTPError as exc:
            raise MachineReadError("unreachable") from exc
        if response.status_code >= 400:
            raise MachineReadError("http", response.status_code)
        try:
            token = response.json().get("access_token")
        except (ValueError, AttributeError) as exc:
            raise MachineReadError("parse") from exc
        if not token:
            raise MachineReadError("parse")
        return token

    def _machines_token(self, timeout: float) -> str:
        """A Defender for Endpoint API token: alerts use Graph, machines do not."""
        if not self.machines_token:
            self.machines_token = self._exchange(_MACHINES_SCOPE, timeout)
        return self.machines_token

    def graph_token(self, timeout: float) -> str:
        """A Graph token, kept in ``access_token``. Raises ``MachineReadError``."""
        if not self.access_token:
            self.access_token = self._exchange(_GRAPH_SCOPE, timeout)
        return self.access_token

    def hunting_query(
        self, query: str, timeout: float, timespan: Optional[str] = None
    ) -> List[Any]:
        """The ``results`` rows of one Graph advanced-hunting query (#5918),
        column names as Graph sent them. ``timespan`` is Graph's ``Timespan``
        (ISO 8601, e.g. ``<start>/<end>``); unset, Graph reads its default 30 days.
        Needs ThreatHunting.Read.All. Logs nothing from the body. Raises
        ``MachineReadError``."""
        token = self.graph_token(timeout)
        body: Dict[str, str] = {"Query": query}
        if timespan:
            body["Timespan"] = timespan
        try:
            response = httpx.post(
                _HUNTING_URL,
                headers={"Authorization": f"Bearer {token}"},
                json=body,
                timeout=timeout,
                follow_redirects=_FOLLOW_REDIRECTS,
            )
        except httpx.TimeoutException as exc:
            raise MachineReadError("timeout") from exc
        except httpx.HTTPError as exc:
            raise MachineReadError("unreachable") from exc
        if response.status_code != 200:
            error = MachineReadError("http", response.status_code)
            error.retry_after = retry_after(response.headers)
            raise error
        try:
            body = response.json()
        except ValueError as exc:
            raise MachineReadError("parse") from exc
        rows = body.get("results") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            raise MachineReadError("parse")
        return rows

    def count_machine_page(
        self, odata_filter: str, skip: int, timeout: float
    ) -> Tuple[int, int]:
        """``(ids, rows)`` for one machines page. Ids are counted and dropped.

        ``rows`` is the page length, which decides whether another page exists.
        ``$top`` is 10,000 and ``$select`` is id.
        """
        rows = self._machine_page(odata_filter, skip, timeout, "id")
        ids = sum(1 for row in rows if isinstance(row, dict) and row.get("id"))
        return ids, len(rows)

    def host_machine_page(
        self, odata_filter: str, skip: int, timeout: float
    ) -> List[Dict[str, Any]]:
        """One machines page of ``computerDnsName``, ``lastIpAddress`` and
        ``lastSeen``. The caller turns each row into Entity Keys and drops it.
        """
        return self._machine_page(
            odata_filter, skip, timeout, "computerDnsName,lastIpAddress,lastSeen"
        )

    def _machine_page(
        self, odata_filter: str, skip: int, timeout: float, select: str
    ) -> List[Any]:
        """The rows of one machines page. Logs nothing from the body."""
        token = self._machines_token(timeout)
        try:
            response = httpx.get(
                _MACHINES_URL,
                headers={"Authorization": f"Bearer {token}"},
                params={
                    "$filter": odata_filter,
                    "$top": MACHINE_PAGE,
                    "$skip": skip,
                    "$select": select,
                },
                timeout=timeout,
                follow_redirects=_FOLLOW_REDIRECTS,
            )
        except httpx.TimeoutException as exc:
            raise MachineReadError("timeout") from exc
        except httpx.HTTPError as exc:
            raise MachineReadError("unreachable") from exc
        if response.status_code == 404:
            raise MachineReadError("empty", response.status_code)
        if response.status_code != 200:
            raise MachineReadError("http", response.status_code)
        try:
            body = response.json()
        except ValueError as exc:
            raise MachineReadError("parse") from exc
        rows = body.get("value") if isinstance(body, dict) else None
        if not isinstance(rows, list):
            raise MachineReadError("parse")
        return rows

    async def fetch_alerts(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit: int = 100,
        oldest_first: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Fetch Defender XDR alerts created in the window from Graph alerts_v2.

        alerts_v2 documents no $orderby, so the whole window is read and sorted
        here: with ``oldest_first`` a batch that fills ``limit`` is a contiguous
        oldest-first prefix of the window, as federation needs. The default
        stays newest first for the daemon poller. Sentinel alerts are dropped.
        """
        try:
            token = await asyncio.to_thread(self._get_access_token)
            if not token:
                return []

            if not start_time:
                start_time = utcnow() - timedelta(hours=24)
            if not end_time:
                end_time = utcnow()

            params = {
                "$filter": (
                    f"createdDateTime ge {_odata_time(start_time)}"
                    f" and createdDateTime le {_odata_time(end_time)}"
                ),
                "$top": _ALERTS_PAGE,
            }
            alerts = await asyncio.to_thread(_graph_pages, token, params)
            alerts = [a for a in alerts if not _is_sentinel(a)]
            # Parsed, not as text: Graph trims trailing fraction zeros.
            alerts.sort(key=_created, reverse=not oldest_first)
            alerts = alerts[:limit]

            logger.info(f"Fetched {len(alerts)} alerts from Microsoft Defender")
            return alerts

        except (httpx.HTTPError, httpx.InvalidURL) as e:
            logger.error(f"Microsoft Graph alerts_v2 error: {e}")
            # Raise, not []: federation must record the failure and keep its cursor.
            raise
        except Exception as e:
            logger.error(f"Error fetching Microsoft Defender alerts: {e}")
            raise

    async def fetch_closed_history(self, days: int) -> List[Dict[str, Any]]:
        """Resolved, classified alerts created in the last ``days``, as ticket
        rows for ``write_import`` (#3981). Follows @odata.nextLink so a long
        window is not cut at $top. Raises when credentials are missing or a
        call fails."""
        token = await asyncio.to_thread(self._get_access_token)
        if not token:
            raise RuntimeError("Microsoft Defender credentials are not configured")
        end = utcnow()
        start = end - timedelta(days=days)
        params = {
            "$filter": (
                f"createdDateTime ge {_odata_time(start)}"
                f" and createdDateTime le {_odata_time(end)}"
                " and status eq 'resolved'"
            ),
            "$top": _ALERTS_PAGE,
        }
        alerts = await asyncio.to_thread(_graph_pages, token, params)
        rows = [
            self._history_row(alert)
            for alert in alerts
            # "unknown" is where nobody classified it.
            if str(alert.get("status") or "").casefold() == "resolved"
            and str(alert.get("classification") or "").casefold() not in ("", "unknown")
            and not _is_sentinel(alert)
        ]
        rows.sort(key=lambda r: _created({"createdDateTime": r.get("opened_at")}))
        logger.info(f"Read {len(rows)} resolved alerts from Microsoft Defender")
        return rows

    async def fetch_window_history(
        self, start: datetime, end: datetime
    ) -> List[Dict[str, Any]]:
        """Every alert created in ``start`` to ``end`` (naive UTC, ends included),
        whatever its status, as ticket rows for a Parallel Run's own table. An
        open alert has no ``closed_at``. Raises when credentials are missing or a
        call fails."""
        token = await asyncio.to_thread(self._get_access_token)
        if not token:
            raise RuntimeError("Microsoft Defender credentials are not configured")
        params = {
            "$filter": (
                f"createdDateTime ge {_odata_time(start)}"
                f" and createdDateTime le {_odata_time(end)}"
            ),
            "$top": _ALERTS_PAGE,
        }
        alerts = await asyncio.to_thread(_graph_pages, token, params)
        rows = [self._history_row(a) for a in alerts if not _is_sentinel(a)]
        for row in rows:
            # "unknown" is where nobody classified it: closed with no verdict.
            if str(row.get("disposition") or "").casefold() == "unknown":
                row["disposition"] = None
        rows.sort(key=lambda r: _created({"createdDateTime": r.get("opened_at")}))
        logger.info(f"Read {len(rows)} alerts in the window from Microsoft Defender")
        return rows

    async def fetch_alert(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """One alert by its stored id, or None when Graph no longer holds it."""
        token = await asyncio.to_thread(self._get_access_token)
        if not token:
            return None
        response = await asyncio.to_thread(
            httpx.get,
            f"{_ALERTS_URL}/" + quote(str(alert_id), safe=""),
            headers={"Authorization": f"Bearer {token}"},
            timeout=DEFAULT_TIMEOUT,
            follow_redirects=_FOLLOW_REDIRECTS,
        )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict) or not body.get("id"):
            return None
        return body

    def _history_row(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        finding = self.transform_alert_to_finding(alert) or {}
        return {
            "id": alert.get("id"),
            "title": alert.get("title"),
            "disposition": alert.get("classification"),
            "opened_at": alert.get("createdDateTime"),
            "closed_at": alert.get("resolvedDateTime"),
            "closed_by": alert.get("assignedTo"),
            "close_notes": alert.get("determination"),
            "severity": alert.get("severity"),
            "rule_id": alert.get("detectorId"),
            "entity_context": finding.get("entity_context") or {},
            "source_system": "microsoft_defender",
        }

    def transform_alert_to_finding(
        self, alert: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        """
        Transform a Graph alerts_v2 alert to finding format.

        Emits the keys ``ingest_finding`` persists: description, entity_context,
        mitre_predictions. MDE often leaves description empty and puts the text
        in title.
        """
        try:
            # Alert ids run to 42 characters; "defender-" + id overflows
            # findings.finding_id String(50). external_id stays the raw id:
            # federation used to strip the prefix, and the portal link and
            # the (data_source, external_id) dedup key both use that form.
            alert_id = str(alert.get("id") or uuid.uuid4().hex[:12])
            finding_id = fit_id(
                instance_prefix("defender-", self.integration_id),
                alert_id,
                FINDING_ID_MAX,
            )

            src_ips: List[str] = []
            domains: List[str] = []
            usernames: List[str] = []
            hostnames: List[str] = []
            file_hashes: List[str] = []

            # Graph evidence is typed by @odata.type, with nested details.
            for item in alert.get("evidence") or []:
                if not isinstance(item, dict):
                    continue
                kind = str(item.get("@odata.type") or "").rsplit(".", 1)[-1]
                if kind == "ipEvidence":
                    _push(src_ips, item.get("ipAddress"))
                elif kind == "urlEvidence":
                    _push(domains, item.get("url"))
                elif kind == "userEvidence":
                    account = item.get("userAccount") or {}
                    if isinstance(account, dict):
                        _push(
                            usernames,
                            account.get("userPrincipalName")
                            or account.get("accountName"),
                        )
                elif kind == "deviceEvidence":
                    _push(hostnames, item.get("deviceDnsName"))
                elif kind == "fileEvidence":
                    details = item.get("fileDetails") or {}
                    if isinstance(details, dict):
                        _push(file_hashes, details.get("sha256"))
                        _push(file_hashes, details.get("sha1"))
                        _push(file_hashes, details.get("md5"))

            blocked = _blocked(alert.get("evidence") or [])

            title = alert.get("title") or "Microsoft Defender Alert"
            description = (alert.get("description") or "").strip() or title

            mitre_predictions = {
                str(tid): None for tid in (alert.get("mitreTechniques") or []) if tid
            }

            entity_context: Dict[str, Any] = {
                "src_ips": src_ips,
                "hostnames": hostnames,
                "usernames": usernames,
                "domains": domains,
                "file_hashes": file_hashes,
            }
            if blocked:
                entity_context["blocked"] = blocked
            if alert.get("category"):
                entity_context["category"] = alert["category"]
            if alert.get("threatFamilyName"):
                entity_context["threat_family"] = alert["threatFamilyName"]
            # Tells a custom detection (attributable to its rule) from a built-in one.
            if (
                isinstance(alert.get("detectionSource"), str)
                and alert["detectionSource"]
            ):
                entity_context["detectionSource"] = alert["detectionSource"]
            # When the activity happened; a scheduled detection may alert minutes later.
            for graph_key, key in (
                ("firstActivityDateTime", "first_activity_at"),
                ("lastActivityDateTime", "last_activity_at"),
            ):
                at = _utc_iso(alert.get(graph_key))
                if at:
                    entity_context[key] = at

            return {
                "finding_id": finding_id,
                "external_id": alert_id,
                "data_source": self.integration_id or "microsoft_defender",
                "timestamp": alert.get("createdDateTime") or utcnow().isoformat(),
                "severity": self.normalize_severity(alert.get("severity")),
                "title": title,
                "description": description,
                "entity_context": entity_context,
                "mitre_predictions": mitre_predictions,
            }

        except Exception as e:
            logger.error(f"Error transforming Microsoft Defender alert: {e}")
            return None
