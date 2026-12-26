"""Run one KQL query on the Sentinel workspace's logs (#7407).

The Log Analytics query API (``api.loganalytics.io/v1/workspaces/{guid}/query``)
takes the workspace GUID, not its name: it is read once per process from Azure
Resource Manager, with the saved subscription, resource group and workspace name.
Both calls use the saved service principal. Nothing is written to Azure.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

import httpx

from core.integrations._base.aad_token import TokenError, fetch_client_credentials_token

ARM_SCOPE = "https://management.azure.com/.default"
LOGS_SCOPE = "https://api.loganalytics.io/.default"
ARM_URL = "https://management.azure.com"
LOGS_URL = "https://api.loganalytics.io/v1"
ARM_API_VERSION = "2022-10-01"
MISSING_TABLE = "Failed to resolve table or column"

# The workspace GUID, keyed on the saved config it was read with.
_GUIDS: Dict[Tuple[str, ...], str] = {}


class LogsError(RuntimeError):
    """A query that did not answer; ``str()`` says why and is safe to show.
    ``missing_table`` when the workspace has no table (or column) the query names."""

    def __init__(self, message: str, missing_table: bool = False):
        super().__init__(message)
        self.missing_table = missing_table


def _inner(body: Any) -> str:
    """The innermost error message of an Azure error body ("" when none)."""
    error = body.get("error") if isinstance(body, dict) else None
    message = ""
    while isinstance(error, dict):
        message = str(error.get("message") or message)
        error = error.get("innererror")
    return message


def _token(config: Mapping[str, Any], scope: str, label: str, timeout: float) -> str:
    try:
        return fetch_client_credentials_token(
            label,
            config["tenant_id"],
            config["client_id"],
            config["client_secret"],
            scope,
            timeout,
        )
    except TokenError as exc:
        raise LogsError(str(exc)) from exc


def _call(method: str, url: str, token: str, timeout: float, **kw: Any) -> Any:
    try:
        return httpx.request(
            method,
            url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=timeout,
            **kw,
        )
    except httpx.TimeoutException as exc:
        raise LogsError(f"{url.split('/')[2]} timed out") from exc
    except httpx.HTTPError as exc:
        raise LogsError(f"{url.split('/')[2]} could not be reached") from exc


def workspace_guid(config: Mapping[str, Any], timeout: float = 30) -> str:
    """The Log Analytics workspace GUID (``properties.customerId``), from Resource Manager."""
    key = tuple(
        str(config.get(k) or "")
        for k in (
            "tenant_id",
            "client_id",
            "subscription_id",
            "resource_group",
            "workspace_name",
        )
    )
    if key in _GUIDS:
        return _GUIDS[key]
    token = _token(config, ARM_SCOPE, "Sentinel Resource Manager", timeout)
    url = (
        f"{ARM_URL}/subscriptions/{config['subscription_id']}/resourceGroups/"
        f"{config['resource_group']}/providers/Microsoft.OperationalInsights/"
        f"workspaces/{config['workspace_name']}"
    )
    response = _call(
        "GET", url, token, timeout, params={"api-version": ARM_API_VERSION}
    )
    if response.status_code == 403:
        raise LogsError(
            "Resource Manager returned 403 reading the workspace: the service principal "
            "needs Reader on the Log Analytics workspace"
        )
    if response.status_code == 404:
        raise LogsError(
            f"Resource Manager has no workspace {config['workspace_name']!r} in resource "
            f"group {config['resource_group']!r}"
        )
    if response.status_code != 200:
        raise LogsError(f"reading the workspace failed: HTTP {response.status_code}")
    try:
        guid = str((response.json().get("properties") or {}).get("customerId") or "")
    except (ValueError, AttributeError):
        guid = ""
    if not guid:
        raise LogsError("Resource Manager's workspace carried no customerId")
    _GUIDS[key] = guid
    return guid


def query(
    config: Mapping[str, Any], kql: str, timespan: Optional[str], timeout: float = 60
) -> Tuple[List[Dict[str, Any]], bool]:
    """(rows of the primary table as dicts, True when Log Analytics answered only in
    part). ``timespan`` is ISO 8601 ``<start>/<end>``. Raises ``LogsError``: a 403 or
    any failure is never zero rows."""
    guid = workspace_guid(config, timeout)
    token = _token(config, LOGS_SCOPE, "Sentinel Log Analytics", timeout)
    body: Dict[str, Any] = {"query": kql}
    if timespan:
        body["timespan"] = timespan
    response = _call(
        "POST", f"{LOGS_URL}/workspaces/{guid}/query", token, timeout, json=body
    )
    try:
        answer = response.json()
    except ValueError:
        answer = None
    if response.status_code == 403:
        raise LogsError(
            "Log Analytics returned 403 on the query: the service principal needs Log "
            "Analytics Reader on the workspace (listing analytics rules is not enough)"
        )
    if response.status_code != 200:
        why = _inner(answer)
        if MISSING_TABLE in why:
            raise LogsError(
                f"the workspace has no such table: {why}", missing_table=True
            )
        raise LogsError(
            f"Log Analytics query failed: HTTP {response.status_code}"
            + (f": {why[:300]}" if why else "")
        )
    tables = answer.get("tables") if isinstance(answer, dict) else None
    if not isinstance(tables, list):
        raise LogsError("Log Analytics answered without tables")
    rows: List[Dict[str, Any]] = []
    if tables:
        names = [c.get("name") for c in tables[0].get("columns") or ()]
        rows = [dict(zip(names, r)) for r in tables[0].get("rows") or ()]
    # A 200 with an error object is a partial result (PartialError).
    return rows, bool(answer.get("error"))
