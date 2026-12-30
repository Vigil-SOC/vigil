import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded. Add it
# here so the ``core.*`` imports below resolve; otherwise they fail at spawn.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import base64
import ipaddress
import json
import logging
import time
from datetime import datetime, timezone
from urllib.parse import quote

import httpx
import mcp.types as types

from core.config import get_settings
from core.integrations._base.aad_token import TokenError, fetch_client_credentials_token
from core.integrations._base.config import resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations.microsoft_defender.descriptor import MICROSOFT_DEFENDER

logger = logging.getLogger(__name__)


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def odata_string(value: str) -> str:
    """An OData string literal: a quote inside it is escaped by doubling it."""
    return "'" + value.replace("'", "''") + "'"


def refusal(resp: httpx.Response) -> dict:
    """Defender's own status and message for a call it refused."""
    try:
        err = resp.json().get("error") or {}
        message = err.get("message") if isinstance(err, dict) else str(err)
    except (ValueError, AttributeError):
        message = None
    return {
        "error": message or resp.reason_phrase or "request refused",
        "status": resp.status_code,
    }


def action_summary(action: dict) -> dict:
    """A machine action's ID, type and status: Pending/InProgress is requested, not done."""
    return {
        "action_id": action.get("id"),
        "machine_id": action.get("machineId"),
        "type": action.get("type"),
        "status": action.get("status"),
        "created": action.get("creationDateTimeUtc"),
        "updated": action.get("lastUpdateDateTimeUtc"),
    }


def isolation_state(actions: list[dict]) -> dict:
    """Isolation state from a machine's actions; /machines carries no such field.

    The latest Isolate/Unisolate that succeeded sets the state; a newer one
    still Pending/InProgress is reported beside it as ``pending``.
    """
    acts = sorted(
        (a for a in actions if a.get("type") in ("Isolate", "Unisolate")),
        key=lambda a: a.get("creationDateTimeUtc") or "",
        reverse=True,
    )
    done = next((a for a in acts if a.get("status") == "Succeeded"), None)
    latest = acts[0] if acts else None
    pending = (
        latest if latest and latest.get("status") in ("Pending", "InProgress") else None
    )
    return {
        "state": "isolated" if done and done["type"] == "Isolate" else "not_isolated",
        "pending": action_summary(pending) if pending else None,
        "latest_action": action_summary(latest) if latest else None,
    }


def package_location(action: dict, tenant=None) -> str:
    """Where a package left in Defender is: its machine action and the device
    page it is downloaded from. Never the short-lived SAS download link."""
    mid = action.get("machineId") or ""
    tid = f"?tid={quote(tenant, safe='')}" if tenant else ""
    return (
        f"Defender machine action {action.get('id')} (investigation package), "
        f"https://security.microsoft.com/machines/{quote(mid, safe='')}/overview{tid}"
    )


# Under Vigil's 60 s fetch, after the action read and GetPackageUri.
DOWNLOAD_SECONDS = 25


def download_package(url: str, max_bytes: int) -> bytearray | None:
    """The package's bytes, or None when it is over ``max_bytes`` (refused by
    its Content-Length, or cut off while streaming, never buffered whole) or
    not downloaded within DOWNLOAD_SECONDS: either way it stays in Defender."""
    deadline = time.monotonic() + DOWNLOAD_SECONDS
    with httpx.stream("GET", url, timeout=20, follow_redirects=True) as resp:
        resp.raise_for_status()
        length = resp.headers.get("content-length")
        if length and length.isdigit() and int(length) > max_bytes:
            return None
        data = bytearray()
        for chunk in resp.iter_bytes():
            data += chunk
            if len(data) > max_bytes or time.monotonic() > deadline:
                return None
        return data


# Alerts come from Graph alerts_v2; machines and isolation stay on the Defender
# for Endpoint API, which Graph has no equivalent for.
DEFENDER_SCOPE = "https://api.securitycenter.microsoft.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
GRAPH_ALERTS = "https://graph.microsoft.com/v1.0/security/alerts_v2"
# The traffic read's default rows: the binding's limit plus one.
TRAFFIC_LIMIT = 10_001


def get_token(scope: str = DEFENDER_SCOPE):
    """Access token for ``scope``, or None when credentials are not configured.

    Raises ``TokenError`` when they are configured but the exchange fails.
    """
    config = resolve(MICROSOFT_DEFENDER)
    tenant = config.get("tenant_id")
    client_id = config.get("client_id")
    client_secret = config.get("client_secret")
    if not all([tenant, client_id, client_secret]):
        return None
    return fetch_client_credentials_token(
        "Microsoft Defender",
        tenant,
        client_id,
        client_secret,
        scope,
    )


async def handle_list_tools():
    return [
        types.Tool(
            name="mde_get_alerts",
            description="Get recent Microsoft Defender XDR alerts (Microsoft Graph "
            "alerts_v2; Sentinel alerts are left to the Sentinel integration)",
            inputSchema={
                "type": "object",
                "properties": {"limit": {"type": "integer", "default": 20}},
                "required": [],
            },
        ),
        types.Tool(
            name="mde_get_machine",
            description="Get machine info",
            inputSchema={
                "type": "object",
                "properties": {"machine_id": {"type": "string"}},
                "required": ["machine_id"],
            },
        ),
        types.Tool(
            name="mde_find_machine",
            description="Find machines by host name or IP: each match's machine "
            "ID, name and isolation state",
            inputSchema={
                "type": "object",
                "properties": {
                    "hostname": {"type": "string"},
                    "ip": {"type": "string"},
                },
                "required": [],
            },
        ),
        types.Tool(
            name="mde_address_devices",
            description="Which devices Defender recorded holding an IP address "
            "between two times (DeviceNetworkInfo): each device's first and last "
            "record in the window. Needs ThreatHunting.Read.All",
            inputSchema={
                "type": "object",
                "properties": {
                    "ip": {"type": "string"},
                    "from": {"type": "string", "description": "ISO 8601"},
                    "to": {"type": "string", "description": "ISO 8601"},
                },
                "required": ["ip", "from", "to"],
            },
        ),
        types.Tool(
            name="mde_network_traffic",
            description="Connections Defender's onboarded devices recorded between "
            "two times (DeviceNetworkEvents), summarized from the side that opened "
            "each to the side that answered: source, destination, port, ActionType, "
            "count and first/last seen. Optional addresses (IPs or CIDRs) and ports "
            "keep rows touching either. Takes no query text. Needs "
            "ThreatHunting.Read.All",
            inputSchema={
                "type": "object",
                "properties": {
                    "from": {"type": "string", "description": "ISO 8601"},
                    "to": {"type": "string", "description": "ISO 8601"},
                    "limit": {"type": "integer", "default": TRAFFIC_LIMIT},
                    "addresses": {"type": "array", "items": {"type": "string"}},
                    "ports": {"type": "array", "items": {"type": "integer"}},
                },
                "required": ["from", "to"],
            },
        ),
        types.Tool(
            name="mde_get_machine_action",
            description="Read a machine action (e.g. an isolate or release): its "
            "type and status (Pending, InProgress, Succeeded, Failed...)",
            inputSchema={
                "type": "object",
                "properties": {"action_id": {"type": "string"}},
                "required": ["action_id"],
            },
        ),
        types.Tool(
            name="mde_release",
            description="Release a machine from isolation; answers the machine "
            "action Defender created",
            inputSchema={
                "type": "object",
                "properties": {
                    "machine_id": {"type": "string"},
                    "comment": {"type": "string"},
                },
                "required": ["machine_id", "comment"],
            },
        ),
        types.Tool(
            name="mde_collect_package",
            description="Collect an investigation package from a machine; answers "
            "the machine action Defender created, whose status says when the "
            "package is ready. Needs Machine.CollectForensics",
            inputSchema={
                "type": "object",
                "properties": {
                    "machine_id": {"type": "string"},
                    "comment": {"type": "string"},
                },
                "required": ["machine_id", "comment"],
            },
        ),
        types.Tool(
            name="mde_get_package",
            description="Download the investigation package a finished collection "
            "made, as a zip; over max_bytes, where it stays in Defender instead",
            inputSchema={
                "type": "object",
                "properties": {
                    "action_id": {"type": "string"},
                    "max_bytes": {"type": "integer"},
                },
                "required": ["action_id", "max_bytes"],
            },
        ),
        types.Tool(
            name="mde_isolate",
            description="Isolate machine; answers the machine action Defender "
            "created, whose status says whether the isolation is done",
            inputSchema={
                "type": "object",
                "properties": {
                    "machine_id": {"type": "string"},
                    "comment": {"type": "string"},
                },
                "required": ["machine_id", "comment"],
            },
        ),
    ]


def kql_time(raw, ms: bool = False) -> str:
    """An ISO 8601 time as a KQL datetime literal (UTC); no zone reads as UTC.
    ms keeps milliseconds, so a day's last millisecond stays inside it."""
    at = datetime.fromisoformat(str(raw).strip().replace("Z", "+00:00"))
    at = at.astimezone(timezone.utc) if at.tzinfo else at
    text = (
        at.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        if ms
        else at.strftime("%Y-%m-%dT%H:%M:%S")
    )
    return f"datetime({text}Z)"


def address_devices(args: dict) -> dict:
    """Devices whose DeviceNetworkInfo listed the address between from and to,
    through Graph runHuntingQuery (#6474). Failures read as refusal() does."""
    from core.integrations.microsoft_defender import vulnerabilities as vulns
    from core.integrations.microsoft_defender.ingestion import (
        MicrosoftDefenderIngestion,
    )

    try:
        ip = str(ipaddress.ip_address(str(args.get("ip") or "").strip()))
        start, end = kql_time(args.get("from")), kql_time(args.get("to"))
    except ValueError:
        return {
            "error": "ip must be an IP address, from and to ISO 8601 times",
            "kind": "invalid_args",
        }
    if start > end:
        return {"error": "from is after to", "kind": "invalid_args"}
    # The address goes in only as a validated, quoted string literal.
    kql = (
        f"DeviceNetworkInfo | where Timestamp between ({start} .. {end})"
        " | mv-expand IPAddresses"
        f" | where tostring(IPAddresses.IPAddress) == {json.dumps(ip)}"
        " | summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp)"
        " by DeviceId, DeviceName"
    )
    defender = MicrosoftDefenderIngestion()
    what = "address read"
    try:
        vulns._token(defender, 30.0, what)
        rows = vulns._query(defender, kql, time.monotonic() + 60.0, what)
    except vulns._Stop as stop:
        # Typed, so the caller reads Defender's reason, not the raw payload.
        return {"error": stop.reason, "status": stop.status, "kind": "backend_error"}
    devices = [
        {
            "device_name": r.get("devicename"),
            "device_id": r.get("deviceid"),
            "first_seen": r.get("firstseen"),
            "last_seen": r.get("lastseen"),
        }
        for r in rows
        if r.get("devicename")
    ]
    return {"count": len(devices), "devices": devices, "note": vulns.UNVERIFIED}


# DeviceNetworkEvents action types where the device opened the connection; an
# accepted inbound one was opened by the remote side. Any other reads not known.
_OPENED_HERE = (
    "ConnectionSuccess",
    "ConnectionFailed",
    "ConnectionRequest",
    "ConnectionAttempt",
)


def _whole(v, low: int, high: int) -> int:
    """A whole number from low to high; anything else is a ValueError."""
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != int(v):
        raise ValueError
    if not low <= v <= high:
        raise ValueError
    return int(v)


def _traffic_filter(args: dict) -> str:
    """The first pass's filter: either end in an address or range, or the port
    in the list. Each value is validated and written only as a literal."""
    addresses, ports = args.get("addresses"), args.get("ports")
    if addresses is None and ports is None:
        return ""
    addresses = [] if addresses is None else addresses
    ports = [] if ports is None else ports
    if not isinstance(addresses, list) or not isinstance(ports, list):
        raise ValueError
    nets = [ipaddress.ip_network(str(a).strip(), strict=False) for a in addresses]
    nums = [_whole(p, 0, 65535) for p in ports]
    clauses = []
    for version, fn in ((4, "ipv4_is_in_any_range"), (6, "ipv6_is_in_any_range")):
        ranges = json.dumps([str(n) for n in nets if n.version == version])
        if ranges != "[]":
            clauses += [
                f"{fn}({end}, dynamic({ranges}))" for end in ("Source", "Destination")
            ]
    if nums:
        clauses.append(f"Port in ({', '.join(map(str, sorted(set(nums))))})")
    return f" | where {' or '.join(clauses) or 'false'}"


def network_traffic(args: dict) -> dict:
    """DeviceNetworkEvents between from and to, one row per opener, answerer,
    port and ActionType, through Graph runHuntingQuery (#6518)."""
    from core.integrations.microsoft_defender import vulnerabilities as vulns
    from core.integrations.microsoft_defender.ingestion import (
        MicrosoftDefenderIngestion,
    )

    try:
        start = kql_time(args.get("from"), ms=True)
        end = kql_time(args.get("to"), ms=True)
        limit = args.get("limit")
        # Advanced hunting returns at most 100,000 rows.
        limit = TRAFFIC_LIMIT if limit is None else _whole(limit, 1, 100_000)
        where = _traffic_filter(args)
    except (TypeError, ValueError, OverflowError):
        return {
            "error": "from and to must be ISO 8601 times, limit a whole number "
            "from 1 to 100000, "
            "addresses IPs or CIDRs and ports whole numbers from 0 to 65535",
            "kind": "invalid_args",
        }
    if start > end:
        return {"error": "from is after to", "kind": "invalid_args"}
    opened = ", ".join(json.dumps(a) for a in _OPENED_HERE)
    # Rows are the device's side; an IPv4-mapped IPv6 address reads as IPv4.
    kql = (
        # to is a day's last millisecond; Timestamp is finer, so end before the next.
        f"DeviceNetworkEvents | where Timestamp >= {start} and Timestamp < {end} + 1ms"
        ' | where ActionType != "ListeningConnectionCreated" and isnotempty(RemoteIP)'
        ' | extend Inbound = ActionType == "InboundConnectionAccepted"'
        ' | extend Local = replace_regex(LocalIP, @"^::ffff:", ""),'
        ' Remote = replace_regex(RemoteIP, @"^::ffff:", "")'
        " | extend Source = iff(Inbound, Remote, Local),"
        " Destination = iff(Inbound, Local, Remote),"
        " Port = iff(Inbound, LocalPort, RemotePort),"
        f' Direction = iff(Inbound or ActionType in ({opened}), "opened", "not known")'
        f"{where}"
        " | summarize Connections = count(), FirstSeen = min(Timestamp),"
        " LastSeen = max(Timestamp) by Source, Destination, Port, ActionType, Direction"
        f" | take {limit}"
    )
    defender = MicrosoftDefenderIngestion()
    what = "traffic read"
    try:
        vulns._token(defender, 30.0, what)
        rows = vulns._query(defender, kql, time.monotonic() + 240.0, what)
    except vulns._Stop as stop:
        return {"error": stop.reason, "status": stop.status, "kind": "backend_error"}
    connections = [
        {
            "source": r.get("source"),
            "destination": r.get("destination"),
            "port": r.get("port"),
            "action": r.get("actiontype"),
            "direction": r.get("direction"),
            "count": r.get("connections"),
            "first_seen": r.get("firstseen"),
            "last_seen": r.get("lastseen"),
        }
        for r in rows
    ]
    return {
        "count": len(connections),
        "connections": connections,
        "note": vulns.UNVERIFIED,
    }


# Graph advanced hunting, on the ingestion client's own token.
_HUNTING_TOOLS = {
    "mde_address_devices": address_devices,
    "mde_network_traffic": network_traffic,
}


async def handle_call_tool(name: str, arguments: dict | None):
    if name in _HUNTING_TOOLS:
        if not all(
            resolve(MICROSOFT_DEFENDER).get(k)
            for k in ("tenant_id", "client_id", "client_secret")
        ):
            return result({"error": "Microsoft Defender not configured"})
        return result(await asyncio.to_thread(_HUNTING_TOOLS[name], arguments or {}))
    try:
        token = get_token(GRAPH_SCOPE if name == "mde_get_alerts" else DEFENDER_SCOPE)
    except TokenError as exc:
        return result({"error": str(exc)})
    if not token:
        return result({"error": "Microsoft Defender not configured"})

    args = arguments or {}
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    base = "https://api.securitycenter.microsoft.com/api"

    try:
        if name == "mde_get_alerts":
            resp = httpx.get(
                GRAPH_ALERTS,
                headers=headers,
                params={"$top": args.get("limit", 20)},
                timeout=30,
            )
            if resp.is_error:
                return result(refusal(resp))
            alerts = [
                {
                    "id": a.get("id"),
                    "title": a.get("title"),
                    "severity": a.get("severity"),
                    "status": a.get("status"),
                    "service_source": a.get("serviceSource"),
                    "created": a.get("createdDateTime"),
                }
                for a in resp.json().get("value", [])
                if str(a.get("serviceSource") or "").casefold() != "microsoftsentinel"
            ]
            return result({"count": len(alerts), "alerts": alerts})

        elif name == "mde_get_machine":
            mid = args.get("machine_id")
            if not mid:
                return result({"error": "machine_id required"})
            resp = httpx.get(f"{base}/machines/{mid}", headers=headers, timeout=30)
            resp.raise_for_status()
            return result({"machine": resp.json()})

        elif name == "mde_find_machine":
            clauses = []
            if host := (args.get("hostname") or "").lower():
                # Defender keeps the lowercase FQDN; an alert often has the short name.
                clauses.append(f"computerDnsName eq {odata_string(host)}")
                clauses.append(
                    f"startswith(computerDnsName,{odata_string(host + '.')})"
                )
            if ip := args.get("ip"):
                clauses.append(f"lastIpAddress eq {odata_string(ip)}")
                clauses.append(f"lastExternalIpAddress eq {odata_string(ip)}")
            if not clauses:
                return result({"error": "hostname or ip required"})
            resp = httpx.get(
                f"{base}/machines",
                headers=headers,
                params={"$filter": " or ".join(clauses)},
                timeout=30,
            )
            if resp.is_error:
                return result(refusal(resp))
            machines = []
            for m in resp.json().get("value", []):
                acts = httpx.get(
                    f"{base}/machineactions",
                    headers=headers,
                    params={
                        "$filter": f"machineId eq {odata_string(m.get('id') or '')}"
                    },
                    timeout=30,
                )
                if acts.is_error:
                    return result(refusal(acts))
                machines.append(
                    {
                        "machine_id": m.get("id"),
                        "name": m.get("computerDnsName"),
                        "last_ip": m.get("lastIpAddress"),
                        "external_ip": m.get("lastExternalIpAddress"),
                        "health": m.get("healthStatus"),
                        "isolation": isolation_state(acts.json().get("value", [])),
                    }
                )
            return result({"count": len(machines), "machines": machines})

        elif name == "mde_get_machine_action":
            aid = args.get("action_id")
            if not aid:
                return result({"error": "action_id required"})
            resp = httpx.get(
                f"{base}/machineactions/{quote(aid, safe='')}",
                headers=headers,
                timeout=30,
            )
            if resp.status_code == 404:
                return result({"error": "machine action not found", "status": 404})
            if resp.is_error:
                return result(refusal(resp))
            return result(action_summary(resp.json()))

        elif name in ("mde_isolate", "mde_release"):
            mid = args.get("machine_id")
            comment = args.get("comment")
            if not mid or not comment:
                return result({"error": "machine_id and comment required"})
            isolate = name == "mde_isolate"
            body = {"Comment": comment}
            if isolate:
                body["IsolationType"] = "Full"
            resp = httpx.post(
                f"{base}/machines/{quote(mid, safe='')}/"
                f"{'isolate' if isolate else 'unisolate'}",
                headers=headers,
                json=body,
                timeout=30,
            )
            if resp.status_code == 404:
                return result({"error": "machine not found", "status": 404})
            if resp.is_error:
                return result(refusal(resp))
            # Defender accepted a request; the action's status says when it is done.
            return result(action_summary(resp.json()))

        elif name == "mde_collect_package":
            mid = args.get("machine_id")
            comment = args.get("comment")
            if not mid or not comment:
                return result({"error": "machine_id and comment required"})
            resp = httpx.post(
                f"{base}/machines/{quote(mid, safe='')}/collectInvestigationPackage",
                headers=headers,
                json={"Comment": comment},
                timeout=30,
            )
            if resp.status_code == 404:
                return result({"error": "machine not found", "status": 404})
            if resp.is_error:
                # e.g. a collection already running, or no CollectForensics.
                return result(refusal(resp))
            return result(action_summary(resp.json()))

        elif name == "mde_get_package":
            aid = args.get("action_id")
            limit = args.get("max_bytes")
            if not aid or isinstance(limit, bool) or not isinstance(limit, int):
                return result({"error": "action_id and max_bytes required"})
            # An agent's own call is held to the upload limit too.
            limit = min(limit, get_settings().max_upload_size_mb * 1024 * 1024)
            action_url = f"{base}/machineactions/{quote(aid, safe='')}"
            resp = httpx.get(action_url, headers=headers, timeout=30)
            if resp.status_code == 404:
                return result({"error": "machine action not found", "status": 404})
            if resp.is_error:
                return result(refusal(resp))
            action = resp.json()
            resp = httpx.get(f"{action_url}/GetPackageUri", headers=headers, timeout=30)
            if resp.is_error:
                return result(refusal(resp))
            # A SAS link valid for minutes: fetched here, never handed on, and
            # kept out of the error too (httpx's message quotes the URL).
            try:
                data = await asyncio.to_thread(
                    download_package, resp.json().get("value") or "", limit
                )
            except httpx.HTTPStatusError as exc:
                return result(
                    {
                        "error": "package download refused",
                        "status": exc.response.status_code,
                    }
                )
            except (httpx.HTTPError, httpx.InvalidURL) as exc:
                return result(
                    {"error": f"package download failed ({type(exc).__name__})"}
                )
            tenant = resolve(MICROSOFT_DEFENDER).get("tenant_id")
            if data is None:
                return result({"location": package_location(action, tenant)})
            file = f"{action.get('machineId') or 'machine'}-{action.get('id')}.zip"
            return [
                types.EmbeddedResource(
                    type="resource",
                    resource=types.BlobResourceContents(
                        uri=f"mde://machineactions/{quote(aid, safe='')}/{file}",
                        mimeType="application/zip",
                        blob=base64.b64encode(data).decode("ascii"),
                    ),
                ),
                *result({"name": file, "size": len(data)}),
            ]

        return result({"error": f"Unknown tool: {name}"})
    except Exception as e:
        return result({"error": str(e)})


server = tool_server("microsoft-defender", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
