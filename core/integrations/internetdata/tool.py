import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded. Add it
# here so the ``core.*`` imports below resolve; otherwise they fail at spawn.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import ipaddress
import json

import httpx
import mcp.server.stdio
import mcp.types as types
from mcp.server import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from core.integrations._base.config import resolve
from core.integrations._base.tool_result import run_tool
from core.integrations.internetdata.descriptor import INTERNETDATA

_URL = "https://api.internetdata.io/{ip}"


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def get_config():
    return resolve(INTERNETDATA)


def _refused(ip: str):
    """Local answer for input that must not leave the install. None when public."""
    if not isinstance(ip, str):
        return {"ip": ip, "error": "invalid IP address"}
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return {"ip": ip, "error": "invalid IP address"}
    # Multicast, reserved, and site-local can still be flagged global.
    # Shared ranges such as 100.64/10 are neither private nor global.
    if (
        parsed.is_multicast
        or parsed.is_reserved
        or parsed.is_private
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_unspecified
        or getattr(parsed, "is_site_local", False)
        or not parsed.is_global
    ):
        return {"ip": ip, "error": "non-public address"}
    return None


def lookup_ip(ip: str, api_key: str | None):
    """One address. Without a key it answers the country, the AS, the hostname
    and the Tor, relay and anycast flags; a paid key adds region, city,
    coordinates and the company."""
    refused = _refused(ip)
    if refused is not None:
        return refused
    parsed = ipaddress.ip_address(ip)
    headers = {"X-Api-Key": api_key} if api_key else {}
    try:
        resp = httpx.get(_URL.format(ip=parsed), headers=headers, timeout=10)
    except Exception as e:
        return {"ip": ip, "error": str(e)}
    if resp.status_code != 200:
        try:
            message = resp.json().get("error")
        except ValueError:
            message = None
        return {"ip": ip, "error": message or f"HTTP {resp.status_code}"}
    data = resp.json()
    location = data.get("location") or {}
    asn = data.get("asn") or {}
    return {
        "ip": ip,
        "country": location.get("country_name"),
        "country_code": location.get("country"),
        "region": location.get("region"),
        "city": location.get("city"),
        "lat": location.get("latitude"),
        "lon": location.get("longitude"),
        "asn": asn.get("asn"),
        "as_name": asn.get("name"),
        "as_domain": asn.get("domain"),
        "prefix": asn.get("prefix"),
        "org": (data.get("company") or {}).get("name") or asn.get("name"),
        "hostname": data.get("hostname"),
        "is_tor": data.get("is_tor"),
        "is_relay": data.get("is_relay"),
        "is_anycast": data.get("is_anycast"),
    }


async def handle_list_tools():
    return [
        types.Tool(
            name="lookup_ip",
            description="Get the location, AS, hostname and Tor or relay flags of an IP address",
            inputSchema={
                "type": "object",
                "properties": {"ip": {"type": "string"}},
                "required": ["ip"],
            },
        ),
        types.Tool(
            name="lookup_ip_batch",
            description="Look up multiple IPs",
            inputSchema={
                "type": "object",
                "properties": {"ips": {"type": "array", "items": {"type": "string"}}},
                "required": ["ips"],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: dict | None):
    # The key is optional: without one the lookup still answers the basics.
    api_key = get_config().get("api_key") or None
    args = arguments or {}

    if name == "lookup_ip":
        ip = args.get("ip")
        if not ip:
            return result({"error": "ip required"})
        return result(lookup_ip(ip, api_key))

    elif name == "lookup_ip_batch":
        ips = args.get("ips", [])
        if not ips:
            return result({"error": "ips required"})
        results = [lookup_ip(ip, api_key) for ip in ips[:10]]
        return result({"count": len(results), "results": results})

    return result({"error": f"Unknown tool: {name}"})


async def _on_list_tools(_ctx, _params):
    return types.ListToolsResult(tools=await handle_list_tools())


async def _on_call_tool(_ctx, params):
    return await run_tool(handle_call_tool, params)


server = Server(
    "internetdata",
    on_list_tools=_on_list_tools,
    on_call_tool=_on_call_tool,
)


async def main():
    async with mcp.server.stdio.stdio_server() as (read, write):
        await server.run(
            read,
            write,
            InitializationOptions(
                server_name="internetdata",
                server_version="0.1.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
            ),
        )


if __name__ == "__main__":
    asyncio.run(main())
