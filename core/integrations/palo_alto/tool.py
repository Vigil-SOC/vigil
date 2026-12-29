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
import logging
import re
import xml.etree.ElementTree as ET  # nosec B405

import httpx
import mcp.types as types

from core.integrations._base.config import missing, resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations._base.tls import tls_verify
from core.integrations.palo_alto.descriptor import PALO_ALTO

logger = logging.getLogger(__name__)


# One fixed tag. The operator's dynamic address group filters on it and a
# deny/drop rule uses that group, so a registration blocks without a commit.
BLOCK_TAG = "vigil-block"
# The list for quiet handling (#7597): the site's own rule on a group filtering
# on it decides what happens (a PBF route, a NAT, a DoS limit, a tighter rule).
MARK_TAG = "vigil-mark"
VSYS = "vsys1"
# The vsys rulebases whose rules can match a source group. Panorama's
# pre/post rulebases are not read.
RULEBASES = ("security", "pbf", "nat", "dos", "qos")
_DENY_ACTIONS = frozenset(
    {"deny", "drop", "reset-client", "reset-server", "reset-both"}
)
# PAN-OS refuses a repeat register/unregister with these entry messages; the
# firewall is then already in the asked-for state (pan-os-python reads them too).
_NO_OP = {"register": "already exists", "unregister": "does not exist"}


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def endpoint(config) -> tuple[str, object]:
    """The /api/ URL and httpx ``verify`` for the saved settings."""
    # The Settings form collects a hostname; PAN-OS is reached over HTTPS.
    host = str(config.get("hostname")).rstrip("/")
    url = host if host.startswith(("http://", "https://")) else f"https://{host}"
    # resolve() always returns every declared field, so a .get(k, True) default
    # would never fire — verify_ssl is present-but-None when unset.
    verify = True if config.get("verify_ssl") is None else config.get("verify_ssl")
    return f"{url}/api/", tls_verify(verify, config.get("ca_cert_path"))


def parse(resp: httpx.Response) -> tuple[ET.Element | None, str | None]:
    """``(root, None)`` for status="success", else ``(None, reason)``.

    The reason is PAN-OS's own <msg> text and per-entry messages, never the
    request: its params carry the API key.
    """
    try:
        root = ET.fromstring(resp.content)  # nosec B314 - the configured firewall
    except ET.ParseError:
        root = None
    if root is not None and resp.status_code == 200 and root.get("status") == "success":
        return root, None
    parts: list[str] = []
    if root is not None:
        for msg in root.iter("msg"):
            # A User-ID error nests a <uid-response>; its <version> is no reason.
            parts += [
                el.text.strip()
                for el in msg.iter()
                if el.tag != "version" and el.text and el.text.strip()
            ]
        parts += [e.get("message") for e in root.iter("entry") if e.get("message")]
    reason = "; ".join(dict.fromkeys(parts)) or "no reason given"
    return None, f"Palo Alto answered HTTP {resp.status_code}: {reason}"


def single_address(value) -> tuple[str | None, str | None]:
    """``(address, None)`` for exactly one IPv4/IPv6 address, else ``(None, why)``."""
    text = str(value or "").strip()
    if not text:
        return None, "ip is required: one IPv4 or IPv6 address"
    if "/" in text:
        return None, f"{text!r} is a network; give one IPv4 or IPv6 address"
    try:
        addr = ipaddress.ip_address(text)
        # A scope id (fe80::1%eth0) is free text and means nothing to PAN-OS.
        if getattr(addr, "scope_id", None):
            return None, f"{text!r} carries a scope id; give the address alone"
        return str(addr), None
    except ValueError:
        return (
            None,
            f"{text!r} is not an IPv4 or IPv6 address (hostnames are not accepted)",
        )


def _uid_message(op: str, ip: str, tag: str = BLOCK_TAG) -> str:
    # No timeout attribute: the registration lasts until it is unregistered.
    return (
        "<uid-message><version>2.0</version><type>update</type><payload>"
        f'<{op}><entry ip="{ip}"><tag><member>{tag}</member></tag></entry></{op}>'
        "</payload></uid-message>"
    )


def _tag_admits(expr: str, tag: str = BLOCK_TAG) -> bool:
    """True when an address carrying only ``tag`` matches the filter.

    Only plain or-lists are read; an and/not filter counts as not matching,
    so the Test fails rather than passing a group the tag alone cannot join.
    """
    terms = {tag, f"'{tag}'", f'"{tag}"'}  # the tag, quoted or not
    words = re.split(r"\s+", expr.replace("(", " ").replace(")", " ").strip())
    if {"and", "not"} & {w.lower() for w in words}:
        return False
    return any(t.strip() in terms for t in re.split(r"\s+or\s+", " ".join(words)))


def _no_op(resp: httpx.Response, op: str) -> bool:
    """True when every refused entry says it was already in the asked-for state."""
    try:
        root = ET.fromstring(resp.content)  # nosec B314 - the configured firewall
    except ET.ParseError:
        return False
    msgs = [e.get("message") or "" for e in root.iter("entry")]
    return bool(msgs) and all(_NO_OP[op] in m for m in msgs)


def running_config(
    api: str, verify, key: str, timeout: float = 30
) -> tuple[ET.Element | None, ET.Element | None, str | None, int]:
    """``(vsys, shared, None, status)`` read from the running config, or
    ``(None, None, reason, status)`` when the vsys read is refused. Raises
    ``httpx.HTTPError`` when the firewall cannot be reached."""

    def show(xpath: str) -> httpx.Response:
        # POST keeps the key out of any logged URL.
        return httpx.post(
            api,
            data={"type": "config", "action": "show", "key": key, "xpath": xpath},
            verify=verify,
            timeout=timeout,
        )

    resp = show(f"/config/devices/entry/vsys/entry[@name='{VSYS}']")
    vsys, reason = parse(resp)
    if reason:
        return None, None, reason, resp.status_code
    # Shared groups count too. PAN-OS answers "No such node" when there are
    # none, so a refusal here only means none are found.
    shared, _ = parse(show("/config/shared/address-group"))
    return vsys, shared, None, resp.status_code


def _action(rule: ET.Element) -> str:
    """A rule's action as one word: security's text, a pbf/dos/qos choice
    element (``forward``, ``protect``, ``class 4``), a NAT's translations."""
    el = rule.find("action")
    if el is None:
        found = [
            t
            for t in (
                "source-translation",
                "destination-translation",
                "dynamic-destination-translation",
            )
            if rule.find(t) is not None
        ]
        return ", ".join(found)
    if (el.text or "").strip():
        return el.text.strip()
    child = next(iter(el), None)
    if child is None:
        return ""
    return (
        f"{child.tag} {child.text.strip()}" if (child.text or "").strip() else child.tag
    )


def tag_rules(
    vsys: ET.Element | None,
    shared: ET.Element | None,
    tag: str,
    rulebases: tuple[str, ...] = RULEBASES,
) -> tuple[list[str], list[dict]]:
    """The dynamic address groups ``tag`` alone joins, and each enabled rule in
    ``rulebases`` using one, as ``{rulebase, name, action, group}`` in order."""
    groups = [
        g.get("name")
        for scope in (vsys, shared)
        if scope is not None
        for ag in scope.iter("address-group")
        for g in ag.findall("entry")
        if _tag_admits(g.findtext("dynamic/filter") or "", tag)
    ]
    found: list[dict] = []
    for base in rulebases if groups and vsys is not None else ():
        for rule in vsys.findall(f".//rulebase/{base}/rules/entry"):
            if (rule.findtext("disabled") or "no").strip() == "yes":
                continue
            # A negated side matches everything but the group, so it does not count.
            members = {
                m.text
                for side in ("source", "destination")
                if (rule.findtext(f"negate-{side}") or "no").strip() != "yes"
                for m in rule.findall(f"{side}/member")
            }
            group = next((g for g in groups if g in members), None)
            if group:
                found.append(
                    {
                        "rulebase": base,
                        "name": rule.get("name"),
                        "action": _action(rule),
                        "group": group,
                    }
                )
    return groups, found


def _denies(rule: dict) -> bool:
    return rule["action"] in _DENY_ACTIONS or rule["action"] == "discard"


def block_setup(vsys: ET.Element | None, shared: ET.Element | None) -> tuple[bool, str]:
    """Whether the running config enforces ``BLOCK_TAG``, naming what is missing."""
    groups, rules = tag_rules(vsys, shared, BLOCK_TAG, ("security",))
    if not groups:
        return False, f"no dynamic address group filter matches tag '{BLOCK_TAG}' alone"
    deny = next((r for r in rules if _denies(r)), None)
    if deny:
        return (
            True,
            f"rule {deny['name']!r} denies group {deny['group']!r} (tag '{BLOCK_TAG}')",
        )
    return False, (
        f"no enabled deny/drop security rule in {VSYS} uses "
        + ", ".join(repr(g) for g in groups)
    )


def _rule_words(rules: list[dict]) -> str:
    return "; ".join(
        f"{r['rulebase']} rule {r['name']!r} ({r['action'] or 'no action'}) "
        f"uses group {r['group']!r}"
        for r in rules
    )


def mark_setup(
    vsys: ET.Element | None, shared: ET.Element | None
) -> tuple[bool | None, str, list[dict]]:
    """``(ok, detail, rules)`` for ``MARK_TAG``: ok is None when no group
    filters on the tag at all (the site has not set mark up), False when no
    enabled rule uses one. A list only denied is listed, not refused."""
    groups, rules = tag_rules(vsys, shared, MARK_TAG)
    if not groups:
        return (
            None,
            f"no dynamic address group filter matches tag '{MARK_TAG}' alone",
            [],
        )
    if not rules:
        return (
            False,
            (
                f"no enabled {', '.join(RULEBASES)} rule in {VSYS} uses "
                + ", ".join(repr(g) for g in groups)
            ),
            [],
        )
    words = f"{_rule_words(rules)} (tag '{MARK_TAG}')"
    if all(_denies(r) for r in rules):
        return True, f"the mark list is denied: it acts as a block ({words})", rules
    return True, words, rules


def _uid(api: str, verify, key: str, op: str, ip: str, tag: str) -> dict:
    """Register or unregister ``ip`` under ``tag``: the tool's answer."""
    # POST keeps the key out of the URL. httpx doesn't follow
    # redirects, so a 3xx (wrong hostname) reads as a failure.
    resp = httpx.post(
        api,
        data={
            "type": "user-id",
            "vsys": VSYS,
            "key": key,
            "cmd": _uid_message(op, ip, tag),
        },
        verify=verify,
        timeout=30,
    )
    _, reason = parse(resp)
    where = f"tag {tag} in {VSYS}"
    if reason and _no_op(resp, op):
        was = "already" if op == "register" else "not"
        return {
            "success": True,
            "ip": ip,
            "message": f"{ip} was {was} registered under {where}",
        }
    if reason:
        return {"error": reason, "status_code": resp.status_code, "ip": ip}
    return {
        "success": True,
        "ip": ip,
        "message": f"{op}ed {ip} {'under' if op == 'register' else 'from'} {where}",
    }


async def handle_list_tools():
    ip_schema = {
        "type": "object",
        "properties": {
            "ip": {
                "type": "string",
                "description": "One IPv4 or IPv6 address, not a network",
            },
            "reason": {"type": "string"},
        },
        "required": ["ip", "reason"],
    }
    return [
        types.Tool(
            name="pan_block_ip",
            description=(
                f"Register one IPv4/IPv6 address under tag '{BLOCK_TAG}' in {VSYS} "
                "via the User-ID API (no commit, no expiry). Traffic is denied only "
                "where a deny/drop rule uses a dynamic address group on that tag."
            ),
            inputSchema=ip_schema,
        ),
        types.Tool(
            name="pan_unblock_ip",
            description=f"Unregister one IPv4/IPv6 address from tag '{BLOCK_TAG}' in {VSYS}",
            inputSchema=ip_schema,
        ),
        types.Tool(
            name="pan_mark_ip",
            description=(
                f"Register one IPv4/IPv6 address under tag '{MARK_TAG}' in {VSYS} "
                "via the User-ID API (no commit, no expiry), for the site's own "
                "rules on a dynamic address group filtering on that tag. Refused "
                "when no enabled security, pbf, nat, dos or qos rule uses such a "
                "group; the answer lists each rule found and its action."
            ),
            inputSchema=ip_schema,
        ),
        types.Tool(
            name="pan_unmark_ip",
            description=f"Unregister one IPv4/IPv6 address from tag '{MARK_TAG}' in {VSYS}",
            inputSchema=ip_schema,
        ),
        types.Tool(
            name="pan_get_threats",
            description="Get threat logs",
            inputSchema={
                "type": "object",
                "properties": {"limit": {"type": "integer", "default": 20}},
                "required": [],
            },
        ),
    ]


async def handle_call_tool(name: str, arguments: dict | None):
    config = resolve(PALO_ALTO)
    api_key = config.get("api_key")
    if missing(config, "hostname", "api_key"):
        return result({"error": "Palo Alto not configured"})

    api, verify = endpoint(config)
    args = arguments or {}

    try:
        if name in ("pan_block_ip", "pan_unblock_ip", "pan_mark_ip", "pan_unmark_ip"):
            ip, why = single_address(args.get("ip"))
            if ip is None:
                return result({"error": why})
            op = "register" if name in ("pan_block_ip", "pan_mark_ip") else "unregister"
            if name not in ("pan_mark_ip", "pan_unmark_ip"):
                return result(_uid(api, verify, api_key, op, ip, BLOCK_TAG))
            if op == "unregister":
                return result(_uid(api, verify, api_key, op, ip, MARK_TAG))
            # A mark no rule reads would do nothing while the case claims it:
            # read the running config first, as the Test does.
            vsys, shared, reason, status = running_config(api, verify, api_key)
            if reason:
                return result(
                    {
                        "error": f"the running config could not be read: {reason}",
                        "status_code": status,
                        "ip": ip,
                    }
                )
            ok, detail, rules = mark_setup(vsys, shared)
            if not ok:
                return result({"error": f"{ip} not marked: {detail}", "ip": ip})
            answer = _uid(api, verify, api_key, op, ip, MARK_TAG)
            if answer.get("success"):
                # What a rule named when it was marked, not what the rule does.
                answer.update({"list": MARK_TAG, "rules": rules})
                answer["message"] += f"; {detail}"
            return result(answer)

        elif name == "pan_get_threats":
            resp = httpx.get(
                api,
                params={
                    # `or 20`: see the aad_get_sign_ins note — a null limit would
                    # reach the wire as "nlogs=" under httpx.
                    "type": "log",
                    "log-type": "threat",
                    "key": api_key,
                    "nlogs": args.get("limit") or 20,
                },
                verify=verify,
                timeout=30,
            )
            # A bad key often comes back as HTTP 403, or 200 with status="error".
            # The body can echo the request, so the message stays the status only.
            body = resp.text[:400]
            refused = resp.status_code != 200 or 'status="error"' in body
            if refused:
                return result(
                    {
                        "error": f"Palo Alto answered HTTP {resp.status_code}",
                        "status_code": resp.status_code,
                    }
                )
            return result(
                {
                    "success": True,
                    "status_code": resp.status_code,
                    "message": "Read threat logs",
                }
            )

        return result({"error": f"Unknown tool: {name}"})
    except Exception as e:
        return result({"error": str(e)})


server = tool_server("palo-alto", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
