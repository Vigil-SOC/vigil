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
import re
from datetime import datetime, timezone
from urllib.parse import quote

import httpx
import mcp.types as types

from core.detections import seclang
from core.integrations._base.config import missing, resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations._base.tls import tls_client
from core.integrations.coraza.descriptor import CORAZA

# Pinned: the facts in docs/coraza.md were measured on these releases.
VERSION = "Caddy v2.11.9, coraza-caddy v2.7.1, Coraza v3.9.0"
REQUIRED = ("admin_url",)
# Vigil's mark: this comment line, then exactly the directive below it. Only a
# pair of these lines is ever written or removed.
MARK = "# vigil:block-request"
# A write reloads Caddy's whole config before it answers: give it most of the
# act's 30 s, beside a read on each side.
WRITE_TIMEOUT = 15
_HOST = re.compile(
    r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*"
)
_RULE_ID = re.compile(r"[1-9][0-9]{0,9}")


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def directive(rule_id: str) -> str:
    return f'SecRuleUpdateActionById {rule_id} "deny,status:403"'


def mark(host: str, rule_id: str, note: str) -> str:
    # One line: nothing unprintable (no line break of any kind), no backslash.
    clean = "".join(c if c.isprintable() and c != "\\" else " " for c in note or "")
    clean = re.sub(r"\s+", " ", clean).strip()[:200]
    at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{MARK} host={host} rule={rule_id} at={at} note={clean}".rstrip()


def target_of(host, rule_id) -> tuple[tuple[str, str] | None, str | None]:
    host, rid = str(host or "").strip().lower(), str(rule_id or "").strip()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST.fullmatch(host):
            return None, f"host {host!r} is not a bare name or address"
    if not _RULE_ID.fullmatch(rid):
        return None, f"rule id {rid!r} is not a positive integer"
    return (host, rid), None


def directive_of(value) -> tuple[tuple[str, str] | None, str | None]:
    """``<host>@<rule id>`` as the block answered it."""
    host, at, rid = str(value or "").strip().partition("@")
    if not at:
        return None, f"directive {value!r} is not <host>@<rule id>"
    return target_of(host, rid)


def ours_at(text: str, host: str, rule_id: str) -> int | None:
    """The line index of Vigil's mark for this host and rule in ``text``, when
    the very next line is its directive; else None."""
    lines = text.split("\n")
    head = f"{MARK} host={host} rule={rule_id}"
    for i, line in enumerate(lines[:-1]):
        s = line.strip()
        if (s == head or s.startswith(head + " ")) and lines[
            i + 1
        ].strip() == directive(rule_id):
            return i
    return None


class Admin:
    def __init__(self, config, timeout: float = 5):
        base = str(config["admin_url"]).strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = f"http://{base}"
        # resolve() returns every field, so verify_ssl is present-but-None when unset.
        verify = True if config.get("verify_ssl") is None else config.get("verify_ssl")
        self.client = httpx.Client(
            base_url=base,
            verify=tls_client(
                verify,
                config.get("ca_cert_path"),
                config.get("client_cert_path"),
                config.get("client_key_path"),
            ),
            timeout=timeout,
            headers={"Accept": "application/json"},
        )

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.client.close()

    def config(self) -> tuple[dict | None, str | None, str | None]:
        """``(running config, Etag, None)``; ``(None, None, why)`` otherwise."""
        resp = self.client.get("/config/")
        if resp.status_code != 200:
            return None, None, refusal(resp)
        try:
            obj = resp.json()
        except ValueError:
            obj = None
        if not isinstance(obj, dict):
            return None, None, "Caddy answered with no config"
        return obj, resp.headers.get("Etag"), None

    def patch(self, path: list, value, etag: str | None) -> str | None:
        """Replace the value at ``path`` on the whole config read as ``etag``;
        a changed config is refused by Caddy (412) and is the answer. A write
        Caddy did not answer in time raises httpx.TimeoutException: it may
        still load, so the caller reads again."""
        if not etag:
            return "Caddy sent no Etag with its config; nothing was written"
        resp = self.client.patch(
            "/config/" + "/".join(quote(str(p), safe="") for p in path),
            content=json.dumps(value),
            headers={"Content-Type": "application/json", "If-Match": etag},
            timeout=WRITE_TIMEOUT,
        )
        return None if resp.status_code == 200 else refusal(resp)


def refusal(resp: httpx.Response) -> str:
    try:
        msg = str(resp.json().get("error") or "")
    except (ValueError, AttributeError):
        msg = resp.text.strip()
    if resp.status_code == 412:
        return (
            "Caddy's config changed since it was read (412 Precondition Failed); "
            "nothing was written"
        )
    return f"Caddy answered HTTP {resp.status_code}" + (f": {msg[:300]}" if msg else "")


def _wafs(node, path: list, out: list) -> None:
    """Every waf handler under ``node``, with its path in the config."""
    if isinstance(node, dict):
        if node.get("handler") == "waf":
            out.append((path, node))
        for key, value in node.items():
            _wafs(value, path + [key], out)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _wafs(item, path + [i], out)


def sites(config: dict, host: str) -> list:
    """``(path, hosts, waf handlers)`` of each top-level route whose host
    matcher names ``host``: hosts is every host its matchers name."""
    found = []
    servers = (((config.get("apps") or {}).get("http") or {}).get("servers")) or {}
    for name, server in servers.items():
        for i, route in enumerate((server or {}).get("routes") or []):
            hosts = {
                str(h).lower()
                for m in route.get("match") or []
                if isinstance(m, dict)
                for h in m.get("host") or []
            }
            if host in hosts:
                path = ["apps", "http", "servers", name, "routes", i]
                wafs: list = []
                _wafs(route.get("handle") or [], path + ["handle"], wafs)
                found.append((path, hosts, wafs))
    return found


def host_sites(config: dict) -> set:
    """Every host a top-level route's matcher names."""
    servers = (((config.get("apps") or {}).get("http") or {}).get("servers")) or {}
    return {
        str(h).lower()
        for server in servers.values()
        for route in (server or {}).get("routes") or []
        for m in route.get("match") or []
        if isinstance(m, dict)
        for h in m.get("host") or []
    }


def _engine_problem(waf: dict, lines: list) -> str | None:
    """Why a deny in this handler might block nothing, from what Vigil can
    read; Coraza's default engine is On."""
    if waf.get("include"):
        # coraza-caddy loads these after the directives: unreadable, and last.
        return "loads include files after its directives, which Vigil cannot read"
    words = [line.split() for line in lines]
    last_include = max(
        (i for i, w in enumerate(words) if w and w[0].lower() == "include"),
        default=-1,
    )
    engine = [
        w[1]
        for i, w in enumerate(words[last_include + 1 :])
        if len(w) > 1 and w[0].lower() == "secruleengine"
    ]
    if engine:
        return (
            None if engine[-1].lower() == "on" else f"sets SecRuleEngine {engine[-1]}"
        )
    if last_include >= 0:
        return (
            "includes files that may set SecRuleEngine (Coraza's recommended file "
            "sets DetectionOnly); set SecRuleEngine On after the last Include"
        )
    return None


def _ids(spec: str) -> list:
    """Each ``id`` or ``a-b`` range in a directive's id argument, as (low, high)."""
    out = []
    for piece in re.split(r"[\s,]+", spec.replace('"', " ").replace("'", " ")):
        piece = piece.split(":")[0]
        low, _, high = piece.partition("-")
        if low.isdigit() and (not high or high.isdigit()):
            out.append((int(low), int(high or low)))
    return out


def _touches(lines: list, rid: str) -> list:
    """Each directive among ``lines`` that changes or removes rule ``rid``, or
    may: a removal by tag or message is not resolved, so it counts."""
    found, n = [], int(rid)
    for line in lines:
        name, _, rest = line.partition(" ")
        low = name.lower()
        if low in ("secruleremovebytag", "secruleremovebymsg"):
            found.append(name)
        elif low == "secruleremovebyid":
            if any(a <= n <= b for a, b in _ids(rest)):
                found.append(name)
        elif low in ("secruleupdateactionbyid", "secruleupdatetargetbyid"):
            first = rest.strip().split()[:1]
            if first and any(a <= n <= b for a, b in _ids(first[0])):
                found.append(name)
    return found


def handler_for(config: dict, host: str, rid: str) -> tuple[tuple | None, str | None]:
    """The one waf handler on ``host``'s own route that loads rule ``rid`` in
    pass: ``((path, handler), None)``, or ``(None, why it is refused)``."""
    found = sites(config, host)
    if not found:
        return None, f"no route in Caddy's config matches host {host} exactly"
    if len(found) > 1:
        return None, f"{len(found)} routes match host {host}; Vigil will not guess"
    _, hosts, wafs = found[0]
    if hosts != {host}:
        return None, (
            f"the route for {host} also serves {', '.join(sorted(hosts - {host}))}; "
            "Vigil blocks on a site block of that host alone"
        )
    if not wafs:
        return None, f"the route for {host} has no waf handler"
    loading = []
    for path, waf in wafs:
        text = str(waf.get("directives") or "")
        rules, _ = seclang.parse(text)
        hits = [r for r in rules if r.value("id") == rid]
        if hits:
            loading.append((path, waf, text, hits))
    if not loading:
        return None, (
            f"rule {rid} is not in the directives of {host}'s waf handler"
            " (a rule from an include file cannot be read through the admin API)"
        )
    if len(loading) > 1 or len(loading[0][3]) > 1:
        return None, f"rule {rid} is defined more than once for {host}"
    path, waf, text, (rule,) = loading[0]
    if rule.disruptive != "pass":
        return None, (
            f"rule {rid} on {host} acts with {rule.disruptive or 'no disruptive action'}, "
            "not pass; Vigil switches only an observing rule to block"
        )
    lines = seclang.directives(text)
    problem = _engine_problem(waf, lines)
    if problem:
        return (
            None,
            f"{host}'s waf handler {problem}, so a deny there might block nothing",
        )
    # Another directive changing the rule, even one worded as Vigil's but not
    # marked, means it does not simply observe.
    changes = _touches(lines, rid)
    if len(changes) > (ours_at(text, host, rid) is not None):
        return None, f"{host}'s directives already hold {changes[0]} for rule {rid}"
    if text.rstrip().endswith("\\"):
        # Vigil's mark would join that directive as its continuation.
        return None, f"{host}'s directives end in a line continuation"
    return (path, waf), None


def _ours_anywhere(config: dict, host: str, rid: str) -> list:
    """``(path, handler)`` of each waf handler on a route naming ``host`` that
    holds Vigil's marked directive for ``rid``."""
    return [
        (path, waf)
        for _, _, wafs in sites(config, host)
        for path, waf in wafs
        if ours_at(str(waf.get("directives") or ""), host, rid) is not None
    ]


def block(config, args) -> dict:
    parts, why = target_of(args.get("host"), args.get("rule_id"))
    if parts is None:
        return {"error": why, "state": "failed"}
    host, rid = parts
    answer = {"host": host, "rule_id": rid, "directive": f"{host}@{rid}"}
    with Admin(config) as admin:
        running, etag, why = admin.config()
        if running is None:
            return {"error": why, "state": "failed", **answer}
        held = _ours_anywhere(running, host, rid)
        if not held:
            found, why = handler_for(running, host, rid)
            if found is None:
                return {"error": f"refused: {why}", "state": "failed", **answer}
            path, waf = found
            text = str(waf.get("directives") or "")
            # Two whole lines after the text as it is, so Unblock's removal of
            # them gives the text back byte for byte.
            note = mark(host, rid, str(args.get("note") or ""))
            try:
                why = admin.patch(
                    path + ["directives"], f"{text}\n{note}\n{directive(rid)}", etag
                )
            except httpx.TimeoutException:
                why = None  # sent: it may still load, so it is read below
            if why:
                return {"error": why, "state": "failed", **answer}
            try:
                running, _, why = admin.config()
            except httpx.HTTPError as e:
                running, why = None, f"{type(e).__name__}: {e}"
            if running is None:
                # Sent and maybe loaded: the state read decides, not this answer.
                return {
                    "success": True,
                    "state": "requested",
                    **answer,
                    "message": f"written, but not read back yet ({why})",
                }
            held = _ours_anywhere(running, host, rid)
            if not held:
                return {
                    "error": "written, but Caddy's running config read back does not hold it",
                    "state": "failed",
                    **answer,
                }
    return {
        "success": True,
        "state": "blocked",
        **answer,
        "handler": "/config/" + "/".join(map(str, held[0][0])),
        "message": f"rule {rid} denies with 403 on {host}",
    }


def read(config, args) -> dict:
    parts, why = directive_of(args.get("directive"))
    if parts is None:
        return {"error": why, "state": "failed"}
    host, rid = parts
    answer = {"host": host, "rule_id": rid, "directive": f"{host}@{rid}"}
    with Admin(config) as admin:
        running, _, why = admin.config()
    if running is None:
        return {"error": why, "state": "failed", **answer}
    if _ours_anywhere(running, host, rid):
        return {"success": True, "state": "blocked", **answer}
    # A reload from the Caddyfile, or anyone's edit, dropped it.
    return {"success": True, "state": "gone", **answer}


def unblock(config, args) -> dict:
    """By the host and rule the block ran with: nothing from its answer."""
    parts, why = target_of(args.get("host"), args.get("rule_id"))
    if parts is None:
        return {"error": why, "state": "failed"}
    host, rid = parts
    answer = {"host": host, "rule_id": rid, "directive": f"{host}@{rid}"}
    with Admin(config) as admin:
        running, etag, why = admin.config()
        if running is None:
            return {"error": why, "state": "failed", **answer}
        held = _ours_anywhere(running, host, rid)
        if not held:
            return {
                "success": True,
                "state": "unblocked",
                "directive_present": False,
                **answer,
                "message": f"Vigil's directive for rule {rid} on {host} was already gone",
            }
        if len(held) > 1:
            return {
                "error": f"Vigil's directive for rule {rid} is in {len(held)} handlers "
                f"for {host}; remove it by hand",
                "state": "failed",
                **answer,
            }
        path, waf = held[0]
        lines = str(waf.get("directives") or "").split("\n")
        i = ours_at("\n".join(lines), host, rid)
        # Only the mark and its directive; every other line as it was.
        try:
            why = admin.patch(
                path + ["directives"], "\n".join(lines[:i] + lines[i + 2 :]), etag
            )
        except httpx.TimeoutException:
            why = None  # sent: whether it loaded is read below
        if why:
            return {"error": why, "state": "failed", **answer}
        running, _, why = admin.config()
        if running is None or _ours_anywhere(running, host, rid):
            return {
                "error": why or "removed, but Caddy's running config still holds it",
                "state": "failed",
                **answer,
            }
    return {
        "success": True,
        "state": "unblocked",
        "directive_present": True,
        **answer,
        "message": f"rule {rid} observes again on {host}",
    }


async def handle_list_tools():
    target = {
        "host": {
            "type": "string",
            "description": "The host exactly as its Caddy site block names it",
        },
        "rule_id": {"type": "string", "description": "The SecLang rule's id"},
        "note": {"type": "string"},
    }
    return [
        types.Tool(
            name="coraza_block_request",
            description=(
                f"Switch one SecLang rule to block for one host ({VERSION}): append "
                'one Vigil-marked SecRuleUpdateActionById <id> "deny,status:403" '
                "to the waf handler of the Caddy route that serves that host alone, "
                "written on the config's Etag. Refuses a route serving other hosts "
                "too, and a rule not in that handler's directives in pass. Answers "
                "'blocked' once the running config holds it."
            ),
            inputSchema={
                "type": "object",
                "properties": target,
                "required": ["host", "rule_id", "note"],
            },
        ),
        types.Tool(
            name="coraza_read_block",
            description=(
                "Read whether Vigil's directive is in Caddy's running config: "
                "'blocked', or 'gone' once a reload or an edit dropped it."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "directive": {
                        "type": "string",
                        "description": "<host>@<rule id> as coraza_block_request answered it",
                    }
                },
                "required": ["directive"],
            },
        ),
        types.Tool(
            name="coraza_unblock_request",
            description=(
                "Remove Vigil's marked directive for this rule on this host, and "
                "nothing else, so the rule observes again. Answers 'unblocked' "
                "(also when it is already gone)."
            ),
            inputSchema={
                "type": "object",
                "properties": target,
                "required": ["host", "rule_id"],
            },
        ),
    ]


_TOOLS = {
    "coraza_block_request": block,
    "coraza_read_block": read,
    "coraza_unblock_request": unblock,
}


async def handle_call_tool(name: str, arguments: dict | None):
    config = resolve(CORAZA)
    absent = missing(config, *REQUIRED)
    if absent:
        return result(
            {
                "error": f"Coraza not configured: missing {', '.join(absent)}",
                "state": "failed",
            }
        )
    tool = _TOOLS.get(name)
    if tool is None:
        return result({"error": f"Unknown tool: {name}"})
    try:
        return result(await asyncio.to_thread(tool, config, arguments or {}))
    except Exception as e:
        return result({"error": f"{type(e).__name__}: {e}", "state": "failed"})


server = tool_server("coraza", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
