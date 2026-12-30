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


# The one list Vigil fills for mark_ip: a remote_ip or client_ip matcher in a
# route's match, tagged "@id": "vigil_mark" by the site. Vigil writes only its
# ranges, never a route or handler, and never creates it.
MARK_LIST = "vigil_mark"
_MATCHERS = ("remote_ip", "client_ip")
NO_LIST = "no object in Caddy's running config"


def address_of(value) -> tuple[ipaddress._BaseNetwork | None, str | None]:
    """One IPv4/IPv6 address as its single-host network, or why not."""
    text = str(value or "").strip()
    if "%" in text:  # a zone-scoped IPv6 address: Caddy refuses it
        return None, f"{text!r} is not one IPv4 or IPv6 address"
    try:
        return ipaddress.ip_network(ipaddress.ip_address(text)), None
    except ValueError:
        pass
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError:
        return None, f"{text!r} is not one IPv4 or IPv6 address"
    if net.prefixlen != net.max_prefixlen:
        return None, f"{text!r} is a range, not one address"
    return net, None


def _same(entry, net) -> bool:
    try:
        return ipaddress.ip_network(str(entry).strip(), strict=False) == net
    except ValueError:
        return False


def _tagged(node, path: list, out: list) -> None:
    """The path of every object under ``node`` whose ``@id`` is the list's."""
    if isinstance(node, dict):
        if node.get("@id") == MARK_LIST:
            out.append(path)
        for key, value in node.items():
            _tagged(value, path + [key], out)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            _tagged(item, path + [i], out)


def _at(config, path: list):
    node = config
    for p in path:
        node = node[p]
    return node


def _placed(config: dict, path: list) -> bool:
    """Whether ``path`` is apps.http.servers.<s>.routes[i].match[j].<matcher>,
    through any subroute handlers on the way."""
    if path[:3] != ["apps", "http", "servers"] or len(path) < 8:
        return False
    rest = path[4:]
    while len(rest) > 5:
        if rest[0] != "routes" or not isinstance(rest[1], int) or rest[2] != "handle":
            return False
        if not isinstance(rest[3], int):
            return False
        handler = _at(config, path[: len(path) - len(rest) + 4])
        if not isinstance(handler, dict) or handler.get("handler") != "subroute":
            return False
        rest = rest[4:]
    return (
        len(rest) == 5
        and rest[0] == "routes"
        and isinstance(rest[1], int)
        and rest[2] == "match"
        and isinstance(rest[3], int)
        and rest[4] in _MATCHERS
    )


def mark_list(config: dict) -> tuple[tuple[list, dict] | None, str | None]:
    """``((path, matcher), None)`` for the one vigil_mark matcher, or
    ``(None, why it is refused)``."""
    found: list = []
    _tagged(config, [], found)
    if not found:
        return None, f'{NO_LIST} has "@id": "{MARK_LIST}"'
    if len(found) > 1:
        return (
            None,
            f'{len(found)} objects have "@id": "{MARK_LIST}"; Vigil will not guess',
        )
    path = found[0]
    matcher = _at(config, path)
    if not _placed(config, path):
        return None, (
            f"{MARK_LIST} is at /config/{'/'.join(map(str, path))}, not a remote_ip "
            "or client_ip matcher in a route's match"
        )
    if not isinstance(matcher.get("ranges", []), list):
        return None, f"{MARK_LIST}'s ranges is not a list"
    return (path, matcher), None


def _does(handlers) -> str:
    """What a route's handlers are, by name: a reverse_proxy's upstreams and a
    static_response's status (a 4xx is a deny), a subroute's own handlers."""
    out = []
    for h in handlers or []:
        if not isinstance(h, dict):
            continue
        name = str(h.get("handler") or "?")
        if name == "reverse_proxy":
            dials = [
                str(u.get("dial"))
                for u in h.get("upstreams") or []
                if isinstance(u, dict)
            ]
            out.append(f"reverse_proxy → {', '.join(dials) or 'dynamic upstreams'}")
        elif name == "static_response":
            status = str(h.get("status_code") or 200)
            out.append(
                f"static_response {status}"
                + (" (deny)" if status.startswith("4") else "")
            )
        elif name == "subroute":
            inner = [
                _does(r.get("handle"))
                for r in h.get("routes") or []
                if isinstance(r, dict)
            ]
            out.append(f"subroute ({'; '.join(i for i in inner if i) or 'empty'})")
        else:
            out.append(name)
    return ", ".join(out)


def mark_rules(config: dict, path: list) -> list:
    """The route holding the list, in the shape the case row draws."""
    route_path = path[:-3]
    route = _at(config, route_path)
    return [
        {
            "rulebase": str(path[3]),
            "name": str(
                route.get("@id") or "/config/" + "/".join(map(str, route_path))
            ),
            "action": _does(route.get("handle")) or "no handler",
            "group": path[-1],
        }
    ]


def _held(config: dict, net) -> tuple[bool | None, tuple | None, str | None]:
    """(whether the list holds ``net``, (path, matcher), why the list is refused)."""
    found, why = mark_list(config)
    if found is None:
        return None, None, why
    return any(_same(r, net) for r in found[1].get("ranges") or []), found, None


def mark_ip(config, args) -> dict:
    net, why = address_of(args.get("ip"))
    if net is None:
        return {"error": f"refused: {why}", "state": "failed"}
    ip = str(net.network_address)
    answer = {"ip": ip, "list": MARK_LIST}
    with Admin(config) as admin:
        running, etag, why = admin.config()
        if running is None:
            return {"error": why, "state": "failed", **answer}
        present, found, why = _held(running, net)
        if found is None:
            return {"error": f"refused: {why}", "state": "failed", **answer}
        path, matcher = found
        if not present:
            ranges = list(matcher.get("ranges") or []) + [str(net)]
            try:
                why = admin.patch(path, {**matcher, "ranges": ranges}, etag)
            except httpx.TimeoutException:
                why = None  # sent: it may still load, so it is read below
            if why:
                return {"error": why, "state": "failed", **answer}
            try:
                running, _, why = admin.config()
            except httpx.HTTPError as e:
                running, why = None, f"{type(e).__name__}: {e}"
            if running is None:
                return {
                    "success": True,
                    "state": "requested",
                    **answer,
                    "message": f"written, but not read back yet ({why})",
                }
            present, found, _ = _held(running, net)
            if not present:
                return {
                    "error": "written, but Caddy's running config read back does not hold it",
                    "state": "failed",
                    **answer,
                }
            path = found[0]
    rules = mark_rules(running, path)
    return {
        "success": True,
        "state": "marked",
        **answer,
        "rules": rules,
        "matcher": "/config/" + "/".join(map(str, path)),
        "message": f"{net} is on {MARK_LIST}; its route: {rules[0]['action']}",
    }


def read_mark(config, args) -> dict:
    net, why = address_of(args.get("ip"))
    if net is None:
        return {"error": why, "state": "failed"}
    answer = {"ip": str(net.network_address), "list": MARK_LIST}
    with Admin(config) as admin:
        running, _, why = admin.config()
    if running is None:
        return {"error": why, "state": "failed", **answer}
    present, found, why = _held(running, net)
    if present:
        return {"success": True, "state": "marked", **answer}
    if found is None and not why.startswith(NO_LIST):
        # A tag moved elsewhere: its ranges may still match, so not gone.
        return {"error": f"refused: {why}", "state": "failed", **answer}
    # A reload from the Caddyfile drops the range, and the @id with it.
    return {
        "success": True,
        "state": "gone",
        **answer,
        **({"message": why} if why else {}),
    }


def unmark_ip(config, args) -> dict:
    net, why = address_of(args.get("ip"))
    if net is None:
        return {"error": f"refused: {why}", "state": "failed"}
    answer = {"ip": str(net.network_address), "list": MARK_LIST}
    with Admin(config) as admin:
        running, etag, why = admin.config()
        if running is None:
            return {"error": why, "state": "failed", **answer}
        present, found, why = _held(running, net)
        if not present:
            if found is None and not why.startswith(NO_LIST):
                return {"error": f"refused: {why}", "state": "failed", **answer}
            return {
                "success": True,
                "state": "unmarked",
                "range_present": False,
                **answer,
                "message": f"{net} was already off {MARK_LIST}",
            }
        path, matcher = found
        # Only that entry; every other range as it was, in order.
        ranges = [r for r in matcher.get("ranges") or [] if not _same(r, net)]
        try:
            why = admin.patch(path, {**matcher, "ranges": ranges}, etag)
        except httpx.TimeoutException:
            why = None  # sent: whether it loaded is read below
        if why:
            return {"error": why, "state": "failed", **answer}
        running, _, why = admin.config()
        if running is None or _held(running, net)[0]:
            return {
                "error": why or "removed, but Caddy's running config still holds it",
                "state": "failed",
                **answer,
            }
    return {
        "success": True,
        "state": "unmarked",
        "range_present": True,
        **answer,
        "message": f"{net} is off {MARK_LIST}",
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
    mark_schema = {
        "type": "object",
        "properties": {
            "ip": {"type": "string", "description": "One IPv4 or IPv6 address"},
            "reason": {"type": "string"},
        },
        "required": ["ip", "reason"],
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
        types.Tool(
            name="caddy_mark_ip",
            description=(
                f"Put one IPv4/IPv6 address on the site's own Caddy list ({VERSION}): "
                f'append <ip>/32 or /128 to the ranges of the one matcher tagged "@id": '
                f'"{MARK_LIST}" (a remote_ip or client_ip matcher in a route\'s match), '
                "written on the config's Etag. The site's route decides what happens; "
                "the answer names its handlers. Refused when there is no such matcher, "
                "more than one, or it is elsewhere. Answers 'marked' once the running "
                "config holds it."
            ),
            inputSchema=mark_schema,
        ),
        types.Tool(
            name="caddy_read_mark",
            description=(
                f"Read whether the address is on {MARK_LIST} in Caddy's running config: "
                "'marked', or 'gone' once a reload or an edit dropped it."
            ),
            inputSchema={
                "type": "object",
                "properties": {"ip": mark_schema["properties"]["ip"]},
                "required": ["ip"],
            },
        ),
        types.Tool(
            name="caddy_unmark_ip",
            description=(
                f"Remove only this address's range from {MARK_LIST}, leaving every "
                "other range in place. Answers 'unmarked' (also when it is already off)."
            ),
            inputSchema=mark_schema,
        ),
    ]


_TOOLS = {
    "coraza_block_request": block,
    "coraza_read_block": read,
    "coraza_unblock_request": unblock,
    "caddy_mark_ip": mark_ip,
    "caddy_read_mark": read_mark,
    "caddy_unmark_ip": unmark_ip,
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
