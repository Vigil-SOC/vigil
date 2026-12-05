import sys
from pathlib import Path

# Spawned as ``python3 core/integrations/<vendor>/tool.py`` with a narrowed env,
# so the repo root is not on sys.path and PYTHONPATH is not forwarded. Add it
# here so the ``core.*`` imports below resolve; otherwise they fail at spawn.
_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import asyncio
import json
import logging
import re
import secrets
from datetime import datetime, timezone

import httpx
import mcp.server.stdio
import mcp.types as types
from mcp.server import NotificationOptions, Server
from mcp.server.models import InitializationOptions

from core.integrations._base.config import missing, resolve
from core.integrations._base.tls import tls_verify
from core.integrations._base.tool_result import run_tool
from core.integrations.agentgateway.descriptor import AGENTGATEWAY

logger = logging.getLogger(__name__)

# Pinned: the facts in docs/agentgateway.md were measured on this release.
VERSION = "v1.8.1"
API = "/apis/agentgateway.dev/v1alpha1"
# The holds Vigil keeps on its own policy: {hold id: {identity, claim, note, at}}.
HOLDS = "vigil.deeptempo.ai/holds"
# Matches nothing; the CRD refuses an empty matchExpressions list.
PLACEHOLDER = "false"
REQUIRED = ("server_url", "token", "namespace", "policy_name")

_CLAIM = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# CEL reserved words: jwt.<word> does not parse, and an invalid expression
# reads PartiallyValid and is dropped, so the Deny would never apply.
_CEL_RESERVED = frozenset(
    "as break const continue else false for function if import in let loop "
    "namespace null package return true var void while".split()
)
_NAME = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")
# The one expression shape this server writes: a lower-case literal without ' " \.
_OURS = re.compile(
    r"has\(jwt\.([A-Za-z_][A-Za-z0-9_]*)\) && jwt\.\1\.lowerAscii\(\) == '([ !#-&(-@\[\]-~]+)'"
)


def result(data):
    return [types.TextContent(type="text", text=json.dumps(data, indent=2))]


def expression(claim: str, literal: str) -> str:
    # has() first, so a token without the claim passes rather than failing closed.
    return f"has(jwt.{claim}) && jwt.{claim}.lowerAscii() == '{literal}'"


def literal_of(value) -> tuple[str | None, str | None]:
    """``(literal, None)`` for an identity the expression may carry, else ``(None, why)``.

    Refused, never escaped: printable ASCII only, and no quote or backslash.
    """
    text = str(value or "").strip()
    if not text:
        return None, "identity is required"
    if len(text) > 256:
        return None, "identity is longer than 256 characters"
    if any(not " " <= ch <= "~" for ch in text):
        return None, f"{text!r} holds a character outside printable ASCII"
    if any(ch in "'\"\\" for ch in text):
        return None, f"{text!r} holds a quote or backslash"
    return text.lower(), None


def claim_of(config) -> tuple[str | None, str | None]:
    claim = str(config.get("claim") or "sub").strip()
    if not _CLAIM.fullmatch(claim) or claim in _CEL_RESERVED:
        return None, f"claim {claim!r} is not a bare identifier"
    return claim, None


def held(entry) -> tuple[str, str] | None:
    """A hold's (literal, claim), checked as a block checks them; None if not."""
    if not isinstance(entry, dict):
        return None
    literal, _ = literal_of(entry.get("identity"))
    claim = entry.get("claim")
    if literal != entry.get("identity") or not isinstance(claim, str):
        return None
    if not _CLAIM.fullmatch(claim) or claim in _CEL_RESERVED:
        return None
    return literal, claim


def policy_url(config) -> tuple[str, object]:
    """The policy's URL and the httpx ``verify`` for the saved settings."""
    ns, name = str(config["namespace"]).strip(), str(config["policy_name"]).strip()
    for label, value in (("namespace", ns), ("policy_name", name)):
        if not _NAME.fullmatch(value):
            raise ValueError(f"{label} {value!r} is not a Kubernetes name")
    base = str(config["server_url"]).strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        base = f"https://{base}"
    # resolve() returns every field, so verify_ssl is present-but-None when unset.
    verify = True if config.get("verify_ssl") is None else config.get("verify_ssl")
    url = f"{base}{API}/namespaces/{ns}/agentgatewaypolicies/{name}"
    return url, tls_verify(verify, config.get("ca_cert_path"))


def _headers(config, **extra) -> dict:
    return {
        "Authorization": f"Bearer {config['token']}",
        "Accept": "application/json",
        **extra,
    }


def refusal(resp: httpx.Response) -> str:
    """The API server's own Status message; it never echoes the token."""
    try:
        msg = str(resp.json().get("message") or "")
    except (ValueError, AttributeError):
        msg = ""
    if resp.status_code == 409:
        return (
            "the policy changed since it was read (409 Conflict); nothing was written"
        )
    return f"the API server answered HTTP {resp.status_code}" + (
        f": {msg[:300]}" if msg else ""
    )


def get_policy(
    config, *, timeout: float = 30
) -> tuple[dict | None, str | None, int | None]:
    url, verify = policy_url(config)
    resp = httpx.get(url, headers=_headers(config), verify=verify, timeout=timeout)
    if resp.status_code != 200:
        return None, refusal(resp), resp.status_code
    try:
        policy = resp.json()
    except ValueError:
        policy = None
    meta = policy.get("metadata") if isinstance(policy, dict) else None
    if not isinstance(meta, dict) or not meta.get("resourceVersion"):
        return None, "the API server answered with no policy object", 200
    return policy, None, 200


def write_policy(config, policy: dict, exprs: list, holds: dict) -> str | None:
    """Merge-patch the expressions and the holds annotation only, on the
    resourceVersion read. A 409 is returned as the answer, never retried."""
    url, verify = policy_url(config)
    patch = {
        "metadata": {
            "resourceVersion": policy["metadata"]["resourceVersion"],
            "annotations": {
                HOLDS: json.dumps(holds, sort_keys=True) if holds else None
            },
        },
        "spec": {
            "traffic": {
                "authorization": {
                    "policy": {"matchExpressions": exprs or [PLACEHOLDER]}
                }
            }
        },
    }
    resp = httpx.patch(
        url,
        content=json.dumps(patch),
        headers=_headers(config, **{"Content-Type": "application/merge-patch+json"}),
        verify=verify,
        timeout=30,
    )
    return None if resp.status_code == 200 else refusal(resp)


def _authz(policy: dict) -> dict:
    return ((policy.get("spec") or {}).get("traffic") or {}).get("authorization") or {}


def expressions(policy: dict) -> list:
    return list((_authz(policy).get("policy") or {}).get("matchExpressions") or [])


def holds_of(policy: dict) -> tuple[dict | None, str | None]:
    """``(holds, None)``, or ``(None, why)`` when the annotation is unreadable:
    never read as empty, which would drop holds and strand their Denies."""
    raw = ((policy.get("metadata") or {}).get("annotations") or {}).get(HOLDS)
    if not raw:
        return {}, None
    try:
        holds = json.loads(raw)
    except ValueError:
        holds = None
    if not isinstance(holds, dict):
        return None, f"annotation {HOLDS} is not a JSON object; fix or remove it"
    return holds, None


def denied(exprs: list) -> list:
    """The identities Vigil's own expressions deny, in policy order."""
    return [m.group(2) for e in exprs if (m := _OURS.fullmatch(str(e)))]


def setup_problem(policy: dict) -> str | None:
    """Why Vigil must not write this policy, or None."""
    name = (policy.get("metadata") or {}).get("name")
    traffic = (policy.get("spec") or {}).get("traffic") or {}
    if not traffic.get("jwtAuthentication"):
        # Without authentication the Deny reads no verified claim and does nothing.
        return f"policy {name!r} has no spec.traffic.jwtAuthentication"
    action = _authz(policy).get("action")
    if action != "Deny":
        return f"policy {name!r} has authorization action {action or 'unset'!r}, not 'Deny'"
    foreign = [
        e
        for e in expressions(policy)
        if e != PLACEHOLDER and not _OURS.fullmatch(str(e))
    ]
    if foreign:
        return f"policy {name!r} holds expressions Vigil did not write: " + "; ".join(
            repr(e)[:120] for e in foreign
        )
    return None


def no_gateway(policy: dict) -> str | None:
    refs = (policy.get("spec") or {}).get("targetRefs") or []
    if not any(isinstance(r, dict) and r.get("kind") == "Gateway" for r in refs):
        return f"policy {policy['metadata'].get('name')!r} targets no Gateway"
    return None


def _current(policy: dict) -> list:
    """Each ancestor's conditions by type, those at the current generation only."""
    gen = policy["metadata"].get("generation")
    if gen is None:
        return []
    return [
        {
            c.get("type"): c
            for c in a.get("conditions") or []
            if isinstance(c, dict) and c.get("observedGeneration") == gen
        }
        for a in (policy.get("status") or {}).get("ancestors") or []
        if isinstance(a, dict)
    ]


def enforcement(policy: dict) -> str:
    """blocked / failed / requested from the controller's conditions at the
    current generation. Accepted alone is not enough: an invalid expression
    reads Accepted=True, PartiallyValid and silently stops applying."""
    current = _current(policy)
    for conds in current:
        acc = conds.get("Accepted")
        if acc and (
            acc.get("status") == "False" or acc.get("reason") == "PartiallyValid"
        ):
            return "failed"
    if current and all(
        (c.get("Accepted") or {}).get("status") == "True"
        and (c.get("Accepted") or {}).get("reason") == "Valid"
        and (c.get("Attached") or {}).get("status") == "True"
        for c in current
    ):
        return "blocked"
    return "requested"


def conditions_line(policy: dict) -> str:
    parts = [
        f"{c.get('type')}={c.get('status')} ({c.get('reason')})"
        for conds in _current(policy)
        for c in conds.values()
    ]
    gen = policy["metadata"].get("generation")
    return ", ".join(parts) or f"no conditions at generation {gen}"


def block(config, args) -> dict:
    literal, why = literal_of(args.get("identity"))
    if literal is None:
        return {"error": why, "state": "failed"}
    claim, why = claim_of(config)
    if claim is None:
        return {"error": why, "state": "failed"}
    policy, why, _ = get_policy(config)
    if policy is None:
        return {"error": why, "state": "failed"}
    holds, bad = holds_of(policy)
    problem = setup_problem(policy) or bad
    if problem:
        return {"error": f"refused: {problem}", "state": "failed"}
    expr = expression(claim, literal)
    exprs = [e for e in expressions(policy) if e != PLACEHOLDER]
    if expr not in exprs:
        exprs.append(expr)
    hold = secrets.token_hex(6)
    holds[hold] = {
        "identity": literal,
        "claim": claim,
        "note": str(args.get("note") or "")[:200],
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    why = write_policy(config, policy, exprs, holds)
    if why:
        return {"error": why, "state": "failed", "identity": literal}
    return {
        "success": True,
        "state": "requested",
        "hold": hold,
        "identity": literal,
        "claim": claim,
        "also_denied": [i for i in denied(exprs) if i != literal],
        "message": f"Deny for {claim}={literal!r} written to policy "
        f"{config['namespace']}/{config['policy_name']}; read it with hold {hold}",
    }


def unblock(config, args) -> dict:
    hold = str(args.get("hold") or "").strip()
    if not hold:
        return {"error": "hold is required", "state": "failed"}
    policy, why, _ = get_policy(config)
    if policy is None:
        return {"error": why, "state": "failed", "hold": hold}
    holds, bad = holds_of(policy)
    if bad:
        return {"error": f"refused: {bad}", "state": "failed", "hold": hold}
    if hold not in holds:
        return {
            "success": True,
            "state": "unblocked",
            "hold": hold,
            "entry_present": False,
            "message": f"hold {hold} was not on the policy; nothing to remove",
        }
    entry = held(holds.pop(hold))
    if entry is None:
        return {
            "error": f"hold {hold} on the policy is not one Vigil wrote; nothing changed",
            "state": "failed",
            "hold": hold,
        }
    literal, claim = entry
    expr = expression(claim, literal)
    exprs = expressions(policy)
    present = expr in exprs
    # Another open hold on the same identity keeps its Deny.
    kept = any(held(h) == entry for h in holds.values())
    if not kept:
        exprs = [e for e in exprs if e != expr]
    why = write_policy(config, policy, [e for e in exprs if e != PLACEHOLDER], holds)
    if why:
        return {"error": why, "state": "failed", "hold": hold, "entry_present": present}
    return {
        "success": True,
        "state": "unblocked",
        "hold": hold,
        "identity": literal,
        "entry_present": present,
        "still_denied": kept,
        "message": f"hold {hold} removed; {claim}={literal!r} "
        + ("is still denied by another hold" if kept else "is no longer denied"),
    }


def read(config, args) -> dict:
    hold = str(args.get("hold") or "").strip()
    if not hold:
        return {"error": "hold is required", "state": "failed"}
    policy, why, _ = get_policy(config)
    if policy is None:
        return {"error": why, "state": "failed", "hold": hold}
    holds, bad = holds_of(policy)
    if bad:
        return {"error": bad, "state": "failed", "hold": hold}
    entry = held(holds.get(hold))
    present = entry is not None and expression(entry[1], entry[0]) in expressions(
        policy
    )
    state = enforcement(policy)
    if state == "blocked" and not present:
        state = "requested"
    return {
        "success": True,
        "state": state,
        "hold": hold,
        "identity": entry[0] if entry else None,
        "entry_present": present,
        "generation": policy["metadata"].get("generation"),
        "conditions": conditions_line(policy),
    }


async def handle_list_tools():
    target = f"the one AgentgatewayPolicy named in Settings (agentgateway {VERSION})"
    hold = {
        "type": "object",
        "properties": {
            "hold": {
                "type": "string",
                "description": "The hold id the block answered with",
            }
        },
        "required": ["hold"],
    }
    return [
        types.Tool(
            name="agw_block_identity",
            description=(
                f"Add a Deny for one JWT identity (the configured claim, compared "
                f"lower-cased) to {target}. Refused unless the policy carries "
                "jwtAuthentication, action Deny and only Vigil's own expressions. "
                "Answers 'requested' with a hold id."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "identity": {
                        "type": "string",
                        "description": "The literal claim value, printable ASCII without quotes or backslash",
                    },
                    "note": {"type": "string"},
                },
                "required": ["identity", "note"],
            },
        ),
        types.Tool(
            name="agw_unblock_identity",
            description=(
                f"Remove one hold from {target}. The identity's Deny goes only "
                "when no other hold remains."
            ),
            inputSchema=hold,
        ),
        types.Tool(
            name="agw_read_block",
            description=(
                "Read a hold: 'blocked' when its Deny is present and the controller "
                "reports Accepted (Valid) and Attached at the current generation, "
                "'failed' when it rejects the policy, 'requested' otherwise."
            ),
            inputSchema=hold,
        ),
    ]


_TOOLS = {
    "agw_block_identity": block,
    "agw_unblock_identity": unblock,
    "agw_read_block": read,
}


async def handle_call_tool(name: str, arguments: dict | None):
    config = resolve(AGENTGATEWAY)
    absent = missing(config, *REQUIRED)
    if absent:
        return result(
            {
                "error": f"agentgateway not configured: missing {', '.join(absent)}",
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


async def _on_list_tools(_ctx, _params):
    return types.ListToolsResult(tools=await handle_list_tools())


async def _on_call_tool(_ctx, params):
    return await run_tool(handle_call_tool, params)


server = Server(
    "agentgateway",
    on_list_tools=_on_list_tools,
    on_call_tool=_on_call_tool,
)


async def main():
    async with mcp.server.stdio.stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            InitializationOptions(
                server_name="agentgateway",
                server_version="0.1.0",
                capabilities=server.get_capabilities(
                    notification_options=NotificationOptions(),
                    experimental_capabilities={},
                ),
            ),
        )


if __name__ == "__main__":
    asyncio.run(main())
