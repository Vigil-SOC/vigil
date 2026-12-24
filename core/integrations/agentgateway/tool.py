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
import mcp.types as types

from core.integrations._base.config import missing, resolve
from core.integrations._base.stdio import serve_stdio, tool_server
from core.integrations._base.tls import tls_verify
from core.integrations.agentgateway.descriptor import AGENTGATEWAY

logger = logging.getLogger(__name__)

# Pinned: the facts in docs/agentgateway.md were measured on this release.
VERSION = "v1.8.1"
API = "/apis/agentgateway.dev/v1alpha1"
# The holds Vigil keeps on its own policy: {hold id: {identity, claim, note, at}};
# a tool hold adds {server, tool} and its identity and claim are optional; a
# slow hold adds {slow: true} and lives in delay/directResponse, never the Deny.
HOLDS = "vigil.deeptempo.ai/holds"
# Matches nothing; the CRD refuses an empty matchExpressions list.
PLACEHOLDER = "false"
REQUIRED = ("server_url", "token", "namespace", "policy_name")
# Slow, measured on v1.8.1 (docs/agentgateway.md): a delay spread of 0.5-3 s,
# kept under the shortest route timeout we expect since the delay counts against
# it, and 1 call in 4 answered as the gateway answers its own request timeout.
# Header values are CEL there, hence the quotes.
DELAY_MS = (500, 3000)
FAIL_FRACTION = 0.25
TIMEOUT_ANSWER = {
    "status": 504,
    "body": "request timeout",
    "headers": [{"name": "content-type", "value": "'text/plain'"}],
}

_CLAIM = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# CEL reserved words: jwt.<word> does not parse, and an invalid expression
# reads PartiallyValid and is dropped, so the Deny would never apply.
_CEL_RESERVED = frozenset(
    "as break const continue else false for function if import in let loop "
    "namespace null package return true var void while".split()
)
_NAME = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?")
# MCP tool-name characters, safe inside a CEL string; case kept.
_PART = re.compile(r"[A-Za-z0-9_.-]{1,128}")
# Loose readers of the shapes this server writes; entry_of() keeps only what
# expr_of() rebuilds byte for byte, so the two never drift.
_TOOL = re.compile(
    r"has\(mcp\.tool\) && mcp\.tool\.target == '([^']*)'"
    r"(?: && mcp\.tool\.name == '([^']*)')?(?: && (.*))?"
)
_IDENT = re.compile(r"has\(jwt\.(\w+)\) && jwt\.\1\.lowerAscii\(\) == '([^']*)'")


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


def tool_of(value) -> tuple[tuple[str, str] | None, str | None]:
    """``((server, tool), None)`` for ``<server>/<tool>`` or ``<server>/*``,
    else ``(None, why)``. Refused, never escaped."""
    text = str(value or "").strip()
    if text.count("/") != 1:
        return None, f"tool {text!r} is not <server>/<tool> with exactly one '/'"
    server, tool = text.split("/")
    for label, part in (("server", server), ("tool", tool)):
        if label == "tool" and part == "*":
            continue
        if not _PART.fullmatch(part):
            return None, (
                f"{label} {part!r} is not 1-128 of A-Z a-z 0-9 _ . - "
                "('*' only as the whole tool part)"
            )
    return (server, tool), None


def tool_expression(server: str, tool: str, scope: str | None = None) -> str:
    expr = f"has(mcp.tool) && mcp.tool.target == '{server}'"
    if tool != "*":
        expr += f" && mcp.tool.name == '{tool}'"
    return f"{expr} && {scope}" if scope else expr


def expr_of(entry) -> str | None:
    """The expression a hold entry stands for, checked as a block checks it;
    None when it is not a shape this server builds."""
    if not isinstance(entry, dict) or "slow" in entry:
        return None
    tool_hold = "server" in entry or "tool" in entry
    scope = None
    if not tool_hold or entry.get("identity") is not None:
        literal, _ = literal_of(entry.get("identity"))
        claim = entry.get("claim")
        if literal is None or literal != entry.get("identity"):
            return None
        if not isinstance(claim, str) or not _CLAIM.fullmatch(claim):
            return None
        if claim in _CEL_RESERVED:
            return None
        scope = expression(claim, literal)
    if not tool_hold:
        return scope
    server, tool = entry.get("server"), entry.get("tool")
    if not isinstance(server, str) or not isinstance(tool, str):
        return None
    parts, _ = tool_of(f"{server}/{tool}")
    return tool_expression(server, tool, scope) if parts == (server, tool) else None


def entry_of(expr) -> dict | None:
    """The hold entry (without note or time) an expression of ours stands
    for, else None."""
    text, entry = str(expr), {}
    tail = text
    if m := _TOOL.fullmatch(text):
        entry, tail = {"server": m[1], "tool": m[2] or "*"}, m[3]
    if tail is not None:
        if not (m := _IDENT.fullmatch(tail)):
            return None
        entry.update(claim=m[1], identity=m[2])
    return entry if expr_of(entry) == text else None


def clause_of(entry) -> str | None:
    """The identity clause a slow hold stands for; None for any other entry."""
    if not isinstance(entry, dict) or entry.get("slow") is not True:
        return None
    rest = {k: v for k, v in entry.items() if k not in ("slow", "note", "at")}
    return expr_of(rest) if set(rest) == {"identity", "claim"} else None


def slow_fields(holds: dict) -> tuple[dict | None, dict | None]:
    """The delay and directResponse this server builds from its slow holds,
    identities ORed; (None, None) with none open."""
    clauses = sorted({c for h in holds.values() if (c := clause_of(h))})
    if not clauses:
        return None, None
    who = " || ".join(f"({c})" for c in clauses)
    lo, hi = DELAY_MS
    # CEL has no int*double: random() * 2500 never evaluates and delays nothing.
    delay = {"duration": f"{who} ? {lo} + int(random() * {float(hi - lo)}) : 0"}
    fail = {
        "conditional": [
            {
                "condition": f"({who}) && random() < {FAIL_FRACTION}",
                "policy": TIMEOUT_ANSWER,
            }
        ]
    }
    return delay, fail


def slow_written(policy: dict, holds: dict) -> bool:
    """Whether delay and directResponse are exactly what the holds build."""
    traffic = (policy.get("spec") or {}).get("traffic") or {}
    delay, fail = slow_fields(holds)
    return traffic.get("delay") == delay and traffic.get("directResponse") == fail


def label_of(entry: dict) -> str:
    if "server" not in entry:
        return entry["identity"]
    what = f"{entry['server']}/{entry['tool']}"
    return f"{what} for {entry['identity']}" if entry.get("identity") else what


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


def write_policy(
    config, policy: dict, exprs: list, holds: dict, slow: bool = False
) -> str | None:
    """Merge-patch the expressions and the holds annotation only (and with
    ``slow``, delay and directResponse rebuilt from the slow holds, null when
    none), on the resourceVersion read. A 409 is returned as the answer, never
    retried."""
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
    if slow:
        traffic = patch["spec"]["traffic"]
        traffic["delay"], traffic["directResponse"] = slow_fields(holds)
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
    """What Vigil's own expressions deny, in policy order: an identity, or
    ``<server>/<tool>`` with `` for <identity>`` when scoped."""
    return [label_of(ent) for e in exprs if (ent := entry_of(e))]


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
        e for e in expressions(policy) if e != PLACEHOLDER and entry_of(e) is None
    ]
    if foreign:
        return f"policy {name!r} holds expressions Vigil did not write: " + "; ".join(
            repr(e)[:120] for e in foreign
        )
    holds, bad = holds_of(policy)
    if bad:
        return bad
    delay, fail = slow_fields(holds)
    for field, ours in (("delay", delay), ("directResponse", fail)):
        if traffic.get(field) is None and ours is not None:
            return (
                f"policy {name!r} lacks the spec.traffic.{field} its slow holds build"
            )
        if traffic.get(field) != ours:
            return f"policy {name!r} holds a spec.traffic.{field} Vigil did not write"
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


def _slowed(holds: dict) -> list:
    return sorted({h["identity"] for h in holds.values() if clause_of(h)})


def _add(config, entry: dict, note) -> dict:
    """Write one hold and its expression (or, for a slow hold, the delay and
    directResponse rebuilt); the answer, or an error."""
    policy, why, _ = get_policy(config)
    if policy is None:
        return {"error": why, "state": "failed"}
    holds, bad = holds_of(policy)
    problem = setup_problem(policy) or bad
    if problem:
        return {"error": f"refused: {problem}", "state": "failed"}
    slow = entry.get("slow") is True
    expr = expr_of(entry)
    exprs = [e for e in expressions(policy) if e != PLACEHOLDER]
    if slow:
        others = {"also_slowed": [i for i in _slowed(holds) if i != entry["identity"]]}
    else:
        others = {"also_denied": denied([e for e in exprs if e != expr])}
        if expr not in exprs:
            exprs.append(expr)
    hold = secrets.token_hex(6)
    holds[hold] = {
        **entry,
        "note": str(note or "")[:200],
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    why = write_policy(config, policy, exprs, holds, slow=slow)
    if why:
        return {"error": why, "state": "failed", **entry}
    return {
        "success": True,
        "state": "requested",
        "hold": hold,
        **entry,
        **others,
        "message": f"{'Slow' if slow else 'Deny'} for {label_of(entry)!r} written to "
        f"policy {config['namespace']}/{config['policy_name']}; read it with hold {hold}",
    }


def block(config, args) -> dict:
    literal, why = literal_of(args.get("identity"))
    if literal is None:
        return {"error": why, "state": "failed"}
    claim, why = claim_of(config)
    if claim is None:
        return {"error": why, "state": "failed"}
    return _add(config, {"identity": literal, "claim": claim}, args.get("note"))


def slow_identity(config, args) -> dict:
    literal, why = literal_of(args.get("identity"))
    if literal is None:
        return {"error": why, "state": "failed"}
    claim, why = claim_of(config)
    if claim is None:
        return {"error": why, "state": "failed"}
    entry = {"identity": literal, "claim": claim, "slow": True}
    return _add(config, entry, args.get("note"))


def block_tool(config, args) -> dict:
    parts, why = tool_of(args.get("tool"))
    if parts is None:
        return {"error": why, "state": "failed"}
    entry = {"server": parts[0], "tool": parts[1]}
    if str(args.get("identity") or "").strip():
        literal, why = literal_of(args.get("identity"))
        if literal is None:
            return {"error": why, "state": "failed"}
        claim, why = claim_of(config)
        if claim is None:
            return {"error": why, "state": "failed"}
        entry.update(identity=literal, claim=claim)
    return _add(config, entry, args.get("note"))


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
    entry = holds.pop(hold)
    if clause_of(entry):
        return _unslow(config, policy, hold, entry, holds)
    expr = expr_of(entry)
    if expr is None:
        return {
            "error": f"hold {hold} on the policy is not one Vigil wrote; nothing changed",
            "state": "failed",
            "hold": hold,
        }
    exprs = expressions(policy)
    present = expr in exprs
    # Another open hold on the same expression keeps its Deny.
    kept = any(expr_of(h) == expr for h in holds.values())
    if not kept:
        exprs = [e for e in exprs if e != expr]
    why = write_policy(config, policy, [e for e in exprs if e != PLACEHOLDER], holds)
    if why:
        return {"error": why, "state": "failed", "hold": hold, "entry_present": present}
    what = entry_of(expr)
    return {
        "success": True,
        "state": "unblocked",
        "hold": hold,
        **{k: v for k, v in what.items() if k != "claim"},
        "entry_present": present,
        "still_denied": kept,
        "message": f"hold {hold} removed; {label_of(what)!r} "
        + ("is still denied by another hold" if kept else "is no longer denied"),
    }


def _unslow(config, policy: dict, hold: str, entry: dict, holds: dict) -> dict:
    """Lift one slow hold: rebuild delay and directResponse from the rest, or
    drop only the hold when those fields are not what this server wrote."""
    present = slow_written(policy, {**holds, hold: entry})
    kept = any(clause_of(h) == clause_of(entry) for h in holds.values())
    exprs = [e for e in expressions(policy) if e != PLACEHOLDER]
    why = write_policy(config, policy, exprs, holds, slow=present)
    if why:
        return {"error": why, "state": "failed", "hold": hold, "entry_present": present}
    who = entry["identity"]
    return {
        "success": True,
        "state": "unblocked",
        "hold": hold,
        "identity": who,
        "slow": True,
        "entry_present": present,
        "still_slowed": kept and present,
        "message": f"hold {hold} removed; {who!r} "
        + (
            "is still slowed by another hold"
            if kept and present
            else (
                "is no longer slowed"
                if present
                else "was not slowed by fields Vigil wrote; they were left as they are"
            )
        ),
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
    entry = holds.get(hold)
    if entry is None:
        # Asked by its ID, the policy has no such hold now (#7014).
        return {"success": True, "state": "gone", "hold": hold, "entry_present": False}
    slow = clause_of(entry) is not None
    expr = expr_of(entry)
    what = entry_of(expr) if expr else {}
    if slow:
        # Slowed only when both fields are exactly what the open holds build.
        what, present = {"identity": entry["identity"]}, slow_written(policy, holds)
    else:
        present = expr is not None and expr in expressions(policy)
    state = enforcement(policy)
    if state == "blocked" and not present:
        state = "requested"
    if state == "blocked" and slow:
        state = "slowed"
    return {
        "success": True,
        "state": state,
        "hold": hold,
        "identity": what.get("identity"),
        **(
            {"server": what["server"], "tool": what["tool"]} if "server" in what else {}
        ),
        **({"slow": True} if slow else {}),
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
            name="agw_block_tool",
            description=(
                f"Add a Deny for one MCP tool, or every tool on one MCP target, to "
                f"{target}: for every caller, or for one JWT identity (the "
                "configured claim, compared lower-cased). Same refusals and answer "
                "as agw_block_identity; lift it with agw_unblock_identity."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "tool": {
                        "type": "string",
                        "description": "<server>/<tool> or <server>/*: the "
                        "AgentgatewayBackend target name and the upstream tool's "
                        "bare name, each A-Z a-z 0-9 _ . - (case kept)",
                    },
                    "identity": {
                        "type": "string",
                        "description": "Optional: deny only this literal claim value",
                    },
                    "note": {"type": "string"},
                },
                "required": ["tool", "note"],
            },
        ),
        types.Tool(
            name="agw_slow_identity",
            description=(
                f"Slow one JWT identity (the configured claim, compared lower-cased) "
                f"at {target}: each of its calls is delayed 0.5-3 s and about 1 in 4 "
                "is answered as the gateway's own request timeout (504). Same "
                "refusals as agw_block_identity; never touches the Deny. Answers "
                "'requested' with a hold id; lift it with agw_unblock_identity."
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
                f"Remove one hold (identity, tool or slow) from {target}. Its Deny "
                "or slow goes only when no other hold builds the same one."
            ),
            inputSchema=hold,
        ),
        types.Tool(
            name="agw_read_block",
            description=(
                "Read a hold: 'blocked' (or 'slowed' for a slow hold) when what it "
                "wrote is present and the controller reports Accepted (Valid) and "
                "Attached at the current generation, 'failed' when it rejects the "
                "policy, 'requested' otherwise."
            ),
            inputSchema=hold,
        ),
    ]


_TOOLS = {
    "agw_block_identity": block,
    "agw_block_tool": block_tool,
    "agw_slow_identity": slow_identity,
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


server = tool_server("agentgateway", handle_list_tools, handle_call_tool)


async def main():
    await serve_stdio(server)


if __name__ == "__main__":
    asyncio.run(main())
