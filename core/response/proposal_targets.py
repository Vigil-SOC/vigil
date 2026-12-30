"""Does a proposed action's target fit its action type (#4963).

One table, keyed on the kinds a run may propose (run_bridge_router's
PROPOSAL_TITLES). The rest of ActionType is not a proposal surface and keeps the
service's own checks. Each entry returns None when the target fits or a reason
code when it does not; the caller files the stripped target unchanged.
"""

from __future__ import annotations

import ipaddress
import re
import string
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional, Tuple

# One sentence per code, so the case trail and the MCP error word a code alike.
REASON_SENTENCES = {
    "action_type_unknown": "the action is not one a run may propose",
    "target_missing": "no target was given",
    "reason_missing": "no reason was given",
    "target_is_placeholder": "the target is a placeholder, not a value",
    "target_too_long": "the target is longer than the action allows",
    "target_not_a_host": "the target is not a host name or device id",
    "target_is_an_address": (
        "an address names no one machine (the EDR knows only the last machine to"
        " hold it): name the host the evidence names, or block_ip for the address"
    ),
    "target_not_an_address": "the target is not an address or network",
    "target_not_a_domain": (
        "the target is not a domain name (a machine name belongs in isolate_host,"
        " an address in block_ip)"
    ),
    "target_not_a_path_or_hash": "the target is not an absolute path or a file hash",
    "target_not_a_user": "the target is not an account",
    "target_not_an_agent": "the target is not an agent's Entity Key (agent:<name>)",
    "target_is_a_pattern": "the target holds *, so it names no one agent or resource",
    "until_refused": "its end time is not a time ahead, or the act has no undo",
    "weakness_unknown": (
        "the weakness is not one Vigil stored: name the id vigil_stored gave"
        " with the test tool's answer"
    ),
    "target_not_a_tool": (
        "the target is not a tool's key (tool:<server>/<tool> or tool:<server>/*,"
        " optionally followed by @agent:<name>)"
    ),
    "target_not_a_grant": (
        "the target is not a grant (grant:<identity>/<grant>, the grant written"
        " as the identity's fact read writes it)"
    ),
    "target_not_an_arn": (
        "the target is not a cloud resource's Entity Key"
        " (arn:arn:<partition>:<service>:<region>:<account>:<resource>)"
    ),
    "target_kind_not_read": (
        "no tool bound to failing_controls reads this kind of Entity Key: a fix's"
        " target is a cloud resource's key of a kind a bound controls part"
        " declares (arn:arn:<partition>:..., gcp_resource:<resource name>"
        " where a Google Cloud tool is bound, or azure_resource:/subscriptions/..."
        " where an Azure tool is bound)"
    ),
    "rule_unreadable": (
        "the rule's expression could not be read: a quote or bracket is not"
        " closed, or a word is not a field, value or operator (an or glued to"
        " a value, as in 80or)"
    ),
    "rule_raw_string": (
        'the rule\'s expression holds a raw string (r"..."): write it as a quoted'
        " string"
    ),
    "rule_top_level_or": (
        "the rule's expression has or, ||, xor or ^^ outside brackets, so it can"
        " match requests to any host"
    ),
    "rule_without_host": (
        'the rule\'s expression does not hold http.host eq "<host>" joined by and'
        " outside brackets, so it is not limited to one application"
    ),
    "rule_host_not_listed": (
        "the rule's host is not a listed test target"
        " (Settings → Limits & autonomy → Emulators)"
    ),
    "target_not_a_workload": (
        "the target is not a workload under a sensor policy"
        " (<namespace>/<name>@<policy>: the namespace a DNS-1123 label, the name"
        " and the policy DNS-1123 subdomains, lower case, no *)"
    ),
    "target_not_a_request_rule": (
        "the target is not a rule on a host (<host>@<rule id>: a bare host name"
        " or address and a positive integer)"
    ),
    "fix_refused": (
        "a fix is proposed with create_approval_action, which carries its files"
        " or text and checks them"
    ),
}

# How each kind reads in "The run asked to ..." on the case.
ACTION_PHRASES = {
    "isolate_host": "isolate a host",
    "block_ip": "block an address",
    "block_domain": "block a domain",
    "quarantine_file": "quarantine a file",
    "disable_user": "disable an account",
    "revoke_session": "end an account's sessions",
    "block_agent": "block an agent",
    "slow_agent": "slow an agent",
    "block_tool": "block a tool",
    "revoke_grant": "revoke a grant",
    "block_request": "block requests to an application",
    "contain_workload": "contain a workload",
    "mark_ip": "mark an address",
    "open_fix": "open a fix for a cloud resource",
    "custom": "take an action",
}

_NON_ANSWERS = {
    "unknown", "unk", "tbd", "tba", "n/a", "na", "none", "null", "nil",
    "host", "user", "file", "domain", "ip", "address",
    "the host", "the user", "the file", "the domain", "the ip", "the address",
}  # fmt: skip
_TEMPLATE_MARKERS = ("<", ">", "{{", "}}", "${", "%s")
_EDGE = string.punctuation + string.whitespace

_HOST = re.compile(r"[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*")
_DEVICE = re.compile(r"[A-Za-z0-9.:_-]{1,128}")
_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_TLD = re.compile(r"[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59}")
_HASH = re.compile(r"[0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64}")
_UUID = re.compile(r"[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}")
_SID = re.compile(r"S-1-\d+(-\d+)+", re.IGNORECASE)
_UPN = re.compile(r"^[^@\s/\\]+@[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+")
_DOWN_LEVEL = re.compile(r"^[^\\\s/@]+\\[^\\\s/@]+")
_ACCOUNT = re.compile(r"[A-Za-z0-9._-]{1,64}")
# The run before the first alphanumeric excludes it, so a match has one split.
_POSIX = re.compile(r"^/(?!/)[^\x00-\x1fA-Za-z0-9]*[A-Za-z0-9][^\x00-\x1f]*")
_WINDOWS = re.compile(r"^[A-Za-z]:[\\/][^\x00-\x1fA-Za-z0-9]*[A-Za-z0-9][^\x00-\x1f]*")
_UNC = re.compile(r"^\\\\[^\\\x00-\x1f]+\\[^\x00-\x1f]+")
# A rule expression: a dotted field compared, as http.host eq or ip.src in.
_EXPRESSION = re.compile(
    r"\b[a-z][a-z0-9_]*(\.[a-z0-9_]+)+(\[[^\]]*\])*\s*"
    r"(eq|ne|lt|le|gt|ge|contains|matches|wildcard|in|==|!=|<=?|>=?|~)(?=[\s\"{(]|$)"
)
_URL = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,63}://")
# A Google Cloud full resource name, bare or as its `gcp_resource:` key.
_GCP_RESOURCE = re.compile(r"(?:gcp_resource:)?//[a-z0-9-]+\.googleapis\.com/", re.I)
# An Azure Resource Manager ID, bare or as its `azure_resource:` key.
_AZURE_RESOURCE = re.compile(
    r"(?:azure_resource:)?/subscriptions/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}(?:/|$)",
    re.I,
)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _host(t: str) -> Optional[str]:
    # An address moves between machines; isolation acts on the machine.
    if _is_ip(t):
        return "target_is_an_address"
    # A name carries a letter, so a malformed address is not read as one.
    if _HOST.fullmatch(t) and re.search(r"[A-Za-z]", t):
        return None
    hexes = sum(c in string.hexdigits for c in t)
    if _DEVICE.fullmatch(t) and (
        (re.search(r"[A-Za-z]", t) and re.search(r"\d", t)) or hexes >= 32
    ):
        return None
    return "target_not_a_host"


def _ip(t: str) -> Optional[str]:
    # A bare prefix length only (no netmask or scope), so one network has one key;
    # strict: a prefix with host bits set is refused, not quietly rewritten.
    if not re.fullmatch(r"[0-9A-Fa-f.:]+(/\d{1,3})?", t):
        return "target_not_an_address"
    try:
        ipaddress.ip_network(t, strict=True)
        return None
    except ValueError:
        return "target_not_an_address"


def _domain(t: str) -> Optional[str]:
    labels = t.split(".")
    if (
        len(labels) >= 2
        and all(_DOMAIN_LABEL.fullmatch(label) for label in labels)
        and _TLD.fullmatch(labels[-1])
    ):
        return None
    return "target_not_a_domain"


def _file(t: str) -> Optional[str]:
    if _URL.match(t):
        return "target_not_a_path_or_hash"
    if any(p.fullmatch(t) for p in (_HASH, _POSIX, _WINDOWS, _UNC)):
        return None
    return "target_not_a_path_or_hash"


def _user(t: str) -> Optional[str]:
    if any(p.fullmatch(t) for p in (_UPN, _DOWN_LEVEL, _UUID, _SID, _ACCOUNT)):
        return None
    return "target_not_a_user"


def _agent(t: str) -> Optional[str]:
    # The agent's key with its prefix, as site/*.md declares it (#5815).
    kind, _, value = t.partition(":")
    if kind.strip().lower() != "agent" or not value.strip():
        return "target_not_an_agent"
    return "target_is_a_pattern" if "*" in value else None


_TOOL_PART = re.compile(r"[A-Za-z0-9_.-]{1,128}")


def tool_target(t: str) -> Optional[Tuple[str, str, Optional[str]]]:
    """``tool:<server>/<tool>[@agent:<name>]`` as (server, tool, agent key or
    None), or None when it is not one (#6229). Neither part holds ``@``, so the
    first one starts the scope; ``*`` is only ever the whole tool part."""
    head, at, scope = t.partition("@")
    prefix, _, key = head.partition(":")
    server, slash, tool = key.partition("/")
    if prefix != "tool" or not slash or not _TOOL_PART.fullmatch(server):
        return None
    if tool != "*" and not _TOOL_PART.fullmatch(tool):
        return None
    if at and _agent(scope):
        return None
    return server, tool, (scope if at else None)


def _tool(t: str) -> Optional[str]:
    head, at, scope = t.partition("@")
    if tool_target(head) is None:
        return "target_not_a_tool"
    return _agent(scope) if at else None


def tool_scope(value: Any) -> Optional[str]:
    """The agent key a scoped ``block_tool`` target names, or None."""
    found = tool_target(value.strip()) if isinstance(value, str) else None
    return found[2] if found else None


def grant_target(t: str) -> Optional[Tuple[str, str]]:
    """``grant:<identity>/<grant>`` as (identity, grant text), or None (#6585).
    Split at the first ``/``: a directory role's scope may hold more."""
    prefix, _, key = t.partition(":")
    identity, slash, grant = key.partition("/")
    if prefix != "grant" or not slash or _user(identity) or not grant.strip():
        return None
    return identity, grant


def _grant(t: str) -> Optional[str]:
    return None if grant_target(t) else "target_not_a_grant"


def grant_identity(value: Any) -> Optional[str]:
    """The identity a ``revoke_grant`` target names, or None."""
    found = grant_target(value.strip()) if isinstance(value, str) else None
    return found[0] if found else None


def control_kinds() -> set:
    """Every Entity Key kind a tool bound to failing_controls reads (#6714).
    Blocking (the stored bindings, cached): call off the loop."""
    from core.integrations.entity_facts import control_sources

    return {k for s in control_sources() for k in s.part["kinds"]}


def _cloud_resource(t: str) -> Optional[str]:
    # The resource's Entity Key, of a kind a bound controls part reads (#6587).
    kind, _, value = t.partition(":")
    if kind not in control_kinds():
        return "target_kind_not_read"
    parts = value.split(":", 5)
    if kind == "arn" and (len(parts) < 6 or parts[0] != "arn" or not parts[5]):
        return "target_not_an_arn"
    if not value.strip():
        return "target_missing"
    return "target_is_a_pattern" if "*" in value else None


# ---- contain_workload: <namespace>/<name>@<policy> (#7554) ------------------
_DNS_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")


def _dns_subdomain(v: str) -> bool:
    return len(v) <= 253 and all(_DNS_LABEL.fullmatch(p) for p in v.split("."))


def workload_target(t: str) -> Optional[Tuple[str, Optional[str]]]:
    """``<namespace>/<name>[@<policy>]`` as (``<namespace>/<name>``, policy or
    None), or None when it is not one. The namespace is a DNS-1123 label, the
    name and the policy DNS-1123 subdomains, so ``*`` is never one."""
    head, at, policy = t.partition("@")
    namespace, slash, name = head.partition("/")
    if not slash or not _DNS_LABEL.fullmatch(namespace) or not _dns_subdomain(name):
        return None
    if at and not _dns_subdomain(policy):
        return None
    return head, (policy if at else None)


def _workload(t: str) -> Optional[str]:
    if "*" in t:
        return "target_is_a_pattern"
    found = workload_target(t)
    return None if found and found[1] else "target_not_a_workload"


def workload_key(value: Any) -> Optional[str]:
    """``workload:<namespace>/<name>`` for a workload target, with or without
    its policy, or None: the key the crown-jewel hold and a Release's note read."""
    found = workload_target(value.strip()) if isinstance(value, str) else None
    return f"workload:{found[0]}" if found else None


# ---- block_request: a Cloudflare Rules language expression (#7385) ----------
# Cloudflare's own limit on a custom rule's expression.
RULE_LIMIT = 4096
_GROUP = {"(": ")", "[": "]", "{": "}"}
_SYMBOL = set("&|^!=<>~,")
# Each operator on its own, longest first, so "||!" is two tokens, not one.
_OPERATOR = re.compile(r"&&|\|\||\^\^|==|!=|<=|>=|[!<>~,]")
# A word is a field or function name, a number, an address or network, a list
# name or a wildcard: "80or" is none, so an or glued to a literal is refused.
_WORD = re.compile(
    r"[A-Za-z_][A-Za-z0-9_.]*|[0-9A-Fa-f:.]+(/[0-9]{1,3})?|\$[A-Za-z0-9_]+|\*"
)
_ORS = {"or", "||", "xor", "^^"}
_ANDS = {"and", "&&"}


def _lex(t: str) -> Tuple[Optional[list], Optional[str]]:
    """(tokens as (kind, text, depth), None) or (None, code). Kinds: str (the
    unescaped literal), word, op, open, close."""
    out: list = []
    stack: list = []
    i, n = 0, len(t)
    while i < n:
        c = t[i]
        if c.isspace():
            i += 1
        elif c == '"':
            # A literal touching a word (r"..", r#"..") is a raw string: refused.
            if i and not t[i - 1].isspace() and t[i - 1] not in _SYMBOL | set("([{"):
                return None, "rule_raw_string"
            j, value = i + 1, []
            while j < n and t[j] != '"':
                if t[j] == "\\":
                    j += 1
                    if j == n:
                        break
                value.append(t[j])
                j += 1
            if j >= n:
                return None, "rule_unreadable"
            out.append(("str", "".join(value), len(stack)))
            i = j + 1
        elif c in _GROUP:
            out.append(("open", c, len(stack)))
            stack.append(_GROUP[c])
            i += 1
        elif c in _GROUP.values():
            if not stack or stack.pop() != c:
                return None, "rule_unreadable"
            out.append(("close", c, len(stack)))
            i += 1
        elif c == "#":
            return None, "rule_raw_string"
        elif c in _SYMBOL:
            op = _OPERATOR.match(t, i)
            if not op:
                return None, "rule_unreadable"
            out.append(("op", op.group(), len(stack)))
            i = op.end()
        else:
            j = i
            while (
                j < n
                and not t[j].isspace()
                and t[j] not in '"#'
                and t[j] not in _GROUP
                and t[j] not in _GROUP.values()
                and t[j] not in _SYMBOL
            ):
                j += 1
            if not _WORD.fullmatch(t[i:j]):
                return None, "rule_unreadable"
            out.append(("word", t[i:j], len(stack)))
            i = j
    return (None, "rule_unreadable") if stack else (out, None)


def _unwrap(tokens: list) -> list:
    """``tokens`` without parentheses around the whole expression."""
    while (
        len(tokens) >= 2 and tokens[0][:2] == ("open", "(") and tokens[-1][0] == "close"
    ):
        # The opening one must close at the very end, not earlier: (a) and (b).
        depth = tokens[0][2]
        close = next(
            k for k, tok in enumerate(tokens) if tok[0] == "close" and tok[2] == depth
        )
        if close != len(tokens) - 1:
            break
        tokens = [(k, x, d - 1) for k, x, d in tokens[1:-1]]
    return tokens


def rule_hosts(t: str) -> Tuple[Optional[list], Optional[str]]:
    """(the hosts in its ``http.host eq "<host>"`` clauses, None) when ``t`` is
    limited by one, or (None, code). Cloudflare's precedence is not > and > xor >
    or, so no or-like operator may stand outside brackets and one operand of
    the top-level and must be the host clause exactly."""
    tokens, code = _lex(t)
    if code:
        return None, code
    tokens = _unwrap(tokens)
    top = [tok for tok in tokens if tok[2] == 0 and tok[0] in ("word", "op")]
    if any(x.lower() in _ORS for _, x, _ in top):
        return None, "rule_top_level_or"
    operands: list = [[]]
    for tok in tokens:
        if tok[2] == 0 and tok[0] in ("word", "op") and tok[1].lower() in _ANDS:
            operands.append([])
        else:
            operands[-1].append(tok)
    # Exactly http.host eq "<host>": not in {...}, contains, matches or wildcard.
    hosts = [
        op[2][1]
        for op in map(_unwrap, operands)
        if len(op) == 3
        and op[0][:2] == ("word", "http.host")
        and op[1][1] in ("eq", "==")
        and op[2][0] == "str"
        and _host_literal(op[2][1])
    ]
    return (hosts, None) if hosts else (None, "rule_without_host")


def _host_literal(value: str) -> bool:
    # A bare hostname or address: never a URL, a port, or an agent: key.
    return bool(_HOST.fullmatch(value) or _is_ip(value))


def unlisted_rule_hosts(hosts: list) -> Tuple[list, Tuple[str, ...]]:
    """(the hosts not in emulation ``test_targets``, the listed targets).
    Blocking (the stored row): call off the loop."""
    from core.response.emulation import AGENT_KEY, WORKLOAD_KEY, read_emulation

    limits = read_emulation()
    listed = tuple(
        x
        for x in limits.test_targets
        if not x.lower().startswith((AGENT_KEY, WORKLOAD_KEY))
    )
    return [h for h in hosts if not limits.listed_target(h)], listed


# ---- block_request on one rule: <host>@<rule id> (#7680) ---------------------
_RULE_ID = re.compile(r"[1-9][0-9]{0,9}")


def _rule_shaped(t: str) -> bool:
    # An expression holds a quoted host, so never this shape.
    return "@" in t and '"' not in t and not any(c.isspace() for c in t)


def request_target(t: Any) -> Optional[Tuple[str, str]]:
    """``<host>@<rule id>`` as (host, rule id), or None when it is not one: the
    host a bare name or address, the id a positive integer."""
    if not isinstance(t, str):
        return None
    host, at, rid = t.strip().partition("@")
    if not at or not _host_literal(host) or not _RULE_ID.fullmatch(rid):
        return None
    return host, rid


def request_key(value: Any) -> Optional[str]:
    """``host:<host>`` for a rule-shaped block_request target, or None: the key
    the crown-jewel hold and an Unblock's note read."""
    found = request_target(value)
    return f"host:{found[0]}" if found else None


def _request(t: str) -> Optional[str]:
    if _rule_shaped(t):
        found = request_target(t)
        if found is None:
            return "target_not_a_request_rule"
        return "rule_host_not_listed" if unlisted_rule_hosts([found[0]])[0] else None
    hosts, code = rule_hosts(t)
    if code:
        return code
    return "rule_host_not_listed" if unlisted_rule_hosts(hosts)[0] else None


def reason_sentence(code: str) -> str:
    """``REASON_SENTENCES[code]``, naming the listed test targets for a rule's
    host that is not one. Blocking for that code: call off the loop."""
    sentence = REASON_SENTENCES[code]
    if code != "rule_host_not_listed":
        return sentence
    listed = unlisted_rule_hosts([])[1]
    return (
        f"{sentence}; listed: {', '.join(listed)}"
        if listed
        else (f"{sentence}; none is listed")
    )


def _custom(t: str) -> Optional[str]:
    return None


# action_type -> (length limit, shape check)
TARGET_RULES: Dict[str, Tuple[int, Callable[[str], Optional[str]]]] = {
    "isolate_host": (253, _host),
    "block_ip": (64, _ip),
    "block_domain": (253, _domain),
    "quarantine_file": (4096, _file),
    "disable_user": (256, _user),
    "revoke_session": (256, _user),
    "block_agent": (256, _agent),
    "slow_agent": (256, _agent),
    "block_tool": (520, _tool),
    # An identity (256) and a grant: a resource and scope or a role and its scope.
    "revoke_grant": (1024, _grant),
    "open_fix": (2048, _cloud_resource),
    # The target is the whole expression, so two rules on one host are two acts;
    # or one rule on one host, <host>@<rule id> (#7680).
    "block_request": (RULE_LIMIT, _request),
    # A label (63), a subdomain (253) and a policy (253), with / and @.
    "contain_workload": (571, _workload),
    "mark_ip": (64, _ip),
    "custom": (1000, _custom),
}


def check_target(action_type: str, target: Any) -> Tuple[Optional[str], Optional[str]]:
    """(stripped target, None) when it fits ``action_type``, else (None, code)."""
    if not isinstance(action_type, str) or action_type not in TARGET_RULES:
        return None, "action_type_unknown"
    if not isinstance(target, str) or not target.strip():
        return None, "target_missing"
    t = target.strip()
    # Template markers first, while <hostname> still reads as one. Not in an
    # expression: it compares with < and >, its strings may hold ${ (a Log4Shell
    # block), and its host must be a listed one.
    markers = () if action_type == "block_request" else _TEMPLATE_MARKERS
    if any(m in t.lower() for m in markers):
        return None, "target_is_placeholder"
    bare = " ".join(t.strip(_EDGE).lower().split())
    if bare in _NON_ANSWERS or not any(c.isalnum() for c in bare):
        return None, "target_is_placeholder"
    limit, shape = TARGET_RULES[action_type]
    if len(t) > limit:
        return None, "target_too_long"
    code = shape(t)
    return (None, code) if code else (t, None)


# A word for what a refused target looks like, so the case says what kind of
# value was refused without carrying the value itself.
def target_kind(target: Any) -> str:
    if not isinstance(target, str) or not target.strip():
        return "missing"
    t = target.strip()
    # Longer than any action allows: name it without reading it.
    if len(t) > max(limit for limit, _ in TARGET_RULES.values()):
        return "oversized"
    if _EXPRESSION.search(t):
        return "expression"
    bare = " ".join(t.strip(_EDGE).lower().split())
    if (
        any(m in t.lower() for m in _TEMPLATE_MARKERS)
        or bare in _NON_ANSWERS
        or not any(c.isalnum() for c in bare)
    ):
        return "placeholder"
    if t.partition(":")[0].strip().lower() == "agent":
        return "agent"
    if t.partition(":")[0] == "tool":
        return "tool"
    if t.partition(":")[0] == "grant":
        return "grant"
    if workload_target(t) and "@" in t:
        return "workload"
    if request_target(t):
        return "request_rule"
    if t.startswith("arn:"):
        return "arn"
    if _GCP_RESOURCE.match(t):
        return "gcp_resource"
    if _AZURE_RESOURCE.match(t):
        return "azure_resource"
    if _URL.match(t):
        return "url"
    if _is_ip(t):
        return "address"
    if "/" in t and _ip(t) is None:
        return "network"
    if _HASH.fullmatch(t):
        return "hash"
    if any(p.fullmatch(t) for p in (_POSIX, _WINDOWS, _UNC)):
        return "path"
    if _UPN.fullmatch(t):
        return "email"
    if _DOWN_LEVEL.fullmatch(t):
        return "account"
    if _UUID.fullmatch(t) or _SID.fullmatch(t):
        return "object_id"
    if _domain(t) is None:
        return "domain"
    if _HOST.fullmatch(t) and "." not in t:
        return "single_label"
    if any(c.isspace() for c in t):
        return "text"
    return (
        "not_an_address"
        if re.fullmatch(r"[0-9A-Fa-f./:]+", t) and re.search(r"[.:]", t)
        else "token"
    )


# Each word ``target_kind`` answers, as a carrier's ``takes`` refusal names it.
TARGET_KIND_NOUNS = {
    "url": "a URL",
    "address": "one address",
    "network": "a network",
    "hash": "a file hash",
    "path": "a path",
    "email": "an email address",
    "account": "a down-level account name",
    "object_id": "an object ID",
    "domain": "a domain name",
    "single_label": "a single-label name",
    "text": "text",
    "not_an_address": "a malformed address",
    "token": "a bare token",
    "agent": "an agent's key",
    "tool": "a tool's key",
    "grant": "a grant",
    "arn": "a cloud resource's key",
    "gcp_resource": "a Google Cloud resource's key",
    "azure_resource": "an Azure resource's key",
    "expression": "a rule expression",
    "workload": "a workload under a policy",
    "request_rule": "a rule on a host",
}


# ---- Containment: the state words of each act (#5059, #5234, #5313) ---------
# Who carries an act is a carrier bound on the act tool's row, or shipped in
# core/integrations/bindings.yaml (docs/acts.md); the words stay here.

# What the act is for. Its keys are the kinds Vigil carries out on approval.
DONE_STATE = {
    "isolate_host": "contained",
    "disable_user": "disabled",
    "block_ip": "blocked",
    "block_domain": "blocked",
    "revoke_session": "revoked",
    "quarantine_file": "quarantined",
    "block_agent": "blocked",
    "slow_agent": "slowed",
    "block_tool": "blocked",
    "revoke_grant": "revoked",
    "block_request": "blocked",
    "contain_workload": "contained",
    "mark_ip": "marked",
}
# The way back (#5060): what a row carrying ``undoes`` records once the vendor
# reports it, and the lookup's word (a carrier's ``state``) for that state when
# it differs. A kind with no entry here has no undo.
UNDONE_STATE = {
    "isolate_host": "released",
    "disable_user": "enabled",
    "block_ip": "unblocked",
    "block_domain": "unblocked",
    "quarantine_file": "restored",
    "block_agent": "unblocked",
    "slow_agent": "restored",
    "block_tool": "unblocked",
    "revoke_grant": "restored",
    "block_request": "unblocked",
    "contain_workload": "released",
    "mark_ip": "unmarked",
}
UNDONE_LOOKUP = {"isolate_host": "not_contained", "disable_user": "enabled"}
# The undo's verb on the case and in its row's title.
UNDO_VERBS = {
    "isolate_host": "Release",
    "disable_user": "Enable",
    "block_ip": "Unblock",
    "block_domain": "Unblock",
    "quarantine_file": "Restore",
    "block_agent": "Unblock",
    "slow_agent": "Unblock",
    "block_tool": "Unblock",
    "revoke_grant": "Restore",
    "block_request": "Unblock",
    "contain_workload": "Release",
    "mark_ip": "Unmark",
}


def undone(action_type: str, execution_result: Optional[Dict[str, Any]]) -> bool:
    """An executed act undone since, so no longer in force: it answers no new
    ask of the same act on the same target."""
    result = execution_result or {}
    state = UNDONE_STATE.get(action_type)
    return bool(result.get("undone_by")) or (
        state is not None and result.get("state") == state
    )


# The end time an act filed without one gets, in hours (#7597): a mark is never
# filed open-ended. A given end time is kept.
DEFAULT_HOURS = {"mark_ip": 24}


def with_default_until(
    action_type: str, parameters: Optional[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """``parameters`` with ``until`` set ``DEFAULT_HOURS`` ahead when the kind
    has a default and none is given; an undo's row is left alone."""
    params = parameters or {}
    hours = DEFAULT_HOURS.get(action_type)
    if hours is None or params.get("until") or params.get("undoes"):
        return parameters
    at = datetime.now(timezone.utc) + timedelta(hours=hours)
    return {**params, "until": at.strftime("%Y-%m-%dT%H:%M:%SZ")}


def check_until(action_type: str, value: Any) -> Tuple[Optional[str], Optional[str]]:
    """(``value`` as a UTC ``...Z`` time, None), or (None, why it is refused): an
    act's end time (#6359) needs a kind with an undo and a time still ahead."""
    if action_type not in UNDO_VERBS:
        return None, f"{action_type} has no undo, so it takes no end time"
    try:
        at = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None, f"until {value!r} is not an ISO 8601 time"
    # A time with no offset is read as UTC.
    at = at.astimezone(timezone.utc) if at.tzinfo else at.replace(tzinfo=timezone.utc)
    if at <= datetime.now(timezone.utc):
        return None, f"until {value!r} has already passed"
    return at.strftime("%Y-%m-%dT%H:%M:%SZ"), None
