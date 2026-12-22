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
from datetime import datetime, timezone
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
    "custom": (1000, _custom),
}


def check_target(action_type: str, target: Any) -> Tuple[Optional[str], Optional[str]]:
    """(stripped target, None) when it fits ``action_type``, else (None, code)."""
    if not isinstance(action_type, str) or action_type not in TARGET_RULES:
        return None, "action_type_unknown"
    if not isinstance(target, str) or not target.strip():
        return None, "target_missing"
    t = target.strip()
    # Template markers first, while <hostname> still reads as one.
    if any(m in t.lower() for m in _TEMPLATE_MARKERS):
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
}


def undone(action_type: str, execution_result: Optional[Dict[str, Any]]) -> bool:
    """An executed act undone since, so no longer in force: it answers no new
    ask of the same act on the same target."""
    result = execution_result or {}
    state = UNDONE_STATE.get(action_type)
    return bool(result.get("undone_by")) or (
        state is not None and result.get("state") == state
    )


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
