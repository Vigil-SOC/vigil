"""Whether a finding records a successful or a failed authentication.

Used to gate paid, quota-limited IP lookups (VirusTotal): an address that only
failed to log in, or was blocked, is not worth a lookup; one that got in is.

``auth_outcome`` returns ``"success"``, ``"failure"`` or ``None`` (the finding
says nothing about authentication, e.g. a netflow sequence or a firewall block).
Success wins when a finding carries both, so "authentication success after
multiple failures" (Wazuh 40112) counts as a success.

Signals, strongest first:
  1. Wazuh rule groups (``metadata.rule_groups`` or ``entity_context.rule_groups``)
  2. Wazuh rule ids for sshd, PAM and Windows logon
  3. ECS-style outcome fields (``event_outcome`` / ``event.outcome``) on an
     authentication event
  4. The title and description text
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Optional

SUCCESS = "success"
FAILURE = "failure"

_SUCCESS_GROUPS = frozenset({"authentication_success", "login_success"})
_FAILURE_GROUPS = frozenset(
    {
        "authentication_failed",
        "authentication_failures",
        "invalid_login",
        "login_denied",
        "win_authentication_failed",
    }
)

# Wazuh default ruleset ids.
_SUCCESS_RULES = frozenset(
    {
        "5715",  # sshd: authentication success
        "5501",  # PAM: login session opened
        "40112",  # multiple authentication failures followed by a success
        "60106",  # Windows logon success
        "92652",  # Windows successful remote logon
    }
)
_FAILURE_RULES = frozenset(
    {
        "5503",  # PAM: user login failed
        "5551",  # PAM: multiple failed logins
        "5710",  # sshd: attempt to log in with a non-existent user
        "5712",  # sshd: brute force, non-existent user
        "5716",  # sshd: authentication failed
        "5720",  # sshd: multiple authentication failures
        "5758",  # sshd: maximum authentication attempts exceeded
        "5760",  # sshd: authentication failed
        "5763",  # sshd: brute force
        "60122",  # Windows logon failure
        "60204",  # Windows multiple logon failures
    }
)

_SUCCESS_TEXT = re.compile(
    r"accepted (password|publickey|keyboard-interactive)"
    r"|session opened"
    r"|authentication success"
    r"|(login|logon|sign-?in) (success|succeeded)"
    r"|success(ful|fully)? (login|logon|sign-?in|auth)",
    re.IGNORECASE,
)
_FAILURE_TEXT = re.compile(
    r"fail(ed|ure)?"
    r"|invalid user"
    r"|non[- ]?existent user"
    r"|brute[- ]?force"
    r"|authentication (error|denied)"
    r"|(login|logon) denied",
    re.IGNORECASE,
)


def _as_set(raw: Any) -> set:
    if isinstance(raw, str):
        return {raw.strip().lower()}
    if isinstance(raw, Iterable) and not isinstance(raw, Mapping):
        return {str(x).strip().lower() for x in raw if x is not None}
    return set()


def _first(maps: Iterable[Mapping[str, Any]], *names: str) -> Any:
    for m in maps:
        for name in names:
            value = m.get(name)
            if value not in (None, "", []):
                return value
    return None


def auth_outcome(finding: Mapping[str, Any]) -> Optional[str]:
    """``"success"``, ``"failure"`` or None for a finding (see module doc)."""
    metadata = finding.get("metadata") or {}
    context = finding.get("entity_context") or {}
    maps = [m for m in (metadata, context) if isinstance(m, Mapping)]

    groups = set()
    for m in maps:
        groups |= _as_set(m.get("rule_groups"))
    if groups & _SUCCESS_GROUPS:
        return SUCCESS

    rule_id = str(_first(maps, "rule_id") or "").strip()
    if rule_id in _SUCCESS_RULES:
        return SUCCESS

    outcome = str(_first(maps, "event_outcome", "event.outcome") or "").lower()
    category = _as_set(_first(maps, "event_category", "event.category"))
    is_auth_event = "authentication" in category or bool(groups & _FAILURE_GROUPS)
    if is_auth_event and outcome == "success":
        return SUCCESS

    text = f"{finding.get('title') or ''}\n{finding.get('description') or ''}"
    if _SUCCESS_TEXT.search(text):
        return SUCCESS

    if (
        groups & _FAILURE_GROUPS
        or rule_id in _FAILURE_RULES
        or (is_auth_event and outcome == "failure")
        or _FAILURE_TEXT.search(text)
    ):
        return FAILURE
    return None


def ip_lookup_allowed(finding: Mapping[str, Any], scope: str) -> bool:
    """Whether a quota-limited IP lookup may run for this finding.

    ``scope`` is ``"all"`` (every finding, the old behaviour) or
    ``"successful_auth"`` (only findings recording a successful login).
    An unknown scope is treated as ``"successful_auth"``: the cheap choice.
    """
    if (scope or "").strip().lower() == "all":
        return True
    return auth_outcome(finding) == SUCCESS
