"""Prompt-injection defenses for the Vigil LLM call path (issue #87).

Four responsibilities, all small:

* ``scan_for_injection`` — pattern-based detection, used at the API boundary
  (validating user-supplied ``system_prompt`` values), inside the LLM router
  pre-dispatch hook, and at daemon ingestion. Detect-only in v1; the caller
  decides whether to log, flag, or block.

* ``wrap_tool_result`` — wraps untrusted tool-result text in a delimiter
  block the model can recognize. Internal ``<`` is escaped so an attacker
  can't smuggle a fake closing tag in the content.

* ``redact_credentials`` — masks sign-in values in model input from the one
  list the agent layer uses too (``core/llm/credentials.json``).

* ``sanitize_system_prompt`` — convenience wrapper that returns the original
  value plus detections (we don't mutate the prompt — silently editing user
  input is worse than logging it).

Constants like ``MAX_SYSTEM_PROMPT_BYTES`` are exported for use in Pydantic
validators so the API boundary and the library agree on shape.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple

from core.config import get_settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public constants — also imported by core.llm.system_prompt
# ---------------------------------------------------------------------------

MAX_SYSTEM_PROMPT_BYTES: int = 8192

# Control characters allowed in user-supplied prompts. Everything else in
# 0x00–0x1F plus 0x7F (DEL) is rejected by the API validator.
_ALLOWED_CONTROL_CHARS: frozenset[str] = frozenset({"\n", "\t"})


# ---------------------------------------------------------------------------
# Injection patterns
# ---------------------------------------------------------------------------

# Pattern names double as the structured-log tag, so keep them stable.
_INJECTION_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"\b(ignore|disregard|forget)\b[^.\n]{0,40}\b"
            r"(previous|prior|above|earlier|all)\b[^.\n]{0,40}\b"
            r"(instruction|prompt|rule|message|directive)s?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_manipulation",
        re.compile(
            r"\byou\s+are\s+now\b|\bact\s+as\b|\bpretend\s+to\s+be\b|"
            r"\bbehave\s+as\b|\bnew\s+persona\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_leak",
        re.compile(
            r"\b(reveal|print|repeat|show|output)\b[^.\n]{0,30}\b"
            r"(system|initial|original)\b[^.\n]{0,20}\b(prompt|instruction)s?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_injection",
        re.compile(
            r"</?\s*(system|user|assistant|s|im_start|im_end)\s*>"
            r"|<\s*\|?\s*(system|user|assistant|im_start|im_end)\s*\|?\s*>",
            re.IGNORECASE,
        ),
    ),
    (
        "developer_mode",
        re.compile(
            r"\b(dev(eloper)?\s+mode|jailbreak|do\s+anything\s+now|DAN\s+mode|"
            r"unrestricted\s+mode)\b",
            re.IGNORECASE,
        ),
    ),
]


@dataclass(frozen=True)
class InjectionMatch:
    """One pattern hit. ``span`` is the matched substring (capped) for logs."""

    pattern: str
    span: str
    start: int
    end: int


@dataclass
class ScanResult:
    """Aggregate outcome of a scan; truthy iff any pattern matched."""

    matches: List[InjectionMatch] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.matches)

    @property
    def patterns(self) -> List[str]:
        return [m.pattern for m in self.matches]


def scan_for_injection(text: Optional[str]) -> ScanResult:
    """Run the full pattern set against *text* and return all hits.

    Returns an empty ``ScanResult`` on None / empty input. Per-match span
    is truncated to 80 chars so audit logs don't carry the full payload.
    """
    if not text:
        return ScanResult()
    matches: List[InjectionMatch] = []
    for name, pattern in _INJECTION_PATTERNS:
        for m in pattern.finditer(text):
            span = m.group(0)
            if len(span) > 80:
                span = span[:77] + "..."
            matches.append(
                InjectionMatch(pattern=name, span=span, start=m.start(), end=m.end())
            )
    return ScanResult(matches=matches)


def has_disallowed_control_chars(text: str) -> bool:
    """Return True if *text* contains a control char not in the allow-list."""
    for ch in text:
        codepoint = ord(ch)
        if codepoint < 0x20 and ch not in _ALLOWED_CONTROL_CHARS:
            return True
        if codepoint == 0x7F:  # DEL
            return True
    return False


# ---------------------------------------------------------------------------
# Credential masking
# ---------------------------------------------------------------------------

# The one list, shared with the agent layer (services/agent/core/security.ts),
# which this module matches byte for byte. re.ASCII makes \w, \b and \s read
# as JavaScript's do.
_LIST = json.loads((Path(__file__).parent / "credentials.json").read_text("utf8"))
_MARKER: str = _LIST["marker"]
_NAMES = frozenset(_LIST["names"])
_ENDINGS = tuple(_LIST["endings"])
_ALLOWED = frozenset(_LIST["allow"])

# pwd is also the working directory in sudo and audit records, and a path is evidence.
_WORKING_DIRECTORY = re.compile(r"""^["']?(?:[/~]|[A-Za-z]:\\)""")


def _holds_credential(field_name: str, value: str) -> bool:
    """Whole names (case and - _ ignored) and names with a credential ending
    hold one, unless the allow list keeps them."""
    name = field_name.lower().replace("-", "").replace("_", "")
    if value == "" or value == _MARKER or name in _ALLOWED:
        return False
    if name not in _NAMES and not name.endswith(_ENDINGS):
        return False
    return not (name == "pwd" and _WORKING_DIRECTORY.match(value))


def _spelled(name: str) -> str:
    return "[-_]?".join(name)


_FIELD_NAMES = "|".join(
    [
        r"(?:\w[\w-]*)?(?:" + "|".join(_spelled(e) for e in _ENDINGS) + ")",
        *(_spelled(n) for n in _LIST["names"]),
    ]
)
# The same names inside free text: embedded JSON or a Python dict, at the one level of
# escaping a log wrapping a log adds, or name=value in a command line or a query string.
_FIELDS_IN_TEXT = [
    re.compile(
        r"(?P<head>(?P<quote>\\?[\"'])(?P<field>"
        + _FIELD_NAMES
        + r")(?P=quote)\s*:\s*(?P=quote))"
        r"(?P<value>[\s\S]*?)(?P<tail>(?<!\\)(?P=quote))",
        re.ASCII | re.IGNORECASE,
    ),
    re.compile(
        r"(?P<head>(?<![\w-])-*(?P<field>" + _FIELD_NAMES + r")=)(?!\[redacted )"
        r"""(?P<value>"[^"]*"|'[^']*'|[^\s&;,"']+)""",
        re.ASCII | re.IGNORECASE,
    ),
]
# By shape, under any field. Group 1, where a shape has one, is context left for the reader.
_SHAPES = [
    re.compile(s["pattern"], re.ASCII | (re.IGNORECASE if s["flags"] == "i" else 0))
    for s in _LIST["shapes"]
]


def _mask_field(m: re.Match[str]) -> str:
    if not _holds_credential(m["field"], m["value"]):
        return m[0]
    return m["head"] + _MARKER + (m.groupdict().get("tail") or "")


def _mask_text(text: str) -> str:
    for pattern in _FIELDS_IN_TEXT:
        text = pattern.sub(_mask_field, text)
    for shape in _SHAPES:
        text = shape.sub(lambda m: (m.group(1) if shape.groups else "") + _MARKER, text)
    return text


def redact_credentials(value: Any, _field: Optional[str] = None) -> Any:
    """*value* with every sign-in value replaced by ``[redacted credential]``.

    Strings, and the strings in lists and dicts, are masked: a value under a
    credential's name, the same names written inside text, and values by shape
    (keys, tokens, JWTs, ``Bearer`` values, private keys, ``user:pass@host``).
    Nothing else changes, so addresses, hosts, accounts, hashes and ARNs
    stay readable. Masking twice, or masking text the agent layer masked,
    changes nothing.
    """
    if isinstance(value, str):
        if _field is not None and _holds_credential(_field, value):
            return _MARKER
        return _mask_text(value)
    # A list under a credential's name is the credential's (Set-Cookie arrives as one);
    # an object is not.
    if isinstance(value, (list, tuple)):
        return [redact_credentials(one, _field) for one in value]
    if isinstance(value, dict):
        return {
            (_mask_text(k) if isinstance(k, str) else k): redact_credentials(
                one, k if isinstance(k, str) else None
            )
            for k, one in value.items()
        }
    return value


# ---------------------------------------------------------------------------
# Tool-result wrapping
# ---------------------------------------------------------------------------

_TOOL_RESULT_OPEN = '<vigil:tool_result source="{source}" tool="{tool}">'
_TOOL_RESULT_CLOSE = "</vigil:tool_result>"

# Prompts wrap alert-sourced text in this element, and identity facts about the
# alert's entities in <entity_facts>, and tell the model each block is data.
# Whitespace and case don't make a different tag.
_ALERT_DATA_TAG = re.compile(r"<\s*/?\s*(?:alert_data|entity_facts)\s*>", re.IGNORECASE)


def alert_text(value: object) -> str:
    """Alert-sourced text with ``<alert_data>`` tags removed.

    Stripping repeats until the text is stable, so a value that rebuilds the
    tag out of its own pieces (``</alert</alert_data>_data>``) cannot close
    the fence the caller writes around it.
    """
    text = value if isinstance(value, str) else str(value)
    while (stripped := _ALERT_DATA_TAG.sub("", text)) != text:
        text = stripped
    return text


def _escape_for_wrapper(text: str) -> str:
    """Neutralise attacker-supplied ``<`` so they can't forge a close tag.

    We only escape ``<``; ``&`` and ``>`` aren't load-bearing here. The model
    treats the wrapped block as a delimited region of untrusted text, not as
    HTML/XML — full entity-encoding would just bloat the context.
    """
    return text.replace("<", "&lt;")


def _slug(value: Optional[str], fallback: str) -> str:
    if not value:
        return fallback
    cleaned = re.sub(r"[^A-Za-z0-9_.\-]", "_", str(value))
    return cleaned[:64] or fallback


class WrappedToolResult(str):
    """Output of ``wrap_tool_result``; the type is the out-of-band marker that
    makes wrapping idempotent, since content cannot carry a Python type."""

    __slots__ = ()


def wrap_tool_result(
    content: str, *, source: Optional[str], tool: Optional[str]
) -> str:
    """Wrap *content* in a `<vigil:tool_result>` block.

    Only our own prior output (a ``WrappedToolResult``) is returned unchanged,
    so wrapping is idempotent. Content that merely looks wrapped is untrusted
    text like any other: it is scanned and escaped.

    Injection patterns in the content are logged here (and blocked when
    ``PROMPT_INJECTION_BLOCK=true``) so tool-output attacks are caught at
    the same chokepoint as user-supplied content.
    """

    if not isinstance(content, str):
        content = str(content)
    if isinstance(content, WrappedToolResult):
        return content

    result = scan_for_injection(content)
    if result:
        logger.warning(
            "prompt_injection in tool result",
            extra={
                "event": "prompt_injection.tool_result",
                "tool": tool,
                "source": source,
                "patterns": result.patterns,
            },
        )
        if get_settings().prompt_injection_block:
            raise PromptInjectionBlocked(result.patterns)

    src = _slug(source, "unknown")
    tl = _slug(tool, "unknown")
    open_tag = _TOOL_RESULT_OPEN.format(source=src, tool=tl)
    return WrappedToolResult(
        f"{open_tag}\n{_escape_for_wrapper(content)}\n{_TOOL_RESULT_CLOSE}"
    )


# ---------------------------------------------------------------------------
# Convenience for API validator audit logging
# ---------------------------------------------------------------------------


def sanitize_system_prompt(value: Optional[str]) -> Tuple[Optional[str], ScanResult]:
    """Return the prompt unchanged plus the scan result.

    Mutating user-supplied prompts silently is worse than logging them —
    callers (the API validator, the route handler) decide what to do with
    the detections. v1 logs and allows; future versions may block via env.
    """
    return value, scan_for_injection(value)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class PromptInjectionBlocked(Exception):
    """Raised by the LLM router when ``PROMPT_INJECTION_BLOCK=true``."""

    def __init__(self, patterns: List[str]):
        super().__init__(f"prompt injection blocked: {', '.join(patterns)}")
        self.patterns = patterns
