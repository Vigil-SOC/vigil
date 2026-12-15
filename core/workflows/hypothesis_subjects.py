"""Which declared hypothesis subjects survive onto the board.

Two callers reach the same question from opposite ends -- the workflows service
reads them off a run request, the daemon reads them back out of the workdir --
and a Verdict's subjects come from whichever ran. Two filters would be two
answers to what a subject is, differing first in some detail nobody notices
until a key with a stray space names an entity no reader will ever query.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional

from core.memory.entity_keys import entity_key
from core.memory.recall_contract import ENTITY_KEY_TYPES
from core.storage.defang import trim_edges


def statements_of(text: Optional[str]) -> List[str]:
    """The statements a run is asked: one per line, blank lines being spacing."""
    return [line.strip() for line in (text or "").splitlines() if line.strip()]


def kept_subjects(
    declared: Optional[Mapping[str, Any]], asked: Iterable[str]
) -> Dict[str, List[str]]:
    """The declared subjects of the statements actually being put up.

    Only those: a subject keyed to a statement the caller then edited away
    belongs to no belief, and carrying it would name a Verdict's subject from a
    claim that was never made.

    Keys are passed through rather than parsed -- the agent layer owns the entity
    vocabulary and refuses a key it cannot read, which is one validator rather
    than two that drift. Trimmed, though, and a key that is nothing but space is
    dropped: it names no entity, and an empty subject list is no subjects rather
    than a statement about none.

    Absent, unreadable and empty all mean the same thing here: nobody said what
    the claims were about.
    """
    if not isinstance(declared, dict):
        return {}

    stated = set(asked)
    kept = {
        str(statement): [str(key).strip() for key in keys if str(key).strip()]
        for statement, keys in declared.items()
        if statement in stated and isinstance(keys, list)
    }
    return {statement: keys for statement, keys in kept.items() if keys}


# The rule below is the one every start passes (epic #6271, Decision 2). It is looser
# than extraction's `well_formed` on purpose: that one reads a value out of prose and
# must guess, this one is handed a key a person or tool chose and refuses only what
# cannot name an entity. Copies: `parseSubject` in services/agent/plugins/hunt/entities.ts
# and clients/web/src/screens/workflows/subjects.ts; scripts/check_subject_agreement.py
# runs all three on the same inputs.
_HASH_LENGTHS = (32, 40, 56, 64, 96, 128)
_PLACEHOLDERS = ("", "-", "null")
_ZONE = re.compile(r"[0-9A-Za-z\-.:]+")


def subject_refusal(raw: Any) -> Optional[str]:
    """Why ``raw`` cannot be a subject, or None when it can."""
    kind, sep, value = trim_edges(str(raw)).partition(":")
    kind = trim_edges(kind).lower()
    if not sep or not kind:
        return "not a type:value key"
    if kind not in ENTITY_KEY_TYPES:
        return f"unknown type {kind}"
    value = entity_key(kind, value).partition(":")[2]
    if value in _PLACEHOLDERS:
        return (
            f"{kind} has no value"
            if not value
            else f"{kind} value {value} is a placeholder"
        )
    if kind == "ip":
        # A zone id is held to the characters the harness's isIP takes; Python's
        # parser takes any, so `fe80::1%é` would pass here and die at huntSpec.
        try:
            ipaddress.ip_address(value)
            if not _ZONE.fullmatch(value.partition("%")[2] or "0"):
                raise ValueError(value)
        except ValueError:
            return "not an IP address (no wildcards)"
    elif kind in ("domain", "email") and "." not in value:
        return f"{kind} must be dotted"
    elif kind == "hash" and not (
        len(value) in _HASH_LENGTHS and all(c in "0123456789abcdef" for c in value)
    ):
        return "hash must be 32, 40, 56, 64, 96 or 128 hex characters"
    return None


def refused_subjects(subjects: Mapping[str, List[str]]) -> List[str]:
    """``subject: reason`` for every bad subject, each named once."""
    named: Dict[str, str] = {}
    for keys in subjects.values():
        for key in keys:
            if (why := subject_refusal(key)) is not None:
                named.setdefault(key, why)
    return [f"{key}: {why}" for key, why in named.items()]


class SubjectsRefused(ValueError):
    """A start carried subjects that cannot name an entity."""

    def __init__(self, refused: List[str]) -> None:
        self.refused = refused
        super().__init__("Bad subjects: " + "; ".join(refused))


def check_subjects(subjects: Optional[Mapping[str, List[str]]]) -> None:
    """Raise ``SubjectsRefused`` naming every bad subject in ``subjects``."""
    if refused := refused_subjects(subjects or {}):
        raise SubjectsRefused(refused)
