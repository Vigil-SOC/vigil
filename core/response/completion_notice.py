"""The words and priority of the notice for a completed run (#6861).

Pure: the daemon reads the kind, the projection and the row's ending, and this
says what they come to. The result is the one the run's own record holds; a
reading that cannot be made says so and never guesses.
"""

from typing import Any, Dict, Optional, Tuple

from core.response.approval_service import (
    _ALARM_CALLS,
    _KNOWN_ASKED,
    _call_word,
    _ending_text,
)

# The benign account Vigil seeds a hunt with (services/agent/plugins/hunt/opening.ts).
BASE_RATE_PROVENANCE = "base_rate"
# What each kind is called; a kind not here (chat) is just a "run".
_NAMES = {
    "investigate": "Investigation",
    "hunt": "Hunt",
    "root_cause": "Root-cause run",
    "adjudicate": "Adjudication",
    "compose": "Workflow run",
}
# These end on a word. Compose and adjudicate conclude in prose or a hypothesis record.
_WORDED = ("investigate", "hunt", "root_cause")
_UNREADABLE = "result couldn't be read"


def _label(word: str) -> str:
    return word.replace("_", " ")


def _hypothesis_outcome(projection: Dict[str, Any]) -> str:
    """What the record's hypotheses came to: proven or handed off, else "".

    The benign account Vigil put on the board (base_rate) does not count.
    """
    held = {}
    for one in projection.get("hypotheses") or []:
        if isinstance(one, dict):
            held[one.get("hypothesis_id")] = one
    own = lambda one: one.get("provenance") != BASE_RATE_PROVENANCE  # noqa: E731
    proven = any(own(one) and one.get("status") == "proven" for one in held.values())
    handed = any(
        own(one) and one.get("status") == "handed_off" for one in held.values()
    )
    for handoff in projection.get("handoffs") or []:
        if isinstance(handoff, dict):
            found = held.get(handoff.get("hypothesis_id"))
            handed = handed or found is None or own(found)
    if proven and handed:
        return "a hypothesis was proven and handed off to incident response"
    if handed:
        return "a hypothesis was handed off to incident response"
    return "a hypothesis was proven" if proven else ""


def _word_of(
    kind: str, projection: Optional[Dict[str, Any]], ending: Dict[str, Any]
) -> Tuple[Optional[str], str]:
    """(the known word, else why none: "none" or "unreadable")."""
    word = (projection or {}).get("disposition")
    # A hunt's verdict is never on the row.
    if not word and kind != "hunt":
        word = _ending_text(ending.get("disposition")).lower() or None
    if word:
        return (word, "") if word in _KNOWN_ASKED else (None, "unreadable")
    if projection is None:
        return None, "none" if ending else "unreadable"
    # A source that would not hold the verdict for this kind.
    held_here = (
        "disposition" in projection if kind == "root_cause" else "kernel" in projection
    )
    if not held_here:
        return None, "unreadable"
    # The projection gives null both for no word and for one Vigil does not know.
    kernel = projection.get("kernel")
    conclusion = kernel.get("conclusion") if isinstance(kernel, dict) else None
    value = conclusion.get("value") if isinstance(conclusion, dict) else None
    if isinstance(value, dict) and value.get("disposition"):
        return None, "unreadable"
    return None, "none"


def completion_notice(
    inv_id: str,
    kind: Optional[str],
    projection: Optional[Dict[str, Any]],
    read: bool,
    ending: Optional[Dict[str, Any]],
) -> Tuple[str, str, str]:
    """(title, message, priority). ``read`` is False when the projection read failed;
    a None projection with ``read`` True is a run with no ledger."""
    name = _NAMES.get(kind or "", "Run")
    ending = ending if isinstance(ending, dict) else {}
    priority = "normal"
    # (what the title says, what the message says)
    result = (_UNREADABLE, f"The {_UNREADABLE}.")

    if kind in _WORDED and read:
        held = (projection or {}).get("held")
        asked = (
            _ending_text(held.get("asked") if isinstance(held, dict) else None)
            or _ending_text(ending.get("asked"))
        ).lower()
        if asked and kind != "root_cause":
            if asked in _KNOWN_ASKED:
                said = _call_word(asked)
                result = (
                    f"needs review, the agent concluded {said}",
                    f"The result needs review. The agent concluded {said}, "
                    "but the reviewer held it.",
                )
                priority = "high" if asked in _ALARM_CALLS else "normal"
            else:
                # An old row's unknown word: not printed, and ranked with the alarms.
                result = (
                    "needs review, the agent's conclusion couldn't be read",
                    "The result needs review. The agent's conclusion was held and "
                    "couldn't be read.",
                )
                priority = "high"
        else:
            word, why = _word_of(kind, projection, ending)
            if word:
                result = (
                    _label(word),
                    (
                        "The result needs review."
                        if word == "needs_review"
                        else f"The result is {_call_word(word)}."
                    ),
                )
                priority = "high" if word in _ALARM_CALLS else "normal"
            elif why == "none":
                result = ("no result recorded", "No result was recorded.")
    elif kind in ("compose", "adjudicate") and read:
        result = ("", "")

    if kind in ("hunt", "adjudicate") and read and projection:
        outcome = _hypothesis_outcome(projection)
        if outcome:
            priority = "high"
            if result[0] in ("", "no result recorded"):
                result = (outcome, f"{outcome[0].upper()}{outcome[1:]}.")
            else:
                result = (
                    f"{result[0]}; {outcome}",
                    f"{result[1]} Also, {outcome}.",
                )

    short, long = result
    title = f"{name} {inv_id} completed" + (f": {short}" if short else "")
    return title, f"{name} completed." + (f" {long}" if long else ""), priority
