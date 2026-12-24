"""The Vigil case a hunt's handoff is filed on, from either side of the bridge.

The hunt names each handoff with a key it mints itself (``case-xxxxxxxx``); it holds
no case table, so it cannot know where the escalation lands. The bridge files it on
the case the hunt was started from, or opens one named for the handoff. Anything
that shows a reader the hunt's handoffs has to say the same case the bridge used,
or it names a case that does not exist.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional


# Named for the handoff rather than for the moment it arrived. Derived rather than
# looked up because there is nothing to look it up by: create_case mints its own id,
# so a handoff arriving twice -- pushed the moment the hunt journals it, then again
# on the terminal that re-carries it -- would open two cases with nothing able to
# tell they are the same escalation. No date in the key, so two arrivals either side
# of midnight still land on one case.
#
# 16 hex characters, not 8. A collision here does not merely reuse an id: the second
# escalation finds the first one's case already open and returns, so its case file is
# discarded with nothing said. 32 bits makes that a coin flip at seventy-odd thousand
# escalations; 64 makes it unreachable, and cases.case_id is String(50) against the
# 29 this spends, so the width is free.
def handoff_case_id(source_run_id: str, handoff_key: str) -> str:
    digest = hashlib.sha256(f"{source_run_id}:{handoff_key}".encode()).hexdigest()
    return f"case-handoff-{digest[:16]}"


def _opened(ids: List[str]) -> set:
    """Which of these handoff cases exist. Empty when unread: the origin is named."""
    from core.storage.connection import get_db_manager
    from core.storage.models import Case

    try:
        with get_db_manager().session_scope() as session:
            rows = session.query(Case.case_id).filter(Case.case_id.in_(ids)).all()
            return {row[0] for row in rows}
    except Exception:  # noqa: BLE001 - a case that cannot be read is not named
        return set()


def filed_cases(run_id: str, keys: List[str], origin: Optional[str]) -> Dict[str, str]:
    """Each handoff key to the case it was filed on: the rule the Escalations table uses.

    The hunt's own case, unless the handoff opened a case of its own while that one was
    closed (see run_bridge_router._process_handoff): the case it opened.
    """
    derived = {key: handoff_case_id(run_id, key) for key in keys}
    opened = _opened(list(derived.values())) if origin and keys else set()
    return {
        key: derived[key] if derived[key] in opened else origin or derived[key]
        for key in keys
    }


def filed_case(source_run_id: str, handoff_key: str, origin: Optional[str]) -> str:
    """The case a handoff is filed on: see ``filed_cases``."""
    return filed_cases(source_run_id, [handoff_key], origin)[handoff_key]


def handoff_keys(handoffs: Any) -> List[str]:
    """The hunt's own keys for its handoffs. A stamped row's key is its handoff_key,
    never its case_id, so reading an already-stamped projection gives the same keys."""
    keys = []
    for item in handoffs or []:
        if isinstance(item, dict):
            key = item.get("handoff_key") or item.get("case_id")
        else:
            key = getattr(item, "case_id", None)
        if isinstance(key, str) and key and key not in keys:
            keys.append(key)
    return keys


def resolve_cases(text: Any, cases: Dict[str, str]) -> Any:
    """``text`` with each known handoff key named by its filed case.

    Only a whole key is replaced: one inside a longer identifier
    (``prefix-case-0123abcd``, ``case-0123abcd_extra``) is left alone, as is a key
    the run never handed off. One pass, longest key first, so applying it twice
    changes nothing more.
    """
    if not isinstance(text, str) or not text:
        return text
    wanted = {k: v for k, v in cases.items() if k != v and k in text}
    if not wanted:
        return text
    alternation = "|".join(re.escape(k) for k in sorted(wanted, key=len, reverse=True))
    pattern = re.compile(rf"(?<![A-Za-z0-9_-])(?:{alternation})(?![A-Za-z0-9_-])")
    return pattern.sub(lambda m: wanted[m.group(0)], text)


def resolve_narrative(narrative: Any, cases: Dict[str, str]) -> None:
    """Name filed cases in a hunt's written account, in place."""
    if not isinstance(narrative, dict):
        return
    for field in ("summary", "what_happened"):
        narrative[field] = resolve_cases(narrative.get(field), cases)
    if isinstance(narrative.get("next_steps"), list):
        narrative["next_steps"] = [
            resolve_cases(step, cases) for step in narrative["next_steps"]
        ]


def resolve_projection(
    folded: Optional[Dict[str, Any]], run_id: str, origin: Optional[str]
) -> Dict[str, str]:
    """Stamp a hunt projection's handoffs and name filed cases in its prose.

    Returns the key-to-case mapping, for text read beside the projection.
    """
    if not isinstance(folded, dict):
        return {}
    report = folded.get("report") if isinstance(folded.get("report"), dict) else {}
    arrays = [folded.get("handoffs") or [], report.get("handoffs") or []]
    cases = filed_cases(run_id, handoff_keys([i for a in arrays for i in a]), origin)
    for array in arrays:
        for item in array:
            if not isinstance(item, dict):
                continue
            key = item.get("handoff_key") or item.get("case_id")
            if isinstance(key, str) and key in cases:
                item["handoff_key"] = key
                item["case_id"] = cases[key]
            for field in ("rationale", "case_markdown"):
                if field in item:
                    item[field] = resolve_cases(item[field], cases)
    resolve_narrative(folded.get("narrative"), cases)
    for holder, field in (
        (folded, "report_markdown"),
        (folded, "reason"),
        (report, "reason"),
    ):
        if field in holder:
            holder[field] = resolve_cases(holder[field], cases)
    return cases
