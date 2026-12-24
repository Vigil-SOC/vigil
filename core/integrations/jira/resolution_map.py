"""The Jira ``resolution_map``: which resolutions are a person's determination.

One plain string, ``Name=category; Name=category``, e.g.
``Won't Do=false_alarm; Done=attack_confirmed``. One rule for the declared parse
and the Settings save. Vigil ships no mapping. A mapping saved in the older
words (``resolved``, ``false_positive``, ``unable_to_resolve``) still loads
and saves; it prepares a close with the outcome left for the person (#7007).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from core.cases.closure import ClosureCategory

FIELD = "resolution_map"
# ``unspecified`` is not a determination, so no resolution may map to it. The
# six outcomes and duplicate first, then the older words.
CATEGORIES = tuple(
    c.value for c in ClosureCategory if c is not ClosureCategory.UNSPECIFIED
)


def _pairs(value: str):
    for raw in value.split(";"):
        if raw.strip():
            name, sep, category = raw.partition("=")
            yield raw.strip(), name.strip(), sep, category.strip()


def field_refusal(field: str, value: Any) -> Optional[str]:
    """Why ``value`` cannot be saved in ``field``; None when it can (or is unset)."""
    if field != FIELD or value is None or value == "":
        return None
    if not isinstance(value, str):
        return "must be text: Name=category; Name=category"
    seen = set()
    for raw, name, sep, category in _pairs(value):
        if not sep or not name:
            return f"pair {raw!r} is not Name=category"
        if category not in CATEGORIES:
            return (
                f"pair {raw!r} names {category!r}; a resolution maps to one of "
                f"{', '.join(CATEGORIES)}"
            )
        if name.casefold() in seen:
            return f"names the resolution {name!r} twice"
        seen.add(name.casefold())
    return None


def parse(value: Any) -> Dict[str, str]:
    """Resolution name (casefolded) -> category; a pair that would be refused is left out."""
    if not isinstance(value, str):
        return {}
    return {
        name.casefold(): category
        for _, name, sep, category in _pairs(value)
        if sep and name and category in CATEGORIES
    }
