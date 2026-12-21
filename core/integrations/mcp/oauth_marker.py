"""The ``oauth`` marker on a remote MCP entry or declared source (#6678).

A leaf: core.sources reads it, and must not reach the MCP client through it.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Optional


def marker(value: Any) -> Optional[Dict[str, str]]:
    """An entry's ``oauth`` as ``{}`` or ``{"scope": ...}``; None when absent or false.

    Raises ValueError naming what is wrong, never echoing a value.
    """
    if value is None or value is False:
        return None
    if value is True:
        return {}
    if isinstance(value, dict) and set(value) <= {"scope"}:
        scope = value.get("scope")
        if scope is None:
            return {}
        if isinstance(scope, str) and re.fullmatch(
            r"[\x21\x23-\x5b\x5d-\x7e ]{1,512}", scope
        ):
            return {"scope": " ".join(scope.split())}
        raise ValueError("oauth scope must be text of printable characters")
    raise ValueError("oauth must be true or a mapping with only scope")


def header_refusal(oauth: Optional[dict], headers: Dict[str, Any]) -> Optional[str]:
    """An ``oauth`` entry may not also send its own Authorization header (D3)."""
    if oauth is not None and any(str(h).lower() == "authorization" for h in headers):
        return "an oauth entry may not also set an Authorization header"
    return None
