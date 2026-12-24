"""Who is asking, and the close that stands, for the seal on a closed case (#6967).

``core.storage`` may not import ``core.cases`` (.importlinter tiers), and both
answers are ``core.cases``' to give, so ``core.cases.case_trail`` installs them
here when it is imported. With none installed a sealed write fails rather than
land unjudged.
"""

from __future__ import annotations

from typing import Any, Dict

_rule: Any = None


def install(rule: Any) -> None:
    """``rule`` has ``seal_caller()`` and ``standing_close(session, case_id)``."""
    global _rule
    _rule = rule


def _installed() -> Any:
    if _rule is None:
        raise RuntimeError("the closed-case seal is not installed")
    return _rule


def seal_caller() -> str:
    """``outside``, ``person`` or ``agent`` (``core.cases.agent_closure``)."""
    return _installed().seal_caller()


def standing_close(session: Any, case_id: str) -> Dict[str, Any]:
    """The standing close as the closure banner names it; empty when none."""
    return _installed().standing_close(session, case_id)
