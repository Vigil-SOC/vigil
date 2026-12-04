"""Page PagerDuty when an AutoOps investigation proposes containment."""

import logging
from typing import Sequence, Tuple

import httpx

from core.config import get_settings, is_integration_enabled
from core.integrations._base.config import resolve
from core.integrations.pagerduty.descriptor import PAGERDUTY

logger = logging.getLogger(__name__)


# A page has no reader check: a restricted case's page names neither the case nor
# what was proposed on it (#4357). Unreadable counts as restricted.
def _restricted(case_id: str) -> bool:
    from core.auth.permissions import case_restricted
    from core.storage.connection import get_db_manager
    from core.storage.models import Case

    try:
        with get_db_manager().session_scope() as session:
            return case_restricted(session.get(Case, case_id))
    except Exception:  # noqa: BLE001
        logger.warning("could not read case %s for its page", case_id, exc_info=True)
        return True


EVENTS_URL = "https://events.pagerduty.com/v2/enqueue"
TIMEOUT_S = 5  # runs on the terminal request's thread


def page_proposed_containment(
    case_id: str, run_id: str, actions: Sequence[Tuple[str, str]]
) -> None:
    """One page for a case, naming each ``(title, target)`` proposed on it.

    Never raises: a PagerDuty failure must not fail the terminal or hold up the
    approvals. The run id is the dedup key, a second guard against double pages.
    """
    try:
        if not actions or not get_settings().daemon_pagerduty_enabled:
            return
        # resolve returns secrets even when the integration is disabled.
        if not is_integration_enabled("pagerduty"):
            return
        config = resolve(PAGERDUTY)
        routing_key = config.get("integration_key")
        if not routing_key:
            logger.warning("PagerDuty not configured, skipping page for %s", case_id)
            return
        if _restricted(case_id):
            summary = "Containment proposed on a restricted case; open Vigil to review"
            details = {"run_id": run_id, "proposed_count": len(actions)}
        else:
            lines = [f"{title}: {target}" for title, target in actions]
            summary = f"Containment proposed on case {case_id}: " + "; ".join(lines)
            details = {"case_id": case_id, "run_id": run_id, "proposed_actions": lines}
        response = httpx.post(
            EVENTS_URL,
            json={
                "routing_key": routing_key,
                "event_action": "trigger",
                "dedup_key": f"vigil-run-{run_id}",
                "payload": {
                    "summary": summary,
                    "source": "vigil",
                    "severity": "critical",
                    "custom_details": details,
                },
            },
            timeout=TIMEOUT_S,
            follow_redirects=True,
        )
        if response.json().get("status") == "success":
            logger.info("Paged PagerDuty for case %s (run %s)", case_id, run_id)
        else:
            logger.error(
                "PagerDuty page for case %s failed: %s", case_id, response.text
            )
    except Exception as e:  # noqa: BLE001
        logger.error("PagerDuty page for case %s failed: %s", case_id, e)
