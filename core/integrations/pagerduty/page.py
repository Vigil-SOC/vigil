"""Page PagerDuty when an AutoOps investigation proposes containment, or when
nobody takes a confirmed attack in time (#7020)."""

import logging
from typing import Optional, Sequence, Tuple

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


PAGE_SENT, PAGE_OFF, PAGE_FAILED = "sent", "off", "failed"


def paging_on() -> bool:
    """Whether an attack page would go: the switch, the integration and its key."""
    try:
        return bool(
            get_settings().daemon_pagerduty_enabled
            and is_integration_enabled("pagerduty")
            and resolve(PAGERDUTY).get("integration_key")
        )
    except Exception:  # noqa: BLE001 - unreadable reads as off
        logger.warning("could not read the PagerDuty switch", exc_info=True)
        return False


def page_unclaimed_attack(
    case_id: str, dedup_key: str, *, resolve_it: bool = False, summary: str = ""
) -> Tuple[str, Optional[str]]:
    """Trigger, or resolve, the page for a confirmed attack nobody took (#7020).

    Returns ``(outcome, error)``. Never raises. ``dedup_key`` is the follow-up's
    own key. A restricted case's page names no case. Acknowledging the incident
    in PagerDuty claims nothing: Vigil never reads it back.
    """
    try:
        # A resolve needs only the key: an incident opened before paging was
        # turned off is still resolved.
        key = resolve(PAGERDUTY).get("integration_key")
        if not key or not (resolve_it or paging_on()):
            return PAGE_OFF, None
        body: dict = {
            "routing_key": key,
            "event_action": "resolve" if resolve_it else "trigger",
            "dedup_key": dedup_key,
        }
        if not resolve_it:
            restricted = _restricted(case_id)
            body["payload"] = {
                "summary": (
                    "Confirmed attack on a restricted case nobody has taken; "
                    "open Vigil to claim it"
                    if restricted
                    else f"Confirmed attack on case {case_id} nobody has taken: {summary}"
                ),
                "source": "vigil",
                "severity": "critical",
                "custom_details": {} if restricted else {"case_id": case_id},
            }
        response = httpx.post(
            EVENTS_URL, json=body, timeout=TIMEOUT_S, follow_redirects=True
        )
        if response.status_code < 300:
            return PAGE_SENT, None
        return PAGE_FAILED, f"HTTP {response.status_code}"
    except Exception as e:  # noqa: BLE001
        logger.error("PagerDuty attack page for case %s failed: %s", case_id, e)
        return PAGE_FAILED, type(e).__name__
