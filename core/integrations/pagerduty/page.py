"""Page PagerDuty when an AutoOps investigation proposes containment, and when
a confirmed attack goes untaken, or a challenge unanswered, past its timer (#7020, #7142).
"""

import logging
from typing import Optional, Sequence, Tuple

import httpx

from core.config import get_settings, is_integration_enabled
from core.integrations._base.config import resolve
from core.integrations.pagerduty.descriptor import PAGERDUTY
from core.integrations.pagerduty.ready import routing_key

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
        summary = details = None
        if not _restricted(case_id):
            lines = [f"{title}: {target}" for title, target in actions]
            summary = f"Containment proposed on case {case_id}: " + "; ".join(lines)
            details = {"case_id": case_id, "run_id": run_id, "proposed_actions": lines}
            try:  # identities hidden while the setting is on (#7122)
                from core.auth.hidden_identities import hide_shared

                summary, details = hide_shared([summary, details], case_id)
            except Exception:  # noqa: BLE001 - page on, with no values; none logged
                logger.warning("PagerDuty page for case %s: hiding failed", case_id)
                summary = None
        if summary is None:
            summary = "Containment proposed on a restricted case; open Vigil to review"
            details = {"run_id": run_id, "proposed_count": len(actions)}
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


def _event(body: dict, *, switched: bool = True) -> Optional[str]:
    """Send one Events API event: None when PagerDuty took it, else why not.
    ``switched=False`` needs only the key: a resolve still goes once paging is off."""
    key = routing_key() if switched else resolve(PAGERDUTY).get("integration_key")
    if not key:
        return "paging is off"
    response = httpx.post(
        EVENTS_URL,
        json={"routing_key": key, **body},
        timeout=TIMEOUT_S,
        follow_redirects=True,
    )
    try:
        said = response.json()
    except ValueError:
        said = {}
    if said.get("status") == "success":
        return None
    reason = said.get("message") or said.get("status") or response.text[:120]
    return f"PagerDuty answered {response.status_code}: {reason}"


ATTACK_PAGE = (
    "Confirmed attack on case {case_id} has not been taken",
    "Confirmed attack on a restricted case, not yet taken; open Vigil",
)
CHALLENGE_PAGE = (
    "A person's conclusion on case {case_id} is challenged and nobody has answered",
    "A conclusion on a restricted case is challenged and unanswered; open Vigil",
)


def page_unclaimed(
    case_id: str,
    dedup_key: str,
    priority: str,
    words: Sequence[str] = ATTACK_PAGE,
) -> Optional[str]:
    """Open the incident for a confirmed attack nobody took in time (#7020), or a
    challenge nobody answered (#7142).

    One per follow-up, under ``dedup_key``. ``words`` is its summary, with
    ``{case_id}``, then the one a restricted case gets, which names no case.
    Acknowledging it in PagerDuty claims or answers nothing in Vigil. Returns None
    when PagerDuty took it, else the failure; never raises.
    """
    try:
        if _restricted(case_id):
            summary = words[1]
            details: dict = {}
        else:
            summary = words[0].format(case_id=case_id)
            details = {"case_id": case_id, "severity": priority or None}
        return _event(
            {
                "event_action": "trigger",
                "dedup_key": dedup_key,
                "payload": {
                    "summary": summary,
                    "source": "vigil",
                    "severity": "critical",
                    "custom_details": details,
                },
            }
        )
    except Exception as e:  # noqa: BLE001
        logger.error("PagerDuty page for case %s failed: %s", case_id, e)
        return type(e).__name__


def resolve_page(dedup_key: str) -> Optional[str]:
    """Resolve an incident of ``page_unclaimed``. None when PagerDuty took it; never raises."""
    try:
        return _event(
            {"event_action": "resolve", "dedup_key": dedup_key}, switched=False
        )
    except Exception as e:  # noqa: BLE001
        logger.error("PagerDuty resolve %s failed: %s", dedup_key, e)
        return type(e).__name__
