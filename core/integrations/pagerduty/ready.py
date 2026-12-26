"""Whether a PagerDuty page would go now.

Kept apart from :mod:`core.integrations.pagerduty.page`: the case alarm asks
only this, and a page hides identities (#7122) through modules the ingestion
path must not reach.
"""

import logging

from core.config import get_settings, is_integration_enabled
from core.integrations._base.config import resolve
from core.integrations.pagerduty.descriptor import PAGERDUTY

logger = logging.getLogger(__name__)


def routing_key() -> str:
    """The Events API key when paging is on, the integration enabled and keyed; else ''."""
    if not get_settings().daemon_pagerduty_enabled:
        return ""
    if not is_integration_enabled("pagerduty"):
        return ""
    return resolve(PAGERDUTY).get("integration_key") or ""


def paging_ready() -> bool:
    """Whether an attack page would go now. Never raises."""
    try:
        return bool(routing_key())
    except Exception:  # noqa: BLE001
        logger.warning("could not read the PagerDuty switch", exc_info=True)
        return False
