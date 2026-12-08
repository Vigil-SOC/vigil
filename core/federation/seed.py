"""Auto-seed ``federation_sources`` rows on daemon boot and on each reconcile pass.

For every adapter whose underlying integration is configured, ensure a row
exists with sensible defaults, enabled (the integration is switched on).
Rows already present keep their settings, so user edits in the Federation UI
survive restarts. The one change to an existing row: a disabled row that no
operator ever switched off (an older seed wrote it so) is switched on.
"""

from __future__ import annotations

import logging
from typing import Iterable, List, Optional

from core.federation.contract import FederationAdapter
from core.federation.registry import list_adapters
from core.federation.store import enable_untouched_source, upsert_source

logger = logging.getLogger(__name__)


def seed_federation_sources(
    adapters: Optional[Iterable[FederationAdapter]] = None,
) -> List[str]:
    """Insert a row for each configured-but-unseen adapter (``adapters``, else all).

    A disabled row the operator never switched off is enabled.

    Returns the list of source_ids touched (created or already-existing).
    Failures on individual sources are logged and skipped — a bad integration
    config can't break the rest of the seed pass.
    """
    seeded: List[str] = []
    for adapter in list_adapters() if adapters is None else adapters:
        try:
            if not adapter.is_configured():
                continue
            row = upsert_source(
                adapter.name,
                {
                    "enabled": True,  # is_configured: its integration is on
                    "interval_seconds": adapter.default_interval(),
                },
            )
            if row:
                if not row.get("enabled"):
                    enable_untouched_source(adapter.name)
                seeded.append(adapter.name)
        except Exception as e:
            logger.warning(
                "Federation seed failed for %s: %s", getattr(adapter, "name", "?"), e
            )
    if seeded:  # every pass reruns this; store logs the rows it creates or enables
        logger.debug("Federation seed saw %d source(s): %s", len(seeded), seeded)
    return seeded
