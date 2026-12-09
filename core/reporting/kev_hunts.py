"""The "KEV hunts per day" setting and the last offer pass's record (#6001).

A whole number from 0 up: how many KEV hunts the daemon's offer pass
(``services/daemon/kev_hunts.py``) may launch in a day. 0 is off. It has its own
key; the re-check ceiling's is not reused. The row's audited updater is "enabled
by" on every row the pass queues.
"""

from __future__ import annotations

import json
from typing import Optional

from sqlalchemy import text

from core.storage.config_service import get_config_service
from core.storage.models import SystemConfig
from core.storage.unit_of_work import unit_of_work

PER_DAY_KEY = "kev.hunts.per_day"
PASS_KEY = "kev.hunts.pass"
# The intake row's trigger_type: not "scheduled" (that holds back the nightly
# hunt's clock) and not "intel" (that is the feed poller's count).
TRIGGER = "kev"


def per_day() -> int:
    """The setting. A missing or malformed row is 0. A failed read raises."""
    with unit_of_work() as session:
        row = session.get(SystemConfig, PER_DAY_KEY)
        value = row.value.get("per_day") if row is not None else None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def enabled_by() -> Optional[str]:
    """Who last saved the setting."""
    with unit_of_work() as session:
        row = session.get(SystemConfig, PER_DAY_KEY)
        return row.updated_by if row is not None else None


def set_per_day(count: int, user_id: str) -> bool:
    """Store the setting. ``platform.write`` is the caller's gate; there is no upper bound."""
    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise ValueError("KEV hunts per day must be a whole number, at least 0.")
    return get_config_service(user_id=user_id).set_system_config(
        key=PER_DAY_KEY,
        value={"per_day": count},
        description="How many KEV hunts the offer pass may launch in a day",
        config_type="kev",
        change_reason=f"KEV hunts per day set to {count}",
    )


def record_pass(at: str, offered: int, block: Optional[str]) -> None:
    """Keep the last pass: when, how many rows it queued, and the one block that
    stopped it. One small row, like ``kev.sources``; no audit entry per tick."""
    with unit_of_work() as session:
        session.execute(
            text(
                "INSERT INTO system_config (key, value, description, config_type) "
                "VALUES (:k, CAST(:v AS jsonb), 'KEV hunts: the last offer pass', 'kev') "
                "ON CONFLICT (key) DO UPDATE SET value = CAST(:v AS jsonb), "
                "updated_at = now()"
            ),
            {
                "k": PASS_KEY,
                "v": json.dumps({"at": at, "offered": offered, "block": block}),
            },
        )
