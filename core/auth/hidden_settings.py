"""Install setting for hidden identities (#7117): Hide external IPs too.

One ``system_config`` row, read the way ``session_policy`` is: every call reads
it, nothing is cached, so a saved change applies at the next request. A row that
cannot be read raises, and the reply being hidden is refused, as for any error
in ``hidden_identities.hide``. Also reads recent findings for the card's "How
addresses read" panel.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Any, Dict

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from core.storage.models import Finding, SystemConfig
from core.storage.unit_of_work import unit_of_work

KEY = "hidden_identities.settings"
# Findings read for the panel: the newest, never a scan of the table.
SAMPLE = 500
TOP = 10


class HiddenSettings(BaseModel):
    hide_external_ips: bool = False


def read_row(session: Session) -> HiddenSettings:
    """The stored setting (the default when no row). A row that is not a
    document raises ``ValidationError``."""
    row = (
        session.query(SystemConfig)
        .filter(SystemConfig.key == KEY)
        .populate_existing()
        .first()
    )
    return HiddenSettings(**(row.value or {})) if row is not None else HiddenSettings()


def hide_external_ips() -> bool:
    """Whether every address is hidden, read now."""
    with unit_of_work() as session:
        return read_row(session).hide_external_ips


def how_addresses_read(session: Session) -> Dict[str, Any]:
    """How the newest findings' addresses read: each distinct address counted once
    as internal by the built-in rule, internal only by a declared site zone, or
    external, and the most frequent external ones. Loopback, link-local and
    multicast stay readable and are left out. Real addresses: for ``entities.clear`` only.
    """
    from core import site
    from core.memory.entity_keys import is_internal_address, normalise_key

    rows = (
        session.execute(
            select(Finding.ip_addresses)
            .where(Finding.ip_addresses.isnot(None))
            .order_by(Finding.timestamp.desc().nullslast(), Finding.finding_id)
            .limit(SAMPLE)
        )
        .scalars()
        .all()
    )
    seen: Counter = Counter()  # findings each address appears in
    for addresses in rows:
        seen.update(set(addresses))
    builtin = declared = 0
    external: Counter = Counter()
    for value, count in seen.items():
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            continue
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            continue
        if is_internal_address(ip):
            builtin += 1
        elif any(
            m["kind"] == "zones" or str(m["selector"]).startswith("cidr:")
            for m in site.match([normalise_key(f"ip:{ip.compressed}")])
        ):
            declared += 1
        else:
            external[ip.compressed] = count
    return {
        "sampled_findings": len(rows),
        "internal_builtin": builtin,
        "internal_declared": declared,
        "external": len(external),
        "top_external": [
            {"address": a, "findings": n} for a, n in external.most_common(TOP)
        ],
    }
