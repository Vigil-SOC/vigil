"""What every KEV source reader returns (#5915, #5918).

Wazuh's, CrowdStrike's and Defender's readers each return ``Rows`` or
``NotRead``; the store (``core/reporting/kev_hosts.py``) keeps them. Nothing
here reads a vendor.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Mapping, Optional

# The vendor state that counts as present. Any other is the vendor's own label
# for a record it set aside ("under evaluation in Wazuh", "suppressed in
# CrowdStrike"), stored and shown, never counted.
DETECTED = "detected"
# Per source per pass, retry waits included.
BUDGET_S = 600.0


@dataclass
class Rows:
    """A complete read: (host, device id, CVE ID, vendor state), how many hosts
    the read covered, and how many it didn't (no sensor, offboarded; None: not
    counted)."""

    rows: list[tuple[str, Optional[str], str, str]]
    covered: int
    uncovered: Optional[int] = None


@dataclass
class NotRead:
    reason: str


def fold(name: str) -> tuple[str, str]:
    """The host key: lower-cased, plus the first label of a dotted name (not an IP)."""
    host = name.strip().lower()
    labels = host.split(".")
    short = host if all(p.isdigit() for p in labels) else labels[0]
    return host, short


def refused(vendor: str, status: int) -> str:
    """A 401/403 on a vulnerability read: what it may mean, never a guessed cause."""
    return (
        f"{vendor} refused the vulnerability read ({status}): the module licence "
        "or the read permission may be missing"
    )


def retry_after(headers: Mapping[str, str]) -> Optional[float]:
    """Seconds to wait from ``Retry-After`` or ``X-RateLimit-RetryAfter``; the
    latter may be an epoch time (CrowdStrike's is). At least a second, so a
    stated zero never retries at once. None when neither is usable."""
    raw = headers.get("Retry-After") or headers.get("X-RateLimit-RetryAfter")
    try:
        wait = float(raw) if raw is not None else None
    except ValueError:
        return None
    if wait is None:
        return None
    if wait > 1e9:  # an epoch time, not a delay
        wait -= time.time()
    return max(wait, 1.0)
