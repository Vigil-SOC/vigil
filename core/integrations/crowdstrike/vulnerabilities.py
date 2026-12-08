"""CrowdStrike Spotlight's vulnerability records, read for the KEV refresh (#5918).

One plain function, ``read``: Spotlight ``combined/vulnerabilities`` filtered
to the copy's CVE IDs in batches plus ``status:['open','reopen']``, paged with
``after``. CrowdStrike's own KEV flag (``cve.cisa_info``) is not read: Vigil's
copy alone says what is KEV. A suppressed record is kept, labelled. An asset
with no sensor (Spotlight's unmanaged assets) is never a covered host, only
counted. Hosts covered are the sensor hosts CrowdStrike lists. A partial read is
not checked. No host name, CVE ID, body or credential goes into a reason or a log.
"""

from __future__ import annotations

import time
from typing import Any, Optional

from core.integrations._base.config import missing, resolve
from core.integrations.crowdstrike.client import CrowdStrikeService
from core.integrations.crowdstrike.descriptor import CROWDSTRIKE
from core.integrations.kev_rows import (
    BUDGET_S,
    DETECTED,
    NotRead,
    Rows,
    fold,
    refused,
)

# Until a run against a real tenant: one line to remove then.
UNVERIFIED = "unverified: not yet run against a real CrowdStrike tenant"
SUPPRESSED = "suppressed in CrowdStrike"
VENDOR = "CrowdStrike"
# CVE IDs per FQL filter, so the query string stays short; records per page.
BATCH = 100
PAGE = 5000
_CALL_S = 60.0
_OPEN = "status:['open','reopen']"


class _Stop(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def service(config: dict, timeout: float = _CALL_S) -> CrowdStrikeService:
    return CrowdStrikeService(
        client_id=config["client_id"],
        client_secret=config["client_secret"],
        base_url=config.get("base_url") or "https://api.crowdstrike.com",
        timeout=timeout,
    )


def _failure(result: dict) -> str:
    status = result.get("status")
    if status in (401, 403):
        return refused(VENDOR, status)
    if result["kind"] == "timeout":
        return "CrowdStrike didn't answer in time"
    if result["kind"] == "unreachable":
        return "CrowdStrike could not be reached"
    if result["kind"] == "parse":
        return "CrowdStrike's answer wasn't readable"
    return f"CrowdStrike answered HTTP {status}"


def _call(cs: CrowdStrikeService, deadline: float, ask) -> dict:
    """One request, waiting out a stated 429 while the budget allows. Its own loop."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise _Stop("the read ran past its 10-minute budget")
        cs.timeout = min(_CALL_S, left)
        result = ask()
        if result["kind"] == "ok":
            return result
        if result.get("status") == 429:
            wait = result.get("retry_after")
            if wait is None or time.monotonic() + wait >= deadline:
                raise _Stop("rate limited by CrowdStrike")
            time.sleep(wait)
            continue
        raise _Stop(_failure(result))


def _pages(cs: CrowdStrikeService, fql: str, deadline: float):
    """Every record for ``fql``, page by page. A repeated cursor stops the read."""
    after: Optional[str] = None
    while True:
        params: dict[str, Any] = {
            "filter": fql,
            "limit": PAGE,
            "facet": ["cve", "host_info"],
        }
        if after:
            params["after"] = after
        body = _call(cs, deadline, lambda: cs.spotlight_page(params))["body"]
        records = body.get("resources")
        if not isinstance(records, list):
            raise _Stop("read stopped partway: CrowdStrike's answer had no records")
        yield from (r for r in records if isinstance(r, dict))
        nxt = ((body.get("meta") or {}).get("pagination") or {}).get("after")
        if not records or not nxt:
            return
        if nxt == after:
            raise _Stop("read stopped partway: CrowdStrike's cursor broke")
        after = nxt


def _sensor(record: dict) -> bool:
    """A record on a host with a Falcon sensor. Spotlight marks the assets it
    knows without one by ``host_info.managed_by``; only an explicit unmanaged
    label or no agent id excludes a record, so an unknown label hides nothing."""
    managed_by = str((record.get("host_info") or {}).get("managed_by") or "")
    return bool(record.get("aid")) and "unmanaged" not in managed_by.lower()


def read(cves: list[str]) -> Rows | NotRead:
    """CrowdStrike's rows for ``cves``: open and reopened, suppressed labelled as such."""
    config = resolve(CROWDSTRIKE)
    if missing(config, "client_id", "client_secret"):
        return NotRead("CrowdStrike's API client isn't saved")
    cs = service(config)
    deadline = time.monotonic() + BUDGET_S
    rows: set[tuple[str, Optional[str], str, str]] = set()
    unmanaged: set[str] = set()
    try:
        # The token first: a refused API client is not a refused vulnerability read.
        if not cs._device_token():
            if cs.last_status is None:
                raise _Stop("CrowdStrike could not be reached")
            raise _Stop(f"CrowdStrike refused the API client (HTTP {cs.last_status})")
        # Hosts covered: every host with a sensor CrowdStrike lists.
        total = _call(cs, deadline, cs.device_total)["total"]
        for i in range(0, len(cves), BATCH):
            ids = ",".join(f"'{c}'" for c in cves[i : i + BATCH])
            for record in _pages(cs, f"cve.id:[{ids}]+{_OPEN}", deadline):
                cve = str((record.get("cve") or {}).get("id") or "").upper()
                name = str((record.get("host_info") or {}).get("hostname") or "")
                if not cve or not name.strip():
                    continue
                if not _sensor(record):
                    unmanaged.add(fold(name)[0])
                    continue
                suppressed = (record.get("suppression_info") or {}).get(
                    "is_suppressed"
                ) in (True, "true")
                rows.add(
                    (
                        fold(name)[0],
                        str(record["aid"]),
                        cve,
                        SUPPRESSED if suppressed else DETECTED,
                    )
                )
    except _Stop as stop:
        return NotRead(stop.reason)
    finally:
        cs.session.close()
    return Rows(
        sorted(rows, key=lambda r: (r[0], r[2], r[3], r[1] or "")),
        int(total),
        len(unmanaged),
    )


def probe(cs: CrowdStrikeService, timeout: float) -> str:
    """The credential check's optional line: never a failure, "not checked" when
    it can't read. ``cs`` is the check's own client, its token reused."""
    try:
        _call(
            cs,
            time.monotonic() + timeout,
            lambda: cs.spotlight_page({"filter": _OPEN, "limit": 1}),
        )
    except _Stop as stop:
        return f"vulnerability read not checked: {stop.reason}"
    return f"read CrowdStrike's vulnerability records ({UNVERIFIED})"
