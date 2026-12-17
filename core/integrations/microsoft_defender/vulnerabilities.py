"""Defender Vulnerability Management's records, read for the KEV refresh (#5918).

One plain function, ``read``: one advanced-hunting query (Microsoft Graph
``runHuntingQuery``, ThreatHunting.Read.All) over
``DeviceTvmSoftwareVulnerabilities`` with ``CveId in (<copy>)``, summarised one
row per device; above 100,000 onboarded devices, one per partition on a hash of
``DeviceId``. Never the full export. Hosts covered are the onboarded devices;
any other device (offboarded, discovered without a sensor) is only counted.
Public cloud only. A partial read is not checked. No host name, CVE ID, body or
credential goes into a reason or a log.
"""

from __future__ import annotations

import json
import math
import time
from typing import Optional

from core.integrations._base.config import missing, resolve
from core.integrations.kev_rows import (
    BUDGET_S,
    DETECTED,
    NotRead,
    Rows,
    fold,
)
from core.integrations.microsoft_defender.descriptor import MICROSOFT_DEFENDER
from core.integrations.microsoft_defender.ingestion import (
    MachineReadError,
    MicrosoftDefenderIngestion,
)

# Until a run against a real tenant: one line to remove then.
UNVERIFIED = "unverified: not yet run against a real Microsoft Defender tenant"
VENDOR = "Microsoft Defender"
# Advanced hunting returns at most 100,000 rows; a partition aims well under it.
ROW_CAP = 100_000
PARTITION = 90_000
_CALL_S = 300.0

# Each device's latest onboarding state, over advanced hunting's 30 days.
_LATEST = (
    "DeviceInfo | where Timestamp > ago(30d) | where isnotempty(OnboardingStatus) "
    "| summarize arg_max(Timestamp, OnboardingStatus) by DeviceId"
)
_COUNT = (
    f"{_LATEST} | summarize Onboarded = countif(OnboardingStatus == 'Onboarded'), "
    "Other = countif(OnboardingStatus != 'Onboarded')"
)


class _Stop(Exception):
    def __init__(self, reason: str, status: Optional[int] = None):
        super().__init__(reason)
        self.reason = reason
        self.status = status  # Graph's HTTP status, when it answered one


def _failure(exc: MachineReadError, what: str = "vulnerability read") -> str:
    if exc.status_code in (401, 403):
        # Defender's own text: kev_rows.refused stays CrowdStrike's wording.
        return (
            f"{VENDOR} refused the {what} ({exc.status_code}): the "
            "ThreatHunting.Read.All permission or the module licence may be missing"
        )
    return {
        "no_credential": "Microsoft Defender's app credential isn't saved",
        "timeout": "Microsoft Defender didn't answer in time",
        "unreachable": "Microsoft Defender could not be reached",
        "parse": "Microsoft Defender's answer wasn't readable",
    }.get(exc.kind, f"Microsoft Defender answered HTTP {exc.status_code}")


def _query(
    defender: MicrosoftDefenderIngestion,
    kql: str,
    deadline: float,
    what: str = "vulnerability read",
) -> list:
    """One query's rows, keys case-folded (Graph writes column names both ways),
    waiting out a stated 429 while the budget allows. Its own loop."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise _Stop("the read ran past its time budget")
        try:
            found = defender.hunting_query(kql, min(_CALL_S, left))
        except MachineReadError as exc:
            if exc.status_code != 429:
                raise _Stop(_failure(exc, what), exc.status_code) from None
            wait = exc.retry_after
            if wait is None or time.monotonic() + wait >= deadline:
                raise _Stop("rate limited by Microsoft Defender", 429) from None
            time.sleep(wait)
            continue
        if not all(isinstance(row, dict) for row in found):
            raise _Stop("Microsoft Defender's answer wasn't readable")
        return [{str(k).casefold(): v for k, v in row.items()} for row in found]


def _token(
    defender: MicrosoftDefenderIngestion,
    timeout: float,
    what: str = "vulnerability read",
) -> None:
    """The Graph token first: a refused app credential is not a refused vulnerability read."""
    try:
        defender.graph_token(timeout)
    except MachineReadError as exc:
        if exc.kind == "http":
            raise _Stop(
                "Microsoft's sign-in refused the app credential "
                f"(HTTP {exc.status_code})",
                exc.status_code,
            ) from None
        raise _Stop(_failure(exc, what), exc.status_code) from None


def _vulns(cves: list[str], parts: int, part: int) -> str:
    ids = ", ".join(json.dumps(c) for c in cves)
    split = f" | where hash(DeviceId, {parts}) == {part}" if parts > 1 else ""
    return (
        f"let kev = dynamic([{ids}]);\n"
        f"let onboarded = {_LATEST} | where OnboardingStatus == 'Onboarded' "
        "| project DeviceId;\n"
        f"DeviceTvmSoftwareVulnerabilities | where CveId in (kev){split} "
        "| where DeviceId in (onboarded) "
        f"| summarize Cves = make_set(CveId, {len(cves)}) by DeviceId, DeviceName"
    )


def _count(row: dict, key: str) -> int:
    value = row.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise _Stop("Microsoft Defender's device count wasn't readable")
    return value


def read(cves: list[str]) -> Rows | NotRead:
    """Defender's rows for ``cves``, one per onboarded device and entry."""
    if missing(resolve(MICROSOFT_DEFENDER), "tenant_id", "client_id", "client_secret"):
        return NotRead("Microsoft Defender's app credential isn't saved")
    defender = MicrosoftDefenderIngestion()
    deadline = time.monotonic() + BUDGET_S
    rows: set[tuple[str, Optional[str], str, str]] = set()
    try:
        _token(defender, 60.0)
        counted = _query(defender, _COUNT, deadline)
        if len(counted) != 1:
            raise _Stop("Microsoft Defender's device count wasn't readable")
        onboarded = _count(counted[0], "onboarded")
        other = _count(counted[0], "other")
        parts = 1 if onboarded <= ROW_CAP else math.ceil(onboarded / PARTITION)
        for part in range(parts if cves else 0):
            found = _query(defender, _vulns(cves, parts, part), deadline)
            if len(found) >= ROW_CAP:
                raise _Stop("read stopped partway: a result reached 100,000 rows")
            for row in found:
                # Columns not as asked: unreadable, never a read with no hosts.
                if not {"devicename", "deviceid", "cves"} <= row.keys():
                    raise _Stop("Microsoft Defender's answer wasn't readable")
                listed = row["cves"]
                if isinstance(listed, str):  # a dynamic column may arrive as JSON text
                    listed = json.loads(listed)
                if not isinstance(listed, list):
                    raise _Stop("Microsoft Defender's answer wasn't readable")
                name = str(row["devicename"] or "")
                if not name.strip():
                    continue
                device = row["deviceid"]
                for cve in listed:
                    rows.add(
                        (
                            fold(name)[0],
                            str(device) if device else None,
                            str(cve).upper(),
                            DETECTED,
                        )
                    )
    except _Stop as stop:
        return NotRead(stop.reason)
    except ValueError:
        return NotRead("Microsoft Defender's answer wasn't readable")
    return Rows(
        sorted(rows, key=lambda r: (r[0], r[2], r[3], r[1] or "")), onboarded, other
    )


def probe(config: dict, timeout: float) -> str:
    """The credential check's optional line: never a failure, "not checked" when it can't read."""
    if missing(config, "tenant_id", "client_id", "client_secret"):
        return "vulnerability read not checked: Microsoft Defender's app credential isn't saved"
    defender = MicrosoftDefenderIngestion()
    defender.config = config
    deadline = time.monotonic() + timeout
    try:
        # The token, then a query that returns a count and no record.
        _token(defender, timeout / 2)
        _query(defender, "DeviceTvmSoftwareVulnerabilities | take 1 | count", deadline)
    except _Stop as stop:
        return f"vulnerability read not checked: {stop.reason}"
    return f"read Microsoft Defender's vulnerability records ({UNVERIFIED})"
