"""Which AWS accounts and Regions the Security Hub integration can reach.

Read live at report build, only when the Security Hub integration is switched
on: the aggregator (its home Region, linking mode and linked Regions) and the
member accounts by status. Counts only. No account id, ARN or Region name is
kept, logged or put in a reason, and no reason repeats AWS's own text.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any, Optional

from core.integrations._base.config import resolve
from core.integrations.aws_security_hub.descriptor import AWS_SECURITY_HUB
from core.reporting.checks import spec_for
from core.time import utcnow

logger = logging.getLogger(__name__)

_SOURCE = "aws-security-hub"
_BUDGET_S = 30.0
_MAX_PAGES = 100

_SETUP = "security_hub.setup"
_HOME = "security_hub.home_region"
_MEMBERS = "security_hub.members"

PASS = "pass"
NOT_CHECKED = "not_checked"
NEEDS_A_PERSON = "needs_a_person"

UNVERIFIED = (
    "Unverified until run against AWS: this read has not been run against a real "
    "AWS account, and Organization results stay unverified until a real "
    "Organization has been read. A Security Hub credential sees only the accounts "
    "enrolled with it and the Regions linked to its home Region, never all of the "
    "Organization's. A member's state in a linked Region is not visible from the "
    "home Region. No AWS Organizations call is made, and accounts not enrolled in "
    "Security Hub are not named."
)

_NOT_ON = "not checked: the AWS Security Hub integration is not set up in Vigil"
_UNREAD = "not checked: could not read whether AWS Security Hub is set up"
_UNREACHABLE = "not checked: AWS not reachable"
_NO_KEYS = "not checked: no AWS credentials Vigil can use"
_UNFINISHED = "not checked: the AWS Security Hub read did not finish"
_COULD_NOT = "not checked: AWS Security Hub could not be read"
_NO_AGGREGATOR = (
    "not checked: no finding aggregator is visible from the Region the integration "
    "is set to, so its home Region is not known"
)

_DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}
_MODES = {
    "ALL_REGIONS",
    "ALL_REGIONS_EXCEPT_SPECIFIED",
    "SPECIFIED_REGIONS",
    "NO_REGIONS",
}
_STATUS = re.compile(r"[A-Z_]{1,40}")
_NOT_YET = frozenset({"CREATED", "INVITED"})


class _Stop(Exception):
    """One read did not give an answer. The reason is ours, not AWS's."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def produce(sources: Optional[list], health_failed: bool) -> list[dict[str, Any]]:
    """The module's checks. With no integration switched on, one row and no read."""
    if health_failed or sources is None:
        logger.error("day1 security hub check %s", _SETUP)
        return [_stored(_SETUP, NOT_CHECKED, _UNREAD, {})]
    if not any(
        row.get("source_id") == _SOURCE and row.get("switched_on") for row in sources
    ):
        return [_stored(_SETUP, NOT_CHECKED, _NOT_ON, {})]
    stamp = _stamp()
    try:
        client, region = _client()
    except Exception as exc:  # noqa: BLE001 - the report still completes
        return _failed(_unavailable(exc), stamp)
    deadline = time.monotonic() + _BUDGET_S
    # An unreachable endpoint ends the read: the next call would only wait again.
    try:
        home = _home(client, region, deadline)
    except _Stop as stop:
        if stop.reason == _UNREACHABLE:
            return _failed(stop.reason, stamp)
        home = [_stopped(_HOME, stop, stamp)]
    try:
        members = _members(client, deadline)
    except _Stop as stop:
        members = [_stopped(_MEMBERS, stop, stamp)]
    return [*home, *members]


def _stamp() -> str:
    return utcnow().replace(tzinfo=None).isoformat() + "Z"


def _with_note(reason: str) -> str:
    return f"{reason.rstrip('.')}. {UNVERIFIED}"


def _stored(
    check_id: str, outcome: str, reason: str, extra: dict[str, Any]
) -> dict[str, Any]:
    """Same evidence rules as the report's other checks: a zero count is kept."""
    evidence = {
        key: value for key, value in extra.items() if value is not None and value != ""
    }
    return {
        "id": check_id,
        "module": spec_for(check_id).module,
        "outcome": outcome,
        "reason": reason,
        "evidence": evidence,
    }


def _stopped(check_id: str, stop: _Stop, stamp: str) -> dict[str, Any]:
    return _stored(
        check_id, NOT_CHECKED, _with_note(stop.reason), {"checked_at": stamp}
    )


def _failed(reason: str, stamp: str) -> list[dict[str, Any]]:
    return [
        _stored(check_id, NOT_CHECKED, _with_note(reason), {"checked_at": stamp})
        for check_id in (_HOME, _MEMBERS)
    ]


def _unavailable(exc: Exception) -> str:
    """Our words for a read that failed. Only the exception type and error code
    are looked at, and only the type is logged."""
    from botocore.exceptions import (
        ConnectionClosedError,
        ConnectionError as AwsConnectionError,
        NoCredentialsError,
        PartialCredentialsError,
        ReadTimeoutError,
    )

    logger.error("day1 security hub read %s", type(exc).__name__)
    if isinstance(exc, (NoCredentialsError, PartialCredentialsError)):
        return _NO_KEYS
    if isinstance(exc, (AwsConnectionError, ConnectionClosedError, ReadTimeoutError)):
        return _UNREACHABLE
    return _COULD_NOT


def _client() -> tuple[Any, str]:
    """Built as the poll builds it: explicit keys when both are saved, else the
    default chain, in the saved Region. One short attempt, so an unreachable
    endpoint answers quickly."""
    import boto3
    from botocore.config import Config

    config = resolve(AWS_SECURITY_HUB)
    region = config.get("region") or "us-east-1"
    keys: dict[str, Any] = {}
    if config.get("access_key_id") and config.get("secret_access_key"):
        keys = {
            "aws_access_key_id": config["access_key_id"],
            "aws_secret_access_key": config["secret_access_key"],
        }
    client = boto3.client(
        "securityhub",
        region_name=region,
        config=Config(
            connect_timeout=3,
            read_timeout=8,
            retries={"total_max_attempts": 1},
        ),
        **keys,
    )
    return client, str(region)


def _call(action: str, deadline: float, fn, **kwargs):
    """One read. A denial names the action; anything else is our own words."""
    from botocore.exceptions import ClientError

    if time.monotonic() >= deadline:
        raise _Stop(_UNFINISHED)
    try:
        return fn(**kwargs)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        logger.error("day1 security hub read %s %s", action, type(exc).__name__)
        if code in _DENIED:
            raise _Stop(f"not checked: denied: {action}") from None
        raise _Stop(_COULD_NOT) from None
    except Exception as exc:  # noqa: BLE001 - the report still completes
        raise _Stop(_unavailable(exc)) from None


def _home(client: Any, region: str, deadline: float) -> list[dict[str, Any]]:
    """The aggregator as read from the saved Region. Only the home Region is
    compared with it, in this process, and then dropped."""
    listed = _call("ListFindingAggregators", deadline, client.list_finding_aggregators)
    items = listed.get("FindingAggregators") or []
    arn = items[0].get("FindingAggregatorArn") if items else None
    if not arn:
        raise _Stop(_NO_AGGREGATOR)
    got = _call(
        "GetFindingAggregator",
        deadline,
        client.get_finding_aggregator,
        FindingAggregatorArn=arn,
    )
    # The ARN carries the Region too: arn:aws:securityhub:<region>:<account>:...
    parts = str(arn).split(":")
    home = got.get("FindingAggregationRegion") or (parts[3] if len(parts) > 3 else "")
    mode = got.get("RegionLinkingMode")
    mode = mode if mode in _MODES else "UNRECOGNISED"
    regions = got.get("Regions") or []
    evidence: dict[str, Any] = {"linking_mode": mode, "checked_at": _stamp()}
    if mode == "SPECIFIED_REGIONS":
        evidence["linked_regions"] = len(regions)
        n = len(regions)
        linked = f"{n} Region{'' if n == 1 else 's'} linked to the home Region"
    elif mode == "ALL_REGIONS_EXCEPT_SPECIFIED":
        evidence["excluded_regions"] = len(regions)
        linked = f"every Region linked except {len(regions)} excluded"
    elif mode == "ALL_REGIONS":
        linked = "every Region linked"
    elif mode == "NO_REGIONS":
        linked = "no Regions linked"
    else:
        linked = "an unrecognised linking mode"
    if not home:
        raise _Stop(_NO_AGGREGATOR)
    if home == region:
        outcome = PASS
        reason = f"The integration is set to the aggregator's home Region; {linked}."
    else:
        outcome = NEEDS_A_PERSON
        reason = (
            "The integration is set to a Region that is not the aggregator's home "
            "Region, so one Region's own findings are never reported as the "
            f"Organization's. Set it to the home Region; {linked}."
        )
    return [_stored(_HOME, outcome, _with_note(reason), evidence)]


def _members(client: Any, deadline: float) -> list[dict[str, Any]]:
    """Member accounts by status. Each account id is dropped as it is parsed."""
    counts: dict[str, int] = {}
    token: Optional[str] = None
    for _ in range(_MAX_PAGES):
        kwargs: dict[str, Any] = {"OnlyAssociated": False, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        page = _call("ListMembers", deadline, client.list_members, **kwargs)
        for member in page.get("Members") or []:
            status = str(member.get("MemberStatus") or "")
            status = status if _STATUS.fullmatch(status) else "UNRECOGNISED"
            counts[status] = counts.get(status, 0) + 1
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise _Stop(_UNFINISHED)
    stamp = _stamp()
    total = sum(counts.values())
    if total == 0:
        return [
            _stored(
                _MEMBERS,
                NOT_CHECKED,
                _with_note(
                    "not checked: no member accounts are visible to this credential"
                ),
                {"checked_at": stamp},
            )
        ]
    reaching = counts.get("ENABLED", 0)
    waiting = sum(n for status, n in counts.items() if status in _NOT_YET)
    other = total - reaching - waiting
    by_name = ", ".join(f"{n} {status}" for status, n in sorted(counts.items()))
    reason = (
        f"{total} member account{'' if total == 1 else 's'}: {reaching} reaching "
        f"Vigil, {waiting} not yet reaching (created or invited), {other} in "
        f"another state. By status: {by_name}. A removed, resigned or suspended "
        "account is counted, never failed."
    )
    return [
        _stored(
            _MEMBERS,
            NEEDS_A_PERSON if waiting else PASS,
            _with_note(reason),
            {
                "members": total,
                "members_reaching": reaching,
                "members_not_yet": waiting,
                "members_other": other,
                "checked_at": stamp,
            },
        )
    ]
