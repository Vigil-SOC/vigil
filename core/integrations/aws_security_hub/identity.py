"""IAM users' access keys and roles unused or old, for the Day 1 Report (#6578).

Plain functions, not the aws-security tool server: ``read_apps`` returns counts
or a ``NotRead``. Same rules as the other identity readers: counts only, no
ARN, user name, role name, key ID or key material in a result, a reason or a
log line, and nothing per identity outlives the count. The exception is
``Apps.keys``: with a condition in ``keys_for``, the matching users' and
roles' ARNs, held for the pass only to raise Findings (#6707).

Reads (boto3 IAM, the integration's own credential or the default chain, as
``failing_controls.py`` builds it): ``GenerateCredentialReport`` /
``GetCredentialReport`` for key age and last use in one read, ``ListRoles``
and ``GetRole`` for each role's last use. A refusal names the missing IAM
action. IAM records no owner and access keys have no end date, so those read
"not checked".
"""

from __future__ import annotations

import csv
import io
import logging
import time
from typing import Any, Mapping, Optional

from botocore.config import Config
from botocore.exceptions import ClientError, NoCredentialsError

from core.integrations._base.config import resolve
from core.integrations._base.identity_result import Apps, NotRead, cutoff, parse
from core.integrations.aws_security_hub.descriptor import AWS_SECURITY_HUB
from core.memory.entity_keys import entity_key

logger = logging.getLogger(__name__)

# Until a run against a real AWS account: one line to remove then.
UNVERIFIED = "unverified: not yet run against a real AWS account"
_CALL_S = 30.0
BUDGET_S = 3600.0
PAGE = 100
# What a refusal of each read may mean; never a guessed cause beyond these.
_ACTION = {
    "credential report read": "iam:GetCredentialReport",
    "credential report generation": "iam:GenerateCredentialReport",
    "roles read": "iam:ListRoles",
    "role read": "iam:GetRole",
}
SWITCHED_OFF = "the module or the AWS Security Hub integration was switched off"
# IAM records no owner, and access keys have no end date.
_NOT_RECORDED = {
    "no_owner": "IAM records no owner for a user or role",
    "expiring": "access keys have no end date",
}
_THROTTLES = {
    "Throttling",
    "ThrottlingException",
    "ThrottledException",
    "TooManyRequestsException",
    "LimitExceededException",
    "RequestLimitExceeded",
}


class _Stop(Exception):
    def __init__(self, reason: str, read: Optional[int] = None):
        super().__init__(reason)
        self.reason = reason
        self.read = read


def _client(timeout: float):
    """The IAM client on the integration's own credential or the default chain."""
    import boto3

    config = resolve(AWS_SECURITY_HUB)
    keys = (
        {
            "aws_access_key_id": config["access_key_id"],
            "aws_secret_access_key": config["secret_access_key"],
        }
        if config.get("access_key_id") and config.get("secret_access_key")
        else {}
    )
    return boto3.client(
        "iam",
        region_name=config.get("region") or "us-east-1",
        config=Config(
            connect_timeout=timeout,
            read_timeout=timeout,
            retries={"total_max_attempts": 1},
        ),
        **keys,
    )


def _refused(what: str, exc: ClientError) -> str:
    """A 401/403 or access-denied names the missing IAM action; anything else
    is only stated. Never the message: it can carry the caller's ARN."""
    error = exc.response.get("Error") or {}
    status = (exc.response.get("ResponseMetadata") or {}).get("HTTPStatusCode") or 0
    if error.get("Code") in (
        "AccessDenied",
        "UnauthorizedAccess",
        "AccessDeniedException",
    ) or status in (401, 403):
        return f"AWS IAM refused the {what}: the {_ACTION[what]} action may be missing"
    if error.get("Code") in _THROTTLES or status == 429:
        return f"AWS IAM throttled the {what} ({status or error.get('Code')})"
    return f"AWS IAM answered the {what} with HTTP {status or error.get('Code')}"


def _report(client, deadline: float, stop=None) -> list[dict[str, str]]:
    """The credential report's rows. Generates one when none is ready, polling
    until it lands. Raises ``_Stop`` on a refusal, a throttle or a timeout."""
    for _ in range(24):  # generation usually lands well inside two minutes
        if stop and stop():
            raise _Stop(SWITCHED_OFF)
        if time.monotonic() > deadline:
            raise _Stop("the read ran past its 60-minute budget")
        try:
            content = client.get_credential_report()["Content"]
            break
        except ClientError as exc:
            code = (exc.response.get("Error") or {}).get("Code")
            if code in ("NoSuchEntity", "ReportExpired", "ReportNotPresent"):
                try:
                    client.generate_credential_report()
                except ClientError as gen:
                    raise _Stop(_refused("credential report generation", gen)) from None
                time.sleep(5.0)
                continue
            raise _Stop(_refused("credential report read", exc)) from None
    else:
        raise _Stop("the credential report was not ready in time")
    try:
        text = (
            content.decode("utf-8-sig")
            if isinstance(content, (bytes, bytearray))
            else str(content)
        )
        return list(csv.DictReader(io.StringIO(text)))
    except (ValueError, csv.Error):
        raise _Stop("AWS IAM's answer to the credential report read wasn't readable")


def _keys(row: Mapping[str, Any]) -> list[tuple]:
    """(last_rotated, last_used) of each active access key: nothing else of a
    key is kept."""
    out = []
    for n in ("1", "2"):
        if str(row.get(f"access_key_{n}_active")).lower() != "true":
            continue
        out.append(
            (
                parse(row.get(f"access_key_{n}_last_rotated")),
                parse(row.get(f"access_key_{n}_last_used_date")),
            )
        )
    return out


def _roles(client, deadline: float, stop=None, arns: bool = False):
    """Each role's (ARN, last use or creation with none); the ARN only when
    ``arns``, else None."""
    paginator = client.get_paginator("list_roles")
    for page in paginator.paginate(PaginationConfig={"PageSize": PAGE}):
        for summary in page.get("Roles") or []:
            if stop and stop():
                raise _Stop(SWITCHED_OFF)
            if time.monotonic() > deadline:
                raise _Stop("the read ran past its 60-minute budget")
            name = summary.get("RoleName")
            if not name:
                continue
            try:
                role = client.get_role(RoleName=name)["Role"]
            except ClientError as exc:
                raise _Stop(_refused("role read", exc)) from None
            used = role.get("RoleLastUsed") or {}
            yield (
                summary.get("Arn") if arns else None,
                parse(used.get("LastUsedDate")) or parse(role.get("CreateDate")),
            )


def read_apps(
    days: int,
    rotation_days: int,
    warn_days: int,
    timeout: float = _CALL_S,
    stop=None,
    keys_for: frozenset[str] = frozenset(),
) -> Apps | NotRead:
    """IAM users with an active access key unused within ``days`` or older
    than ``rotation_days``, and roles unused within ``days``. ``warn_days`` is
    kept for the same call as the other readers'; keys have no end date.
    Never a partial count: a stop is "read N". With ``unused`` or
    ``old_credential`` in ``keys_for``, the matching identities' Entity Keys
    (``arn:<ARN>``) too."""
    del warn_days  # access keys have no end date; expiring always reads not checked
    try:
        client = _client(timeout)
    except NoCredentialsError:
        return NotRead(
            "AWS IAM refused the read: no AWS credential is saved and the default chain has none"
        )
    except Exception as exc:  # noqa: BLE001 - never a message: it can carry the ARN
        logger.error("AWS IAM client could not be built: %s", type(exc).__name__)
        return NotRead("AWS IAM could not be read")
    read = 0
    total: Optional[int] = None
    try:
        deadline = time.monotonic() + BUDGET_S
        past, rotated = cutoff(days), cutoff(rotation_days)
        try:
            rows = _report(client, deadline, stop)
        except ClientError as exc:
            # paginate/get_role already translate; the report read is raw here
            raise _Stop(_refused("credential report read", exc)) from None
        unread = dict(_NOT_RECORDED)
        unused = old = counted = 0
        # Only the switched-on conditions this read measures keep keys.
        keys: dict[str, list[tuple[str, str]]] = {
            c: [] for c in keys_for if c in ("unused", "old_credential")
        }

        def meets(condition: str, arn: Any) -> None:
            if condition in keys and (key := entity_key("arn", str(arn or ""))):
                keys[condition].append((key, str(arn)))

        for row in rows:
            if stop and stop():
                raise _Stop(SWITCHED_OFF)
            if time.monotonic() > deadline:
                raise _Stop("the read ran past its 60-minute budget")
            if not isinstance(row, dict) or row.get("user") in (
                None,
                "<root_account>",
            ):
                continue
            read += 1
            counted += 1
            creds = _keys(row)
            if any(
                (used or rotated_key) is not None and (used or rotated_key) < past
                for rotated_key, used in creds
            ):
                unused += 1
                meets("unused", row.get("arn"))
            if any(start is not None and start < rotated for start, _ in creds):
                old += 1
                meets("old_credential", row.get("arn"))
        try:
            role_last = list(_roles(client, deadline, stop, "unused" in keys))
        except ClientError as exc:
            raise _Stop(_refused("roles read", exc)) from None
        for arn, last in role_last:
            read += 1
            counted += 1
            if last is not None and last < past:
                unused += 1
                meets("unused", arn)
        total = read
        return Apps(
            read,
            total,
            counted,
            {},
            {"unused": unused, "old_credential": old},
            unread,
            keys,
        )
    except _Stop as stop_:
        of = f" of {total}" if total else ""
        done = f"; read {read}{of}" if read else ""
        return NotRead(f"{stop_.reason}{done}")
    except Exception as exc:  # noqa: BLE001 - never a message: it can carry the ARN
        logger.error(
            "AWS IAM application identities read failed: %s", type(exc).__name__
        )
        return NotRead("AWS IAM could not be read")
