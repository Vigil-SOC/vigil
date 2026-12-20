"""The failing controls on a resource, read live from AWS Security Hub (#6150).

One ``GetFindings`` call per resource ARN with the integration's own credential,
one page of up to 100. Nothing is stored. A read that fails answers ``NotRead``
with Vigil's own words, never AWS's error text (it carries the caller's ARN); only
the exception's type is logged. Blocking: call off the loop.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Union

from core.integrations._base.config import resolve
from core.integrations.aws_security_hub.descriptor import AWS_SECURITY_HUB
from core.integrations.kev_rows import NotRead

logger = logging.getLogger(__name__)

# Until a run against a real AWS account: one line to remove then.
UNVERIFIED = "unverified: not yet run against a real AWS account"
SHOWN = 10  # controls per resource
PAGE = 100  # findings per read
# botocore's SeverityLabel enum, worst first.
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")

DENIED = "AWS Security Hub refused the read"
UNREACHABLE = "AWS Security Hub could not be reached"
TIMED_OUT = "AWS Security Hub did not answer in time"
RATE_LIMITED = (
    "AWS Security Hub is limiting reads, or Vigil's call limit for it is spent"
)
ERRORED = "AWS Security Hub answered with an error"
# Failures that put the source on the failed-source skip.
HARD = (DENIED, UNREACHABLE)
_THROTTLES = {
    "ThrottlingException",
    "TooManyRequestsException",
    "LimitExceededException",
}


class Controls:
    """What one resource's read found: ranked controls, and what was left out."""

    def __init__(self, controls: List[Dict[str, str]], more: int, paged: bool):
        self.controls = controls  # at most SHOWN, worst first
        self.more = more  # distinct controls past SHOWN
        self.paged = paged  # AWS held a further page this read did not take


def _filters(arn: str, control_id: Optional[str] = None) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ResourceId": [{"Value": arn, "Comparison": "EQUALS"}],
        "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    }
    if control_id:
        # Whether one control still fails: a suppressed finding still fails.
        out["ComplianceSecurityControlId"] = [
            {"Value": control_id, "Comparison": "EQUALS"}
        ]
    else:
        # SUPPRESSED is the customer's accepted risk: left out.
        out["WorkflowStatus"] = [
            {"Value": "NEW", "Comparison": "EQUALS"},
            {"Value": "NOTIFIED", "Comparison": "EQUALS"},
        ]
    return out


def _rank(label: str) -> int:
    return SEVERITIES.index(label) if label in SEVERITIES else len(SEVERITIES)


def _controls(page: Dict[str, Any]) -> Controls:
    """The page's findings as one row per control, worst first. Two standards
    failing the same control are one control, at its worst severity."""
    found: Dict[str, Dict[str, str]] = {}
    for f in page.get("Findings") or []:
        title = str(f.get("Title") or "")
        cid = str((f.get("Compliance") or {}).get("SecurityControlId") or "")
        label = str((f.get("Severity") or {}).get("Label") or "").upper()
        url = str(
            ((f.get("Remediation") or {}).get("Recommendation") or {}).get("Url") or ""
        )
        row = {"id": cid, "title": title, "severity": label, "remediation_url": url}
        held = found.get(cid or title)
        if held is None or _rank(label) < _rank(held["severity"]):
            found[cid or title] = row
    ranked = sorted(found.values(), key=lambda r: (_rank(r["severity"]), r["id"]))
    return Controls(
        ranked[:SHOWN], max(0, len(ranked) - SHOWN), bool(page.get("NextToken"))
    )


def _not_read(exc: Exception) -> NotRead:
    """The failure's kind by its type; never its message."""
    from botocore.exceptions import (
        ClientError,
        ConnectTimeoutError,
        NoCredentialsError,
        ReadTimeoutError,
    )

    if isinstance(exc, (ConnectTimeoutError, ReadTimeoutError)):
        return NotRead(TIMED_OUT)
    if isinstance(exc, NoCredentialsError):
        return NotRead(DENIED)
    if isinstance(exc, ClientError):
        error = exc.response.get("Error") or {}
        status = (exc.response.get("ResponseMetadata") or {}).get("HTTPStatusCode") or 0
        if error.get("Code") in _THROTTLES or status == 429:
            return NotRead(RATE_LIMITED)
        return NotRead(ERRORED if status >= 500 else DENIED)
    return NotRead(
        UNREACHABLE
    )  # EndpointConnectionError and any other transport failure


def failing_controls(
    arns: List[str],
    timeout: float,
    allow: Callable[[], bool] = lambda: True,
    control_id: Optional[str] = None,
) -> Dict[str, Union[Controls, NotRead]]:
    """Each ARN's failing controls, or why it was not read. ``allow`` is asked
    before every call (False: the call limit is spent). ``control_id`` asks
    about that one control only, so it is never lost past the top ``SHOWN``,
    suppressed findings included. A refused or unreachable
    call ends the pass: the ARNs after it are not asked. Raises only when the
    client cannot be built."""
    import boto3
    from botocore.config import Config

    config = resolve(AWS_SECURITY_HUB)
    keys = (
        {
            "aws_access_key_id": config["access_key_id"],
            "aws_secret_access_key": config["secret_access_key"],
        }
        if config.get("access_key_id") and config.get("secret_access_key")
        else {}  # the default credential chain
    )
    client = boto3.client(
        "securityhub",
        region_name=config.get("region") or "us-east-1",
        config=Config(
            connect_timeout=timeout,
            read_timeout=timeout,
            retries={"total_max_attempts": 1},
        ),
        **keys,
    )
    out: Dict[str, Union[Controls, NotRead]] = {}
    stopped: Optional[NotRead] = None
    for arn in arns:
        if stopped is not None:
            out[arn] = stopped
        elif not allow():
            out[arn] = NotRead(RATE_LIMITED)
        else:
            try:
                out[arn] = _controls(
                    client.get_findings(
                        Filters=_filters(arn, control_id), MaxResults=PAGE
                    )
                )
            except Exception as exc:  # noqa: BLE001 - answered as "not checked"
                logger.warning("AWS Security Hub read failed: %s", type(exc).__name__)
                out[arn] = _not_read(exc)
                if out[arn].reason in HARD:
                    stopped = out[arn]
    return out
