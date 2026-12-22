"""The failing controls on a resource, read live from AWS Security Hub (#6150).

One ``GetFindings`` call per resource ARN with the integration's own credential,
one page of up to 100. Nothing is stored. A read that fails answers ``NotRead``
with Vigil's own words, never AWS's error text (it carries the caller's ARN); only
the exception's type is logged. Blocking: call off the loop. Readers reach it
through the ``read_failing_controls`` Vigil tool bound to ``failing_controls``
(#6709), whose ``unverified`` line is in ``core/integrations/bindings.yaml``.
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Collection, Dict, List, Optional, Union

from core.integrations._base.config import resolve
from core.integrations.aws_security_hub.descriptor import AWS_SECURITY_HUB
from core.integrations.kev_rows import NotRead

logger = logging.getLogger(__name__)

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

    def __init__(
        self,
        controls: List[Dict[str, str]],
        more: int,
        paged: bool,
        resources: Optional[List[Dict[str, str]]] = None,
        resources_more: int = 0,
    ):
        self.controls = controls  # at most SHOWN, worst first
        self.more = more  # distinct controls past SHOWN
        self.paged = paged  # AWS held a further page this read did not take
        # One row per (resource ARN, control), with the finding's Id (#6586):
        # at most SHOWN, worst first; resources_more is the rest.
        self.resources = resources or []
        self.resources_more = resources_more


def _filters(
    arn: str, control_id: Optional[str] = None, prefix: bool = False
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "ResourceId": [{"Value": arn, "Comparison": "PREFIX" if prefix else "EQUALS"}],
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


def _controls(page: Dict[str, Any], arn: str = "", prefix: bool = False) -> Controls:
    """The page's findings as one row per control, worst first. Two standards
    failing the same control are one control, at its worst severity. Beside
    them, one row per (resource the filter matched, control)."""
    found: Dict[str, Dict[str, str]] = {}
    per: Dict[tuple, Dict[str, str]] = {}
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
        for r in f.get("Resources") or []:
            rid = str(r.get("Id") or "")
            if not (rid.startswith(arn) if prefix else rid == arn):
                continue
            held = per.get((rid, cid or title))
            if held is None or _rank(label) < _rank(held["severity"]):
                per[(rid, cid or title)] = {
                    **row,
                    "resource": rid,
                    "finding_id": str(f.get("Id") or ""),
                }
    ranked = sorted(found.values(), key=lambda r: (_rank(r["severity"]), r["id"]))
    rows = sorted(
        per.values(), key=lambda r: (_rank(r["severity"]), r["resource"], r["id"])
    )
    return Controls(
        ranked[:SHOWN],
        max(0, len(ranked) - SHOWN),
        bool(page.get("NextToken")),
        rows[:SHOWN],
        max(0, len(rows) - SHOWN),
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


# The client for a while (#6709): a reader asks one ARN per call, and an
# assumed role or Roles Anywhere session would otherwise be minted per ARN.
_CLIENT_TTL = 300.0
_held: Dict[tuple, tuple] = {}  # (config, timeout) -> (built at, client)


def _client(timeout: float) -> Any:
    import hashlib
    import time

    from botocore.config import Config

    from core.integrations.aws_security_hub import client as hub

    config = resolve(AWS_SECURITY_HUB)
    key = (hashlib.sha256(repr(sorted(config.items())).encode()).hexdigest(), timeout)
    at, held = _held.get(key, (0.0, None))
    if held is not None and time.monotonic() - at < _CLIENT_TTL:
        return held
    built = hub.session(config).client(
        "securityhub",
        region_name=hub.region(config),
        config=Config(
            connect_timeout=timeout,
            read_timeout=timeout,
            retries={"total_max_attempts": 1},
        ),
    )
    _held.clear()  # one configuration at a time: a changed one drops the old
    _held[key] = (time.monotonic(), built)
    return built


def failing_controls(
    arns: List[str],
    timeout: float,
    allow: Callable[[], bool] = lambda: True,
    prefixes: Collection[str] = (),
    control_id: Optional[str] = None,
) -> Dict[str, Union[Controls, NotRead]]:
    """Each ARN's failing controls, or why it was not read. An ARN in
    ``prefixes`` reads every resource whose ARN starts with it. ``allow`` is asked
    before every call (False: the call limit is spent). ``control_id`` asks
    about that one control only, so it is never lost past the top ``SHOWN``,
    suppressed findings included. A refused or unreachable
    call ends the pass: the ARNs after it are not asked. Raises only when the
    client cannot be built."""
    client = _client(timeout)
    out: Dict[str, Union[Controls, NotRead]] = {}
    stopped: Optional[NotRead] = None
    for arn in arns:
        if stopped is not None:
            out[arn] = stopped
        elif not allow():
            out[arn] = NotRead(RATE_LIMITED)
        else:
            try:
                prefix = arn in prefixes
                out[arn] = _controls(
                    client.get_findings(
                        Filters=_filters(arn, control_id, prefix), MaxResults=PAGE
                    ),
                    arn,
                    prefix,
                )
            except Exception as exc:  # noqa: BLE001 - answered as "not checked"
                logger.warning("AWS Security Hub read failed: %s", type(exc).__name__)
                out[arn] = _not_read(exc)
                if out[arn].reason in HARD:
                    stopped = out[arn]
    return out
