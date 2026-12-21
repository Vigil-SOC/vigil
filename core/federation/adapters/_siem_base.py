"""Shared adapter for sources that already implement ``SIEMIngestionService``.

The four cloud SIEMs (Azure Sentinel, AWS Security Hub, Microsoft Defender,
Elastic Security) all expose ``async fetch_alerts(start_time, limit)`` and
``transform_alert_to_finding(alert)`` via the
:class:`core.ingestion.siem_ingestion_service.SIEMIngestionService` base class. This
adapter wraps that contract so each concrete source needs only a one-line
factory module.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Optional

from core.config import is_integration_enabled
from core.federation.adapters._base import (
    cursor_at,
    fresh_cursor,
    full_batch_cursor,
    parse_alert_time,
    parse_cursor_since,
)
from core.federation.contract import FetchResult
from core.time import utcnow

logger = logging.getLogger(__name__)


class SIEMIngestionAdapter:
    """Adapter wrapping any ``SIEMIngestionService`` subclass.

    The adapter is intentionally not generic over the integration_id — the
    caller passes the source name, integration id (for the ``is_configured``
    check), default interval, and a service factory. This keeps each concrete
    adapter file under 30 lines.
    """

    def __init__(
        self,
        *,
        name: str,
        integration_id: str,
        default_interval: int,
        service_factory: Callable[[], Any],
        external_id_prefix: str,
        alert_time: Optional[Callable[[Dict[str, Any]], Optional[datetime]]] = None,
        settle_delay: Optional[timedelta] = None,
        late_window: Optional[timedelta] = None,
    ) -> None:
        self.name = name
        self.integration_id = integration_id
        self._default_interval = default_interval
        self._service_factory = service_factory
        self._service: Optional[Any] = None
        self._external_id_prefix = external_id_prefix
        # Reads a raw alert's creation time as naive UTC. With it, a full batch
        # advances the cursor only to the newest alert returned; without it the
        # cursor goes to now, as it did before, and a full batch skips the rest
        # of its window.
        self._alert_time = alert_time
        # For sources that index an alert some time after its creation stamp
        # (Filebeat into Elasticsearch/OpenSearch): each tick reads only up to
        # now - settle_delay and persists that instant, so an alert still in
        # flight at poll time is read on a later tick instead of skipped. The
        # service must honour ``end_time``.
        self._settle_delay = settle_delay
        # An alert indexed later than settle_delay lands behind the cursor:
        # each tick also re-reads [start - late_window, start] in a query of
        # its own, and the runner's dedup drops what was already ingested.
        self._late_window = late_window

    def is_configured(self) -> bool:
        return is_integration_enabled(self.integration_id)

    def default_interval(self) -> int:
        return self._default_interval

    def _get_service(self):
        if self._service is not None:
            return self._service
        if not self.is_configured():
            return None
        # A configured source whose service cannot be built is failing, not
        # empty: let the error reach the runner so the cursor is kept.
        try:
            self._service = self._service_factory()
        except Exception as e:
            e.error_kind = "config"  # read by federation.error_kind
            raise
        return self._service

    async def fetch(
        self,
        *,
        cursor: Dict[str, Any],
        max_items: int,
    ) -> FetchResult:
        svc = self._get_service()
        if svc is None:
            return FetchResult(findings=[], cursor=fresh_cursor())

        # Taken before the fetch: the cursor never moves past the "now" the
        # pre-change code would have stored, even if a source returns an alert
        # stamped ahead of our clock. With a settle delay, "now" is the end of
        # the settled window.
        now = utcnow()
        window_end = now - self._settle_delay if self._settle_delay else None
        horizon = window_end or now

        start_time = parse_cursor_since(cursor)
        first_run = start_time is None
        if first_run:
            # First run: small window so we don't backfill on enable.
            start_time = horizon - timedelta(minutes=1)

        # A raised fetch reaches the runner, which records the failure and keeps
        # the cursor; swallowing it here would advance the cursor past alerts
        # the source never returned.
        #
        # oldest_first: when the batch fills max_items, the alerts that do not
        # fit must be the newest ones so the next tick, starting from the newest
        # returned time, picks them up. Newest-first would drop the oldest of
        # the window for good.
        extra = {"end_time": window_end} if window_end else {}
        alerts = list(
            await svc.fetch_alerts(
                start_time=start_time, limit=max_items, oldest_first=True, **extra
            )
            or []
        )
        truncated = len(alerts) >= max_items
        alerts = alerts[:max_items]

        findings, dropped = self._transform(svc, alerts)
        # Not on the first run, which would backfill on enable. The re-read's
        # hits never reach _next_cursor, so they cannot hold the cursor back.
        if self._late_window and not first_run:
            findings.extend(await self._late_findings(svc, start_time, max_items))

        return FetchResult(
            findings=findings,
            cursor=self._next_cursor(
                alerts, truncated=truncated, start=start_time, now=horizon
            ),
            dropped=dropped,
        )

    async def _late_findings(self, svc, start: datetime, max_items: int) -> list:
        """Findings stamped in the late window behind ``start``.

        Newest first: a late alert sits just behind the cursor, by at most its
        indexing lag minus the settle delay. A full batch is logged, not paged.
        Transform drops are not counted again: the forward read that first saw
        them did. Best effort: a failed re-read is logged, and the forward
        read's findings and cursor still stand.
        """
        try:
            alerts = list(
                await svc.fetch_alerts(
                    start_time=start - self._late_window,
                    end_time=start,
                    limit=max_items,
                    oldest_first=False,
                )
                or []
            )
        except Exception as e:
            logger.warning("%s: late re-read failed: %s", self.name, e)
            return []
        if len(alerts) >= max_items:
            logger.info(
                "%s: re-read of the %s before %s filled its %d-alert batch; "
                "a late alert beyond it may be missed",
                self.name,
                self._late_window,
                start.isoformat(),
                max_items,
            )
        findings, _ = self._transform(svc, alerts[:max_items], log=False)
        return findings

    def _transform(self, svc, alerts: list, log: bool = True):
        """Findings for ``alerts``, and how many failed to transform."""
        findings = []
        dropped = 0
        first_error: Optional[Exception] = None
        for alert in alerts:
            try:
                finding = svc.transform_alert_to_finding(alert)
            except Exception as e:
                dropped += 1
                first_error = first_error or e
                continue
            if not finding:
                dropped += 1
                continue
            # Backfill external_id from the prefix-stripped finding_id when
            # the underlying service doesn't set it explicitly. We need
            # external_id populated for the (data_source, external_id) UNIQUE
            # dedup index to do its job.
            if not finding.get("external_id"):
                fid = finding.get("finding_id", "")
                prefix = f"{self._external_id_prefix}-"
                if fid.startswith(prefix):
                    finding["external_id"] = fid[len(prefix) :]
                else:
                    finding["external_id"] = fid
            findings.append(finding)

        if dropped and log:
            logger.warning(
                "%s dropped %d of %d alert(s) that failed to transform%s",
                self.name,
                dropped,
                len(alerts),
                f" (first error: {first_error})" if first_error else "",
            )
        return findings, dropped

    def _drained_cursor(self, start: datetime, now: datetime) -> Dict[str, Any]:
        if not self._settle_delay:
            return fresh_cursor()
        # The window read ended at ``now`` (now - settle_delay); never step
        # back behind a cursor that was already later than that.
        return cursor_at(max(start, now))

    def _next_cursor(
        self, alerts: list, *, truncated: bool, start: datetime, now: datetime
    ) -> Dict[str, Any]:
        """Where the next tick starts.

        ``now`` is the end of the window read: the clock, or with a settle
        delay the clock minus that delay.

        A short batch drained its window, so the cursor moves to now. A full
        batch may have left alerts behind, so the cursor stops at the newest
        alert actually returned; the next tick re-reads that boundary alert
        (the start filters are inclusive) and the runner's dedup and the
        ``(data_source, external_id)`` unique index absorb it. The cursor is
        capped at ``now`` (taken before the fetch): only Elastic's query has an
        upper bound of its own, so an alert stamped ahead of our clock must
        not carry the cursor into the future, where later alerts with earlier
        times would be skipped.
        """
        if not truncated or self._alert_time is None:
            return self._drained_cursor(start, now)

        times = []
        for alert in alerts:
            try:
                times.append(parse_alert_time(self._alert_time(alert)))
            except Exception as e:  # a malformed record must not fail the poll
                logger.debug("%s: alert time unreadable: %s", self.name, e)
        cursor = full_batch_cursor(
            times, start=start, now=now, source=self.name, count=len(alerts)
        )
        return cursor or self._drained_cursor(start, now)
