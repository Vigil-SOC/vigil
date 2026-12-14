"""
Monitoring and error tracking configuration.
Integrates Sentry for error tracking and performance monitoring.

When OTEL is exporting (OTEL_EXPORTER_OTLP_ENDPOINT set), Sentry's own distributed
tracing is disabled (traces_sample_rate=0) to prevent double-tracing.
The SentrySpanProcessor bridges OTEL error spans to Sentry breadcrumbs so
both systems remain useful without creating duplicate transaction records.
"""

import hmac
import logging
import os
from pathlib import Path
from typing import Any

import sentry_sdk
from fastapi import HTTPException, Request
from fastapi.responses import Response
from opentelemetry.sdk.trace import SpanProcessor
from opentelemetry.trace import StatusCode
from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, generate_latest
from prometheus_client.core import GaugeMetricFamily
from sentry_sdk.integrations.fastapi import FastApiIntegration
from sentry_sdk.integrations.logging import LoggingIntegration
from sentry_sdk.integrations.sqlalchemy import SqlalchemyIntegration

from core.backup.status import read_last_success_at
from core.config import get_settings

logger = logging.getLogger(__name__)


class SentrySpanProcessor(SpanProcessor):
    """Forwards OTEL ERROR spans to Sentry as breadcrumbs and tags the Sentry scope with the OTEL trace_id."""

    def on_start(self, span: Any, parent_context: Any = None) -> None:
        try:
            ctx = span.get_span_context()
            if ctx and ctx.is_valid:
                sentry_sdk.set_tag("otel.trace_id", format(ctx.trace_id, "032x"))
        except Exception:
            pass

    def on_end(self, span: Any) -> None:
        try:
            if span.status.status_code != StatusCode.ERROR:
                return
            sentry_sdk.add_breadcrumb(
                message=span.name,
                category="otel.span",
                level="error",
                data={
                    "span_id": format(span.get_span_context().span_id, "016x"),
                },
            )
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Sentry initialization
# ---------------------------------------------------------------------------


def init_sentry() -> None:
    """Initialize Sentry error tracking and performance monitoring."""

    settings = get_settings()
    sentry_dsn = settings.sentry_dsn
    environment = settings.environment
    release = settings.release_version

    if not sentry_dsn:
        logger.info("Sentry DSN not configured, skipping initialization")
        return

    # When OTEL is active, disable Sentry's own distributed tracing to prevent
    # double-tracing. Sentry still captures errors — tracing is OTEL's job.
    from core.telemetry import otlp_endpoint

    otel_active = bool(otlp_endpoint())
    traces_sample_rate = (
        0.0 if otel_active else (0.1 if environment == "production" else 1.0)
    )

    sentry_sdk.init(
        dsn=sentry_dsn,
        environment=environment,
        release=release,
        traces_sample_rate=traces_sample_rate,
        # Replaces 2.x's send_default_pii=False: every category is spelled out
        # so nothing leaves the box beyond what 2.x sent (3.x defaults collect).
        data_collection={
            "user_info": False,
            "http_bodies": [],
            "cookies": {"mode": "off"},
            "http_headers": {"request": {"mode": "denylist"}},
            "url_query_params": {"mode": "denylist"},
            "database_query_data": False,
            # Prompts and tool calls carry alert and case data.
            "gen_ai": {"inputs": False, "outputs": False},
            "mcp": {"inputs": False, "outputs": False},
            "graphql": {"document": False, "variables": False},
            # arq job args/kwargs.
            "queues": False,
            # Off: frame locals on request paths hold the parsed body
            # (passwords) and the raw ASGI headers (bearer tokens, cookies).
            "stack_frame_variables": False,
            "frame_context_lines": 5,
        },
        attach_stacktrace=True,
        integrations=[
            FastApiIntegration(),
            SqlalchemyIntegration(),
            # 3.x: level= ships records as Sentry Logs; keep that off and
            # keep INFO breadcrumbs + ERROR events as in 2.x.
            LoggingIntegration(
                level=None,
                breadcrumb_level=logging.INFO,
                event_level=logging.ERROR,
            ),
        ],
        before_send=before_send_filter,
        ignore_errors=[
            KeyboardInterrupt,
            "asyncio.CancelledError",
        ],
    )

    logger.info(
        "Sentry initialized for environment: %s (OTEL tracing: %s)",
        environment,
        "disabled" if otel_active else "enabled",
    )


def before_send_filter(event, hint):
    """Filter events before sending to Sentry."""

    # Don't send health check errors
    if event.get("request", {}).get("url", "").endswith(("/health", "/health/ready")):
        return None

    # Don't send test errors
    if get_settings().testing:
        return None

    return event


def metrics_token() -> str:
    """Scrape bearer: ``METRICS_TOKEN``, else ``METRICS_TOKEN_FILE``.

    Empty means ``GET /metrics`` refuses every caller. A user session does not
    fit a scraper (it expires, and ``DEV_MODE`` bypasses it), and this is not
    ``AGENT_INTERNAL_TOKEN`` or ``MCP_RUNNER_TOKEN``.
    """
    token = os.environ.get("METRICS_TOKEN", "")  # noqa: ENV001 - scrape bearer
    path = os.environ.get("METRICS_TOKEN_FILE", "")  # noqa: ENV001 - same
    if not token and path:
        try:
            token = Path(path).read_text().strip()
        except OSError as exc:
            logger.error("Could not read METRICS_TOKEN_FILE %s: %s", path, exc)
    return token


def require_metrics_token(request: Request) -> None:
    """401 unless ``Authorization`` is ``Bearer`` plus :func:`metrics_token`.

    An unset token refuses everyone, including ``DEV_MODE``.
    """
    token = metrics_token()
    given = dict(request.scope["headers"]).get(b"authorization", b"")
    expected = f"Bearer {token}".encode()
    if not token or not hmac.compare_digest(given, expected):
        raise HTTPException(status_code=401, detail="unauthorized")


def get_metrics_response() -> Response:
    """Prometheus text for the process.

    The OTEL PrometheusMetricReader (core/telemetry.py) registers its collector
    on prometheus_client's default REGISTRY, so this is the OTEL MeterProvider
    rendered as Prometheus text. HTTP request metrics come from
    FastAPIInstrumentation, not from anything declared here.
    """
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# A Gauge constructed at import always emits a number, including 0 when no
# backup has succeeded. This collector yields the family only when the status
# file has a parseable timestamp, so a missing file exports no sample.
_BACKUP_METRIC = "vigil_backup_last_success_timestamp_seconds"
_BACKUP_METRIC_HELP = "Unix time of the last successful backup."


class _BackupLastSuccessCollector:
    def describe(self):
        yield GaugeMetricFamily(_BACKUP_METRIC, _BACKUP_METRIC_HELP)

    def collect(self):
        when = read_last_success_at()
        if when is None:
            return
        yield GaugeMetricFamily(
            _BACKUP_METRIC, _BACKUP_METRIC_HELP, value=when.timestamp()
        )


def _register_backup_collector() -> None:
    # After a reimport of this module the previous collector still owns the
    # series name on the default registry.
    previous = REGISTRY._names_to_collectors.get(_BACKUP_METRIC)
    if previous is not None:
        REGISTRY.unregister(previous)
    REGISTRY.register(_BackupLastSuccessCollector())


_register_backup_collector()
