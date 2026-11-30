"""
Darktrace inbound webhook receiver.

Accepts pushes from Darktrace (SaaS tenants and on-prem master appliances)
for three alert streams — Model Breach, AI Analyst, and System Status —
verifies an HMAC-SHA256 signature against a shared secret, transforms each
payload into a Vigil finding via ``DarktraceIngestionService``, and ingests
it through the shared ``IngestionService``.

Endpoints:
    POST /api/webhooks/darktrace/model-breach
    POST /api/webhooks/darktrace/ai-analyst
    POST /api/webhooks/darktrace/system-status
    GET  /api/webhooks/darktrace/health

Signature header: ``X-Darktrace-Signature`` (hex HMAC-SHA256 of raw body).
"""

import asyncio
import logging
from typing import Any, Callable, Dict, Optional

from fastapi import APIRouter, Header, HTTPException, Request, status

from core.config import get_settings
from core.integrations.darktrace.ingestion import DarktraceIngestionService
from core.routing import Auth, RouterMeta
from core.secrets import get_secret
from core.storage.push_health import DARKTRACE_SOURCE, note_dropped
from core.webhook_receiver import ingest, read_signed_json, reject
from core.webhook_rejections import DISABLED, rejection_counts

logger = logging.getLogger(__name__)

router = APIRouter()


def _get_settings() -> Dict[str, Any]:
    try:
        from core.storage.config_service import get_config_service

        return get_config_service().get_system_config("darktrace.settings") or {}
    except Exception as exc:  # noqa: BLE001
        logger.debug("darktrace.settings read failed: %s", exc)
        return {}


def darktrace_enabled() -> bool:
    enabled = _get_settings().get("enabled")
    if isinstance(enabled, bool):
        return enabled
    return get_settings().darktrace_enabled


ROUTER_META = RouterMeta(
    prefix="/api/webhooks/darktrace",
    tags=["darktrace"],
    auth=Auth.PUBLIC_WEBHOOK,
    reason=(
        "Inbound receiver for Darktrace pushes — the caller is a machine, so "
        "there is no session to authenticate. Each endpoint verifies an "
        "HMAC-SHA256 X-Darktrace-Signature, fails closed when no shared "
        "secret is configured, and re-checks the enable flag at request time."
    ),
    enabled=darktrace_enabled,
)


def _get_max_body_bytes() -> int:
    # 0 or a missing value still means DARKTRACE_MAX_BODY_KB, and that fallback
    # is not clamped. A stored value outside 1–16384 is brought inside the
    # range so one saved before the API check cannot leave the receiver there.
    raw = _get_settings().get("max_body_kb")
    try:
        if not raw:
            kb = int(get_settings().darktrace_max_body_kb)
        else:
            kb = min(16384, max(1, int(raw)))
    except (TypeError, ValueError):
        kb = 1024
    return max(1, kb) * 1024


# Read at request time, not import time, so a secret saved in the UI takes
# effect without a restart.
# Lookup errors propagate so callers can tell "lookup failed" from "not set".
def _get_secret() -> Optional[str]:
    return get_secret("DARKTRACE_WEBHOOK_SECRET") or None


def _get_console_url() -> str:
    url = _get_settings().get("url")
    if url:
        return str(url)
    return get_settings().darktrace_url


async def _read(
    request: Request, signature: Optional[str], endpoint: str, alert_type: str
) -> Dict:
    if not darktrace_enabled():
        raise reject(
            request,
            endpoint,
            DISABLED,
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Darktrace webhook receiver is disabled",
        )
    return await read_signed_json(
        request,
        signature,
        endpoint=endpoint,
        vendor="Darktrace",
        header="X-Darktrace-Signature",
        secret_name="DARKTRACE_WEBHOOK_SECRET",
        get_secret=_get_secret,
        get_max_body_bytes=_get_max_body_bytes,
        source_id=DARKTRACE_SOURCE,
        labels=(alert_type,),
    )


def _ingest(
    payload: Dict,
    transform: Callable[[DarktraceIngestionService, Dict], Optional[Dict]],
    alert_type: str,
) -> Dict:
    service = DarktraceIngestionService(console_url=_get_console_url())
    try:
        finding = transform(service, payload)
    except Exception as exc:
        # A shape the transformer does not accept is an unreadable record,
        # the same as a transform that returns nothing.
        logger.warning(
            "Darktrace %s transform failed: %s", alert_type, type(exc).__name__
        )
        note_dropped(DARKTRACE_SOURCE, labels=(alert_type,))
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Unable to transform Darktrace {alert_type} payload",
        )
    return ingest(
        service,
        finding,
        f"Darktrace {alert_type}",
        source_id=DARKTRACE_SOURCE,
        labels=(alert_type,),
    )


@router.get("/health")
async def health() -> Dict:
    """Liveness probe for Darktrace's webhook test feature."""
    try:
        secret_configured = _get_secret() is not None
    except Exception:  # noqa: BLE001
        secret_configured = False
    return {
        "status": "ok",
        "receiver": "darktrace",
        "secret_configured": secret_configured,
        "rejections": rejection_counts("darktrace/"),
    }


@router.post("/model-breach", status_code=status.HTTP_202_ACCEPTED)
async def model_breach(
    request: Request,
    x_darktrace_signature: Optional[str] = Header(default=None),
) -> Dict:
    payload = await _read(
        request, x_darktrace_signature, "darktrace/model-breach", "model-breach"
    )
    return await asyncio.to_thread(
        _ingest,
        payload,
        lambda svc, p: svc.transform_model_breach(p),
        "model-breach",
    )


@router.post("/ai-analyst", status_code=status.HTTP_202_ACCEPTED)
async def ai_analyst(
    request: Request,
    x_darktrace_signature: Optional[str] = Header(default=None),
) -> Dict:
    payload = await _read(
        request, x_darktrace_signature, "darktrace/ai-analyst", "ai-analyst"
    )
    return await asyncio.to_thread(
        _ingest,
        payload,
        lambda svc, p: svc.transform_ai_analyst(p),
        "ai-analyst",
    )


@router.post("/system-status", status_code=status.HTTP_202_ACCEPTED)
async def system_status(
    request: Request,
    x_darktrace_signature: Optional[str] = Header(default=None),
) -> Dict:
    payload = await _read(
        request, x_darktrace_signature, "darktrace/system-status", "system-status"
    )
    return await asyncio.to_thread(
        _ingest,
        payload,
        lambda svc, p: svc.transform_system_status(p),
        "system-status",
    )
