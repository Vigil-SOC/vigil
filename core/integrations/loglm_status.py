"""LogLM's one status read (#6089): intake on/off, findings received, pushes
refused while off, and the connector, agent-tools and panel facts.

LogLM's single switch is the ``loglm`` integration row's ``enabled``: the
daemon refuses (503) a pushed LogLM finding while that row is off, the
extension host mounts the admin panel only while it is on. No row means
intake is on. Everything here is read from what is already stored.
"""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import timedelta
from typing import Any, Dict, Optional

import aiohttp
from sqlalchemy import func

from core.config import get_settings
from core.integrations.extension.trust import is_trusted_connector_url
from core.integrations.integration_secrets import secret_fields_for
from core.secrets import get_secret
from core.storage.config_service import get_config_service
from core.storage.connection import get_session
from core.storage.models import Finding
from core.storage.schemas.base import _iso_utc
from core.time import utcnow

logger = logging.getLogger(__name__)

LOGLM = "loglm"


async def rejected_while_off() -> Optional[int]:
    """LogLM pushes the daemon refused while LogLM was off, since it started,
    from its /status; None when the daemon cannot be read."""
    settings = get_settings()
    url = f"http://{settings.daemon_health_host}:{settings.daemon_health_port}/status"
    try:
        timeout = aiohttp.ClientTimeout(total=2.0)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return None
                body = await resp.json()
    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
        logger.debug("Daemon status unreachable at %s: %s", url, e)
        return None
    refused = ((body or {}).get("poller") or {}).get("disabled_pushes")
    return int(refused.get(LOGLM, 0)) if isinstance(refused, dict) else None


def _receiving() -> Dict[str, Any]:
    hour_ago = utcnow() - timedelta(hours=1)
    with get_session() as session:
        last, hour = (
            session.query(
                func.max(Finding.created_at),
                func.count(Finding.finding_id).filter(Finding.created_at >= hour_ago),
            )
            .filter(Finding.data_source == LOGLM)
            .one()
        )
    return {"last_at": _iso_utc(last) if last else None, "hour_count": int(hour or 0)}


def read(
    rejected_while_off: Optional[int], last_test: Optional[dict]
) -> Dict[str, Any]:
    """The status. ``rejected_while_off`` is the daemon's count since it
    started, None when the daemon could not be read."""
    service = get_config_service()
    row = service.get_integration_config(LOGLM)
    config = (row or {}).get("config") or {}
    url = str(config.get("connectorUrl") or "")
    secrets = {f: bool(get_secret(env)) for f, env in secret_fields_for(LOGLM).items()}
    mcp_url = os.environ.get(
        "LOGLM_MCP_URL", ""
    )  # noqa: ENV001 - derived MCP child env
    return {
        "saved": row is not None,
        # the daemon's gate: off only while a row exists and is switched off
        "intake_enabled": LOGLM not in service.get_disabled_integration_ids(),
        "receiving": _receiving(),
        "rejected_while_off": rejected_while_off,
        "connector": {
            "url_set": bool(url),
            "secrets_set": secrets,
            "last_test": last_test,
        },
        "mcp": {
            "configured": bool(
                mcp_url and "${" not in mcp_url and secrets.get("mcp_token")
            )
        },
        "extension": {"allowlisted": bool(url) and is_trusted_connector_url(url)},
    }
