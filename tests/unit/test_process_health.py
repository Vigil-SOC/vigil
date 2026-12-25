"""Unit tests for core.platform.process_health."""

import pytest

from core.platform.process_health import KEEPALIVE_EXPIRY_S, ProcessHealth


@pytest.mark.unit
@pytest.mark.asyncio
async def test_default_client_expires_keepalive_before_agent_serve_timeout():
    """Idle connections must expire before Node's 5 s keepAliveTimeout (#7297)."""
    health = ProcessHealth()
    try:
        assert KEEPALIVE_EXPIRY_S == 2.0
        assert health._client._transport._pool._keepalive_expiry == 2.0
    finally:
        await health.aclose()
