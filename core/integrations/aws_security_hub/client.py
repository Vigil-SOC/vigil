"""The one AWS session every Security Hub read starts from (poll, Test, failing
controls, Day 1); each caller builds its client with its own timeouts."""

from __future__ import annotations

from typing import Any, Mapping, Optional

from core.integrations._base import aws

SESSION_NAME = "vigil-security-hub"


def session_name(integration_id: Optional[str] = None) -> str:
    """``vigil-security-hub``, or ``vigil-security-hub-<label>`` for an instance."""
    from core.integrations.integration_bridge_service import base_of

    iid = integration_id or ""
    base = base_of(iid)
    return f"{SESSION_NAME}-{iid[len(base) + 1:]}" if base else SESSION_NAME


def region(config: Mapping[str, Any]) -> str:
    return config.get("region") or "us-east-1"


def session(config: Mapping[str, Any], integration_id: Optional[str] = None):
    return aws.session_for(config, session_name(integration_id))
