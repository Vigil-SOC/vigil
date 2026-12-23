"""The console's card and form for each descriptor that carries display data.

Built from the descriptor registry alone: a definition never holds a saved
value, so this module reads no config row and no secret. The shape is the
console's ``IntegrationMetadata`` (``clients/web/src/config/integrationSchema.ts``)
plus ``data_source``, ``polled``, ``badge``, ``serverless``, ``proxy_supported``
and ``proxy_note``.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from core.integrations._base.descriptor import (
    BLANK,
    IntegrationDescriptor,
    IntegrationField,
    descriptor_folder,
    iter_descriptors,
)

# A logo is a plain file name: no separator, no dot-dot, an .svg.
LOGO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.svg")


def logo_url(integration_id: str) -> str:
    """Where the console reads a descriptor's logo (relative to its base path)."""
    return f"/api/config/integration-definitions/{integration_id}/logo"


def _field(f: IntegrationField) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "name": f.name,
        "label": f.label,
        "type": f.form_type,
        "required": f.required,
    }
    default = f.default if f.form_default is None else f.form_default
    if default is not None and default is not BLANK:
        out["default"] = default
    optional = {
        "placeholder": f.placeholder,
        "helpText": f.help,
        "section": f.section,
        "multiline": f.multiline or None,
        "json": f.json or None,
        "serverChecked": f.server_checked or None,
    }
    out.update({k: v for k, v in optional.items() if v is not None})
    if f.options:
        out["options"] = [{"value": v, "label": label} for v, label in f.options]
    if f.show_when:
        field, values = f.show_when
        out["showWhen"] = {"field": field, "values": list(values)}
    if f.default_if_saved:
        fields, value = f.default_if_saved
        out["defaultIfSaved"] = {"fields": list(fields), "value": value}
    return out


def definition(d: IntegrationDescriptor) -> Optional[Dict[str, Any]]:
    """One descriptor's card and form; None when it carries no display data."""
    if not d.name:
        return None
    from core.integrations.integration_secrets import PROXY_SUPPORTED

    out: Dict[str, Any] = {
        "id": d.id,
        "name": d.name,
        "category": d.category,
        "description": d.description or "",
        "fields": [_field(f) for f in d.fields if f.label],
        # Launches no server: a row per saved config, with no MCP switch. Wider
        # than serverless(), which also asks for instances (Sentinel has none).
        "serverless": not d.mcp_server_names,
        "proxy_supported": d.id in PROXY_SUPPORTED,
    }
    optional = {
        "summary": d.summary,
        "docs_url": d.docs_url,
        "functionality_type": d.functionality_type,
        "logo": logo_url(d.id) if d.logo else None,
        "data_source": d.data_source,
        "proxy_note": d.proxy_note,
    }
    out.update({k: v for k, v in optional.items() if v is not None})
    if d.data_source:
        # Whether the daemon polls it (an adapter.py beside the descriptor); a
        # webhook source (Cloudflare) has no alert collection to set up.
        folder = descriptor_folder(d.id)
        out["polled"] = bool(folder and (folder / "adapter.py").is_file())
    if d.badge:
        out["badge"] = {
            "label": d.badge.label,
            "color": d.badge.color,
            "icon": d.badge.icon,
        }
    return out


def definitions() -> List[Dict[str, Any]]:
    """Every served definition, in id order."""
    return [
        x
        for d in sorted(iter_descriptors(), key=lambda d: d.id)
        if (x := definition(d))
    ]
