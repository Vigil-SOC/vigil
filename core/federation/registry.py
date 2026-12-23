"""Adapter registry for federated monitoring.

Each adapter wraps one external data source (Splunk, CrowdStrike, etc.) behind
a uniform fetch interface so the runner in :mod:`daemon.poller` can iterate
over a registry instead of hardcoding per-source loops.

The adapter contract itself (``FetchResult``, ``FederationAdapter``,
``register_adapter``) lives in :mod:`core.federation.contract` so adapter
modules can import it without depending on this module — which lazily imports
every adapter in :func:`_ensure_builtins_loaded` and would otherwise form an
import cycle.
"""

from __future__ import annotations

import importlib
import logging
from pathlib import Path
from typing import Dict, List, Optional

import core.integrations
from core.config import load_integrations_config
from core.federation.contract import _ADAPTER_FACTORIES, FederationAdapter
from core.integrations.integration_bridge_service import base_of, instances

logger = logging.getLogger(__name__)

# The image's own integrations folder, found as descriptor._SLICES_DIR is.
_INTEGRATIONS_DIR = Path(core.integrations.__file__).resolve().parent


def _build(name: str, *args: str) -> Optional[FederationAdapter]:
    try:
        return _ADAPTER_FACTORIES[name](*args)
    except Exception as e:
        logger.warning(
            "Federation adapter %s failed to construct: %s",
            args[0] if args else name,
            e,
        )
        return None


def instance_sources() -> Dict[str, str]:
    """Each saved, enabled instance (#5353) -> the registry key of its base's adapter.

    Adapters are keyed by source name (``microsoft_defender``), instances by
    integration id (``microsoft-defender-eu``), so the base is matched on the
    adapter's ``integration_id``. Raises when the config cannot be read.
    """
    rows = load_integrations_config()
    enabled = set(rows["enabled_integrations"])
    found = instances(rows["integrations"])
    if not any(iid in enabled for iid in found):
        return {}
    keys = adapter_keys()
    return {
        iid: keys[base]
        for iid, base in found.items()
        if iid in enabled and base in keys
    }


_KEYS: Dict[str, str] = {}
_KEYS_FOR = -1  # factory count _KEYS was built from


def adapter_keys() -> Dict[str, str]:
    """Integration id -> registry key of the adapter that polls it.

    Keys are often not integration ids (``elastic`` polls ``elastic-siem``), so
    each factory is built once and matched on its ``integration_id``. Built once
    per process (again only if the registered set changes): constructors are
    cheap, but ``has_check`` asks per integration on every health read.
    """
    global _KEYS, _KEYS_FOR
    _ensure_builtins_loaded()
    if _KEYS_FOR != len(_ADAPTER_FACTORIES):
        keys: Dict[str, str] = {}
        for name in list(_ADAPTER_FACTORIES):
            adapter = _build(name)
            if adapter is not None:
                keys[getattr(adapter, "integration_id", name)] = name
        _KEYS, _KEYS_FOR = keys, len(_ADAPTER_FACTORIES)
    return _KEYS


def _instance_key(name: str) -> Optional[str]:
    """The base adapter's key when ``name`` is a saved, enabled instance."""
    if base_of(name) is None:  # no read for a name that cannot be an instance
        return None
    try:
        return instance_sources().get(name)
    except Exception as e:
        logger.warning("Federation could not read instances: %s", e)
        return None


def list_adapters() -> List[FederationAdapter]:
    """Instantiate every registered adapter, then one per enabled instance.

    Adapters that fail to instantiate are skipped with a warning so one bad
    integration can't break the rest of the federation poller.
    """
    _ensure_builtins_loaded()
    out = [a for a in map(_build, list(_ADAPTER_FACTORIES)) if a is not None]
    try:
        found = instance_sources()
    except Exception as e:
        logger.warning("Federation could not read instances: %s", e)
        found = {}
    out += [a for iid, key in found.items() if (a := _build(key, iid)) is not None]
    return out


def is_registered(name: str) -> bool:
    """True if ``name`` is a registered adapter or an enabled instance of one."""
    _ensure_builtins_loaded()
    return name in _ADAPTER_FACTORIES or _instance_key(name) is not None


def get_adapter(name: str) -> Optional[FederationAdapter]:
    """Look up a single adapter by source_id (an instance's is its id)."""
    _ensure_builtins_loaded()
    if name in _ADAPTER_FACTORIES:
        return _build(name)
    key = _instance_key(name)
    return _build(key, name) if key else None


_BUILTINS_LOADED = False


def _ensure_builtins_loaded() -> None:
    """Import every ``core/integrations/*/adapter.py`` so each self-registers.

    Folders starting with ``_`` are skipped and a folder with no ``adapter.py``
    simply isn't matched, mirroring the descriptor scan's glob. Unlike that
    scan (``descriptor._discover``), a failed import is logged and skipped:
    one broken adapter must not stop the rest from polling.

    We do this lazily (rather than at module import) to avoid pulling in every
    SIEM/EDR service when something like a unit test only wants the registry
    type definitions.
    """
    global _BUILTINS_LOADED
    if _BUILTINS_LOADED:
        return
    _BUILTINS_LOADED = True
    # Import for side effects (each module calls register_adapter at module
    # scope). One try per module so a broken adapter can't unregister the rest.
    for path in sorted(_INTEGRATIONS_DIR.glob("*/adapter.py")):
        if path.parent.name.startswith("_"):
            continue
        module = f"core.integrations.{path.parent.name}.adapter"
        try:
            importlib.import_module(module)
        except Exception:
            logger.error(
                "Failed to load federation adapter %s; its source will not be "
                "polled by federation",
                module,
                exc_info=True,
            )
