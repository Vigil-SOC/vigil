"""Integration descriptor — the per-vendor source of truth for registry metadata.

Vendors register a descriptor here; the scattered integration registries
(secret-field map, MCP-server map, …) derive their per-vendor entries from it
instead of hardcoding them.

Descriptors are found by scanning ``core/integrations/*/descriptor.py``, not by
an import list. A descriptor missing from such a list never runs its
``register_descriptor`` call and goes silently dead — which is exactly how
darktrace's became dead scaffolding before #557 removed it.
"""

from __future__ import annotations

import importlib
import json
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple, Union

_SLICES_DIR = Path(__file__).resolve().parent.parent
_REPO_ROOT = _SLICES_DIR.parent.parent

_TRUTHY = {"true", "1", "yes", "on"}


def _to_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in _TRUTHY


def _to_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


_COERCERS: Dict[str, Callable[[Any], Any]] = {
    "str": lambda value: value,
    "bool": _to_bool,
    "int": _to_int,
}


# ``IntegrationField.form_default`` for a field the form shows blank.
BLANK = object()


# The help text of every ``ca_cert_path`` field.
CA_CERT_HELP = (
    "PEM trusted for this integration only, in place of the default store: the "
    "private CA that signed the server certificate. A path on the Vigil backend "
    "host; mount it into the container. Leave blank for the default store. "
    "Ignored when SSL verification is off."
)


@dataclass(frozen=True)
class IntegrationField:
    """One configurable value: its name, whether it is secret, its type.

    ``value_type`` exists because the two config channels disagree on typing.
    The Settings form stores JSON, so a checkbox arrives as a real ``bool``;
    the env channel — a catalogue entry's ``env`` block, or ``get_secret``
    — is strings all the way down. Undeclared, ``VERIFY_SSL=false`` reaches
    ``requests(verify=...)`` as the string ``"false"``, which is not a flag
    but a CA-bundle path that does not exist.
    """

    name: str
    secret: bool = False
    value_type: str = "str"
    # What an unset field resolves to; ``None`` leaves the caller to decide.
    default: Any = None
    # Set for a credential a server reads from a file (a Google service-account
    # key): the value reaches the server as a 0600 file this env var names,
    # never as itself (child_env.key_file_vars).
    file_env: Optional[str] = None

    # Display data for the console's form (``integrationSchema.ts``
    # IntegrationField). A field with no label is not shown. The served type is
    # derived from ``secret`` and ``value_type``; ``kind`` declares only
    # ``url`` or ``select``.
    label: Optional[str] = None
    help: Optional[str] = None
    placeholder: Optional[str] = None
    required: bool = False
    # The form's starting value when it is not what an unset field resolves to
    # (``default``): the form offers it, the resolver never returns it.
    # ``BLANK`` keeps ``default`` out of the form: the field shows blank, and
    # the default still resolves (Google SecOps' region, shown as a placeholder).
    form_default: Any = None
    kind: Optional[str] = None
    # A select's choices, as (value, label).
    options: Tuple[Tuple[str, str], ...] = ()
    section: Optional[str] = None
    # A password field holding a pasted document: a masked textarea.
    multiline: bool = False
    json: bool = False
    # Shown only while another field holds one of these values: (field, values).
    show_when: Optional[Tuple[str, Tuple[str, ...]]] = None
    # The default instead, when every one of these fields is saved and this one is not.
    default_if_saved: Optional[Tuple[Tuple[str, ...], str]] = None
    # The save refuses some values of it: the console asks the draft check
    # (POST /api/config/integrations/<id>/check) before saving.
    server_checked: bool = False

    def __post_init__(self) -> None:
        if self.value_type not in _COERCERS:
            raise ValueError(
                f"{self.name}: unknown value_type {self.value_type!r}, "
                f"expected one of {sorted(_COERCERS)}"
            )
        if self.kind not in (None, "url", "select"):
            raise ValueError(f"{self.name}: kind is url or select, not {self.kind!r}")

    @property
    def form_type(self) -> str:
        """The console's field type: declared for url and select, else derived."""
        if self.secret:
            return "password"
        return self.kind or {"bool": "boolean", "int": "number"}.get(
            self.value_type, "text"
        )

    def coerce(self, value: Any) -> Any:
        """Apply the declared type. Unset is the field's default, ``None`` unless declared."""
        if value is None:
            return self.default
        return _COERCERS[self.value_type](value)


@dataclass(frozen=True)
class TaxiiFeed:
    """A TAXII 2.1 feed an integration serves into ``threat_indicators``.

    Built from the integration's resolved config by its descriptor's
    ``taxii_feed``. The proxy is not here: the poller reads the integration's
    own with ``integration_proxy(descriptor.id)``.
    """

    server_url: Optional[str]
    api_token: Optional[str]
    collection_ids: Tuple[str, ...]
    verify_ssl: bool = True
    ca_cert_path: Optional[str] = None
    # Saved poll interval in seconds; the poller takes the smallest across feeds.
    poll_interval_seconds: Optional[int] = None

    @property
    def requests_verify(self) -> Union[bool, str]:
        """``verify`` for ``requests`` (taxii2client): False, a CA path, or True."""
        if not self.verify_ssl:
            return False
        return self.ca_cert_path or True


def parse_collection_ids(raw: Any) -> Tuple[str, ...]:
    """A saved comma-separated collection id list, blanks dropped."""
    return tuple(c.strip() for c in str(raw or "").split(",") if c.strip())


@dataclass(frozen=True)
class SourceBadge:
    """The chip on a finding whose ``data_source`` the descriptor names."""

    label: str
    color: str = "#8a90a6"
    icon: str = "link"


@dataclass(frozen=True)
class IntegrationDescriptor:
    """One code-backed integration's registry facts.

    ``fields`` is the *complete* field list, not just the secret ones: the
    config resolver keys its result off it, so a server can only read what its
    descriptor declares.

    ``mcp_servers`` maps each tool server this integration owns to its entry,
    written as ``mcp-config.json`` writes one: ``command``/``args``/``cwd``/
    ``env`` for a launch, or ``url``/``headers``/``oauth`` for a remote server,
    unsubstituted. ``cwd`` is ``${workspaceFolder}``, the project root. One
    vendor can back several servers — Splunk has both an official server and
    the self-hosted one Vigil ships.
    """

    id: str
    category: str
    mcp_servers: Mapping[str, Dict[str, Any]] = field(default_factory=dict, hash=False)
    fields: Tuple[IntegrationField, ...] = ()
    # Optional console URL. ``{external_id}`` and the descriptor's non-secret
    # field names. Set only where the stored ``external_id`` is the vendor's
    # own alert id and the vendor documents the URL; cite the doc beside it.
    # Evidence refs win when they are links.
    console_link_template: Optional[str] = None
    # Set when the integration can serve a TAXII feed: takes its resolved
    # config and returns the feed, or None when no collection ids are saved.
    taxii_feed: Optional[Callable[[Dict[str, Any]], Optional[TaxiiFeed]]] = None
    # Set when the integration launches no server yet may still be added again:
    # an instance is then a saved config row read by the integration's own collector.
    instances: bool = False

    # Display data for the console's card (``integrationSchema.ts``
    # IntegrationMetadata). A descriptor with no ``name`` is not served, and
    # the console keeps its static entry. When served, ``category`` is the
    # card's group label (``MCP_CATEGORIES`` in the console).
    name: Optional[str] = None
    # The drawer's text; ``summary`` is the card's line when it is shorter.
    description: Optional[str] = None
    summary: Optional[str] = None
    docs_url: Optional[str] = None
    functionality_type: Optional[str] = None
    # An SVG file name beside descriptor.py, served by the backend.
    logo: Optional[str] = None
    # The data_source its findings carry, and their chip.
    data_source: Optional[str] = None
    badge: Optional[SourceBadge] = None
    # Appended to the proxy type's help when the proxy covers only part of it.
    proxy_note: Optional[str] = None

    @property
    def mcp_server_names(self) -> Tuple[str, ...]:
        return tuple(self.mcp_servers)

    @property
    def secret_fields(self) -> Tuple[str, ...]:
        return tuple(f.name for f in self.fields if f.secret)

    @property
    def field_names(self) -> Tuple[str, ...]:
        return tuple(f.name for f in self.fields)


_REGISTRY: Dict[str, IntegrationDescriptor] = {}
# Each descriptor's folder: its logo is read from there and nowhere else.
_FOLDERS: Dict[str, Path] = {}
_discovered = False
_discovering = False


def register_descriptor(descriptor: IntegrationDescriptor) -> IntegrationDescriptor:
    _REGISTRY[descriptor.id] = descriptor
    caller = sys._getframe(1).f_globals.get("__file__")
    if caller:
        _FOLDERS[descriptor.id] = Path(caller).resolve().parent
    return descriptor


def descriptor_folder(integration_id: str) -> Optional[Path]:
    """The folder whose module registered ``integration_id``."""
    _discover()
    return _FOLDERS.get(integration_id)


def _discover() -> None:
    """Import every vendor slice's descriptor module exactly once.

    ``_discovering`` guards re-entry so a descriptor that reaches back into
    this module can't recurse; ``_discovered`` is only set once the sweep
    completes. Import errors propagate: a broken descriptor should fail loudly
    rather than leave a vendor silently unregistered. Marking the sweep done up
    front would do exactly that — a caller that swallows the error would pin a
    partial registry in place for the life of the process, and every secret
    field belonging to a missing vendor would then be persisted in plaintext.
    """
    global _discovered, _discovering
    if _discovered or _discovering:
        return
    _discovering = True
    try:
        for path in sorted(_SLICES_DIR.glob("*/descriptor.py")):
            package = path.parent.name
            if package.startswith("_"):
                continue
            importlib.import_module(f"core.integrations.{package}.descriptor")
        _discovered = True
    finally:
        _discovering = False


def get_descriptor(integration_id: str) -> Optional[IntegrationDescriptor]:
    _discover()
    return _REGISTRY.get(integration_id)


def iter_descriptors() -> Tuple[IntegrationDescriptor, ...]:
    _discover()
    return tuple(_REGISTRY.values())


class CatalogConflict(ValueError):
    """One server name defined in two places; the catalogue refuses to load."""


def catalog_entries(root: Optional[Path] = None) -> Dict[str, dict]:
    """The raw catalogue: every descriptor's ``mcp_servers``, then the entries
    still in ``<root>/mcp-config.json`` (``root`` defaults to this checkout),
    unsubstituted, comment keys dropped.

    Descriptors are always this package's own; ``root`` names only the file.
    Raises when the file does not parse, and ``CatalogConflict`` when a name is
    defined twice. A missing file contributes nothing.
    """
    path = Path(root or _REPO_ROOT) / "mcp-config.json"
    try:
        stamp: Optional[int] = path.stat().st_mtime_ns
    except FileNotFoundError:
        stamp = None
    _discover()
    if not _discovered:  # mid-sweep (a descriptor reaching back): never cache
        return _read_catalog.__wrapped__(path, stamp)
    # Keyed on the file's mtime, so a reload sees an edit and nothing else rereads.
    return _read_catalog(path, stamp)


@lru_cache(maxsize=8)
def _read_catalog(path: Path, stamp: Optional[int]) -> Dict[str, dict]:
    entries: Dict[str, dict] = {}
    places: Dict[str, str] = {}

    def add(name: str, entry: dict, place: str) -> None:
        if name in places:
            raise CatalogConflict(
                f"MCP server {name!r} is defined twice: in {places[name]} and in "
                f"{place}; remove one"
            )
        entries[name] = entry
        places[name] = place

    for descriptor in iter_descriptors():
        for name, entry in descriptor.mcp_servers.items():
            add(name, entry, f"the {descriptor.id!r} descriptor's mcp_servers")
    if stamp is not None:
        raw = json.loads(path.read_text()).get("mcpServers", {})
        # String values are the file's _comment_* section headers.
        for name, entry in raw.items():
            if isinstance(entry, dict):
                add(name, entry, str(path))
    return entries
