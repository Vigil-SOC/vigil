"""The install's effective settings as a declared directory (#5813).

``GET /api/config/declared/export`` packs what :func:`export_files` renders:
``INTENT.md``, ``site/``, ``sources/``, ``integrations/`` and a README. Each
file is written in its parser's own shape and read back through that parser
before it is packed; an entry that would not come back the same is left out
and named in the README. Never a secret value, a ``REVISION``, the ledger,
memory, cases or audit. Read-only.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional, Tuple

import yaml

from core.daemon_config import DaemonConfig
from core.integrations import bindings
from core.integrations import declared as declared_integrations
from core.integrations.integration_secrets import secret_fields_for
from core.intent import (
    INTEGER_KEYS,
    INTENT_FIELDS,
    INTENT_FILE_NAME,
    NUMERIC_BOUNDS,
    PROCEDURES,
    TOOLS,
    WORKFLOWS,
    IntentRejected,
    _parse_workflows,
    effective_values,
    parse_intent_strict,
    parse_procedures,
    tool_key,
)
from core.intent_report import effective_daemon_config
from core.intent_tools import parse_tools, tool_label, tools_parser
from core.response.ceiling import (
    ON_TIGHTER_SWITCHES,
    own_tool_names,
    read_stored_ceiling,
    tool_row_state,
)
from core.secrets import get_secret
from core.site import SITE_APPLIED_KEY
from core.sources import (
    SOURCES_DIR_NAME,
    applied_sources,
    catalogue_names,
    credential_key,
    is_accepted,
    launch_hash,
)
from core.sources import parse_file as parse_source

logger = logging.getLogger(__name__)

README = "README.md"
# The ceiling's flags by manifest key: the stored value, not one an env lock forces off.
_CEILING_KEYS = {
    "act.reversible": "act_reversible",
    "act.irreversible": "act_irreversible",
    "act.four_eyes": "four_eyes",
    "act.hold_crown_jewels": "hold_crown_jewels",
    "act.auto_model_changes": "auto_model_changes",
    "act.auto_procedures": "auto_procedures",
    **{key: attr for attr, key in ON_TIGHTER_SWITCHES.items()},
}


def _front(front: Dict[str, Any], body: str) -> str:
    """Markdown with YAML front matter, keys in the order given."""
    dumped = yaml.safe_dump(
        front, sort_keys=False, default_flow_style=False, allow_unicode=True
    )
    return f"---\n{dumped}---\n\n{body.strip()}\n"


def _nest(flat: Dict[str, Any]) -> Dict[str, Any]:
    """``{"a.b": v}`` as ``{"a": {"b": v}}``, in INTENT_FIELDS order."""
    out: Dict[str, Any] = {}
    for key, value in flat.items():
        group, knob = key.split(".", 1)
        out.setdefault(group, {})[knob] = value
    return out


# --- INTENT.md -------------------------------------------------------------------


def _scalars(notes: List[str]) -> Dict[str, Any]:
    """Every INTENT_FIELDS key at its effective value; the ceiling's as stored."""
    values = effective_values(effective_daemon_config(DaemonConfig.from_env()))
    ceiling, _ = read_stored_ceiling()
    for key, attr in _CEILING_KEYS.items():
        values[key] = getattr(ceiling, attr)
    out: Dict[str, Any] = {}
    for f in INTENT_FIELDS:
        value = values[f.key]
        if f.key in NUMERIC_BOUNDS:
            low, high = NUMERIC_BOUNDS[f.key]
            if not low <= float(value) <= high:
                notes.append(
                    f"`{f.key}` is {value}, outside {low:g}..{high:g}; left out."
                )
                continue
            value = int(value) if f.key in INTEGER_KEYS else float(value)
        out[f.key] = value
    return out


def _workflows(notes: List[str]) -> Dict[str, Dict[str, Any]]:
    """The ceiling's workflow entries as stored, in ``_parse_workflows``' shape."""
    ceiling, _ = read_stored_ceiling()
    out: Dict[str, Dict[str, Any]] = {}
    for wid, stored in sorted(ceiling.workflows.items()):
        entry: Dict[str, Any] = {"tier": stored["tier"]}
        if stored["tier"] == "act":
            entry["floor"] = stored.get("floor")
        for part in ("bar", "max_priority"):
            if stored.get(part) is not None:
                entry[part] = stored[part]
        try:
            _parse_workflows({wid: entry}, {}, INTENT_FILE_NAME)
        except IntentRejected as exc:
            notes.append(f"`workflows.{wid}` left out: {exc.reason}.")
            continue
        out[wid] = entry
    return out


_UNREAD = object()


def _procedures(notes: List[str]) -> Dict[str, Dict[str, Any]]:
    """Each Phase procedure in force in ``workflow.procedures``, whoever wrote it,
    in ``parse_procedures``' shape: ``{wid: {phase_id: calls}}``. An entry kept
    for another version of its workflow is not run, so it is left out."""
    from core.storage.config_service import get_config_service
    from core.workflows.playbook_resolver import PROCEDURES_KEY
    from core.workflows.workflows_service import WorkflowsService

    row = get_config_service().read_system_config(PROCEDURES_KEY)
    if not isinstance(row, dict):
        return {}
    service = WorkflowsService()
    out: Dict[str, Dict[str, Any]] = {}
    for wid, phases in sorted(row.items()):
        if not isinstance(phases, dict):
            continue
        version: Any = _UNREAD
        for phase_id, entry in sorted(phases.items()):
            if not isinstance(entry, dict) or not entry.get("calls"):
                continue
            name = f"`{PROCEDURES}.{wid}.{phase_id}`"
            if entry.get("version") is not None:
                if version is _UNREAD:
                    workflow = service.get_workflow(wid)
                    version = workflow.version if workflow else None
                if version is None:
                    notes.append(
                        f"{name} left out: no workflow `{wid}` read here to match "
                        f"version {entry['version']}."
                    )
                    continue
                if entry["version"] != version:
                    notes.append(
                        f"{name} left out: kept for version {entry['version']} of "
                        "its workflow, so not in force."
                    )
                    continue
            try:
                parsed = parse_procedures(
                    {wid: {phase_id: entry["calls"]}}, {}, INTENT_FILE_NAME
                )
            except IntentRejected as exc:
                notes.append(f"{name} left out: {exc.reason}.")
                continue
            out.setdefault(wid, {})[phase_id] = parsed[f"{PROCEDURES}.{wid}.{phase_id}"]
    return out


def _server_of(name: str, listed: Dict[str, str], known: set) -> Optional[str]:
    """The server a catalogue tool name belongs to: the registry's, else the
    longest known server it is prefixed with. Never split on ``_`` alone."""
    if name in listed:
        return listed[name]
    match = [s for s in known if name.startswith(f"{s}_")]
    return max(match, key=len) if match else None


def _binding_body(stored: Dict[str, Any]) -> Dict[str, Any]:
    """A stored binding in the ``PUT`` route's shape: no ``server``, no empty part."""
    if stored.get("emulation"):
        return {"emulation": True}
    if "capability" in stored:
        body = {"capability": stored["capability"]}
        if "facts" in stored:
            body["facts"] = stored["facts"]
        return body
    return {k: v for k, v in stored.items() if k != "server" and v is not None}


def _tools(
    listed: Dict[str, str],
    remote: frozenset,
    own: frozenset,
    pending: set,
    notes: List[str],
) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """``tool_effect_classes`` as ``{server: {tool: {class, binding?, definition_hash?}}}``."""
    from core.storage.models import ToolEffectClass
    from core.storage.unit_of_work import unit_of_work

    with unit_of_work() as session:
        rows = session.query(ToolEffectClass).order_by(ToolEffectClass.tool_name)
        states = [(r.tool_name, tool_row_state(r)) for r in rows]
    known = set(catalogue_names()) | set(listed.values()) | remote | pending
    known |= {
        s["binding"]["server"] for _, s in states if (s["binding"] or {}).get("server")
    }
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for name, have in states:
        if name in own:
            continue
        server = _server_of(name, listed, known) or (have["binding"] or {}).get(
            "server"
        )
        if not server:
            notes.append(f"`{name}` left out: its server is not known here.")
            continue
        if server == bindings.VIGIL:
            continue
        if server in pending:  # its sources/ file is left out, so its tools are too
            notes.append(f"`{name}` left out: source `{server}` is not accepted here.")
            continue
        if have["withdrawn"]:
            notes.append(
                f"`{name}` left out: withdrawn until a person classifies it again."
            )
            continue
        tool = name[len(server) + 1 :]
        entry: Dict[str, Any] = {"class": have["class"]}
        if have["binding"] is not None:
            entry["binding"] = _binding_body(have["binding"])
        if server in remote:
            if not have["definition_hash"]:
                notes.append(f"`{name}` left out: a remote server's tool with no pin.")
                continue
            entry["definition_hash"] = have["definition_hash"]
        try:
            parsed = parse_tools(
                {server: {tool: entry}}, {}, INTENT_FILE_NAME, remote, own
            )
            same = (
                tool_label(tool_key(server, tool), parsed[tool_key(server, tool)], have)
                == "same"
            )
            same = same and parsed[tool_key(server, tool)]["binding"] == have["binding"]
        except (IntentRejected, bindings.Unbound) as exc:
            notes.append(f"`{name}` left out: {getattr(exc, 'reason', exc)}.")
            continue
        if not same:
            notes.append(
                f"`{name}` left out: its binding does not read back the same; set it by hand."
            )
            continue
        out.setdefault(server, {})[tool] = entry
    return out


INTENT_BODY = """# Declared intent

Exported from this install's effective settings. Each key is the value in
force when it was exported: the act and confidence switches as the autonomy
ceiling stores them, every workflow entry as stored, each outside tool's
class, binding and pin, and each Compose Phase procedure in force. A procedure
is keyed by workflow id: a file workflow's id matches on another install, a
custom workflow's (`wf-…`) is minted per install and does not.

Point `VIGIL_INTENT_DIR` at this directory to apply it. Change a value here,
in git; a local change may only narrow a managed key.
"""


def render_intent(listed: Dict[str, str], notes: List[str]) -> str:
    from core.integrations.mcp.registry import remote_servers

    row = applied_sources(fresh=True)
    sources = set(row.get("sources") or {})
    # Only accepted sources are exported, so only they are remote on the other side.
    pending = {n for n in sources if not is_accepted(n, row)}
    remote, own = remote_servers() | frozenset(sources - pending), own_tool_names()
    front = _nest(_scalars(notes))
    if flows := _workflows(notes):
        front[WORKFLOWS] = flows
    if tools := _tools(listed, remote, own, pending, notes):
        front[TOOLS] = tools
    if procs := _procedures(notes):
        front[PROCEDURES] = procs
    text = _front(front, INTENT_BODY)
    # The whole file once more, as the applier reads it; a refusal here is a bug.
    parse_intent_strict(text, parse_tools=tools_parser(remote, own))
    return text


# --- site/, sources/, integrations/ ----------------------------------------------


def render_site() -> List[Tuple[str, str]]:
    from core.storage.config_service import get_config_service

    row = get_config_service().read_system_config(SITE_APPLIED_KEY) or {}
    return [(f["file"], f["text"]) for f in row.get("files") or []]


def render_sources(notes: List[str], secrets: List[str]) -> List[Tuple[str, str]]:
    """Each accepted source as the launch a person accepted, with its stored body."""
    row = applied_sources(fresh=True)
    out: List[Tuple[str, str]] = []
    for name, source in sorted((row.get("sources") or {}).items()):
        if not is_accepted(name, row):
            notes.append(f"Source `{name}` left out: it is not accepted here.")
            continue
        front: Dict[str, Any] = {"url": source["url"]}
        if source.get("headers"):
            front["headers"] = dict(source["headers"])
        if source.get("credentials"):
            front["credentials"] = list(source["credentials"])
        if source.get("sign_in") is not None:
            front["oauth"] = dict(source["sign_in"]) or True
        path = f"{SOURCES_DIR_NAME}/{name}.md"
        text = _front(front, source.get("body") or "")
        parsed = parse_source(path, text, {})
        if launch_hash(parsed) != row["accepted"][name]["hash"]:
            notes.append(
                f"Source `{name}` left out: it did not render to its accepted launch."
            )
            continue
        secrets += [
            f"`{credential_key(name, f)}`: source `{name}`, credential `{f}`"
            for f in parsed["credentials"]
        ]
        out.append((path, text))
    return out


def render_integrations(
    notes: List[str], secrets: List[str], custom: List[str]
) -> List[Tuple[str, str]]:
    """Each descriptor, instance or catalogue row, its secret fields left out."""
    from core.audit.feed import INTEGRATION_ID as AUDIT_FEED
    from core.sources import INTEGRATION_PREFIX
    from core.storage.config_service import get_config_service

    out: List[Tuple[str, str]] = []
    rows = get_config_service().list_integrations()
    for row in sorted(rows, key=lambda r: r["integration_id"]):
        iid = row["integration_id"]
        if iid == AUDIT_FEED or iid.startswith(INTEGRATION_PREFIX):
            continue
        kind, _ = declared_integrations.kind_of(iid)
        if kind is None:
            custom.append(iid)
            continue
        front: Dict[str, Any] = {"enabled": bool(row.get("enabled"))}
        if kind == "instance":
            front["instance_of"] = declared_integrations.declarable_fields(iid)[1]
        if kind != "catalogue":
            known, _ = declared_integrations.declarable_fields(iid)
            config = row.get("config") or {}
            fields = {
                f: config[f]
                for f, secret in known.items()
                if not secret
                and f in config
                and isinstance(config[f], (str, int, float, bool))
            }
            if fields:
                front["fields"] = fields
        path = f"{declared_integrations.INTEGRATIONS_DIR_NAME}/{iid}.md"
        text = _front(front, f"# {row.get('integration_name') or iid}\n")
        try:
            declared_integrations.parse_file(path, text)
        except IntentRejected as exc:
            notes.append(f"Integration `{iid}` left out: {exc.reason}.")
            continue
        # Only the credentials set here: one never set is not needed there either.
        secrets += [
            f"`{key}`: integration `{iid}`, field `{field}`"
            for field, key in secret_fields_for(iid).items()
            if get_secret(key) or os.environ.get(key)
        ]
        out.append((path, text))
    return out


def render_readme(secrets: List[str], custom: List[str], notes: List[str]) -> str:
    def items(lines: List[str], none: str) -> str:
        return "\n".join(f"- {line}" for line in lines) if lines else none

    return f"""# Declared directory

Exported from this install's effective settings. Commit it to git, then point
`VIGIL_INTENT_DIR` at the checkout.

- Export before setting `VIGIL_INTENT_DIR`: once it is set, this directory
  governs, and an export reads back what it declares.
- `REVISION` is not here. It comes from the checkout: the delivery tool (Flux,
  Argo CD, a CI step) writes the commit into `REVISION` beside `INTENT.md`.
- No secret value is in this directory. On the install that applies it, supply
  each secret below by its environment key, or in Settings. Accepting a new
  source, or an integration whose destination moves, clears the credentials
  stored for it, so save stored values after that accept; an environment value
  is never cleared.

## Secrets to supply

{items(secrets, "None.")}

## Custom integrations to carry by hand

A custom integration is not declared in `integrations/`; recreate it in
Settings on the install that applies this directory.

{items(custom, "None.")}

## Left out

{items(notes, "Nothing.")}
"""


def export_files(listed: Dict[str, str]) -> List[Tuple[str, str]]:
    """Every file of the export, in archive order. ``listed`` is the registry's
    catalogue name -> server."""
    notes: List[str] = []
    secrets: List[str] = []
    custom: List[str] = []
    intent = render_intent(listed, notes)
    site = render_site()
    sources = render_sources(notes, secrets)
    integrations = render_integrations(notes, secrets, custom)
    readme = render_readme(sorted(set(secrets)), custom, notes)
    return [
        (INTENT_FILE_NAME, intent),
        *site,
        *sources,
        *integrations,
        (README, readme),
    ]
