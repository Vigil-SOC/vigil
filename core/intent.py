"""Declared daemon intent (``INTENT.md``) diffed against what the daemon runs with.

The manifest is Markdown with YAML frontmatter, the same shape as ``WORKFLOW.md``.
Its frontmatter carries the autonomy knobs ``DaemonConfig`` already has, grouped
by action class; the body is prose for the operator and is not parsed. Observe
mode only: nothing here enforces or writes. The daemon and the CLI log one line
per key whose declared value differs from the effective one, with where the
effective value came from and whether applying the declared value would
``tighten`` or ``loosen`` autonomy.

Effective values come from ``DaemonConfig.from_env()`` in ``services/daemon``;
this module is pure so ``core`` never imports the deployables. Enforced mode
(``VIGIL_INTENT_DIR``) parses with :func:`parse_intent_strict` and is applied
by ``services/daemon/intent_apply.py``; ``VIGIL_INTENT_PATH`` stays observe-only.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from core.config import REPO_ROOT, get_settings
from core.frontmatter import (
    FrontmatterError,
    frontmatter_key_lines,
    split_frontmatter,
)
from core.response.step_confidence import FACTORS

logger = logging.getLogger(__name__)

DEFAULT_INTENT_FILE = REPO_ROOT / "INTENT.md"

# Tightening rules, one per field type. The label describes what applying the
# declared value over the effective one would do to the daemon's autonomy.
HIGHER_TIGHTER = (
    "higher_tighter"  # thresholds, four_eyes, hold_crown_jewels, confidence.*
)
LOWER_TIGHTER = "lower_tighter"  # budgets, auto_* / enabled booleans
# Neither tighter nor looser (the scheduled comparison window): a differing
# value is labeled ``differs``, never ``tighten`` or ``loosen``.
NEUTRAL = "neutral"


@dataclass(frozen=True)
class IntentField:
    key: str  # manifest key, "<action class>.<knob>"
    path: str  # attribute path on DaemonConfig
    setting: Optional[str]  # Settings field that supplies the env value; None: no env
    rule: str


# One key per existing knob and no key without a reader. Grouped by the daemon's
# action classes; the attribute paths are the fields ``DaemonConfig`` carries today.
INTENT_FIELDS: Tuple[IntentField, ...] = (
    IntentField(
        "triage.auto_triage",
        "processing.auto_triage_enabled",
        "daemon_auto_triage",
        LOWER_TIGHTER,
    ),
    # A triage dismissal stands only at or above this precedent bound (#5772).
    IntentField(
        "triage.dismiss_precedent",
        "processing.dismiss_precedent",
        "daemon_triage_dismiss_precedent",
        HIGHER_TIGHTER,
    ),
    IntentField(
        "enrich.auto_enrich",
        "processing.auto_enrich_enabled",
        "daemon_auto_enrich",
        LOWER_TIGHTER,
    ),
    IntentField(
        "respond.auto_response",
        "response.auto_response_enabled",
        "daemon_auto_response",
        LOWER_TIGHTER,
    ),
    IntentField(
        "respond.review_threshold",
        "response.review_threshold",
        "daemon_review_threshold",
        HIGHER_TIGHTER,
    ),
    IntentField(
        "respond.monitor_threshold",
        "response.monitor_threshold",
        "daemon_monitor_threshold",
        HIGHER_TIGHTER,
    ),
    # Act flags: off is tighter. The named settings are the env floor, which
    # can only force them off. four_eyes on is tighter.
    IntentField(
        "act.reversible",
        "ceiling.act_reversible",
        "daemon_auto_response",
        LOWER_TIGHTER,
    ),
    IntentField(
        "act.irreversible",
        "ceiling.act_irreversible",
        "daemon_force_approval",
        LOWER_TIGHTER,
    ),
    IntentField(
        "act.four_eyes",
        "ceiling.four_eyes",
        "daemon_force_approval",
        HIGHER_TIGHTER,
    ),
    # On is tighter; no env setting and exempt from the environment locks.
    IntentField(
        "act.hold_crown_jewels",
        "ceiling.hold_crown_jewels",
        None,
        HIGHER_TIGHTER,
    ),
    # Vigil applies a model card itself (#6062): off is tighter, no env setting,
    # and exempt from the environment locks, which are about outside actions.
    IntentField(
        "act.auto_model_changes",
        "ceiling.auto_model_changes",
        None,
        LOWER_TIGHTER,
    ),
    # Vigil applies a procedure card itself (#7755): off is tighter, no env
    # setting, exempt from the environment locks. Ships on.
    IntentField(
        "act.auto_procedures",
        "ceiling.auto_procedures",
        None,
        LOWER_TIGHTER,
    ),
    # Step-score factors in force (#5277): on is tighter, no env setting, and
    # exempt from the environment locks, as the crown-jewel hold is.
    *(
        IntentField(
            f"confidence.{name}", f"ceiling.confidence_{name}", None, HIGHER_TIGHTER
        )
        for name in FACTORS
    ),
    # Agent runs read tool output through the guarded reader (#7700): on is
    # tighter, no env setting, exempt from the environment locks. Its own class:
    # it governs what the agent reads, not an outside action.
    IntentField("agent.guarded_reader", "ceiling.guarded_reader", None, HIGHER_TIGHTER),
    IntentField(
        "investigate.enabled",
        "orchestrator.enabled",
        "orchestrator_enabled",
        LOWER_TIGHTER,
    ),
    IntentField(
        "investigate.max_cost_per_investigation",
        "orchestrator.max_cost_per_investigation",
        "orchestrator_max_cost",
        LOWER_TIGHTER,
    ),
    IntentField(
        "investigate.max_total_hourly_cost",
        "orchestrator.max_total_hourly_cost",
        "orchestrator_max_hourly_cost",
        LOWER_TIGHTER,
    ),
    IntentField(
        "investigate.max_runtime_per_investigation",
        "orchestrator.max_runtime_per_investigation",
        "orchestrator_max_runtime",
        LOWER_TIGHTER,
    ),
    # Scheduled model comparisons (#6078): a daily UTC window "HH:MM-HH:MM",
    # "" for none. Not autonomy; stored in ``model_comparison.schedule``.
    IntentField("compare.window", "scheduler.compare_window", None, NEUTRAL),
)

FIELDS_BY_KEY: Dict[str, IntentField] = {f.key: f for f in INTENT_FIELDS}

# Keys that once had a reader. A file that still names one is not rejected:
# the key is dropped with one warning, and a stored applied row that holds one
# is read past (#5279).
RETIRED_KEYS = frozenset({"respond.confidence_threshold"})

# Keys whose value is a number; every other key is a boolean.
NUMERIC_KEYS = frozenset(
    {
        "triage.dismiss_precedent",
        "respond.review_threshold",
        "respond.monitor_threshold",
        "investigate.max_cost_per_investigation",
        "investigate.max_total_hourly_cost",
        "investigate.max_runtime_per_investigation",
    }
)

# Enforced mode rejects a number outside these; the budgets match the bounds
# the Settings card enforces (OrchestratorSettingsConfig), so an applied value
# never makes the console's next save invalid.
NUMERIC_BOUNDS: Dict[str, Tuple[float, float]] = {
    "triage.dismiss_precedent": (0.0, 1.0),
    "respond.review_threshold": (0.0, 1.0),
    "respond.monitor_threshold": (0.0, 1.0),
    "investigate.max_cost_per_investigation": (0.5, 100.0),
    "investigate.max_total_hourly_cost": (1.0, 500.0),
    "investigate.max_runtime_per_investigation": (60.0, 86400.0),
}
INTEGER_KEYS = frozenset({"investigate.max_runtime_per_investigation"})
# Keys whose value is a window "HH:MM-HH:MM" (UTC), or "" for none.
WINDOW_KEYS = frozenset({"compare.window"})
# The store the console and the applier both write the window to.
COMPARE_STORE = "model_comparison.schedule"
_WINDOW = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)-([01]?\d|2[0-3]):([0-5]\d)$")


def parse_window(value: Any) -> Optional[Tuple[int, int]]:
    """``(start, end)`` minutes past midnight UTC, None for no window.

    "" and false (YAML reads a bare ``off`` as false) are no window. Raises
    ``ValueError`` on anything else that is not "HH:MM-HH:MM" with two
    different times; an end before the start crosses midnight.
    """
    if value is None or value is False or value == "":
        return None
    match = _WINDOW.match(value.strip()) if isinstance(value, str) else None
    if match is None:
        raise ValueError(f"{value!r} is not a window HH:MM-HH:MM")
    h1, m1, h2, m2 = (int(g) for g in match.groups())
    start, end = h1 * 60 + m1, h2 * 60 + m2
    if start == end:
        raise ValueError(f"{value!r} starts and ends at the same time")
    return start, end


def window_text(value: Any) -> str:
    """The canonical form: "HH:MM-HH:MM", or "" for none. Raises as parse_window."""
    parsed = parse_window(value)
    if parsed is None:
        return ""
    return "-".join(f"{t // 60:02d}:{t % 60:02d}" for t in parsed)


# Per-workflow autonomy (#5272): ``workflows: {<id>: {tier, floor, bar,
# max_priority}}``, one managed key ``workflows.<id>`` per entry whose value is the whole entry.
WORKFLOWS = "workflows"
WORKFLOW_TIERS = ("act", "assist")
WORKFLOW_ENTRY_KEYS = ("tier", "floor", "bar", "max_priority")
# A declared cap (#5771) is one of these; ranked by SEVERITY_BANDS in the ceiling.
WORKFLOW_CAPS = ("low", "medium", "high", "critical")

# Outside tools' classes and bindings (#5811): ``tools: {<server>: {<tool>:
# {class, binding?, definition_hash?}}}``, one managed key ``tools.<server>.<tool>``
# per entry, keyed as ``core/integrations/bindings.yaml`` is.
TOOLS = "tools"
TOOL_ENTRY_KEYS = ("class", "binding", "definition_hash")

# Compose Phase procedures (#7756): ``procedures: {<workflow_id>: {<phase_id>:
# [{tool, kind, args}]}}``, one managed key ``procedures.<wid>.<phase_id>`` per
# Phase whose value is its calls, written to the ``workflow.procedures`` row.
PROCEDURES = "procedures"
PROCEDURE_CALL_KEYS = ("tool", "kind", "args")

# Enforced mode (VIGIL_INTENT_DIR): the directory holds INTENT.md and this
# marker, whose first line names the revision.
INTENT_FILE_NAME = "INTENT.md"
REVISION_FILE_NAME = "REVISION"


def declared_dir(settings: Any = None) -> Optional[Path]:
    """``VIGIL_INTENT_DIR``, or None when unset."""
    raw = (settings or get_settings()).vigil_intent_dir.strip()
    return Path(raw) if raw else None


def read_revision(directory: Path) -> Tuple[bytes, str]:
    """``<directory>/REVISION``'s bytes and the revision its first line names.

    A missing or empty marker names ``unknown``. The daemon applier hashes the
    bytes; the skills API reports the revision (#5070).
    """
    try:
        marker = (directory / REVISION_FILE_NAME).read_bytes()
    except FileNotFoundError:
        marker = b""
    lines = marker.decode("utf-8", "replace").splitlines()
    return marker, (lines[0].strip()[:200] if lines else "") or "unknown"


class IntentRejected(ValueError):
    """A declared revision that is not applied at all, and where it went wrong."""

    def __init__(self, file: str, line: Optional[int], reason: str):
        super().__init__(f"{file}:{line or 1}: {reason}")
        self.file = file
        self.line = line or 1
        self.reason = reason


@dataclass(frozen=True)
class IntentDiff:
    key: str
    declared: Any
    effective: Any
    source: str  # env | db | default
    label: str  # tighten | loosen | same


def intent_file() -> Path:
    override = get_settings().vigil_intent_path
    return Path(override) if override else DEFAULT_INTENT_FILE


def _flatten(mapping: Mapping[str, Any], prefix: str = "") -> Dict[str, Any]:
    flat: Dict[str, Any] = {}
    for name, value in mapping.items():
        key = f"{prefix}{name}"
        if isinstance(value, dict):
            flat.update(_flatten(value, f"{key}."))
        else:
            flat[key] = value
    return flat


def read_intent(path: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Declared values keyed by manifest key, or ``None`` after one warning.

    Keys the daemon has no reader for are dropped with a warning each; they
    would otherwise claim to declare something nothing enforces.
    """
    path = path or intent_file()
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("INTENT.md not read (%s): %s", path, exc)
        return None
    try:
        front, _ = split_frontmatter(content)
    except FrontmatterError as exc:
        logger.warning("INTENT.md frontmatter unreadable (%s): %s", path, exc)
        return None
    if front is None:
        logger.warning("INTENT.md has no YAML frontmatter (%s)", path)
        return None
    front = dict(front)
    front.pop(WORKFLOWS, None)  # enforced mode only (VIGIL_INTENT_DIR)
    front.pop(TOOLS, None)
    front.pop(PROCEDURES, None)
    declared = _flatten(front)
    _drop_retired(declared, path)
    for key in sorted(set(declared) - set(FIELDS_BY_KEY)):
        logger.warning("INTENT.md key %r has no reader in the daemon; ignored", key)
        declared.pop(key)
    for key in WINDOW_KEYS & set(declared):
        try:
            declared[key] = window_text(declared[key])
        except ValueError as exc:
            logger.warning("INTENT.md key %r: %s; ignored", key, exc)
            declared.pop(key)
    if not declared:
        logger.warning("INTENT.md declares no known key (%s)", path)
        return None
    return declared


def _drop_retired(declared: Dict[str, Any], where: Any) -> None:
    """Remove retired keys from ``declared``, with one warning for them all."""
    retired = sorted(RETIRED_KEYS & set(declared))
    for key in retired:
        declared.pop(key)
    if retired:
        logger.warning(
            "%s names retired key(s) %s; ignored, nothing reads them",
            where,
            ", ".join(retired),
        )


def parse_intent_strict(
    content: str,
    name: str = INTENT_FILE_NAME,
    parse_tools: Optional[Callable[[Any, Dict[str, int], str], Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """Declared values and the line each key is on, or :class:`IntentRejected`.

    Enforced mode: unlike :func:`read_intent`, an unknown key or a value of the
    wrong type rejects the whole file instead of being dropped. A retired key
    (:data:`RETIRED_KEYS`) is dropped with one warning instead. ``parse_tools``
    reads the ``tools`` section (``core.intent_tools.tools_parser``); without
    it, a section that names a tool rejects the file. It is passed in because
    the tool rules reach the ceiling and bindings, which this module must not
    import (import-linter: core.ingestion reaches core.intent).
    """
    try:
        front, _ = split_frontmatter(content)
    except FrontmatterError as exc:
        # The YAML problem alone; its own line numbers count from the block.
        problem = getattr(exc.__cause__, "problem", None)
        reason = f"invalid YAML: {problem}" if problem else str(exc)
        raise IntentRejected(name, exc.line, reason) from exc
    if front is None:
        raise IntentRejected(name, 1, "no YAML frontmatter")
    lines = frontmatter_key_lines(content)
    front = dict(front)
    workflows = _parse_workflows(front.pop(WORKFLOWS, None), lines, name)
    procedures = parse_procedures(front.pop(PROCEDURES, None), lines, name)
    section = front.pop(TOOLS, None)
    if parse_tools is not None:
        tools = parse_tools(section, lines, name)
    elif section in (None, {}):
        tools = {}
    else:
        raise IntentRejected(name, lines.get(TOOLS), "tools: read by the applier only")
    declared = _flatten(front)
    _drop_retired(declared, name)
    for key in sorted(declared, key=lambda k: lines.get(k, 0)):
        value = declared[key]
        if key not in FIELDS_BY_KEY:
            raise IntentRejected(name, lines.get(key), f"unknown key {key!r}")
        if key in WINDOW_KEYS:
            try:
                declared[key] = window_text(value)
            except ValueError as exc:
                raise IntentRejected(name, lines.get(key), f"{key}: {exc}") from None
            continue
        norm = _normalize(value)
        want = float if key in NUMERIC_KEYS else bool
        if norm is None or type(norm) is not want:
            raise IntentRejected(
                name,
                lines.get(key),
                f"{key}: {value!r} is not a {'number' if want is float else 'boolean'}",
            )
        if key in INTEGER_KEYS and not float(norm).is_integer():
            raise IntentRejected(name, lines.get(key), f"{key}: {value!r} is not whole")
        low, high = NUMERIC_BOUNDS.get(key, (norm, norm))
        if not low <= norm <= high:
            raise IntentRejected(
                name, lines.get(key), f"{key}: {value!r} is outside {low:g}..{high:g}"
            )
    declared.update(workflows)
    declared.update(tools)
    declared.update(procedures)
    return declared, {k: lines.get(k, 1) for k in declared}


def _parse_workflows(
    section: Any, lines: Dict[str, int], name: str
) -> Dict[str, Dict[str, Any]]:
    """``{"workflows.<id>": {"tier", "floor"?, "bar"?, "max_priority"?}}``, or
    :class:`IntentRejected`.

    A bad inner key or value is reported at its own line, a missing one at the
    entry's. ``floor`` is a whole number 1..100, required with ``act`` and
    refused with ``assist``. ``bar`` is a number 0..1 under either tier, carried
    only when declared; leaving it out declares no bar. ``max_priority`` is
    low, medium, high or critical under either tier, likewise carried only when
    declared.
    """
    if section is None:
        return {}
    if not isinstance(section, dict):
        raise IntentRejected(name, lines.get(WORKFLOWS), "workflows: not a mapping")
    out: Dict[str, Dict[str, Any]] = {}
    for wid, entry in section.items():
        key = f"{WORKFLOWS}.{wid}"
        at = lines.get(key)
        if not isinstance(entry, dict):
            raise IntentRejected(
                name, at, f"{key}: not a mapping of tier, floor, bar and max_priority"
            )
        for inner in entry:
            if inner not in WORKFLOW_ENTRY_KEYS:
                raise IntentRejected(
                    name, lines.get(f"{key}.{inner}", at), f"unknown key {key}.{inner}"
                )
        tier, floor, bar = entry.get("tier"), entry.get("floor"), entry.get("bar")
        if "tier" not in entry:
            raise IntentRejected(name, at, f"{key}: tier is required")
        if tier not in WORKFLOW_TIERS:
            raise IntentRejected(
                name,
                lines.get(f"{key}.tier"),
                f"{key}.tier: {tier!r} is not act or assist",
            )
        # bool is an int in Python; null, a quoted number or a flag is no bar.
        if "bar" in entry and (
            isinstance(bar, bool)
            or not isinstance(bar, (int, float))
            or not 0 <= bar <= 1
        ):
            raise IntentRejected(
                name,
                lines.get(f"{key}.bar", at),
                f"{key}.bar: {bar!r} is not a number from 0 to 1",
            )
        cap = entry.get("max_priority")
        # Exactly a level: null, a number, a list or "unknown" is refused.
        if "max_priority" in entry and (
            not isinstance(cap, str) or cap not in WORKFLOW_CAPS
        ):
            raise IntentRejected(
                name,
                lines.get(f"{key}.max_priority", at),
                f"{key}.max_priority: {cap!r} is not low, medium, high or critical",
            )
        extra = {k: entry[k] for k in ("bar", "max_priority") if k in entry}
        if tier == "assist":
            if "floor" in entry:
                raise IntentRejected(
                    name,
                    lines.get(f"{key}.floor"),
                    f"{key}.floor: assist takes no floor",
                )
            out[key] = {"tier": tier, **extra}
            continue
        if "floor" not in entry:
            raise IntentRejected(name, at, f"{key}: act needs a floor")
        # bool is an int in Python; a floor is never true or false.
        if (
            isinstance(floor, bool)
            or not isinstance(floor, int)
            or not 1 <= floor <= 100
        ):
            raise IntentRejected(
                name,
                lines.get(f"{key}.floor"),
                f"{key}.floor: {floor!r} is not a whole number from 1 to 100",
            )
        out[key] = {"tier": tier, "floor": floor, **extra}
    return out


def parse_procedures(
    section: Any, lines: Dict[str, int], name: str
) -> Dict[str, List[Dict[str, Any]]]:
    """``{"procedures.<wid>.<phase_id>": [{"tool", "kind", "args"}]}``, or
    :class:`IntentRejected`.

    A Phase's calls are a non-empty list. Each call names a ``tool`` and an
    ``args`` object; with a ``kind`` exactly one leaf of ``args`` is
    ``"{value}"`` (the opening key of that kind), with ``kind`` null or left
    out none is and every argument is a constant.
    """
    # Only json beneath: core.intent stays clear of the supervisory store.
    from core.supervisory.templates import PLACEHOLDER, leaves

    if section is None:
        return {}
    if not isinstance(section, dict):
        raise IntentRejected(name, lines.get(PROCEDURES), "procedures: not a mapping")
    out: Dict[str, List[Dict[str, Any]]] = {}
    for wid, phases in section.items():
        at = lines.get(f"{PROCEDURES}.{wid}")
        if not isinstance(wid, str) or not wid or "." in wid:
            raise IntentRejected(
                name, at, f"{PROCEDURES}.{wid}: not a workflow id (no dot)"
            )
        if not isinstance(phases, dict):
            raise IntentRejected(
                name, at, f"{PROCEDURES}.{wid}: not a mapping of Phase ids"
            )
        for phase, calls in phases.items():
            key = f"{PROCEDURES}.{wid}.{phase}"
            here = lines.get(key, at)
            if not isinstance(phase, str) or not phase:
                raise IntentRejected(name, here, f"{key}: not a Phase id")
            if not isinstance(calls, list) or not calls:
                raise IntentRejected(name, here, f"{key}: not a list of calls")
            parsed: List[Dict[str, Any]] = []
            for n, call in enumerate(calls, start=1):
                where = f"{key} call {n}"
                if not isinstance(call, dict):
                    raise IntentRejected(
                        name, here, f"{where}: not a mapping of tool, kind and args"
                    )
                for inner in call:
                    if inner not in PROCEDURE_CALL_KEYS:
                        raise IntentRejected(
                            name, here, f"{where}: unknown key {inner}"
                        )
                tool, kind, args = call.get("tool"), call.get("kind"), call.get("args")
                if not isinstance(tool, str) or not tool:
                    raise IntentRejected(name, here, f"{where}: tool is required")
                if kind is not None and (not isinstance(kind, str) or not kind):
                    raise IntentRejected(
                        name, here, f"{where}: kind {kind!r} is not a key kind or null"
                    )
                if not isinstance(args, dict):
                    raise IntentRejected(name, here, f"{where}: args is not a mapping")
                # Stored and compared as JSON: a date or a number as a key would not
                # come back the same, and the key would read as changed every revision.
                try:
                    same = json.loads(json.dumps(args)) == args
                except (TypeError, ValueError):
                    same = False
                if not same:
                    raise IntentRejected(
                        name,
                        here,
                        f"{where}: args holds a value JSON cannot carry as is "
                        "(quote dates; keys are strings)",
                    )
                holes = sum(1 for _, v in leaves(args) if v == PLACEHOLDER)
                if kind is not None and holes != 1:
                    raise IntentRejected(
                        name,
                        here,
                        f"{where}: with kind {kind}, exactly one argument is "
                        f"{PLACEHOLDER!r} (found {holes})",
                    )
                if kind is None and holes:
                    raise IntentRejected(
                        name,
                        here,
                        f"{where}: {PLACEHOLDER!r} needs a kind; with none every "
                        "argument is a constant",
                    )
                parsed.append({"tool": tool, "kind": kind, "args": args})
            out[key] = parsed
    return out


def effective_values(config: Any) -> Dict[str, Any]:
    """Walk each field's attribute path on ``config`` (a ``DaemonConfig``)."""
    values: Dict[str, Any] = {}
    for f in INTENT_FIELDS:
        target: Any = config
        for part in f.path.split("."):
            target = getattr(target, part)
        values[f.key] = target
    return values


def _normalize(value: Any) -> Any:
    """Comparable form: numbers as floats, a string as itself (window keys).

    Returns ``None`` for a value of the wrong shape (a quoted number, ``1`` for
    a boolean): YAML is loose and a typo must not become a crash or a silent
    "no difference".
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        return value
    return None


def label(rule: str, declared: Any, effective: Any) -> str:
    declared, effective = _normalize(declared), _normalize(effective)
    if declared == effective:
        return "same"
    if rule == NEUTRAL:
        return "differs"
    if rule == HIGHER_TIGHTER:
        return "tighten" if declared > effective else "loosen"
    if rule == LOWER_TIGHTER:
        return "tighten" if declared < effective else "loosen"
    raise ValueError(f"unknown tightening rule {rule!r}")


def is_workflow_key(key: str) -> bool:
    return key.startswith(f"{WORKFLOWS}.")


def is_tool_key(key: str) -> bool:
    return key.startswith(f"{TOOLS}.")


def is_procedure_key(key: str) -> bool:
    return key.startswith(f"{PROCEDURES}.")


def procedure_of_key(key: str) -> Tuple[str, str]:
    """``(workflow id, Phase id)`` of ``procedures.<wid>.<phase_id>``; a Phase id
    may hold dots, a workflow id holds none."""
    _, wid, phase = key.split(".", 2)
    return wid, phase


def tool_key(server: str, tool: str) -> str:
    return f"{TOOLS}.{server}.{tool}"


def tool_of_key(key: str) -> Tuple[str, str]:
    """``(server, tool)`` of ``tools.<server>.<tool>``; a tool name may hold dots."""
    _, server, tool = key.split(".", 2)
    return server, tool


def _entry_bar(entry: Optional[Mapping[str, Any]]) -> Optional[float]:
    """An entry's bar as a float, or None when it has none; as ``workflow_bar`` reads it."""
    bar = (entry or {}).get("bar")
    if isinstance(bar, bool) or not isinstance(bar, (int, float)) or not 0 <= bar <= 1:
        return None
    return float(bar)


def _bar_label(want: Optional[float], have: Optional[float]) -> str:
    """Higher is tighter; a missing bar is the loosest."""
    if want == have:
        return "same"
    if want is None:
        return "loosen"
    return "tighten" if have is None or want > have else "loosen"


def _cap_label(want: Any, have: Any) -> str:
    """Lower is tighter; a missing cap is the loosest (``cap_loosens``' ranking)."""
    # Not core.response.ceiling: that would pull core.federation under core.ingestion.
    from core.storage.intake_queue import SEVERITY_BANDS

    want, have = (c if c in WORKFLOW_CAPS else None for c in (want, have))
    if want == have:
        return "same"
    if want is None:
        return "loosen"
    if have is None:
        return "tighten"
    return (
        "loosen"
        if SEVERITY_BANDS.index(want) < SEVERITY_BANDS.index(have)
        else "tighten"
    )


def workflow_label(
    declared: Mapping[str, Any], stored: Optional[Mapping[str, Any]]
) -> str:
    """The one comparison of a workflow entry over the stored one (None: no entry).

    Act over anything not Act loosens; Act at a lower floor loosens and at a
    higher one tightens; Assist over anything not Assist tightens. A stored
    Assist entry's floor (kept by the floor drop) is not compared. The bar
    (higher is tighter, none is loosest) counts only under declared Act, where
    the entry loosens if any part does. Under Assist it holds nothing, so a
    differing bar there only tightens, letting the applier write it at once.
    The cap (lower is tighter, none is loosest) is compared the same way.
    """
    have = stored.get("tier") if stored else None
    want_bar, have_bar = _entry_bar(declared), _entry_bar(stored)
    cap = _cap_label(declared.get("max_priority"), (stored or {}).get("max_priority"))
    if declared.get("tier") != "act":
        same = have == "assist" and want_bar == have_bar and cap == "same"
        return "same" if same else "tighten"
    if have != "act":
        return "loosen"
    want_floor = declared.get("floor") or 0
    have_floor = stored.get("floor") if stored else None
    have_floor = have_floor if isinstance(have_floor, int) else 0
    floor = (
        "same"
        if want_floor == have_floor
        else "tighten" if want_floor > have_floor else "loosen"
    )
    parts = (floor, _bar_label(want_bar, have_bar), cap)
    if "loosen" in parts:
        return "loosen"
    return "tighten" if "tighten" in parts else "same"


def key_label(key: str, declared: Any, effective: Any) -> str:
    """:func:`label` for a scalar key, :func:`workflow_label` for ``workflows.<id>``,
    ``tools.<server>.<tool>`` is :func:`core.intent_tools.tool_label`'s."""
    if is_workflow_key(key):
        return workflow_label(declared, effective)
    return label(FIELDS_BY_KEY[key].rule, declared, effective)


def diff_intent(
    declared: Mapping[str, Any],
    effective: Mapping[str, Any],
    sources: Mapping[str, str],
    *,
    include_same: bool = False,
) -> List[IntentDiff]:
    """One row per declared key whose value differs from the effective one.

    A declared value of the wrong type for its knob is one warning and no row.
    ``include_same`` also emits the equal keys, labeled ``same``. The daemon
    log and CLI leave it off.
    """
    rows: List[IntentDiff] = []
    for f in INTENT_FIELDS:
        if f.key not in declared:
            continue
        want, have = declared[f.key], effective[f.key]
        norm_want, norm_have = _normalize(want), _normalize(have)
        if norm_want is None or type(norm_want) is not type(norm_have):
            logger.warning(
                "INTENT.md key %r: declared %r is not a %s; ignored",
                f.key,
                want,
                type(have).__name__,
            )
            continue
        if norm_want == norm_have and not include_same:
            continue
        rows.append(
            IntentDiff(
                key=f.key,
                declared=want,
                effective=have,
                source=sources.get(f.path, "default"),
                label=label(f.rule, want, have),
            )
        )
    return rows


def format_rows(rows: Sequence[IntentDiff]) -> List[str]:
    return [
        f"intent {r.key}: declared={r.declared!r} effective={r.effective!r} "
        f"source={r.source} label={r.label}"
        for r in rows
    ]
