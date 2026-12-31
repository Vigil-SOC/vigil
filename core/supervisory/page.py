"""The Supervisory model page as one read: what ``GET /api/supervisory`` and the
``/mcp`` tool ``get_supervisory`` both return.
"""

from __future__ import annotations

from typing import Any

from core.daemon_config import DaemonConfig
from core.model_assignment import split_effort, split_model
from core.orchestrator_settings import OrchestratorSettingsConfig
from core.response.config import applied_intent
from core.supervisory import medic_hold, store, worker
from core.supervisory.failures import failures
from core.supervisory.feedback import feedback
from core.supervisory.settings import settings


def page(
    may_change_models: bool,
    may_save_agents: bool = False,
    binding: store.BindingCheck | None = None,
) -> dict[str, Any]:
    """Its status, suggestions, held cards, history, the settings it watches,
    and what each check that counts a model's work counted under the model in
    force (``coverage``), and each compose Phase's procedure standing
    (``procedures``).

    ``may_change_models``: the reader holds platform.write, which applying or
    undoing a model change needs on top of ai_autonomy.write.
    ``may_save_agents``: the reader holds automation.write, which taking a need
    out of an operator agent, or putting it back, needs. ``binding``: why the
    binding save would refuse a ``facts.<tool>`` card for the reader.
    """
    from core.supervisory import tool_record
    from core.supervisory.checks import agent_needs

    read = feedback()
    # One INTENT.md read for the settings list and every card and undo checked against it.
    applied = applied_intent(fresh=True)
    config = DaemonConfig.from_env()
    watched = settings(applied, config, may_change_models)
    # An agent's needs are checked as a setting is, but are not one the page lists.
    agents = agent_needs.current(store.keys_with(store.AGENT_NEED), may_save_agents)
    coverage = worker.coverage()
    stored = store.read(
        {**{row["key"]: row for row in watched}, **agents},
        applied,
        validator(config.orchestrator),
        binding,
        coverage,
    )
    held_by = medic_hold.open_related()
    return {
        "status": {
            **worker.status(held_by),
            "history_days": read["history_days"],
            "functions_watched": len(read["functions"]),
            "medic_open_related": held_by,
        },
        "functions": read["functions"],
        "suggestions": stored["suggestions"],
        "held": stored["held"],
        "held_back": stored["held_back"],
        "failures": failures(),
        "history": stored["history"],
        "track_record": _track_record(stored["track_record"]),
        "coverage": _coverage(coverage),
        # Each compose Phase's procedure standing, as the tool record shows it.
        "procedures": tool_record.standings(),
        "settings": watched,
        "learns_from": {"days": read["history_days"], "items": read["learns_from"]},
    }


def _track_record(counted: dict[str, dict[str, int]]) -> list[dict[str, Any]]:
    """Each registered check's followed-up predictions: held, missed and not
    enough to tell. A check that has never predicted says so, with no counts."""
    names = worker.registered() + sorted(set(counted) - set(worker.registered()))
    return [
        (
            {"check": name, "makes_predictions": True, **counted[name]}
            if name in counted
            else {"check": name, "makes_predictions": False}
        )
        for name in names
    ]


def _coverage(record: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Each covered check's last count under the model in force: ``enough`` at
    its floor, else ``not_enough`` (not enough under the current model yet). A
    per-subject floor is enough when one subject reaches it."""
    out = []
    for name in worker.registered() + sorted(set(record) - set(worker.registered())):
        entry = record.get(name)
        if entry is None:
            continue
        subjects = entry.get("subjects")
        counts = [s["counted"] for s in subjects.values()] if subjects else []
        best = max(counts, default=0) if subjects is not None else entry["counted"]
        reached = entry["model"] is not None and best >= entry["floor"]
        out.append(
            {"check": name, **entry, "state": "enough" if reached else "not_enough"}
        )
    return out


def validator(effective=None) -> store.Validate:
    """A check, for one page read, of whether the write path would take a value:
    for an investigate.* key the orchestrator model's bounds and types, with every
    other field as it is now; for a model.* key, that it names a provider that
    exists and is active."""
    effective = effective or DaemonConfig.from_env().orchestrator
    base = orchestrator_fields(effective)
    providers: dict[str, Any] = {}

    def validate(key: str, value: str) -> str | None:
        if key.startswith("model."):
            return _provider_refusal(value, providers)
        if not key.startswith("investigate."):
            return None
        field = key.removeprefix("investigate.")
        data = dict(base)
        try:
            data[field] = flag(value) if field == "enabled" else value
            OrchestratorSettingsConfig(**data)
        except ValueError as exc:
            return first_error(exc)
        return None

    return validate


def orchestrator_fields(effective) -> dict[str, Any]:
    """The orchestrator row's fields from the effective values, so a write that
    changes one key keeps env-set values rather than the model's defaults."""
    return {
        name: getattr(effective, name)
        for name in OrchestratorSettingsConfig.model_fields
        if hasattr(effective, name)
    }


def _provider_refusal(value: str, seen: dict[str, Any]) -> str | None:
    """Why an assignment to ``value`` would be refused for its provider, or None."""
    from core.storage.models import LLMProviderConfig
    from core.storage.unit_of_work import unit_of_work

    provider_id, model_id = split_model(split_effort(value)[0])
    if not provider_id or not model_id:
        return f"{value} does not name a provider and a model"
    if provider_id not in seen:
        with unit_of_work() as session:
            row = session.get(LLMProviderConfig, provider_id)
            seen[provider_id] = None if row is None else bool(row.is_active)
    active = seen[provider_id]
    if active is None:
        return f"Provider {provider_id} no longer exists"
    if not active:
        return f"Provider {provider_id} is not active"
    return None


def first_error(exc: ValueError) -> str:
    errors = getattr(exc, "errors", None)
    if callable(errors):
        first = (errors() or [{}])[0]
        where = ".".join(str(p) for p in first.get("loc", ()))
        return (
            f"{where}: {first.get('msg', exc)}" if where else str(first.get("msg", exc))
        )
    return str(exc)


def flag(value: str) -> bool:
    if value in ("on", "true"):
        return True
    if value in ("off", "false"):
        return False
    raise ValueError(f"{value} is not on or off")
