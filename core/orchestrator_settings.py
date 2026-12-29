"""The orchestrator settings a person can save, with their bounds.

Here, not in the config router, so the supervisory page read
(:mod:`core.supervisory.page`) can check a value against them too.
"""

from pydantic import BaseModel, Field

# stale_threshold bounds a run no worker has taken, and is the grace past a run's runtime
# limit before the supervisor ends it. It must clear the
# 60 s lease a worker's claim lasts plus the 30 s sweep that reclaims a lapsed one
# (services/agent/core/leases.ts), or a run that is only between claims reads as
# unheld. Two minutes, on the setting's 60 s step.
STALE_THRESHOLD_FLOOR = 120

# The unclaimed alarm timer (#7018): minutes a new owner has to acknowledge a
# handover before its hander (or the team) is told. 0 turns the reminder off.
ALARM_MINUTES_DEFAULT = 30


class OrchestratorSettingsConfig(BaseModel):
    """Orchestrator configuration for autonomous investigations.

    The ``ge``/``le`` bounds are the one source: POST enforces them and GET
    serves them (with ``step``) as ``bounds``. 0 is not "unlimited" to the
    daemon (``_running() >= max_concurrent_agents``), it is the tightest cap.
    """

    # Opt-in; also feeds ORCHESTRATOR_DEFAULTS. Matches GET /api/orchestrator/status,
    # which already defaults False.
    enabled: bool = False
    dry_run: bool = False
    max_concurrent_agents: int = Field(3, ge=1, le=100, json_schema_extra={"step": 1})
    max_iterations_per_agent: int = Field(
        50, ge=1, le=500, json_schema_extra={"step": 1}
    )
    max_runtime_per_investigation: int = Field(
        3600, ge=60, le=86400, json_schema_extra={"step": 60}
    )
    max_cost_per_investigation: float = Field(
        5.0, ge=0.5, le=100, json_schema_extra={"step": 0.5}
    )
    max_total_hourly_cost: float = Field(
        20.0, ge=1, le=10000, json_schema_extra={"step": 1}
    )
    loop_interval: int = Field(60, ge=10, le=600, json_schema_extra={"step": 10})
    stale_threshold: int = Field(
        300, ge=STALE_THRESHOLD_FLOOR, le=86400, json_schema_extra={"step": 60}
    )
    # Findings of one detection per UTC hour that launch alone; 0 turns storms off.
    storm_threshold: int = Field(20, ge=0, le=1000, json_schema_extra={"step": 1})
    # Alerts since a Case's last run that, once the Case has doubled, queue
    # another look; 0 turns it off.
    case_review_threshold: int = Field(50, ge=0, le=1000, json_schema_extra={"step": 1})
    # Up to a week; a change applies to handovers already waiting.
    unclaimed_alarm_minutes: int = Field(
        ALARM_MINUTES_DEFAULT, ge=0, le=10080, json_schema_extra={"step": 1}
    )
    workdir_base: str = Field("data/investigations", min_length=1)


def unclaimed_alarm_minutes(session) -> int:
    """The saved unclaimed alarm timer in minutes, else its default."""
    from core.storage.models import SystemConfig

    row = session.get(SystemConfig, "orchestrator.settings")
    value = (
        row.value.get("unclaimed_alarm_minutes")
        if row and isinstance(row.value, dict)
        else None
    )
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return ALARM_MINUTES_DEFAULT
