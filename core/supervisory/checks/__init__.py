"""The checks the supervisory model's worker runs. Importing this package registers them."""

from core.supervisory import worker
from core.supervisory.checks import (
    agent_needs,
    limits,
    model_check,
    procedures,
    review_threshold,
    run_start,
)

worker.register("review_threshold", review_threshold.check)
worker.register("investigation_limits", limits.check)
worker.register("model_check", model_check.check)
worker.register("agent_needs", agent_needs.check)
worker.register("run_start", run_start.check)
worker.register("procedures", procedures.check)
