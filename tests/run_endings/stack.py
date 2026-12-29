"""The stack the run-endings check runs on, and the state it builds in it.

tests/scale/stack.py's stack (real backend, soc-daemon, Postgres and Redis, auth on),
under its own Compose project with agent-worker and agent-serve added. A run is
never started: ``seed`` writes the rows a run leaves in each store, ``seal`` writes
a worker's terminal into the record, and the scenarios then ask the code under test
to act on them. Nothing here calls a model.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from tests.scale.stack import OVERRIDE, Stack

# core/agents/projections.py RUNS: an investigation's run is uuid5 of its id.
RUNS = uuid.UUID("6ba7b813-9dad-11d1-80b4-00c04fd430c8")
KIND = "compose"  # the run kind with the smallest record a projection can fold


def run_id_for(inv: str) -> str:
    return str(uuid.uuid5(RUNS, inv))


class RunEndingStack(Stack):
    PROJECT = "vigil-runend"
    OVERRIDES = (OVERRIDE, Path(__file__).with_name("compose.run_endings.yml"))
    IMAGES = ("backend", "daemon", "agent")
    BUILD = ("backend", "soc-daemon", "agent-shell")  # agent-shell builds the agent image
    UP = ("backend", "soc-daemon", "agent-serve", "agent-worker")

    def __init__(self) -> None:
        super().__init__()
        self.env["VIGIL_AGENT_IMAGE"] = f"{self.PROJECT}-agent:local"
        # The one secret backend, daemon and agent share for the /internal and read routes.
        self.env["AGENT_INTERNAL_TOKEN"] = "runend" + uuid.uuid4().hex

    # ---- the daemon's live settings ----------------------------------------

    def tune(self, loop_interval: int = 10, stale_threshold: int = 120) -> None:
        """The floors, which the daemon reads live: a pass every loop_interval/2 s."""
        value = json.dumps({
            "enabled": False,  # nothing launches; supervision runs either way
            "loop_interval": loop_interval, "stale_threshold": stale_threshold,
        })
        self.sql(
            "INSERT INTO system_config (key, value) "
            f"VALUES ('orchestrator.settings', '{value}') "
            "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        )

    # ---- state, written directly -------------------------------------------

    def seed(
        self, inv: str, held: bool = False, opened: bool = True, age_s: int = 900,
    ) -> str:
        """One live run, in every store a run leaves rows in; returns its run id.

        ``opened``: the record holds the run's opening event, so its projection is
        a run in progress. ``held``: a worker's lease on it runs for another hour.
        Neither: a run no worker took, started ``age_s`` ago.
        """
        rid = run_id_for(inv)
        ago = f"timezone('utc', now()) - interval '{age_s} seconds'"
        statements = [
            "INSERT INTO workflow_runs (run_id, workflow_id, workflow_source, "
            "workflow_name, status, triggered_by, trigger_context, started_at) "
            f"VALUES ('{rid}', 'agent-run-{KIND}', 'agent', 'run-endings', 'running', "
            f"'run-endings', '{{\"run_kind\": \"{KIND}\", \"investigation_id\": \"{inv}\"}}', {ago})",
            "INSERT INTO investigations (investigation_id, workflow_id, trigger_type, "
            "trigger_ids, status, workdir, current_step, total_steps, iteration_count, "
            "max_iterations, input_tokens, output_tokens, cost_usd, max_cost_usd, "
            "priority, created_at, started_at, max_runtime_seconds, error_count) "
            f"VALUES ('{inv}', 'agent-run-{KIND}', 'manual', '[]', 'executing', "
            f"'data/investigations/{inv}', 0, 1, 0, 10, 0, 0, 0, 5, 'medium', "
            f"{ago}, {ago}, 1800, 0)",
        ]
        if opened:
            statements.append(
                "INSERT INTO agent_events (run_id, seq, ts, run_kind, kind, payload, "
                f"schema_version) VALUES ('{rid}', 0, now() - interval '{age_s} seconds', "
                f"'{KIND}', 'run', '{{\"run_kind\": \"{KIND}\"}}', 1)"
            )
        if held:
            statements.append(
                "INSERT INTO agent_run_leases (run_id, run_kind, owner, claim_until) "
                f"VALUES ('{rid}', '{KIND}', 'run-endings-seed', now() + interval '1 hour')"
            )
        self.sql("; ".join(statements))
        return rid

    def seed_run(
        self, name: str, kind: str = KIND, held: bool = False, opened: bool = True,
        age_s: int = 900, investigation: str | None = None,
        max_wall_ms: int | None = None,
    ) -> str:
        """One live run with a ``workflow_runs`` row and no investigation of its own:
        a hunt, say. ``investigation`` is the one it carries in its context, as a
        shadow run carries its investigation's; ``max_wall_ms`` is the wall budget its
        record grants. Returns its run id (``run_id_for(name)``)."""
        rid = run_id_for(name)
        ago = f"timezone('utc', now()) - interval '{age_s} seconds'"
        context = {"run_kind": kind}
        if investigation:
            context["investigation_id"] = investigation
        payload = {"run_kind": kind}
        if max_wall_ms:
            payload["budgets"] = {"max_wall_ms": max_wall_ms}
        statements = [
            "INSERT INTO workflow_runs (run_id, workflow_id, workflow_source, "
            "workflow_name, status, triggered_by, trigger_context, started_at) "
            f"VALUES ('{rid}', 'agent-run-{kind}', 'agent', 'run-endings', 'running', "
            f"'run-endings', '{json.dumps(context)}', {ago})",
        ]
        if opened:
            statements.append(
                "INSERT INTO agent_events (run_id, seq, ts, run_kind, kind, payload, "
                f"schema_version) VALUES ('{rid}', 0, now() - interval '{age_s} seconds', "
                f"'{kind}', 'run', '{json.dumps(payload)}', 1)"
            )
        if held:
            statements.append(
                "INSERT INTO agent_run_leases (run_id, run_kind, owner, claim_until) "
                f"VALUES ('{rid}', '{kind}', 'run-endings-seed', now() + interval '1 hour')"
            )
        self.sql("; ".join(statements))
        return rid

    def seal(self, inv: str, outcome: str, reason: str, summary: str = "") -> None:
        """A worker's terminal in the record, three minutes old (past the delivery
        grace), the lease released as the worker releases it. The rows stay as they are."""
        rid = run_id_for(inv)
        payload = json.dumps({"outcome": outcome, "reason": reason, "summary": summary})
        self.sql(
            "INSERT INTO agent_events (run_id, seq, ts, run_kind, kind, payload, "
            f"schema_version) SELECT '{rid}', coalesce(max(seq), -1) + 1, "
            f"now() - interval '3 minutes', '{KIND}', 'terminal', '{payload}', 1 "
            f"FROM agent_events WHERE run_id = '{rid}'; "
            f"DELETE FROM agent_run_leases WHERE run_id = '{rid}'"
        )

    def release(self, inv: str) -> None:
        self.sql(f"DELETE FROM agent_run_leases WHERE run_id = '{run_id_for(inv)}'")

    # ---- what every store says ---------------------------------------------

    def look(self, inv: str) -> dict:
        """The run as each store holds it, in one read."""
        return self.look_run(run_id_for(inv), inv)

    def look_run(self, rid: str, inv: str | None = None) -> dict:
        """The same for a run by its id; ``inv`` is the investigation it belongs to."""
        out = self.sql(
            "SELECT row_to_json(t) FROM ("
            f"SELECT (SELECT count(*) FROM agent_events WHERE run_id = '{rid}' "
            "          AND kind = 'terminal') AS terminals, "
            f"  (SELECT count(*) FROM agent_events WHERE run_id = '{rid}') AS events, "
            # A run's opening event: more than one is a run that started twice.
            f"  (SELECT count(*) FROM agent_events WHERE run_id = '{rid}' "
            "          AND kind = 'run') AS opened, "
            f"  (SELECT payload FROM agent_events WHERE run_id = '{rid}' "
            "          AND kind = 'terminal' ORDER BY seq LIMIT 1) AS terminal, "
            f"  (SELECT row_to_json(w) FROM (SELECT * FROM workflow_runs "
            f"          WHERE run_id = '{rid}') w) AS run, "
            f"  (SELECT row_to_json(i) FROM (SELECT status, completed_at, last_activity_at FROM "
            f"          investigations WHERE investigation_id = '{inv}') i) AS investigation"
            ") t"
        )
        return json.loads(out)
