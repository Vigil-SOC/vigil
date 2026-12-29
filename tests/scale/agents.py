"""The scale run's agents step: 10, 30 and 100 agent runs at once against a model stand-in.

The stack is tests/run_endings/stack.py's (stack.py's services plus agent-worker and
agent-serve) under the scale run's project, with Bifrost and the stand-in
(standin.py) from compose.agents.yml. The stand-in is added as an active provider
through the console's own route, which points Bifrost's `openai` provider at it, and
each hunt names it as its model (#7610). Alert investigations take it as the only
provider there is.

At each level one run in INVESTIGATE_EVERY is an alert investigation, pushed through
the daemon's /ingest with the orchestrator on and max_concurrent_agents at their
number; the rest are hunts started through POST /api/v1/agent-runs. While they run,
the orchestrator status, Postgres, Redis and docker stats are sampled; once every run
has ended, the record (agent_events, workflow_runs) gives the timings. At the top
level the daemon is restarted once with the runs live, and every run must still end
once and have opened once.
"""

from __future__ import annotations

import base64
import http.client
import json
import math
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from tests.run_endings.stack import RunEndingStack, run_id_for
from tests.scale.stack import OVERRIDE, StackFailed

LEVELS = (10, 30, 100)
INVESTIGATE_EVERY = 5  # one run in five is an alert investigation
STANDIN_MODEL = "standin"
STANDIN_DELAY_MS = 2000
STANDIN_TURNS = 6  # tool-call turns before the answer
# Workers sized to hold the top level: a few replicas, each holding many runs. The
# model-call limits are set past what the stand-in is asked for, so the figures show
# what else holds; an install sets them from its model server (docs/capacity.md).
WORKERS = 4
WORKER_ENV = {
    "VIGIL_RUN_CONCURRENCY": 25,
    "VIGIL_LLM_CONCURRENCY": 25,
    "VIGIL_LLM_RPM": 6000,
    "VIGIL_LLM_TPM": 100_000_000,
}
LEVEL_TIMEOUT_S = 600  # a level whose runs have not all ended by then reports them
BUDGET_S = 25 * 60  # every level together, so the job keeps inside its 90 minutes
SAMPLE_S = 2
# Endings the daemon's supervision writes. A run given one after the restart did not continue.
SUPERVISED = {"no_worker", "runtime_backstop", "operator_stop"}
ERRORS = {"failed", "aborted", "budget_exhausted"}


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(pct / 100 * len(ordered)) - 1)]


def spread(values: list[float]) -> dict:
    p50, p95 = percentile(values, 50), percentile(values, 95)
    return {
        "p50_ms": None if p50 is None else round(p50),
        "p95_ms": None if p95 is None else round(p95),
        "count": len(values),
    }


class AgentStack(RunEndingStack):
    PROJECT = "vigil-scale"
    OVERRIDES = (
        OVERRIDE,
        RunEndingStack.OVERRIDES[1],
        Path(__file__).with_name("compose.agents.yml"),
    )
    UP = ("backend", "soc-daemon")  # the agent services come up for their step only

    def __init__(self) -> None:
        super().__init__()
        self.env.update({
            "BIFROST_ADMIN_PASSWORD": "scalebf" + self.env["AGENT_INTERNAL_TOKEN"][-16:],
            "BIFROST_LOCAL_SHEETS": "true",
            # Nothing listens here: an Ollama on the host would be a second provider.
            "OLLAMA_URL": "http://127.0.0.1:9",
            "SCALE_STANDIN_DELAY_MS": str(STANDIN_DELAY_MS),
            "SCALE_STANDIN_TURNS": str(STANDIN_TURNS),
            "SCALE_STANDIN_MODEL": STANDIN_MODEL,
            **{k: str(v) for k, v in WORKER_ENV.items()},
        })

    def start_agents(self) -> None:
        self.compose("up", "-d", "--no-deps", "bifrost", "standin", "agent-serve")
        self.wait("Bifrost", lambda: '"healthy"' in self.compose(
            "ps", "--format", "json", "bifrost").stdout)
        self.compose("up", "-d", "--no-deps", "--scale", f"agent-worker={WORKERS}",
                     "agent-worker")
        self.wait(f"{WORKERS} agent workers", lambda: self.status().get(
            "workers_running") == WORKERS, timeout=180)

    def bifrost(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
        """Bifrost's own /api, as its admin."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port("bifrost", 8080), timeout=30)
        token = base64.b64encode(f"vigil:{self.env['BIFROST_ADMIN_PASSWORD']}".encode()).decode()
        try:
            conn.request(method, path, None if body is None else json.dumps(body), {
                "Authorization": f"Basic {token}", "Content-Type": "application/json",
            })
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", "replace")
        finally:
            conn.close()
        try:
            return resp.status, json.loads(text)
        except ValueError:
            return resp.status, {"text": text}

    def use_standin(self) -> dict:
        """The stand-in as an active, self-hosted provider: Bifrost's openai host is
        moved to it, and its calls are priced at zero rather than left unpriced.
        Returns Bifrost's openai provider settings, its limits among them."""
        # The stand-in is on the Compose network, a private address Bifrost's openai
        # provider refuses unless told (its ollama provider ships told).
        code, doc = self.bifrost("GET", "/api/providers/openai")
        if code != 200:
            raise StackFailed(f"Bifrost's openai provider: HTTP {code} {str(doc)[:300]}")
        network = {**(doc.get("network_config") or {}), "allow_private_network": True}
        code, body = self.bifrost("PUT", "/api/providers/openai", {
            **{k: doc[k] for k in ("concurrency_and_buffer_size", "proxy_config") if k in doc},
            "network_config": network,
        })
        if code >= 400:
            raise StackFailed(f"allowing Bifrost a private address: HTTP {code} {str(body)[:300]}")
        code, body = self.call("POST", "/api/llm/providers", {
            "provider_id": STANDIN_MODEL, "provider_type": "openai", "name": "Stand-in",
            "base_url": "http://standin:8000", "api_key": "standin",
            "default_model": STANDIN_MODEL, "is_default": True,
            "config": {"self_hosted": True},
        })
        if code != 201:
            raise StackFailed(f"adding the stand-in provider: HTTP {code} {str(body)[:300]}")

        # Bifrost's mirror adds a row of the same type once the key lands, and a type is
        # priced as self-hosted only when every active row of it says so.
        others: list[str] = []

        def flagged() -> bool:
            code, rows = self.call("GET", "/api/llm/providers")
            if code != 200 or not isinstance(rows, list):
                return False
            active = [r for r in rows if r["is_active"]]
            others[:] = [r["provider_id"] for r in active if r["provider_type"] != "openai"]
            if others:
                return False
            for row in active:
                if row["config"].get("self_hosted") is not True:
                    self.call("PUT", f"/api/llm/providers/{row['provider_id']}",
                              {"config": {**row["config"], "self_hosted": True}})
            return len(active) > 1 and all(r["config"].get("self_hosted") for r in active)

        try:
            self.wait("Bifrost's mirror of the stand-in, flagged self-hosted", flagged, timeout=120)
        except StackFailed:
            if others:
                raise StackFailed(f"providers other than the stand-in are active: {others}")
            raise
        # The API runs two processes and the one that took the write attests it. The
        # other reads it at start, so a restart is what makes every answer agree.
        if not self.priced_zero():
            self.compose("restart", "backend")
            self.api_port = self.port("backend", 6987)
            self.wait("the API", lambda: self.call("GET", "/api/health", auth=False)[0] == 200)
            if not self.priced_zero():
                raise StackFailed("the stand-in's calls are not priced as self-hosted")
        code, doc = self.bifrost("GET", "/api/providers/openai")
        if (doc.get("network_config") or {}).get("base_url") != "http://standin:8000":
            raise StackFailed(f"Bifrost's openai provider is not on the stand-in: {str(doc)[:300]}")
        return {k: doc.get(k) for k in ("network_config", "concurrency_and_buffer_size")}

    def priced_zero(self, reads: int = 12) -> bool:
        path = f"/internal/pricing/rates?model_id={STANDIN_MODEL}&provider_type=openai"
        for _ in range(reads):
            code, body = self.call("GET", path, bearer=self.env["AGENT_INTERNAL_TOKEN"])
            if code != 200 or not isinstance(body, dict) or body.get("source") != "zero":
                return False
        return True

    def status(self) -> dict:
        code, body = self.call("GET", "/api/orchestrator/status")
        return body if code == 200 and isinstance(body, dict) else {}

    def orchestrate(self, enabled: bool, cap: int = 1) -> None:
        code, current = self.call("GET", "/api/config/orchestrator")
        if code != 200 or not isinstance(current, dict):
            raise StackFailed(f"orchestrator settings: HTTP {code} {str(current)[:300]}")
        settings = {
            **{k: v for k, v in current.items() if k not in ("profiles", "bounds")},
            "enabled": enabled, "max_concurrent_agents": cap,
            # Each alert is its own investigation: no storm case, no second look.
            "storm_threshold": 0, "case_review_threshold": 0, "loop_interval": 10,
        }
        code, body = self.call("POST", "/api/config/orchestrator", settings)
        if code != 200:
            raise StackFailed(f"saving orchestrator settings: HTTP {code} {str(body)[:300]}")

    def redis(self, *args: str) -> str:
        return self.compose(
            "exec", "-T", "redis", "redis-cli", "--no-auth-warning",
            "-a", self.env["REDIS_PASSWORD"], *args,
        ).stdout.strip()

    def standin_stats(self) -> dict:
        out = self.compose("exec", "-T", "standin", "python", "-c", (
            "import urllib.request; "
            "print(urllib.request.urlopen('http://localhost:8000/stats').read().decode())"
        )).stdout
        return json.loads(out)


def ids_sql(ids: list[str]) -> str:
    return ", ".join(f"'{i}'" for i in ids) or "''"


def numbers(stack: AgentStack, query: str) -> list[float]:
    out = stack.sql(query)
    return [float(v) for v in out.splitlines() if v.strip()]


class Sampler:
    """The orchestrator status, Postgres, Redis and docker stats, every SAMPLE_S."""

    def __init__(self, stack: AgentStack) -> None:
        self.stack, self.began = stack, time.monotonic()
        self.samples: list[dict] = []
        self.memory: dict[str, float] = {}  # container -> peak MiB
        self.failures: list[str] = []
        self.done = threading.Event()
        self.threads = [threading.Thread(target=self.figures), threading.Thread(target=self.stats)]

    def __enter__(self) -> "Sampler":
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *_) -> None:
        self.done.set()
        for t in self.threads:
            t.join()

    def figures(self) -> None:
        while not self.done.wait(SAMPLE_S):
            try:
                status = self.stack.status()
                db, queued = self.stack.sql(
                    "SELECT (SELECT count(*) FROM pg_stat_activity), "
                    "(SELECT count(*) FROM intake_triggers WHERE state = 'queued')"
                ).split("|")
                waiting = self.stack.redis("LLEN", "bull:agent-runs:wait")
                self.samples.append({
                    "at_s": round(time.monotonic() - self.began, 1),
                    "runs_held": status.get("runs_held"),
                    "worker_queue_waiting": status.get("worker_queue_waiting"),
                    "model_call_wait_ms": (status.get("model_call_wait") or {}).get("median_ms"),
                    "held_by": status.get("held_by"),
                    "active_agents": status.get("active_agents"),
                    "db_connections": int(db),
                    "intake_queued": int(queued),
                    "redis_waiting": int(waiting),
                })
            except (StackFailed, OSError, ValueError, http.client.HTTPException) as exc:
                self.failures.append(str(exc)[:200])

    def stats(self) -> None:
        prefix = f"{self.stack.PROJECT}-"
        while not self.done.is_set():
            out = subprocess.run(
                ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"],
                capture_output=True, text=True, check=False,
            ).stdout
            for line in out.splitlines():
                name, _, usage = line.partition("\t")
                if name.startswith(prefix):
                    mib = mebibytes(usage.split("/")[0])
                    self.memory[name] = max(self.memory.get(name, 0.0), mib)
            self.done.wait(SAMPLE_S)

    def peak(self, key: str):
        values = [s[key] for s in self.samples if s.get(key) is not None]
        return max(values) if values else None


def mebibytes(text: str) -> float:
    text = text.strip()
    for unit, scale in (("GiB", 1024), ("MiB", 1), ("KiB", 1 / 1024), ("B", 1 / 1024**2)):
        if text.endswith(unit):
            return float(text[: -len(unit)]) * scale
    return 0.0


def services(memory: dict[str, float], project: str) -> dict:
    """Peak MiB per service: the largest replica, and how many there were."""
    out: dict[str, dict] = {}
    for name, mib in memory.items():
        service = name[len(project) + 1:].rsplit("-", 1)[0]
        held = out.setdefault(service, {"peak_mib": 0.0, "replicas": 0})
        held["peak_mib"] = round(max(held["peak_mib"], mib), 1)
        held["replicas"] += 1
    return dict(sorted(out.items()))


def investigation_alert(level: int, k: int, now: datetime) -> dict:
    """An alert sharing no host, user or address with anything stored, so the daemon
    opens an investigation of its own for it rather than joining a Case."""
    return {
        "finding_id": f"scale-agents-{level}-{k:03d}",
        "data_source": "scale",
        "timestamp": now.isoformat(),
        "severity": "high",
        "anomaly_score": 0.9,
        "title": f"Beaconing from agents-{level}-{k:03d}",
        "description": f"agents-{level}-{k:03d} reached one address every 60 s for an hour.",
        "entity_context": {
            "src_ip": f"10.250.{level % 256}.{k}",
            "dst_ip": f"198.51.{level % 256}.{k}",
            "hostname": f"agents-{level}-{k:03d}",
            "user": f"agents{level}x{k:03d}",
        },
        "mitre_predictions": {"T1071": 0.8},
    }


def start_hunts(stack: AgentStack, count: int, level: int) -> tuple[list[str], dict]:
    """``count`` hunts at once through POST /api/v1/agent-runs. Their run ids, and
    the starts refused, by status."""
    started: list[str] = []
    refused: dict[str, int] = {}
    lock = threading.Lock()

    def one(k: int) -> None:
        code, body = stack.call("POST", "/api/v1/agent-runs", {
            "run_kind": "hunt", "playbook": "workflow:threat-hunt", "config": "",
            "prompt": f"Hunt for command-and-control beaconing from host-{k % 5000:04d} "
                      f"(scale level {level}, hunt {k}).",
            "model": {"provider": STANDIN_MODEL, "model": STANDIN_MODEL},
        })
        with lock:
            if code == 202 and isinstance(body, dict):
                started.append(body["run_id"])
            else:
                key = f"start refused: HTTP {code} {str(body)[:80]}"
                refused[key] = refused.get(key, 0) + 1

    threads = [threading.Thread(target=one, args=(k,)) for k in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return started, refused


def until(ready, timeout: float, every: float = 3.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            if ready():
                return True
        except (StackFailed, OSError, ValueError, http.client.HTTPException):
            pass  # one failed read on a busy host is not the step failing
        time.sleep(every)
    return False


def level(stack: AgentStack, size: int, restart: bool, deadline: float) -> dict:
    investigations = max(1, size // INVESTIGATE_EVERY)
    hunts = size - investigations
    print(f"agents: {size} runs ({hunts} hunts, {investigations} investigations)", flush=True)
    stack.standin_stats()  # reads and resets the stand-in's counters
    began = time.monotonic()
    stack.orchestrate(True, investigations)
    alerts = [investigation_alert(size, k, datetime.now(timezone.utc)) for k in range(investigations)]
    restart_check: dict | None = None
    with Sampler(stack) as sampler:
        code = _ingest(stack, alerts)
        if code != 200:
            raise StackFailed(f"/ingest of the level's alerts answered {code}")
        alert_ids = ids_sql([a["finding_id"] for a in alerts])

        def launched() -> list[str]:
            out = stack.sql(
                "SELECT investigation_id FROM intake_triggers WHERE investigation_id IS NOT NULL "
                f"AND finding_id IN ({alert_ids})"
            )
            return [i for i in out.splitlines() if i]

        # The daemon launches on its next pass; the hunts start once it has, so both
        # kinds run together.
        until(lambda: len(launched()) >= investigations, 180)
        hunt_ids, refused = start_hunts(stack, hunts, size)
        run_ids: list[str] = []

        def ended() -> int:
            # Read afresh: an investigation launched late is still one of this level's.
            run_ids[:] = hunt_ids + [run_id_for(i) for i in launched()]
            return int(stack.sql(
                "SELECT count(DISTINCT run_id) FROM agent_events WHERE kind = 'terminal' "
                f"AND run_id::text IN ({ids_sql(run_ids)})"
            ))

        if restart:
            # Live and held, not queued: restart once most of the level is on a worker.
            until(lambda: (stack.status().get("runs_held") or 0) >= 0.9 * size, 120)
            held_then = stack.status().get("runs_held")
            ended_then = ended()
            print(f"agents: restarting the daemon with {held_then} runs held", flush=True)
            restarted = time.monotonic()
            stack.restart_daemon()
            restart_check = {
                "runs_held_at_restart": held_then, "ended_before": ended_then,
                "restart_s": round(time.monotonic() - restarted),
            }
        left = max(60.0, min(LEVEL_TIMEOUT_S, deadline - time.monotonic()))
        until(lambda: ended() >= len(run_ids), left, every=5)
        stack.orchestrate(False, investigations)
        done = ended()  # also settles run_ids
        unended = len(run_ids) - done
        invs = launched()
        ids = ids_sql(run_ids)
    took = time.monotonic() - began
    standin = stack.standin_stats()

    endings = {}
    for line in stack.sql(
        "SELECT payload->>'outcome', coalesce(payload->>'stop_cause', ''), count(*) "
        f"FROM agent_events WHERE kind = 'terminal' AND run_id::text IN ({ids}) GROUP BY 1, 2"
    ).splitlines():
        outcome, cause, n = line.split("|")
        endings[f"{outcome}/{cause}" if cause else outcome] = int(n)
    errors = {k: n for k, n in endings.items() if k.split("/")[0] in ERRORS}
    errors.update(refused)
    if unended:
        errors[f"not ended in {left:.0f} s"] = unended
    if len(invs) < investigations:
        errors["alert not launched as an investigation"] = investigations - len(invs)

    # A turn: from the run's opening, or its last model call, to the end of its next.
    turns = numbers(stack, (
        "SELECT ms FROM (SELECT kind, extract(epoch FROM ts - lag(ts) OVER "
        "(PARTITION BY run_id ORDER BY seq)) * 1000 AS ms FROM agent_events "
        f"WHERE kind IN ('run', 'spend') AND run_id::text IN ({ids})) t "
        "WHERE kind = 'spend' AND ms IS NOT NULL"
    ))
    # The limiter's wait on each call, summed as the status route sums it.
    waits = numbers(stack, (
        "SELECT coalesce((SELECT sum((q->>'ms')::numeric) FROM jsonb_array_elements("
        "CASE WHEN jsonb_typeof(payload->'queued') = 'array' THEN payload->'queued' "
        "ELSE '[]'::jsonb END) q WHERE jsonb_typeof(q->'ms') = 'number'), 0) "
        f"FROM agent_events WHERE kind = 'spend' AND run_id::text IN ({ids})"
    ))
    # From the run's row to its first event: the time no worker had it yet.
    worker_waits = numbers(stack, (
        "SELECT extract(epoch FROM (SELECT min(e.ts) AT TIME ZONE 'UTC' FROM agent_events e "
        "WHERE e.run_id::text = w.run_id) - w.started_at) * 1000 FROM workflow_runs w "
        f"WHERE w.run_id IN ({ids})"
    ))
    first = next((s for s in sampler.samples if s["held_by"]), None)
    out = {
        "runs": size, "hunts": hunts, "investigations": investigations,
        "investigations_launched": len(invs), "seconds": round(took),
        "runs_held_peak": sampler.peak("runs_held"),
        "turn": spread(turns),
        "model_call_wait": {**spread(waits), "status_median_peak_ms": sampler.peak("model_call_wait_ms")},
        "worker_wait": {**spread(worker_waits), "queue_peak": sampler.peak("worker_queue_waiting")},
        "db_connections_peak": sampler.peak("db_connections"),
        "queue_depth_peak": {
            "redis_agent_runs_wait": sampler.peak("redis_waiting"),
            "intake_triggers_queued": sampler.peak("intake_queued"),
        },
        "memory": services(sampler.memory, stack.PROJECT),
        "held_by_first": None if first is None else {"value": first["held_by"], "at_s": first["at_s"]},
        "held_by_seen": sorted({s["held_by"] for s in sampler.samples if s["held_by"]}),
        "endings": endings,
        "errors": errors,
        "standin": standin,
        "samples": sampler.samples,
    }
    missing = [k for k in ("runs_held_peak", "db_connections_peak") if out[k] is None]
    missing += [k for k, v in (("samples", sampler.samples), ("memory", out["memory"]),
                               ("turns", turns)) if not v]
    if missing:
        raise StackFailed(
            f"agents at {size}: a figure could not be taken ({', '.join(missing)}; "
            f"{sampler.failures[-1:] or 'no sampler errors'})"
        )
    if restart_check is not None:
        out["restart"] = check_restart(stack, run_ids, restart_check)
    print(
        f"agents: {size} runs, held peak {out['runs_held_peak']}, turn p95 "
        f"{out['turn']['p95_ms']} ms, held_by {out['held_by_first']}", flush=True,
    )
    return out


def _ingest(stack: AgentStack, alerts: list[dict]) -> int:
    conn = http.client.HTTPConnection("127.0.0.1", stack.intake_port, timeout=60)
    try:
        conn.request("POST", "/ingest", json.dumps(alerts), {
            "Authorization": f"Bearer {stack.webhook_token}", "Content-Type": "application/json",
        })
        return conn.getresponse().status
    finally:
        conn.close()


def check_restart(stack: AgentStack, run_ids: list[str], seen: dict) -> dict:
    """Scenario 3 of tests/run_endings at load: every run ended once and opened once,
    and none was ended by the daemon's supervision instead of its worker."""
    twice, unended, ended_by_daemon = [], [], []
    for rid in run_ids:
        look = stack.look_run(rid)
        if look["opened"] != 1:
            twice.append(rid)
        if look["terminals"] != 1:
            unended.append(rid)
        if (look["terminal"] or {}).get("stop_cause") in SUPERVISED:
            ended_by_daemon.append(rid)
    return {
        **seen,
        "runs": len(run_ids),
        "opened_not_once": len(twice),
        "terminals_not_one": len(unended),
        "ended_by_daemon": len(ended_by_daemon),
        "held": not (twice or unended or ended_by_daemon),
    }


def measure_agents(stack: AgentStack) -> dict:
    # The intake step leaves its alerts queued, offered to an orchestrator that was off.
    # Turned on, it would work through them first, so they are taken out of the queue.
    stack.sql(
        "UPDATE intake_triggers SET state = 'expired', reason = 'scale_run_cleared', "
        "decided_at = timezone('utc', now()) WHERE state = 'queued'"
    )
    stack.start_agents()
    gateway = stack.use_standin()
    deadline = time.monotonic() + BUDGET_S
    levels = [level(stack, size, size == LEVELS[-1], deadline) for size in LEVELS]
    return {
        "model": f"stand-in, {STANDIN_DELAY_MS} ms",
        "standin": {"delay_ms": STANDIN_DELAY_MS, "tool_turns": STANDIN_TURNS},
        "workers": {"replicas": WORKERS, "per_worker": WORKER_ENV},
        "bifrost_openai": gateway,
        "investigate_every": INVESTIGATE_EVERY,
        "levels": levels,
    }
