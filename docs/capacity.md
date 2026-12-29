# Agent capacity

How many agent runs one Vigil install holds at once, how long a turn takes while it does, and which limit holds runs back first. The figures come from the weekly scale run ([`tests/scale/`](../tests/scale/), [`scale-weekly.yml`](../.github/workflows/scale-weekly.yml)), which drives 10, 30 and 100 runs at once against a model stand-in. This page is updated from one of those runs by a pull request; the workflow itself never writes it.

## What the totals are

Every limit on an agent run is held per process, so an install's total is the per-process setting times the replicas:

| Setting | Per process | Install total |
| --- | --- | --- |
| `VIGIL_RUN_CONCURRENCY` (Helm `agentWorker.runConcurrency`), default 4 | Runs one agent worker drives at once | × agent-worker replicas |
| `VIGIL_LLM_CONCURRENCY` (Helm `agentWorker.llm.concurrency`), default 4 | Model calls one agent process has in flight | × agent-worker replicas, plus agent-serve's own |
| `VIGIL_LLM_RPM`, `VIGIL_LLM_TPM` (Helm `agentWorker.llm.rpm`, `.tpm`), default 500 and 400,000 | Requests and tokens per minute one agent process sends | × replicas, as above |
| `max_concurrent_agents` (Settings › Orchestrator), 1 to 100 | Alert investigations the daemon starts at once | One daemon per install |

A run past the workers' total waits in the run queue for a free slot; it does not fail. Hunts a person starts count against the workers' total but not against `max_concurrent_agents`, which counts only what the daemon starts.

Two other paths call the model with limits of their own, not these:

- **Chat** runs in agent-serve. Each agent-serve process takes its own limiter from the same three `VIGIL_LLM_*` settings: on Compose it gets the workers' values (one `x-agent-env`), on Helm it keeps the defaults unless you set them in `agentServe.extraEnv`.
- **Triage** runs in llm-worker, held to `LLM_MAX_CONCURRENT` (default 5) calls per llm-worker replica.

`GET /api/orchestrator/status` (also the console's orchestrator status, Medic, and the `/mcp` capacity tool) reports the runs held now (`runs_held`), what the running workers can hold (`worker_capacity`), start jobs no worker has taken (`worker_queue_waiting`), the recent wait for a model call (`model_call_wait`), and which limit is holding runs back (`held_by`: `model_calls`, `workers`, `slots`, `budget`, or null).

## Against a local model server

Size `VIGIL_LLM_CONCURRENCY` to what the model server answers at once, not to the runs you want. With Ollama that is `OLLAMA_NUM_PARALLEL`: keep every process's model calls together within it,

```
VIGIL_LLM_CONCURRENCY × agent-worker replicas
  + VIGIL_LLM_CONCURRENCY × agent-serve replicas   (chat)
  + LLM_MAX_CONCURRENT × llm-worker replicas       (triage)
  ≤ OLLAMA_NUM_PARALLEL
```

A call past it waits inside the model server, where Vigil cannot see it, and counts against the call's timeout. A call held by Vigil's own limiter waits in the open: it shows as `model_call_wait` and `held_by: model_calls`, and the run's wall-time budget excuses it. Raise `VIGIL_RUN_CONCURRENCY` to hold more runs at once; runs past the model server's parallelism then take turns at the limiter. `VIGIL_LLM_RPM` and `VIGIL_LLM_TPM` exist for a provider's rate limits, and a local server that has none can set them high.

## Reference figures, with the stand-in

One run of `python -m tests.scale.run --out scale-out --budget-minutes 5` on Vigil 1.4.0 at `28325b265`, 2026-12-29: one GCP VM, 16 vCPUs (AMD EPYC 7B12) and 62.8 GiB, with every service and the load on that one host, and 100,000 findings and 5,000 cases stored. The model is the stand-in (`tests/scale/standin.py`) behind the real Bifrost: every call answered after 2,000 ms, six tool-call turns before a run's answer. One run in five is an alert investigation through intake, the rest hunts started through `POST /api/v1/agent-runs`.

Workers: 4 replicas, each with `VIGIL_RUN_CONCURRENCY=25` (100 runs in all), and the model-call limits set above anything the stand-in is asked for (`VIGIL_LLM_CONCURRENCY=25`, `VIGIL_LLM_RPM=6000`, `VIGIL_LLM_TPM=100000000`), so the figures show what holds once the model does not. Bifrost's `openai` provider allowed 1,000 calls at once.

| Runs at once | Held at peak | Turn, p50 / p95 | Wait for a model call, p50 / p95 | Wait for a worker, p50 / p95 | Ended with an error | Model calls at once | DB connections | First limit that held |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 10 | 10 | 2.2 s / 2.8 s | 0 / 1 ms | 0.5 s / 0.6 s | 0 | 10 | 48 | none |
| 30 | 30 | 2.2 s / 4.0 s | 0 / 1 ms | 1.2 s / 1.4 s | 0 | 30 | 66 | none |
| 100 | 100 | 3.9 s / 9.0 s | 0 / 1 ms | 4.6 s / 5.4 s | 0 | 89 | 79 | none |

A turn runs from a run's opening, or its last model call, to the end of its next, so it includes the tool calls between; the wait for a worker runs from the run's row to its first event. No start job waited in the run queue at any level.

What this says:

- **One install held 100 runs** with these settings, and no run ended with an error: every hunt completed, and every investigation ended `data_starved`, which is right for a model that looks at nothing.
- **`held_by` stayed null throughout.** The worker limiter never made a call wait, no start job waited for a worker, and the daemon's slots and budget were never full. Yet at 100 runs the turn's p95 grew to 9 s against the stand-in's 2 s. The model calls did not wait, so that time was spent outside them, in the tool calls to the backend (whose API step in the same run held about 25 `/api/v1` requests a second), and the start path grew too (4.6 s from row to first event). Neither is a limit `held_by` names.
- **Memory at 100 runs**, the peak of each: backend 617 MiB, soc-daemon 704 MiB (209 MiB at 30 runs, before the restart), Postgres 459 MiB, Bifrost 263 MiB, each agent worker 131 MiB, agent-serve 88 MiB.
- **A daemon restart with 100 runs live** ended none of them: it was back in 9 s, and every run ended once and opened once.

These are one machine's numbers with the load beside the services. A shared CI runner gives smaller ones and they move from week to week; the weekly run's `summary.md` has the current figures.

## Figures with a real local model

None yet. Nobody has run the agents step against a real local model; figures go here, with the model, the server, its parallel setting and the hardware, once someone does.
