# Telemetry

Vigil emits OpenTelemetry traces and metrics. This page is the schema a
collector, a dashboard or a headless client can rely on.

## Turning it on

Export runs if and only if `OTEL_EXPORTER_OTLP_ENDPOINT` is set to a non-empty
value (an OTLP/gRPC address such as `http://localhost:4317`). The same test is
made by the Python processes (`core/telemetry.py`) and the agent layer
(`services/agent/core/tracing.ts`). Empty or unset, no process opens a
connection to a collector and every span is a no-op. There is no other switch.

- `./start.sh --all` or `./start.sh --with otel-collector` starts the bundled
  collector and sets the endpoint to `http://localhost:4317` when you left it
  empty. A value you set in `.env` or the shell wins.
- Compose passes `OTEL_EXPORTER_OTLP_ENDPOINT` through to its services, empty by
  default. Inside the Compose network the collector is `http://otel-collector:4317`.
- Helm ships `config.OTEL_EXPORTER_OTLP_ENDPOINT: ""`. `otelCollector.enabled`
  points it at the in-chart collector.

Metrics do not depend on the endpoint. Every Python process installs a
Prometheus reader, so `GET /metrics` on the backend (with the metrics token)
and the daemon's `:9090` listener serve Vigil's instruments (`vigil_llm_*`,
`vigil_runs_*`, and the rest) either way. With an endpoint set, the same
instruments are also pushed over OTLP, which is how the llm-worker, which has
no HTTP port, reaches the collector's Prometheus exporter.

`OTEL_TRACES_SAMPLER` and `OTEL_TRACES_SAMPLER_ARG` are read by the SDKs as
usual. When Sentry is configured and an endpoint is set, Sentry's own tracing
is turned off so a request is not traced twice.

## Services

`service.name` on each process's resource, beside `service.version`
(`RELEASE_VERSION`) and `deployment.environment` (`ENVIRONMENT`):

| `service.name`       | Process                                     |
|----------------------|---------------------------------------------|
| `vigil-backend`      | API (`services/api`)                        |
| `vigil-daemon`       | SOC daemon (`services/daemon`)              |
| `vigil-llm-worker`   | ARQ LLM worker (`services/worker`)          |
| `vigil-agent-worker` | Agent run worker (`services/agent/worker.ts`) |
| `vigil-agent-serve`  | Agent chat server (`services/agent/serve.ts`) |

Trace context crosses processes as W3C `traceparent`: on the run job (so a
run's spans continue the request that started it), on tool calls from the agent
layer back to the backend, and on llm-worker jobs. It also leaves Vigil: on
each model call to the gateway (headers of the `chat` span's request) and on
each MCP `tools/call` (`params._meta`, written by the MCP SDK from its own
`MCP send tools/call` span, which nests under `mcp.call_tool`). None of it is
sent when no endpoint is set.

## Spans

Names and attributes follow the OpenTelemetry GenAI semantic conventions where
one applies.

| Span name                 | Where                       | Kind     | What it covers |
|---------------------------|-----------------------------|----------|----------------|
| `invoke_agent <run_kind>` | agent worker                | internal | One run job: a start, or a resume after a park. The run's root span. |
| `invoke_agent chat`       | agent serve                 | server   | One console chat turn. |
| `invoke_agent narrate`    | agent serve                 | server   | Writing a run's narrative. |
| `chat <model>`            | agent worker and serve      | client   | One model call, including time queued behind the rate limiter (an `admitted` event marks the end of the wait). |
| `execute_tool <tool id>`  | agent worker and serve      | internal | One tool call, local or remote. |
| `mcp.call_tool`           | backend (MCP client)        | client   | The backend's call to an MCP server, under the `execute_tool` span that asked for it. The MCP SDK's own `MCP send tools/call` span nests under it. |
| `investigation`           | daemon                      | internal | One daemon investigation. |
| `llm_worker.execute`      | llm-worker                  | consumer | One queued LLM job. |

A run parked on an approval resumes as a second job, hours later: it gets its
own `invoke_agent` span in its own trace. `vigil.run_id` ties the two together.

A run job that leaves its run ended `failed` marks its `invoke_agent` span as an
error, even when nothing threw, with `vigil.run.outcome` and, when a model call
stopped the run, `vigil.run.stop_cause`. Each limiter retry of a model call is a
`retry` event on its `chat` span, with `vigil.retry.attempt`,
`vigil.retry.backoff_ms`, `http.response.status_code` (when the provider gave
one) and `error.message`.
`vigil.limiter.queued_ms` on a `chat` span is how long that request waited behind
the limiter's concurrency gate and rate buckets before it was sent (backoff between
retries is not included). The same wait rides on the call's `spend` event as
`queued` and is excused from the run's `max_wall_ms`.

The code-made searches of a root-cause trace (`root_cause` runs) go through the
same `execute_tool` span but carry no `gen_ai.tool.call.id`: they are journaled
after the call, under an id minted there.

### GenAI attributes

| Attribute                         | On |
|-----------------------------------|----|
| `gen_ai.operation.name`           | `invoke_agent`, `chat`, `execute_tool` spans |
| `gen_ai.agent.name`               | `invoke_agent`: the run kind, or `chat` / `narrate` |
| `gen_ai.agent.id`                 | `invoke_agent chat` and `execute_tool`, when the call names an agent |
| `gen_ai.provider.name`            | `chat` |
| `gen_ai.request.model`            | `chat`, `llm_worker.execute` |
| `gen_ai.response.model`           | `chat` |
| `gen_ai.response.finish_reasons`  | `chat` |
| `gen_ai.usage.input_tokens`       | `chat` |
| `gen_ai.usage.output_tokens`      | `chat` |
| `gen_ai.tool.name`                | `execute_tool`, `mcp.call_tool` |
| `gen_ai.tool.call.id`             | `execute_tool`: the `call_id` of the call in the run's ledger |
| `gen_ai.system`                   | `llm_worker.execute` |

### Vigil attributes

| Attribute               | On | Value |
|-------------------------|----|-------|
| `vigil.run_id`          | `invoke_agent` | The run's id. |
| `vigil.job.reason`      | `invoke_agent <run_kind>` | `start` or `resume`. |
| `vigil.case_id`         | `invoke_agent <run_kind>` | The case the run was started on. Absent when it was started on none. |
| `vigil.workflow_id`     | `invoke_agent <run_kind>` | The workflow definition the run executes (`workflow:<id>` without the prefix). Absent for a run started from a playbook file. |
| `vigil.tool.name`       | `mcp.call_tool` | The MCP tool. |
| `vigil.tool.input_size` | `mcp.call_tool` | Bytes of JSON arguments. |
| `vigil.tool.output_size`| `mcp.call_tool` | Bytes of JSON result. |
| `vigil.tool.duration_ms`| `mcp.call_tool` | Time inside the call. |
| `vigil.tool.success`    | `mcp.call_tool` | Whether the call succeeded. |
| `vigil.investigation.*` | `investigation` | `id`, `workflow_id`, `trigger_type`, `priority`, `finding_count`. |

### MCP attributes

On `mcp.call_tool`, after the OpenTelemetry MCP conventions:

| Attribute         | Value | Joins to |
|-------------------|-------|----------|
| `mcp.server.name` | The catalog entry. | Settings › MCP servers. |
| `mcp.transport`   | `streamable-http` or `stdio`. | |
| `mcp.method.name` | `tools/call`. | The server's or a gateway's span for the request. |
| `gen_ai.tool.name`| The MCP tool. | The server's `tools/call` span. |
| `server.address`, `server.port` | The remote server's host and port, or the MCP runner's for a server run there. The scheme's default port when the URL names none. HTTP only. | The server or gateway's own records, by host. |
| `mcp.session.id`  | The server's `mcp-session-id` header for the session that carried the call; new on each reconnect. HTTP only, and only when the server issues one. | The server's or gateway's session log. |

## Joining a span to a run, a case and the trail

`vigil.run_id` is the key. It is the same id as:

- `agent_events.run_id`, the run's ledger. A tool call's ledger event carries
  `call_id`, which is the `gen_ai.tool.call.id` on its `execute_tool` span.
- `workflow_runs.run_id`, whose `trigger_context.case_id` is the case
  (also on the root span as `vigil.case_id`) and whose `workflow_id` is the
  definition (`vigil.workflow_id`).
- the `run_id` in the payload of the audit-trail entries for that run
  (`agent.run.start` and the rest, under Settings › Audit).
- `get_run` over `/mcp`, whose `joins` are the evidence joins an ended case
  investigation filed, each `cited` when its conclusion cites both refs.

Outside Vigil, W3C trace context is the join key:

- An MCP server or gateway that reads `params._meta.traceparent` (and
  `tracestate`) on `tools/call` can continue the trace under `mcp.call_tool`
  (its parent is the SDK's `MCP send tools/call` span, one level down).
  Without it, `mcp.session.id` plus the time still narrows the match.
- The model gateway receives `traceparent` as an HTTP header on each model
  call, from the `chat` span. Whether it keeps it depends on the gateway: no
  vendor-specific header is sent.

### Opening a run's traces from Watch run

`VIGIL_TRACE_LINK` names the site's own trace viewer: a URL with `{run_id}`
where a run's id goes. The backend fills it in on the run read Watch run makes,
and Watch run then shows "Open trace" beside the run. Empty (the default), no
link shows. Any viewer that can search by a span attribute works; Vigil has no
code for any one of them. For the bundled Jaeger
(`docker compose --profile observability`):

```
VIGIL_TRACE_LINK=http://localhost:16686/search?service=vigil-agent-worker&lookback=2d&tags=%7B%22vigil.run_id%22%3A%22{run_id}%22%7D
```

Jaeger's search needs a time range in the URL, which `lookback` gives it. The link opens whatever the viewer still holds. A run made with export off has
no traces, and the bundled Jaeger keeps traces in memory, so a restart or an
older run finds nothing; Watch run says so beside the link. Compose passes the
variable to the backend; Helm sets it under `config.VIGIL_TRACE_LINK`.

The JSON log lines of the Python processes carry `trace_id` and `span_id` of the
span active when they were written.

## Content capture

Spans carry no prompts, responses, tool arguments or tool results by default.
Python spans never do: `core/telemetry_sanitizer.py` redacts them and there is
no opt-in. On the agent layer, `VIGIL_OTEL_CAPTURE_CONTENT=true` adds:

| Attribute                    | On |
|------------------------------|----|
| `gen_ai.input.messages`      | `chat`: the messages added since the model last spoke |
| `gen_ai.output.messages`     | `chat`: the model's reply |
| `gen_ai.tool.call.arguments` | `execute_tool` |
| `gen_ai.tool.call.result`    | `execute_tool` |

Each value is capped at 16 KiB. `gen_ai.input.messages` holds the input as it was
sent to the model, with sign-in values (passwords, API keys, tokens, bearer
headers, private keys) already replaced by `[redacted credential]`. The
tool-call arguments, tool results and output messages are captured as produced
and are not masked. That content is customer logs and IOCs, so leave it off
outside development. The ledger holds all of it anyway, under `vigil.run_id`.

Model input from the Python paths (triage, the brief, drafting, document
condensing, hunt claims, the skill test) is masked from the same list before it is
queued or sent; see [Sign-in values in model input](model-input-masking.md).
