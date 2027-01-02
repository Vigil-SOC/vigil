# Medic

Medic is the ops-health watcher for a Vigil install (program name: System
Watcher). It watches the install's own health, not security alerts. On Compose and Helm it
can restart soc-daemon, from a `medic.admin` click or, on Compose, on its own at
level L2; it changes nothing else (`docs/medic/enable.md`, "What Medic can
change"). Email goes only where the site has set up mail, and Medic itself never
calls out.

It is **off by default**. `VIGIL_MEDIC_ENABLED=true` turns it on; anything else
and `run` logs why and exits 0.

```
python -m services.medic run     # the service (below)
python -m services.medic check   # exit 0 only if the heartbeat is fresh (< 120 s) and says running (or degraded)
python -m services.medic check --ready  # exit 0 only if the API answers the status op (Helm readiness)
python -m services.medic section [--since-days N]  # public-safe prepare_support_bundle incidents (default 7)
```

`section` reads `medic.db` through the read-only reader and writes one JSON
document to stdout: incidents in the window whose stored `would_have` action is
`prepare_support_bundle`, projected onto one field list. It writes nothing, reads
no API key, and does not open a moved-aside `medic.db.corrupt-*` file. Exit 0
when the document is whole, including zero incidents. Exit 1 with an empty
stdout and one stderr line (`out of time`, `store unreadable`, or `malformed`)
when the document is not. Bad arguments exit 2.

`run` works in 15 s cycles: the sensors that are due read the agent worker's
`/readyz` (one address on Compose and host-native, each pod on Helm) and
agent-serve's `/readyz` when its address is set. Every observation passes
the K2 redaction choke, the engine evaluates the tick (suppression, group cap,
upgrade windows) and decides when each incident routes (`route`), the router gives
it its lane (the rule's, or lane 3 when a lane-1 rule fails the gate), and the store's single writer chains the record into
`medic.db`. Each cycle then saves
the engine state and writes the heartbeat; a loop that stops cycling for 180 s
is ended by the watchdog. On start, if the last heartbeat shows Medic was
stalled or off, one `gap` record goes into the chain first. Rules,
suppression and the log catalogue come from the base rule pack, chosen at start,
plus the rules of an optional add-on pack (below):

- **Dev mode** (`DEV_MODE` on): the `medic-core` source tree in `packs/medic-core/`. The pack lifecycle is not used and `/v1/status` shows `pack: null`.
- **Otherwise**: the active pack in `<data dir>/packs/`, re-checked with `pack_check`. At start the lifecycle seeds or upgrades from the image's bundled pack (`packs/bundled/medic-core.json`) when it passes `pack_check` (stale or out of Vigil's range is let through); any other refusal is logged once per code and the bundled pack is not seeded. An admin imports a pack by its expected sha256 (`POST /v1/pack/import?sha256=…`). Each pack event (`imported`, `rule_skipped`) goes into the decision log. `/v1/status.pack` describes the active pack.
- **Add-on pack** (dev mode off): one pack whose manifest says `slot: addon` holds rules only (a suppression file, catalog or runbook is refused `P-SLOT`) and runs beside the base pack, under its own id, channel and version, so a system's own rules ship without copying medic-core's. `POST /v1/pack/import` puts a file in the slot it declares; the add-on is stored as `<data dir>/packs/addon.json`. Its lineage is the stored add-on only (`P-LINEAGE`, `P-DOWNGRADE`, `override` as for the base), its trusted-only log signals must reach the base pack's catalog, and a rule id the base also has, or the base's own pack id, is refused `P-RULE-CLASH`, and with no active base pack an add-on import is `P-NO-ACTIVE`. The base's suppression entries apply to add-on rules; an add-on rule's incidents name the add-on's pack. The two upgrade apart: a newer bundled medic-core upgrades the base at start and leaves the add-on in place; a newer add-on is imported over the old one. There is no add-on last-known-good or revert: `POST /v1/pack/remove-addon` deletes it (its open incidents resolve `rule_retired`, the chain gets `removed`), and importing the older file is the rollback. At each start the add-on is re-checked against the base (stale or out of Vigil's range is let through); a refusal is logged once per code, the base runs alone, and `/v1/status.addon.loaded` is false with `GET /v1/pack` `addon_refused` saying why. When a base pack brought in later has a rule id the add-on also has, the base rule runs and the add-on rule is skipped (`rule_skipped`, `shadowed_by_base`). `GET /v1/pack` `addon` and `/v1/status.addon` describe it.
- **Add-on supplied with the install** (dev mode off): `lifecycle.start()` also reads `/etc/vigil-medic/addon/addon.json` (a fixed path, no setting; `wiring.SUPPLIED_FILE`), after the base pack's seed or upgrade, and loads it into the add-on slot with `source: bundled` ("came with the install") and no admin: a mount in the stock container (Compose: a file in `VIGIL_MEDIC_COMPOSE_OVERRIDE`, set in the repo's `.env`, not `compose.env`; a hand-typed `docker compose` needs its own `-f`. Helm: `medic.extraVolumes` / `extraVolumeMounts`) or a `COPY` in a derived image; uid 10001 must be able to read it. It is read once at start, defensively (a directory, an unreadable or over 4 MiB file never raises), vetted like the bundled pack (expired or out of range loads; an import by hand still refuses both) and never replaces a stored add-on it doesn't beat: none stored, or the same id and channel with a newer version (or the same version when the stored one fails its checks), or an unreadable stored file. A refusal, a stored add-on of another id or channel, a held-back version and a missing base pack leave the slot alone and are shown in `GET /v1/pack` `supplied_addon` (`status`, `refused`), which follows the slot after an import or removal without reading the file again. `remove-addon` and an override import add the version removed to `addon_withdrawn` in `state.json` (newest 50), an older import by hand holds the supplied version read at the last start, and importing a held-back version lifts it. If `state.json` can't be read, `removals_unreadable` is true until the next start. The `imported` event waits for recording like the base pack's. A changed file needs a new version and a Medic restart; whoever can write the file can change Medic's rules without `medic.admin`. Operator steps: [Turning Medic on](../../docs/medic/enable.md#an-add-on-pack-supplied-with-the-install).
- **No usable pack** (and dev mode off): Medic logs one WARNING and starts with no rules. The built-in `watcher.*` rules still run, `check` stays healthy, and `pack` is null.

`check` fails on any heartbeat state but `running` or `degraded` (C5 K-d), each
with its own reason (`stopped`, `stalled`, `crash-looping`, unknown).

| Setting | Default |
|---|---|
| `VIGIL_MEDIC_ENABLED` | off |
| `VIGIL_MEDIC_DATA_DIR` | `/var/lib/vigil-medic` (macOS: `/Library/Application Support/vigil-medic`) |
| `VIGIL_MEDIC_STORE_MAX_MB` | `1024`. The decision store's size cap in MiB (whole number, ≥ 1). At the cap, or below the free-space floor, Medic stops recording and says so on `/v1/status` and the heartbeat |
| `VIGIL_MEDIC_TRACE` | Unset: trace capture off. A trace-id (`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`) writes every redacted observation the engine receives to `<data dir>/traces/<trace-id>/` (trace format v1, `contracts/trace_check.py`). An invalid id or an existing directory means no capture and one error log. Capture stops for the run at 256 MiB or when the store's free-space floor trips (`/v1/status` `trace.state` = `stopped_at_cap`); detection continues. A killed capture is finalised as `interrupted` at the next start. Replay one with `python -m services.medic.replay <trace-dir> --store <empty dir>` (validates, then runs the engine on the trace's own clock into a fresh store; prints the replay store's head) |
| `VIGIL_MEDIC_PERSISTENCE` | Unset: on. Whether Medic's data directory survives a restart (the Helm chart sets it). A fix type's level and its counts live in `<data dir>/packs/levels.json`, so with anything but a clear "on" Medic refuses to raise a fix type to L2 (`POST /v1/fix-level`: 409 `fix_refused`, reason `persistence_off`). Lowering still works |
| `VIGIL_MEDIC_INSTALL_SHAPE` | `compose` (`start_sh`, `compose` or `helm`) |
| `VIGIL_MEDIC_AGENT_WORKER_ADDR` | Compose: `agent-worker:6990`; host-native: `127.0.0.1:6990`. Helm ignores it and reads each agent-worker pod. `host:port` only |
| `VIGIL_MEDIC_AGENT_SERVE_ADDR` | Compose: `agent-serve:6989`. Helm and host-native set it (the chart, `medic-loop`); unset registers no sensor. `host:port` only |
| `VIGIL_MEDIC_POLICY_PROBE_ADDR` | Helm only, and required there (the chart sets it): a `host:port` Medic's NetworkPolicy must block |
| `VIGIL_MEDIC_POLICY_CONTROL_ADDR` | Helm only, and required there: a `host:port` on the same pods that the policy allows |
| `VIGIL_MEDIC_API_PORT` | `8470`: where `GET /v1/status` listens. On `127.0.0.1` unless `VIGIL_MEDIC_INSTALL_SHAPE` is set to `compose` (the one address that reaches `VIGIL_MEDIC_API_BIND_PEER`) or `helm` (every interface of the pod) |
| `VIGIL_MEDIC_API_BIND_PEER` | Compose: `medic-gateway-out`, the gateway's `medic-private` alias, so the API isn't on `medic-net` beside the agents. Elsewhere unset |
| `VIGIL_MEDIC_API_KEY_FILE` | The file holding `X-Medic-Key` (43 base64url characters). Default: Compose `/run/secrets/medic_api_key`; host-native `<data dir>/run/api_key` (written by the restart loop); Helm none (the chart sets it) |

**API (X2, S9 slice).** `run` serves `GET /v1/status` from a snapshot each cycle
publishes (never older than one 15 s tick; older than two and it answers `503
busy`). Every request needs `X-Medic-Key`, compared in constant time with the
key file, which is re-read per request; anything else is `401`, then `404` for
any other path and `405` for any other method, as RFC 9457 problem JSON. `POST /v1/incidents/{id}/feedback` is the one write: it appends through the
main loop's writer, with `admin` from `X-Medic-Admin`. The other X2
operations are G3's. A listener that can't start (no key, port taken)
is logged once and retried every minute; it never stops Medic or fails `check`.

On Helm, `run` first connects to the control (retried for up to a minute while
it starts), then tries the probe target. Only "control connected, target
dropped or refused" proves NetworkPolicy is enforced (a plugin set to REJECT
refuses, S7-2); a refusal must hold for three tries 5 s apart, since a Service
whose endpoints haven't appeared yet is refused too. Anything else, and Medic
logs why and exits **3** before opening its store (A3-3).

Data directory: `medic.db` (+ `-wal`, `-shm`), `medic.lock`, `instance_id`,
`run/heartbeat`, `run/engine-state.json`, `run/starts.json` (restarts and the last
exit reason for `/v1/status`), and host-native only `run/api_key`. `python -m services.medic.store verify`
checks the chain (`--db <name>` picks another file in the data dir).

**Corruption.** At start, a store that fails `quick_check`, isn't a SQLite file, or
whose chain doesn't verify is renamed to `medic.db.corrupt-<UTC>` (with its `-wal`
and `-shm`; the newest two sets are kept) and replaced by a fresh `medic.db` whose
first record is `store_reset`, continuing seq from the old store's last good record
when one can be read. Medic keeps running; the `watcher.store-reset` incident
opens, and `/v1/status` `store.states` has `reset_after_corruption` for 24 h. A
locked store, a busy or read-only file, bad modes, a newer layout, or a missing
`instance_id` over a used store are refused, never reset. Run `verify --db
medic.db.corrupt-<UTC>` to see what broke.

## Rules on a metrics endpoint

The `integration_health` sensor emits every metrics endpoint's kept samples
(#5653) as `metric.<name>`, labelled with their Prometheus labels and
`endpoint`, plus `metrics_endpoint.collected_at` and
`metrics_endpoint.consecutive_failures` per endpoint. The encoding and what is
not carried (names with capitals or colons or over 64 characters, label names
Medic can't carry, samples with more than 7 labels or their own `endpoint`;
label values outside the label pattern arrive hashed) are in `contracts/ENGINE_API.md` §3.1.
A name ending in `_timestamp_seconds` arrives as a timestamp, so `age` works on
it; anything else is a gauge, and `increase` over a counter can be wrong across
a restart of the system being read.

medic-core ships one generic rule, `ingest.metrics-endpoint-failing`: three
failed reads in a row of one endpoint open an incident for it, which clears
5 minutes after a read succeeds. Rules on a particular system's metrics belong in that
system's add-on pack, which carries only its own rules and runs beside
medic-core (see the add-on pack above).

The samples are the last ones stored, and keep arriving while the endpoint is
down. So each rule guards on `metrics_endpoint.collected_at`: without it, it
judges a value from before the endpoint stopped answering. With the guard, it
goes false once the last read is older than the limit. A guarded rule groups by
`endpoint` alone and filters the metric to one series per endpoint: grouped by
`endpoint` and a sample label as well, the guard is shared across endpoints and
quietly reads another endpoint's freshness (ENGINE_API.md §3.1). Neither rule
names an endpoint, so renaming one doesn't break it.

A metric selected by name with a label filter:

```yaml
signals:
  collected: {sample: {signal: integration_health, key: metrics_endpoint.collected_at, by: [endpoint]}}
  avail: {sample: {signal: integration_health, key: metric.node_filesystem_avail_bytes, labels: {mountpoint: /var}, by: [endpoint]}}
group_by: [endpoint]
when:
  all:
    - {fn: age, signal: collected, op: "<", value: 300}
    - {fn: latest, signal: avail, op: "<", value: {param: min_bytes}}
```

`age` on a `_timestamp_seconds` metric:

```yaml
signals:
  collected: {sample: {signal: integration_health, key: metrics_endpoint.collected_at, by: [endpoint]}}
  last_ok: {sample: {signal: integration_health, key: metric.backup_last_success_timestamp_seconds, labels: {job: nightly}, by: [endpoint]}}
group_by: [endpoint]
when:
  all:
    - {fn: age, signal: collected, op: "<", value: 300}
    - {fn: age, signal: last_ok, op: ">", value: {param: max_age}}
```

Pick the guard's limit from the endpoint's interval: 300 s is a few reads at
the default 60 s.

## Rules on an HTTP Push source

The `integration_health` sensor emits one reading per configured HTTP Push
source (`http-push` or `http-push-<label>`, #7794), labelled `source`:
`push_source.switched_on` (`bool`), `push_source.last_success_at` (`timestamp`),
`push_source.last_unmapped_at` (`timestamp`), and `push_source.last_over_cap_at`
(`timestamp`). Only the fixed `"unmapped"` and `"over_cap"` keys are read from
`record.labels`. Details and absent/reset semantics are in
`contracts/ENGINE_API.md` §3.2.

`medic-core` ships two lane-2 rules (`ingest.push-source-unmapped` and
`ingest.push-source-over-cap`), both using a `drop_window` duration parameter
(default `1h`, range `5m`–`24h`), `for: 2m`, and `keep_firing_for: 5m`. When a
push source has never dropped posts, is switched off, or has its health record
reset by a Settings save that changes a field or secret, or enables the source,
the drop timestamps read absent and evaluate false rather than unknown. Incidents
clear 5 minutes after the drop window passes with no further drops, or 5 minutes
after the reset is observed.

`medic-core` ships no default silence rule on `push_source.last_success_at`
because decoy and canary push sources are legitimately quiet between hits. Sites
that expect regular posts from a heartbeat or high-volume push source can add a
rule in an add-on pack (filtering to the relevant source). Note that `age`
evaluates `false` when `last_success_at` is absent (never succeeded or just
reset); pair it with `absent_for` inside `any:` if you also want to alert
before the first accepted post:

```yaml
apiVersion: medic.rules/v1
kind: Rule
id: ingest.push-source-silent
title: Heartbeat HTTP Push source has delivered no posts
revision: 1
fault: {class: ingest, mode: I-1, causes: [I-1.d]}
lane: 3
detection: absence
signals:
  switched_on: {sample: {signal: integration_health, key: push_source.switched_on, labels: {source: http-push-heartbeat}, by: [source]}}
  last_ok:     {sample: {signal: integration_health, key: push_source.last_success_at, labels: {source: http-push-heartbeat}, by: [source]}}
group_by: [source]
when:
  all:
    - {fn: latest, signal: switched_on, op: "==", value: true}
    - {fn: age, signal: last_ok, op: ">", value: {param: max_silence}}
for: 5m
keep_firing_for: 10m
params:
  max_silence: {type: duration, default: 1h, min: 5m, max: 24h}
advice:
  summary: No accepted posts arrived from this HTTP Push source within the configured silence window.
  fix: >-
    Confirm the sender is running and can reach the daemon's /ingest endpoint,
    and verify the source's secret and field map in Settings, Integrations.
```

## Isolation

Medic imports nothing from `core`, `tools` or any other service, and has its own
`pyproject.toml` and `uv.lock`; `.importlinter` enforces the first. Its runtime
dependencies go in this `pyproject.toml` only, never in the repo's requirements.
If `uv.lock` conflicts after a merge, re-run `uv lock --project services/medic`
rather than hand-merging.

## Checks

Lint, the same as the `medic-contracts` CI job, from the repo root:

```
UV_PROJECT_ENVIRONMENT=../../.venv uv run --project services/medic ruff check services/medic
UV_PROJECT_ENVIRONMENT=../../.venv uv run --project services/medic ruff format --check services/medic
UV_PROJECT_ENVIRONMENT=../../.venv uv run --project services/medic lint-imports
```

The venv goes in the repo root's `.venv` (gitignored, and unused by Vigil, which
uses `venv/`).

## Contracts

`contracts/` holds the schemas, fixtures, evaluation vectors and reference
implementations. They are the spec: a vector or schema that looks wrong is a
contract change, made in its own PR, never a code workaround.

## Image

`infra/docker/Dockerfile.medic`: Medic's venv from this lock, no `core`, uid and
gid 10001, read-only root filesystem, `HEALTHCHECK` running `check`. Mount the
data volume at `/var/lib/vigil-medic`.

```
docker build -f infra/docker/Dockerfile.medic -t vigil-medic .
```
