# Trapman decoy network for AI attack agents

[Trapman](https://github.com/colombo-77/Trapman) is a deterministic,
low-interaction decoy network designed to hold AI attack agents. It presents an
invented company network in which each service leaks a working credential that
opens the next service, without end. It needs Node 20 or newer, has no runtime
dependencies, uses no model, and makes no outbound connection.

- **Repository and licence.** `colombo-77/Trapman`, **Apache License 2.0**
  (verified in its `LICENSE`). The run reported here used tag **`v1.0.5`**
  (commit `b4d8a3871559577b318326cab6a8992cf349d9c6`).
- **Vigil contains no Trapman code.** Vigil ships no image, Compose service, or
  relay for Trapman. You run Trapman yourself, outside Vigil, and connect it
  through a SIEM rule (Route 1) or a declared [push source](../http-push.md)
  (Route 2).
- **One declared decoy.** Trapman's services have no fixed list and each clue
  opens the next, so the network is declared as one `network_service` decoy.
  A read names the visitor's source address and
  [hunts that address](../decoys.md#who-a-decoy-read-hunts) as an `ip:` key.

The declared and example files are in [`trapman/`](trapman/), laid out as in a
declared directory beside the shipper and Caddy configs.

## What counts as a read

Trapman writes one JSON line per HTTP request to `data/events.jsonl` with `rid`,
`ts` (Unix epoch milliseconds), `sid` (session id), `ip` (full IPv4 address or
4-group IPv6 `/64` prefix), `host` (service label or `null`), and `auth`
(boolean).

- **A read** is a request with **`auth: true`**, a non-null **`host`**, and
  **`host != "api"`** (a leaked credential used on a service other than the
  public entry API).
- **Not a read:** unauthenticated requests (`auth: false`), requests to the
  entry API (`host == "api"`), and requests with an unrecognized `Host` header
  (Trapman logs `host: null`).

## Placement and privacy

- **Run Trapman on an internal network segment.** The run behind this page
  placed Trapman in a declared internal zone (`decoy-net`, `cidr:10.99.0.0/24`).
  **Do not put a public-internet Trapman deployment on the decoy lead list.**
  Unrelated internet scanners follow leaked credentials constantly and would
  open restricted hunts and exhaust intake and burst slots.
- **Keep visitor logs on Trapman's host.** Trapman writes `data/events.jsonl`
  with mode `0600` (owned by uid `1000` / `node` in its container image), and
  optional `TRAP_CAPTURE=1` files under `data/capture/` hold full visitor
  requests. Neither file should leave Trapman's host. Both routes below strip
  visitor-controlled request text before storing anything in Vigil.
- **File permissions for shippers.** Because `data/events.jsonl` is mode `0600`
  owned by uid `1000`, run Filebeat or Vector with a UID that can read it (e.g.
  `--user 1000:1000`).

## Declared decoy

[`trapman/decoys/trapman.md`](trapman/decoys/trapman.md):

```yaml
decoys:
  - name: trapman-decoy
    kind: network_service
    place: decoy-net               # a zone site/ declares
    reported_by: Trapman bait read # Route 1 (SIEM); switch to http-push-trapman for Route 2
```

- `place` names a zone your `site/` declares.
- Do **not** set `identified_by` on a single-decoy setup whose SIEM rule is a
  threshold alert grouped by `source.ip`: that alert carries only `source.ip`,
  not `host.name`, and a single decoy without `identified_by` ties cleanly to
  its reporter (`core/decoys.py`).
- A declared decoy takes one `reported_by` string. Use `Trapman bait read` for
  Route 1 or `http-push-trapman` for Route 2. If several Trapman instances
  share `http-push-trapman`, give each its own fixed `decoy` name and
  `identified_by: [host:<name>]`.

## Route 1: SIEM (Elastic Security 8.19 + Filebeat)

Any SIEM integration that puts the rule name in the finding title works the
same way. The run used Elasticsearch, Kibana, and Filebeat `8.19.0`.

### Index template and Filebeat

Map `source.ip` as `ip` before starting Filebeat:

```json
PUT _index_template/trapman-events
{
  "index_patterns": ["trapman-events*"],
  "template": {
    "mappings": {
      "properties": {
        "source": {
          "properties": {
            "ip": { "type": "ip" }
          }
        }
      }
    }
  }
}
```

[`trapman/filebeat-trapman.yml`](trapman/filebeat-trapman.yml) reads
`/data/events.jsonl` under `trapman`, drops `trapman.ip` when it contains `:`
(Trapman's truncated 4-group IPv6 `/64` prefix, which Elasticsearch's `ip`
mapping rejects), renames `trapman.ip` to `source.ip`, and indexes into
`trapman-events`:

```yaml
filebeat.inputs:
  - type: filestream
    id: trapman
    paths:
      - /data/events.jsonl
    parsers:
      - ndjson:
          target: trapman
    processors:
      - drop_fields:
          when:
            regexp:
              trapman.ip: ":"
          fields: ["trapman.ip"]
          ignore_missing: true
      - rename:
          fields:
            - from: trapman.ip
              to: source.ip
          ignore_missing: true
    index: trapman-events

output.elasticsearch:
  hosts: ["http://elasticsearch:9200"]
  index: "trapman-events"

setup.ilm.enabled: false
setup.template.enabled: false
```

### Elastic Security rule

[`trapman/trapman-bait-read.rule.json`](trapman/trapman-bait-read.rule.json)
uses a `type: "threshold"` rule grouped by `source.ip` with `value: 1` so repeat
reads from one host inside each 10-minute window collapse into one alert on
Elastic Basic:

```json
{
  "type": "threshold",
  "name": "Trapman bait read",
  "description": "A host used a leaked credential on a non-entry service in the Trapman decoy network. Grouped by source.ip to suppress repeat reads on Elastic Basic.",
  "index": ["trapman-events*"],
  "language": "kuery",
  "query": "trapman.auth: true and trapman.host: * and not trapman.host: \"api\"",
  "threshold": {
    "field": ["source.ip"],
    "value": 1
  },
  "severity": "high",
  "risk_score": 73,
  "interval": "10m",
  "from": "now-11m",
  "enabled": true
}
```

- `trapman.host: *` excludes unrecognized `Host` headers (`host: null`).
- Sites on Elastic Platinum or higher can alternatively use a `query` rule with
  `alert_suppression` per `source.ip`.
- In Elastic Security 8.19, a `threshold` alert stores the grouped bucket key
  as a flat dotted key (`"source.ip": "<ip>"`) rather than nested
  `{"source": {"ip": "<ip>"}}`. Vigil's Elastic ingestion reads both nested and
  flat-dotted ECS fields.

Add `Trapman bait read` to `rule_names` on Workflows → Threat Hunt → Decoy
leads before the first read.

## Route 2: HTTP Push (no SIEM, Vector)

When you have no SIEM, [Vector](https://vector.dev) tails `data/events.jsonl`,
filters to bait reads, throttles repeats per visitor session, strips visitor
free text, and posts directly to a declared `http-push` source.

### Declared push source

[`trapman/integrations/http-push-trapman.md`](trapman/integrations/http-push-trapman.md):

```yaml
---
enabled: true
instance_of: http-push
fields:
  id_path: rid
  time_path: ts
  title_path: decoy
  hostnames_path: decoy
  src_ips_path: ip
  max_per_hour: 60
---
```

- `time_path: ts` maps Trapman's millisecond Unix epoch timestamp directly, so
  the stored finding carries the event's UTC time rather than receipt time
  ([Time](../http-push.md#the-field-map)).
- Only `rid`, `ts`, `ip`, and the fixed decoy name `decoy` are mapped. No
  visitor-controlled free text (path, query string, user agent, or credential)
  is sent or stored.
- Set the secret in Settings → Integrations → HTTP Push → Configure (field
  `token`), switch `reported_by` in `decoys/trapman.md` to
  `http-push-trapman`, and add `http-push-trapman` to `sources` on Workflows →
  Threat Hunt → Decoy leads.

### Vector configuration

[`trapman/vector-trapman.yaml`](trapman/vector-trapman.yaml) tails
`/data/events.jsonl` for Route 2 HTTP Push and exposes Prometheus metrics on
`:9598/metrics` for Medic (use `timberio/vector:0.46.1-alpine`, which includes
`sh` and BusyBox `stat`):

```yaml
sources:
  trapman_log:
    type: file
    include:
      - /data/events.jsonl
    read_from: beginning

  internal_metrics:
    type: internal_metrics
    scrape_interval_secs: 15

  trapman_log_size:
    type: exec
    mode: scheduled
    scheduled:
      exec_interval_secs: 15
    command:
      - sh
      - -c
      - 'stat -c ''{"bytes": %s}'' /data/events.jsonl 2>/dev/null || echo ''{"bytes": 0}'''
    decoding:
      codec: json

transforms:
  parse_trapman:
    type: remap
    inputs:
      - trapman_log
    source: |
      . = parse_json!(.message)

  bait_reads:
    type: filter
    inputs:
      - parse_trapman
    condition: .auth == true && is_string(.host) && .host != "api"

  throttle_session:
    type: throttle
    inputs:
      - bait_reads
    key_field: "{{ sid }}"
    threshold: 1
    window_secs: 3600

  shape_payload:
    type: remap
    inputs:
      - throttle_session
    source: |
      raw_ip = string(.ip) ?? ""
      ip = if contains(raw_ip, ":") { "" } else { raw_ip }
      . = {
        "rid": .rid,
        "ts": .ts,
        "ip": ip,
        "decoy": "trapman-decoy",
      }

  trapman_log_bytes_metric:
    type: log_to_metric
    inputs:
      - trapman_log_size
    metrics:
      - type: gauge
        field: bytes
        namespace: trapman
        name: log_bytes

sinks:
  vigil_push:
    type: http
    inputs:
      - shape_payload
    uri: "${VIGIL_PUSH_URL}"
    method: post
    auth:
      strategy: bearer
      token: "${VIGIL_PUSH_SECRET}"
    encoding:
      codec: json
    framing:
      method: newline_delimited
    batch:
      max_events: 1

  prometheus_metrics:
    type: prometheus_exporter
    inputs:
      - internal_metrics
      - trapman_log_bytes_metric
    address: "0.0.0.0:9598"
```

- `trapman_log` is the `file` source component ID.
- Keep the `exec` `command` argument a single-line string (avoid a YAML `|`
  block scalar with a trailing newline, which breaks Prometheus text parsing on
  the `command` label). Set `namespace: trapman` and `name: log_bytes` on
  `log_to_metric` with `default_namespace` unset on `prometheus_exporter` so
  Vector emits exact `trapman_log_bytes` alongside
  `vector_component_received_events_total` (`namespace: ""` emits
  `_trapman_log_bytes`, and omitting `namespace` emits
  `vector_trapman_log_bytes`).
- `is_string(.host)` drops `host: null` lines from unrecognized `Host` headers.
- `throttle` keeps one event per `sid` per 3600 seconds so a busy attack agent
  stays well under `max_per_hour: 60`. `shape_payload` strips `sid` and every
  other field before posting.
- **IPv6 `/64` prefixes.** When `ip` contains `:`, Vector sends `"ip": ""`.
  Vigil accepts the post, stores the finding with no `src_ips` tied to
  `trapman-decoy`, and starts no hunt (it logs `not started: no usable agent,
  account or source address` in the decoy lead yield).
- **Vector state directory.** When running `timberio/vector:0.46.1-alpine` with
  `--user 1000:1000` so it can read Trapman's mode-`0600` log, mount a writable
  `/var/lib/vector` (for example `--tmpfs /var/lib/vector:uid=1000,gid=1000`);
  otherwise Vector fails at startup with `Permission denied (os error 13)`
  creating `trapman_log` inside `/var/lib/vector/`.

## Route 3: mark_ip via Caddy vigil_mark

Vigil can add a single outside address to a `remote_ip` or `client_ip` matcher
tagged `"@id": "vigil_mark"` on your site's own Caddy edge
([Coraza: `mark_ip`](../coraza.md#mark_ip-one-address-on-the-sites-vigil_mark-list)).
This needs `caddy:2.11.9` alone — no `coraza-caddy` module is required. Vigil
writes list membership only; your site owns the route and upstream.

[`trapman/Caddyfile`](trapman/Caddyfile):

```caddyfile
{
	admin 10.0.5.10:2019 # a network only Vigil reaches
}

http://tarnwick.test, http://*.tarnwick.test {
	@marked remote_ip 192.0.2.254
	reverse_proxy @marked trapman:8088
	reverse_proxy real:8080
}
```

- Match **both** `<domain>` and `*.<domain>` so a marked client can follow
  Trapman's leaked subdomain links.
- Run Trapman with **`TRAP_TRUST_PROXY=1`** and keep port `8088` reachable only
  from Caddy, so Trapman records the visitor's real address from
  `X-Forwarded-For` and visitors cannot spoof that header directly.
- Tag the placeholder `remote_ip` matcher after Caddy starts (verify the path
  with `GET /config/`):

  ```sh
  curl -X PUT -H 'Content-Type: application/json' -d '"vigil_mark"' \
    http://<admin>:2019/config/apps/http/servers/srv0/routes/0/handle/0/routes/0/match/0/remote_ip/@id
  ```

- Configure Settings → Integrations → **Coraza** with Caddy's admin URL. When
  running Vigil under Compose with the default egress filter
  (`MCP_RUNNER_EGRESS_FILTER=1`), add the Caddy admin host or IP to
  `MCP_RUNNER_EGRESS_ALLOW`; under Helm, admit it in
  `mcpRunner.networkPolicy.extraEgress`.
- **A `caddy reload` from the Caddyfile drops both the marked ranges and the
  `vigil_mark` tag.** Re-apply the tag after reloading from file.

## Observed results

Each route below was run live against Vigil (base `3a355fd77` plus this
branch's flat-dotted ECS fix in `core/integrations/elastic/ingestion.py`),
Trapman `v1.0.5`
(`b4d8a3871559577b318326cab6a8992cf349d9c6`, `TRAP_DOMAIN=tarnwick.test`,
`TRAP_TRUST_PROXY=1`), Elasticsearch/Kibana/Filebeat `8.19.0`, Vector
`0.46.1-alpine`, and `caddy:2.11.9` on an internal Docker network
(`10.99.0.0/24`, declared as zone `decoy-net`).

### Route 1 (Elastic Security 8.19 + Filebeat)

1. **Traffic and indexing.** 42 authenticated bait reads (`auth: true`,
   `host: vault-stg-eb97b6`) from `10.99.0.1`, plus unauthenticated public
   requests, one unrecognized `Host` request (`host: null`), and one IPv6
   `/64` read (`2001:db8:1:2::5`, logged as `"2001:db8:1:2"`). Filebeat (run as
   uid `1000`) indexed 67 documents into `trapman-events` with zero mapping
   errors; `source.ip` was omitted on the IPv6 document.
2. **Threshold alert.** `Trapman bait read` (`trapman-bait-read.rule.json`,
   accepted verbatim by Kibana `8.19.0`) collapsed all 42 reads into **1**
   alert (`kibana.alert.threshold_result.count: 42`), storing flat-dotted
   `"source.ip": "10.99.0.1"` (`"source": None`). A second host (`10.99.0.12`,
   42 reads) likewise produced 1 alert.
3. **Finding, Case, and hunt.** Vigil ingested
   `elastic-df2536e0b719ee898f7bab3d2-0dec0ba1796c93f2` with title
   `Trapman bait read`, severity `high`, and `entity_context.src_ips:
   ["10.99.0.1"]`. It opened **1 restricted Case** (`case-2027-01-02-d609c816`,
   title `Trapman bait read on 10.99.0.1`, `restricted: true`, `priority:
   high`) with quiet `threat-hunt` run `c7826baf-55bf-5c8a-843b-9b7814668282`
   on `ip:10.99.0.1`. Decoy step logged `off_path`: `watch: the map`. A
   subsequent threshold alert for `10.99.0.1`
   (`elastic-ba6666c49ebfb48b26cab9093-eb26c01bd60ab7a6`) attached to the same
   open Case (`same source IP 10.99.0.1`).
4. **Coverage and yield.** `trapman-decoy` moved from `not_confirmed` to
   `confirmed` (`last_read: 2027-01-02T10:04:48.372384Z`) and zone `decoy-net`
   moved from `uncovered` to `covered`. Yield recorded `opened: 1`, `reads: 1`,
   `readers[0].key: "ip:10.99.0.1"`.

### Route 2 (Vector + `http-push-trapman`)

1. **Traffic and throttling.** After switching `reported_by` to
   `http-push-trapman` (`rev-2`), driving 42 authenticated bait reads from
   `10.99.0.55`, 1 authenticated bait read from IPv6 `2001:db8:1:3::9`
   (logged as `"2001:db8:1:3"`), plus unauthenticated, `host: "api"`, and
   `host: null` requests produced 67 lines in `events.jsonl`. Vector
   (`0.46.1-alpine`, `--user 1000:1000 --tmpfs /var/lib/vector:uid=1000,gid=1000`)
   posted **2** findings (58 remaining under `max_per_hour: 60`).
2. **UTC event timestamps.** Both findings preserved Trapman's millisecond `ts`
   rather than receipt time:
   - `push-trapman-cfcfdabb-7a7e-45a8-b323-83c23d92ed82` (`10.99.0.55`):
     `timestamp: 2027-01-02T10:05:19.326000+00:00` (from `ts: 1798884319326`),
     received at `10:05:31.427329+00:00`; `entity_context: {"src_ips":
     ["10.99.0.55"], "hostnames": ["trapman-decoy"]}`.
   - `push-trapman-d024f588-2386-4d60-879c-0e806bff3796` (IPv6 `/64`):
     `timestamp: 2027-01-02T10:05:19.498000+00:00` (from `ts: 1798884319498`),
     received at `10:05:31.484167+00:00`; `entity_context: {"hostnames":
     ["trapman-decoy"]}` (empty `src_ips`).
3. **Case, hunt, and IPv6 no-hunt.** `10.99.0.55` opened **1 restricted Case**
   (`case-2027-01-02-11ed4b95`, title `trapman-decoy on trapman-decoy`,
   `restricted: true`) with quiet `threat-hunt` run
   `f6bb3b21-8d8c-5b59-b61d-079872fa982c` and decoy step `watch: the map`. The
   IPv6 `/64` finding logged `matches the decoy lead list; not started: no
   usable agent, account or source address`, was recorded in `not_starts`
   (`count: 1`), and started no hunt (later attaching to `case-2027-01-02-11ed4b95`
   via `same alert on trapman-decoy` without becoming a hunt subject).
4. **Integration Health.** `source_health` for `http-push-trapman` showed
   `last_attempt_ok: t`, `consecutive_failures: 0`, `dropped_total: 0`,
   `filtered_total: 0`, and no error (`0` `unmapped`, `0` `over_cap`).

### Route 3 (`mark_ip` via Caddy `vigil_mark`)

1. **Integration test.** Configuring `coraza` against `http://10.99.0.20:2019`
   returned `connected`:
   `Caddy can mark_ip on vigil_mark (remote_ip matcher on srv0 route
   /config/apps/http/servers/srv0/routes/0/handle/0/routes/0: reverse_proxy →
   10.99.0.10:8088)`.
2. **Mark, routing, and follow-up read.** Because `mcp-runner` was not running
   on the host-run dev stack, the `mark_ip`, `read_mark`, and `unmark_ip`
   handlers were invoked directly via `core/integrations/coraza/tool.py`
   against Caddy's admin API (`http://10.99.0.20:2019`), while connectivity and
   tool discovery (`6` tools found, including `caddy_mark_ip`,
   `caddy_read_mark`, and `caddy_unmark_ip`) were verified through the backend
   API's `coraza` integration test:
   - `read_mark` reported `gone` for `10.99.0.81` before marking;
     `mark_ip` appended `10.99.0.81/32` to `vigil_mark` and returned
     `state: "marked"` with route metadata `rulebase: "srv0"`,
     `name: "/config/apps/http/servers/srv0/routes/0/handle/0/routes/0"`,
     `action: "reverse_proxy → 10.99.0.10:8088"`, `group: "remote_ip"`.
   - `read_mark` then reported `marked`, and `unmark_ip` removed
     `10.99.0.81/32` cleanly (`state: "unmarked"`, `range_present: true`).
   - While marked, `10.99.0.81` requesting `http://tarnwick.test/`,
     `http://api.tarnwick.test/v1/auth/guest`, and leaked subdomain
     `vault-stg-eb97b6.tarnwick.test/` through Caddy (`10.99.0.20:80`) received
     Trapman's responses (HTTP `200`), while unmarked clients `10.99.0.78` and
     `10.99.0.82` requesting `http://tarnwick.test/` through the same Caddy
     listener still received `200 "real upstream\n"`.
   - Trapman (`TRAP_TRUST_PROXY=1`) logged the follow-up bait read
     (`rid: 657bc09b-61ec-41ba-b3f9-d83f1d3251dd`, `host: vault-stg-eb97b6`,
     `auth: true`) with **`"ip": "10.99.0.81"`**, not Caddy's `10.99.0.20`.
   - On the host-run dev stack without `mcp-runner`, the daemon's
     `decoy_steps` checked `live_registry()` / `_offered("mark_ip", registry)`
     and logged `watch: no connected integration carries mark_ip on 10.99.0.81`
     because `coraza` was not connected in the daemon process. Running the full
     `mcp-runner` stack connects `coraza` when Caddy's admin address is in
     `MCP_RUNNER_EGRESS_ALLOW`.

## Watching the decoy with Medic

When running Route 2, Vector exposes Prometheus text on `:9598/metrics`
carrying its `file` source event counter
(`vector_component_received_events_total{component_id="trapman_log", component_kind="source", component_type="file"}`)
and `/data/events.jsonl` size in bytes (`trapman_log_bytes`). Pairing a
declared [metrics endpoint](../metrics-endpoint.md) with the supplied Medic
add-on pack under [`trapman/medic-addon/`](trapman/medic-addon/) alerts when
Vector stops answering, stops reading new lines, or approaches Trapman's
200 MiB log cap (`TRAP_MAX_LOG_MB`).

### Declared metrics endpoint

[`trapman/integrations/metrics-endpoint-trapman.md`](trapman/integrations/metrics-endpoint-trapman.md):

```yaml
---
enabled: true
instance_of: metrics-endpoint
fields:
  url: http://trapman-metrics.trapman.svc.cluster.local:9598/metrics
  interval_seconds: 60
  metric_names: vector_component_received_events_total,trapman_log_bytes
---
```

- On a single-host deployment, point `url` at Vector's reachable address (for
  example `http://vector-trapman:9598/metrics`).
- Lower `interval_seconds` to `15` (the minimum) for faster detection of
  scrape failures or stalls.

### Supplied Medic add-on pack

The add-on pack source sits in
[`trapman/medic-addon/src/`](trapman/medic-addon/src/) (`pack.yaml` with
`slot: addon`, `engine_api: "1.0"`, `fingerprint: fp1`, plus two rule files)
and its reproducibly built file is
[`trapman/medic-addon/addon.json`](trapman/medic-addon/addon.json). Keep
`addon.json` outside `src/`: `services/medic/contracts/pack_build.py` refuses
stray files inside the source tree.

Mount `addon.json` at `/etc/vigil-medic/addon/addon.json` (readable by uid
`10001`):

- **Compose:** create a small override file mounting
  `docs/examples/trapman/medic-addon/addon.json:/etc/vigil-medic/addon/addon.json:ro`
  and set `VIGIL_MEDIC_COMPOSE_OVERRIDE=/path/to/medic-addon.yml` in the
  repo's **`.env`** (not `compose.env`; see
  [Turning Medic on](../medic/enable.md#an-add-on-pack-supplied-with-the-install)).
- **Helm:** create the ConfigMap in Vigil's release namespace and pass
  [`trapman/k8s/vigil-medic-values.yaml`](trapman/k8s/vigil-medic-values.yaml):

  ```sh
  kubectl -n vigil create configmap trapman-medic-addon \
    --from-file=addon.json=docs/examples/trapman/medic-addon/addon.json
  ```

  ```yaml
  medic:
    extraVolumes:
      - name: trapman-medic-addon
        configMap:
          name: trapman-medic-addon
    extraVolumeMounts:
      - name: trapman-medic-addon
        mountPath: /etc/vigil-medic/addon
        readOnly: true
  ```

### The three incidents

| Rule | Pack | Lane | Fires when | Defaults |
| --- | --- | --- | --- | --- |
| `ingest.metrics-endpoint-failing` | `medic-core` | 2 | Vector's `/metrics` URL fails 3 scrapes in a row | `min_failures: 3`, `for: 2m`, `keep_firing_for: 5m` |
| `ingest.trapman-shipper-silent` | `trapman-monitoring` (add-on) | 3 (`absence`) | Vector reads no new line from `trapman_log` during `quiet_window` while `age(metrics_endpoint.collected_at) < 300` | `quiet_window: 6h` (`2m`–`48h`), `for: 2m`, `keep_firing_for: 5m` |
| `ingest.trapman-log-near-limit` | `trapman-monitoring` (add-on) | 2 (`event`) | `trapman_log_bytes >= max_bytes` while `age(metrics_endpoint.collected_at) < 300` | `max_bytes: 167772160` (160 MiB, 80% of 200 MiB default), `min: 1024`, `max: 10737418240`, `for: 2m`, `keep_firing_for: 5m` |

- Both add-on rules guard on `age(metrics_endpoint.collected_at) < 300` and
  `group_by: [endpoint]` so they never judge stale cached samples while Vector
  is unreachable.
- **Brand-new empty logs:** Vector only emits
  `vector_component_received_events_total{component_id="trapman_log", ...}`
  after `trapman_log` reads its first line from `/data/events.jsonl`. Before
  any traffic arrives, `ingest.trapman-shipper-silent` reads `unknown` and
  never false-fires.

### What Medic does not see

- **Trapman's own process health directly.** Unless Trapman itself exposes a
  metrics endpoint, Medic only observes Vector's `/metrics` exporter and the
  bytes/lines of `/data/events.jsonl`. A hung Trapman process that accepts TCP
  connections without writing lines is caught indirectly after `quiet_window`
  elapses.
- **Confirmed decoy status stays 90 days.** Once a bait read confirms
  `trapman-decoy`, Vigil keeps it `confirmed` for 90 days (`confirm_days: 90`).
  Medic is the live operational signal that the shipper and log are still
  healthy during that window.

## Running on Kubernetes

Plain Kubernetes manifests (no Helm chart for Trapman) live in
[`trapman/k8s/`](trapman/k8s/). Build Trapman from
`colombo-77/Trapman`'s own `Dockerfile` and push it to your site's registry;
Vigil ships no Trapman image.

1. Create the `trapman` namespace (separate from Vigil's release namespace so
   Vigil's in-namespace `podSelector: {}` NetworkPolicies do not expose Vigil's
   backend or daemon to Trapman) and the Vector push Secret (mounted only on
   the `vector` container, never on `trapman`):

   ```sh
   kubectl apply -f docs/examples/trapman/k8s/namespace.yaml
   kubectl -n trapman create secret generic trapman-push-secret \
     --from-literal=token='<push-secret>'
   ```

2. Apply the remaining manifests (updating `image:` in `deployment.yaml` to
   your registry's Trapman image, and `VIGIL_PUSH_URL` if your Helm release
   name is not `vigil`):

   ```sh
   kubectl apply \
     -f docs/examples/trapman/k8s/pvc.yaml \
     -f docs/examples/trapman/k8s/configmap-vector.yaml \
     -f docs/examples/trapman/k8s/deployment.yaml \
     -f docs/examples/trapman/k8s/service.yaml \
     -f docs/examples/trapman/k8s/networkpolicy.yaml
   ```

3. **Declared directory and push secret on Helm.** With the chart's default
   `emptyDir` State Directory, Settings refuses saving integration secrets.
   To supply `HTTP_PUSH_TRAPMAN_TOKEN` via `daemon.extraEnv` (and
   `backend.extraEnv`), let the daemon create `http-push-trapman` from
   `VIGIL_INTENT_DIR` **before** adding `HTTP_PUSH_TRAPMAN_TOKEN` to
   `daemon.extraEnv`; otherwise Vigil's boot-env collision check
   (`core/integrations/integration_bridge_service.py`) skips creating the new
   instance (`its setting HTTP_PUSH_TRAPMAN_TOKEN would collide with one that
   exists`). Sites using a persistent `stateDirectory.volume` can save the
   secret in Settings instead.

### Isolation and networking notes

- **Security context:** `replicas: 1`, `strategy: {type: Recreate}`,
  `automountServiceAccountToken: false`, pod `runAsNonRoot: true`,
  `runAsUser: 1000`, `runAsGroup: 1000`, `fsGroup: 1000`, and both containers
  set `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, and
  `capabilities: {drop: [ALL]}`. Vector mounts an `emptyDir` at
  `/var/lib/vector` and reads `/data` read-only.
- **TCP readiness probe:** `readinessProbe` uses `tcpSocket` on port `8088` so
  kubelet probes write zero lines to `/data/events.jsonl`.
- **Loopback-bound dashboard:** `deployment.yaml` sets `DASH_HOST=127.0.0.1`
  (overriding Trapman's Dockerfile `0.0.0.0` default). Reach the dashboard only
  via `kubectl -n trapman port-forward deploy/trapman 9091:9091`.
- **Wildcard DNS and visitor IP:** Point `<domain>` and `*.<domain>` (matching
  `TRAP_DOMAIN`) at the `trapman` front Service address. The Service sets
  `externalTrafficPolicy: Local` to preserve visitor source IP.
- **Pod-scoped NetworkPolicy and RWX alternative:** `networkpolicy.yaml`
  selects namespaces via `kubernetes.io/metadata.name` and Vigil pods via
  `app.kubernetes.io/name: vigil` + `app.kubernetes.io/component` (no hardcoded
  `app.kubernetes.io/instance`). Ingress admits TCP `8088` (maze traffic; narrow
  `from:` to your internal segment or edge proxy) and TCP `9598` from Vigil's
  `backend` pod only. Egress admits only DNS (`53` UDP/TCP to `kube-dns`) and
  TCP `8081` to Vigil's `daemon` pod (paired with companion ingress policy
  `vigil-daemon-allow-trapman` in Vigil's namespace when
  `networkPolicies.enabled=true`). Because NetworkPolicy is pod-scoped,
  allowing Vector to reach `daemon:8081` also permits the `trapman` container
  in the same pod to reach that port (though Trapman holds no push secret and
  makes no outbound connections). If you need strict zero-egress on the Trapman
  container itself, split Trapman and Vector into two pods sharing a
  `ReadWriteMany` PVC for `/data` and apply a deny-all egress policy to the
  Trapman pod alone.

### Observed Kubernetes and Medic results (`kind`)

Verified live on a throwaway `kind` cluster (`kindnet` CNI enforcing
NetworkPolicy) beside Vigil Helm chart `1.4.0` (`medic.enabled=true`,
`networkPolicies.enabled=true`, `bifrost.enabled=false`,
`llmWorker/agentServe/agentWorker/mcpRunner/agentShell` off,
`medic.extraVolumes` mounting `trapman-medic-addon`, and `VIGIL_INTENT_DIR`
mounting `site/zones.md`, `decoys/trapman.md`, `integrations/http-push-trapman.md`,
and `integrations/metrics-endpoint-trapman.md`).

1. **Security, probes, and isolation:** Both `trapman` and `vector` ran as
   `uid=1000`, `gid=1000`, `CapEff: 0000000000000000`, `NoNewPrivs: 1`, with no
   service account token mounted, read-only rootfs enforced, and no
   `VIGIL_PUSH_SECRET` in `trapman` env. After rollout and readiness checks,
   `/data/events.jsonl` did not exist (`0` lines). Pod IP `:9091` timed out
   while `kubectl -n trapman port-forward deploy/trapman 19091:9091` returned
   HTTP `200`. NetworkPolicy checks:
   - `trapman -> 1.1.1.1:443`: `TIMEOUT`
   - `trapman -> vigil-backend:6987`: `TIMEOUT`
   - `trapman -> vigil-postgres:5432`: `TIMEOUT`
   - `trapman -> vigil-daemon:8081`: `CONNECTED`
   - `vigil-daemon -> trapman-metrics:9598`: `TimeoutError`
   - `vigil-backend -> trapman-metrics:9598/metrics`: HTTP `200` with exact
     `trapman_log_bytes 0` and single-line `command` label on
     `trapman_log_size`.
2. **Decoy intake on Kubernetes:** Authenticated bait reads using the leaked
   credential from `/v1/documents/D4016-0` (`10.244.0.31` on
   `vault-ops-1a3fd0.tarnwick.test` and `10.244.0.32` on
   `metrics-int-779981.tarnwick.test`) flowed Trapman → Vector →
   `http-push-trapman`, storing findings
   `push-trapman-91a40f94-a19d-46a5-8d3d-a64ab6716037` (`2027-01-02
   12:14:08.989000`) and `push-trapman-3712badd-9f75-420f-b1de-fd9e3a5ab1bb`
   (`2027-01-02 12:24:14.394000`). With `orchestrator.settings` enabled and
   reader `user-9fb240e2a572`, both opened restricted Cases
   (`case-2027-01-02-98ac1a5f` and `case-2027-01-02-cfe0aa66`,
   `reader_principal_ids: ["user-9fb240e2a572"]`) with `threat-hunt` runs
   (`b9beee17-fb69-5fce-a76f-6974b3394df0` and
   `f9e1128a-0027-55f4-a60c-6e2183632147`). `core.decoys.coverage()` reported
   `1` decoy declared, `1` `confirmed`, `0` uncovered paths (`confirm_days:
   90`). `source_health` showed `http-push-trapman` healthy
   (`consecutive_failures: 0`, `dropped_total: 0`, `filtered_total: 0`) and
   `metrics-endpoint-trapman` collecting both `trapman_log_bytes` and
   `vector_component_received_events_total{component_id="trapman_log",
   component_kind="source", component_type="file"}`.
3. **Add-on loading and Medic incident open/clear:** With the committed
   `addon.json` (`0.1.0`, sha256
   `242075ba93bcd391a9355c84b7ed0bd405aee0781dddb888357f801ca76f26b5`),
   `GET /v1/pack` reported `addon.source: "bundled"`, `supplied_addon.status:
   "same"`, `addon_refused: []`, `stale: false`, `in_vigil_range: true`, and
   `rules_skipped: 0`. To exercise `ingest.trapman-shipper-silent` inside the
   run budget, the test used `interval_seconds: 15` and a temporary `0.1.1`
   add-on build with `quiet_window.default: 2m` (the committed pack ships
   `quiet_window.default: 6h` and `interval_seconds: 60`). Because this
   checkout's bundled `services/medic/packs/bundled/medic-core.json` is still
   `0.11.0` (predating `ingest-metrics-endpoint-failing.yaml`), a temporary
   `medic-core` `0.15.0` pack built from `services/medic/packs/medic-core` was
   imported into Medic to exercise `ingest.metrics-endpoint-failing`:
   - `ingest.trapman-shipper-silent` (`inc_753ab8a5256e85d7a4f63fc6`): held
     silent after seeding one request → `active_since 12:18:15Z`, `opened
     12:20:15Z`; sent one request → `resolving` → `resolved 12:30:30Z`
     (`cleared`).
   - `ingest.trapman-log-near-limit` (`inc_2c4330e6b268e0228ac1d9ff`): ran
     `truncate -s 170000000 /data/events.jsonl` (162.1 MiB) → `active_since
     12:22:00Z`, `opened 12:24:00Z`; ran `truncate -s 0 /data/events.jsonl` →
     `resolved 12:30:30Z` (`cleared`).
   - `ingest.metrics-endpoint-failing` (`inc_966f642ed3bf6f543d081fdf`):
     scaled `deploy/trapman` to `0` (`consecutive_failures: 21`,
     `unhealthy`; also moved the re-opened `ingest.trapman-shipper-silent`
     incident `inc_083d65b4c5a3b953cf8da0b9` to `resolving` once
     `age(metrics_endpoint.collected_at) >= 300`, proving the freshness guard)
     → `active_since 12:37:15Z`, `opened 12:39:15Z`; scaled back to `1` →
     `resolved 12:45:30Z` (`cleared`).
   - `python -m services.medic.store verify` passed (`ok: 30 records, head seq
     29 hash 577b1b0d4f3a291bb1bf06420041a6d525871552f30e478b3e0f0b9ab8195681`).

## A test read

To confirm the decoy end to end without starting a hunt: in Declared decoys,
as a reader of the decoy lead list, pick `trapman-decoy`, name the `ip:` key
of the host you will test from, and choose a window. From that host, fetch a
guest token from `api.<domain>` and make one authenticated request to any
leaked non-`api` host returned by it. The read starts no hunt, its intake row
reads "test read", and the test is recorded as passed. See
[Test reads](../decoys.md#test-reads).
