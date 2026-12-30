# Runtime sensors

A runtime sensor watches processes, files and network calls on a host or in a
cluster and raises an alert when one of its rules matches. Falco and Tetragon
are two. Any sensor that can post its alerts as JSON joins Vigil as an
[HTTP push source](http-push.md): a declared field map turns each alert into a
finding that names the host, the process, the namespace/workload, the pod and
the container, and carries the rule's ATT&CK technique.

Vigil ships no sensor code and no sensor rules. You run the sensor and write or
pick its rules; Vigil reads what it posts.

What a finding from a sensor gives you:

- **Entity Keys.** `host:`, `process:` and `workload:<namespace>/<name>` keys,
  so the sensor's alerts link to other findings and to memory on the same
  node, binary or workload.
- **A case that names the workload.** When a hunt links the alert to a case,
  the case lists the workload beside the host and user.
- **A coverage layer.** The technique ids become the finding's labels, so the
  source is its own row on the coverage map by layer
  (Detections → Coverage → By layer) for each technique its alerts carried in
  the window.
- **The rule that fired.** With `rule_path` mapped, the finding names its Falco
  rule or Tetragon policy and resolves to that rule's version in the inventory
  (Vigil's copy first, else the one library rule with that name). Accurate
  grades the rule from its judged alerts, and Caught passes a version when an
  emulated step on a listed host cites its finding. That is the only way a
  runtime rule is proven: by emulation, through this resolution. Vigil never
  searches a sensor itself.

## Falco

[Falco](https://falco.org) posts each alert to one URL with its built-in
`http_output`. Declared file:
[`http-push-falco.md`](examples/http-push/http-push-falco.md).

```yaml
fields:
  title_path: rule
  rule_path: rule
  description_path: output
  time_path: time
  severity_path: priority
  hostnames_path: hostname
  processes_path: output_fields.proc.exepath
  techniques_path: tags
  namespace_path: output_fields.k8s.ns.name
  pod_path: output_fields.k8s.pod.name
  container_path: output_fields.container.name
```

Falco's `output_fields` keys hold dots (`k8s.pod.name`). A path writes them as
they are; see [the field map](http-push.md#the-field-map).

### Where to point it

In `falco.yaml`:

```yaml
json_output: true
json_include_output_property: true
json_include_tags_property: true
http_output:
  enabled: true
  url: "http://<daemon-host>:8081/ingest/http-push-falco/<secret>"
```

Falco sends no `Authorization` header from `http_output`, so the secret goes in
the URL. Put TLS in front of the daemon's listener when the path crosses a
network you do not trust.

**Every rule's output must carry the mapped keys.** Falco puts in
`output_fields` only the fields a rule's output names, and a mapped path that
does not resolve drops the post as `unmapped`. Add the four mapped fields to
every rule with Falco's `append_output` setting:

```yaml
append_output:
  - match:
      source: syscall
    extra_fields:
      - proc.exepath
      - container.name
      - k8s.ns.name
      - k8s.pod.name
```

Off a cluster, the `k8s.*` fields are present and null, which stores nothing.

**Kubernetes.** Install Falco as a DaemonSet (the `falcosecurity/falco` Helm
chart) and set the same keys under the chart's `falco:` values
(`falco.json_output`, `falco.http_output.url`, `falco.append_output`). Every
node posts to the one source; `hostname` names the node. `k8s.ns.name` and
`k8s.pod.name` come from the container runtime's labels and need no plugin.

Falco names no Deployment or other owner by default, so this map sets no
`workload_path` and the workload is `<namespace>/<pod>`. With the `k8smeta`
plugin loaded, add `k8smeta.deployment.name` to `extra_fields` and map
`workload_path: output_fields.k8smeta.deployment.name` to key the workload on
the Deployment instead. Map it only when every post carries it.

**A single Linux host.** Install the `falco` package and set the same
`json_output` and `http_output`. Map only what a host has:

```yaml
fields:
  title_path: rule
  rule_path: rule
  description_path: output
  time_path: time
  severity_path: priority
  hostnames_path: hostname
  processes_path: output_fields.proc.exepath
  techniques_path: tags
```

The cluster map works on a host too: with the namespace null no workload is
stored, but `container.name` reads `host` for a process outside a container,
and that is stored as a container.

### Its post

A shell in a container, from Falco's stock rule `Terminal shell in container`
with the extra fields above:

```json
{
  "uuid": "5b6d7e2a-0c1f-4a8e-9d3b-2f4e6a8c0b1d",
  "output": "10:15:02.123456789: Notice A shell was spawned in a container with an attached terminal (evt_type=execve user=root ... container_name=checkout)",
  "priority": "Notice",
  "rule": "Terminal shell in container",
  "source": "syscall",
  "tags": ["container", "shell", "mitre_execution", "T1059", "PCI_DSS_10.2.7"],
  "time": "2026-12-28T10:15:02.123456789Z",
  "hostname": "node-a",
  "output_fields": {
    "container.id": "4f9a2c1b7e3d",
    "container.name": "checkout",
    "evt.time": 1798452902123456789,
    "k8s.ns.name": "payments",
    "k8s.pod.name": "checkout-7c5ddbdf54-x2x9q",
    "proc.cmdline": "bash",
    "proc.exepath": "/usr/bin/bash",
    "user.name": "root"
  }
}
```

### What is stored

One finding under `http-push-falco`:

- title `Terminal shell in container`, the output line as its description (cut
  to 500 characters), and Falco's `time` as its time;
- no severity (below);
- entity context:

  ```json
  {
    "hostnames": ["node-a"],
    "processes": ["/usr/bin/bash"],
    "pods": ["checkout-7c5ddbdf54-x2x9q"],
    "containers": ["checkout"],
    "workloads": ["payments/checkout-7c5ddbdf54-x2x9q"],
    "sensor_rule": {"name": "Terminal shell in container", "namespace": "payments"}
  }
  ```

  The rule resolves to Falco rule `Terminal shell in container` when a library
  source or Vigil's copy holds it; the finding detail names the version, or why
  none (no such rule, or two library rules with that name and no copy).

  so it carries `host:node-a`, `process:/usr/bin/bash` and
  `workload:payments/checkout-7c5ddbdf54-x2x9q`;
- one technique label, `T1059`. `container`, `shell`, `mitre_execution` and
  `PCI_DSS_10.2.7` are not technique ids and are dropped.

Nothing else is kept: not `uuid`, the command line, the user or the rest of
`output_fields`. Map `users_path: output_fields.user.name` only if you want
`user` keys from it; on most nodes it is `root`, which would link every alert.

- No `id_path`: the body's hash is the id, and Falco's time has nanoseconds,
  so two alerts are two findings. The same post sent twice is stored once.
- With no namespace (null, or the post from a host) the finding stores no
  `workloads`. The pod and container are still kept when they have a value.

### Priority

Falco's priorities are Emergency, Alert, Critical, Error, Warning, Notice,
Informational and Debug. **Only `Critical` maps to a severity** (`critical`);
every other priority is stored as no severity. So do not set a severity floor
on this source: with a floor, a finding with no severity is dropped as
`below_floor`. The priority word is still in the output line, which is the
description.

## The same events in your SIEM

The push source keeps only the mapped finding. The sensor's full events reach
your SIEM the way the SIEM already collects them: Falco's file or stdout output
picked up by the SIEM's agent, or Falcosidekick's output for Elasticsearch,
Splunk, Loki and others alongside the push. Hunts and investigations read them
there through `telemetry_search`, as they read any other log. Vigil keeps no
copy of the events.

## Tetragon

Tetragon's events name their TracingPolicy under the event's kind, such as
`process_kprobe.policy_name`. Map it as the rule, with the pod's namespace:

```yaml
fields:
  title_path: process_kprobe.policy_name
  rule_path: process_kprobe.policy_name
  time_path: time
  hostnames_path: node_name
  processes_path: process_kprobe.process.binary
  namespace_path: process_kprobe.process.pod.namespace
  pod_path: process_kprobe.process.pod.name
```

A `TracingPolicyNamespaced` is keyed `<namespace>/<name>` in the inventory, so
with a namespace mapped Vigil tries `<namespace>/<name>` before `<name>`; a
cluster-wide `TracingPolicy` resolves by its name. Each path must resolve on
every post the source takes, so give a source one event kind (a mapped path
that does not resolve drops the post as `unmapped`).

### From observe to enforce

A Tetragon policy observes until a `contain_workload` switches one workload to
enforce under it ([acts](acts.md#carrying-contain_workload)). A person may
approve that at any time. A run no person started may carry it only once the
policy has earned enforce here: a fresh Caught pass on its current version from
an emulation, at least `enforce_live_days` live (Settings → Limits & autonomy;
default 14), no finding resolving to it a person judged false in those days,
and no Release of it by a person on any workload in the last 7 days. Until
then the proposal waits for a person with a sentence naming what is missing.
Map `rule_path` as above, so the policy's findings resolve to it and a person's
judgment of them counts.

## Request rules (SecLang)

A web edge (a reverse proxy running the Coraza or ModSecurity engine) runs
request rules written in SecLang. Vigil reads them as a third runtime format,
`seclang`, beside Falco and Tetragon: a rule library or a proposal can carry
one, and the edge runs it, never Vigil.

**Format.** A `.conf` file of `SecRule` and `SecAction` directives. Vigil reads
only what the inventory needs: it joins `\` line continuations, keeps a
`chain` and its links as one rule, and reads each rule's actions. The rule's
`id:` is its key, `msg:` its title, and ATT&CK ids found in its `tag:` values
(`tag:'attack/T1190'`, `tag:'T1190'`, any case) its techniques. A rule with no
technique is listed and counts toward none. Other directives in a library file
(`SecMarker`, `SecComponentSignature`, engine settings) are skipped. Under the
`auto` format a `.conf` reads as SecLang only when it holds a `SecRule` or
`SecAction`, so other config files in a repo add no rules.

**Lint.** Every rule needs an `id` and a `phase`; a library rule without them
gets no credit. A Vigil copy (`seclang/<id>.conf` in the overlay, the
`seclang_conf` argument of `save_detection_rule`, or a proposal's `seclang`
paste) must also:

- hold exactly one rule (its chain included) and no other directive, such as
  `SecRuleEngine`, `SecRuleRemove*`, `SecRuleUpdate*`, `Include` or
  `SecAuditLog*`;
- act only with `pass` (add `log` so the edge logs each match), and carry no
  `deny`, `drop`, `block`, `redirect`, `proxy`, `allow`, `ctl:` or `exec`;
- use an id no other inventory source holds. The save names the source that
  holds it, such as a Core Rule Set library. The engine refuses to load two
  rules with one id, so a Vigil copy never overrides a library rule. Vigil
  reserves no id range and sets no id: the author picks one.

**Shadow and live.** A SecLang copy follows [the same rollout](#vigils-copies-shadow-and-live)
as a Falco rule. In shadow the deploy pull request adds the file to the
SecLang rule repo (the git source marked as the deploy target, format
`seclang`), and the edge runs it in observe once your pipeline applies it.
It is proven only by an emulated or weakness-test step on a listed target that
the rule matched; a real request it matched proves nothing, because an
attacker shapes what a rule matches. Switching a rule to block for one host is
a separate act, `block_request` on `<host>@<id>`, which Coraza carries on a
Caddy edge ([coraza.md](coraza.md)).

**Naming the rule.** The edge must post each match to an
[HTTP push source](http-push.md) with the matched rule's id mapped as
`rule_path` (the id the engine logs for the rule that matched). A
finding whose `rule_path` is the copy's id resolves to it: in shadow it is
stored as *Not triaged: in shadow* and counted on Detections; live, it is
triaged. An id resolves to Vigil's copy first, else to the one library rule
with that id.
On Caddy with coraza-caddy, the engine's own HTTPS audit writer posts each
match ([coraza.md](coraza.md#matches-to-vigil-an-http-push-coraza-source),
[`http-push-coraza`](examples/http-push/http-push-coraza.md)).

## Vigil's copies: shadow and live

A Falco rule, Tetragon policy or SecLang request rule Vigil drafts (a
proposal's runtime copy) goes through the same rollout as a SIEM copy, read
from its sensor's or edge's findings instead of from searches Vigil runs.
Vigil never runs it; the sensor or edge runs it once the pull request to your
rule repo is merged.

- **Shadow.** The sensor runs the copy in observe mode. A finding that resolves
  to the copy is stored but not triaged, and it is never sent to the
  orchestrator or to a case. Triage lists it as *Not triaged: in shadow*, with
  the rule's name. Each rollout sweep counts these findings per UTC day.
  Detections → Rules and Proposed show the count, for example
  *In shadow · 3 days · 12 findings*.
- **Promotion.** The copy goes live when all of these hold:
  - the shadow days in the rollout limits have passed;
  - no day went over the daily hit limit;
  - lint passed;
  - it is proven by emulation (a Caught pass), or a person accepted it unproven.

  Runs and Sees don't apply, because Vigil does not run the copy. Under Assist,
  the move asks a person for approval, as every promotion does.
- **Not proven.** Until emulation catches it, the proposal and the rule say
  *not proven* and give the reason: no emulator is bound, no host is listed for
  emulation, the last emulated step missed it, or no emulated step on its
  technique has caught it yet. On the proposal, **Accept unproven** records a
  person's written reason on the proposal's record (`accepted_unproven`, for
  that version). The sweep then treats the acceptance like a Caught pass. The
  coverage map still counts the rule unproven.
- **Live.** Its findings are triaged and reach cases like any other alert.
- **Demotion.** A live copy goes back to shadow on a day over the hit limit,
  or when at least half of the findings that resolved to its version since it
  went live (and at least ten) are judged not real.

No person action moves a copy to live directly. A finding of a library rule,
or of a copy that is already live, is triaged as before. If the shadow check
cannot read the inventory, the finding is triaged as usual.

## Other sensors

Any sensor that posts one JSON object per alert, or a list of them, fits the
same path: declare an `http-push-<label>` source, map the fields its alert
carries, and point its webhook at the source. The map's rules are in
[`http-push.md`](http-push.md#the-field-map).

## Enforcing sensors

An enforcing sensor can also stop a process. Vigil uses that through the
`contain_workload` act ([acts.md](acts.md#carrying-contain_workload)): one
Kubernetes workload switched from observe to enforce under one named policy,
undone with Release. Tetragon is the worked example; its carrier ships in
Vigil ([tetragon.md](tetragon.md)).

### Tetragon on Kubernetes

1. **The policy, in monitor mode.** Install Tetragon by Helm
   (`cilium/tetragon`, v1.8.0 is the version Vigil pins) and create the
   policy cluster-wide with `policy-mode: monitor` and the action you want
   enforced, such as `block-shell` in [tetragon.md](tetragon.md#your-policy-in-monitor-mode).
   It only observes: each match is a `process_kprobe` event naming it.
2. **Its events in your SIEM, for hunts.** Tetragon writes every event as a
   JSON line to `/var/log/tetragon/tetragon.log` on each node, and the
   chart's `export-stdout` container prints the same lines to its log. Have
   the SIEM's node agent collect either, as it collects other container
   logs. Hunts read them there through `telemetry_search`; Vigil keeps no
   copy.
3. **Its alerts to a push source, through a forwarder.** Tetragon writes JSON
   lines, not webhooks, so a log forwarder posts the policy's events to an
   `http-push-tetragon` source. With Fluent Bit as a DaemonSet mounting
   `/var/log/tetragon`:

   ```ini
   [SERVICE]
       Parsers_File tetragon-parsers.conf
   [INPUT]
       Name    tail
       Path    /var/log/tetragon/tetragon.log
       Parser  tetragon-json
       Tag     tetragon
   [FILTER]
       Name    grep
       Match   tetragon
       Regex   $process_kprobe['policy_name'] ^block-shell$
       Regex   $process_kprobe['process']['pod']['namespace'] .
   [OUTPUT]
       Name           http
       Match          tetragon
       Host           <daemon-host>
       Port           8081
       URI            /ingest/http-push-tetragon/<secret>
       Format         json
       json_date_key  false
   ```

   with `tetragon-parsers.conf` beside it:

   ```ini
   [PARSER]
       Name    tetragon-json
       Format  json
   ```

   (Fluent Bit's stock `json` parser reads `time` as an Apache date and
   warns on Tetragon's.) The forwarder posts a list of events, which the
   source takes. The filter keeps only the policy's events from a pod, so
   every post carries each mapped path. Map the workload so the finding's key is the one the
   act takes. Declared file:
   [`http-push-tetragon.md`](examples/http-push/http-push-tetragon.md).

   ```yaml
   fields:
     title_path: process_kprobe.policy_name
     rule_path: process_kprobe.policy_name
     time_path: time
     hostnames_path: node_name
     processes_path: process_kprobe.process.binary
     namespace_path: process_kprobe.process.pod.namespace
     workload_path: process_kprobe.process.pod.workload
     pod_path: process_kprobe.process.pod.name
     container_path: process_kprobe.process.pod.container.name
   ```

   A shell in Deployment `web` in `demo` is a finding keyed
   `workload:demo/web`.
4. **The act.** A run or a person proposes `contain_workload` on
   `demo/web@block-shell`. Once a person approves it (or the ceiling releases
   it), Tetragon's carrier writes an enforce-mode copy of `block-shell`
   selecting `web`'s pods only, and the case reads *contained*. The next
   shell in `web` is killed; a shell in another workload is still only
   observed.
5. **Release.** Release on the case deletes that copy, and `block-shell`
   only observes `web` again. A person's Release holds the same workload
   from a new act, under any policy, for 7 days, and a later run on it
   recalls the reason.

### Tetragon on a single Linux host

Run Tetragon as a service (the release tarball or package) with the same
monitor-mode policy in `/etc/tetragon/tetragon.tp.d/`. Its events go to
`/var/log/tetragon/tetragon.log`: have the SIEM's agent collect that file
for hunts, and point the same forwarder at it for alerts, mapping only what a
host has (`title_path`, `rule_path`, `time_path`, `hostnames_path`,
`processes_path`, without the filter on namespace).

That gives alerts and hunts only. **`contain_workload` targets Kubernetes
workloads**: on a bare host there is no workload to select, and the smallest
containment Vigil carries there is still `isolate_host`.

### Other enforcing sensors

Any sensor that can enforce a policy on one workload fits the same paths: its
alerts through an HTTP push source or the SIEM, and the act through an MCP
server, bound as the `contain_workload` carrier, that meets the contract in
[acts.md](acts.md#carrying-contain_workload).
