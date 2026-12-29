# Vigil SOC Helm chart

Production chart for the Vigil API, daemon, workers, and optional in-cluster
Postgres/Redis.

Full install, values, and troubleshooting:
<https://vigilsoc.org/docs/helm-chart/>

## Agent token

`secrets.agentInternalToken` is the secret the backend, the agent pods and the
daemon present to each other. Chat and every workflow need it. Unset, the chart
generates one and keeps it across upgrades with `lookup`; set it under
`helm template` or a GitOps controller, where `lookup` sees nothing. With
`secrets.existingSecret` or `secrets.externalSecret`, that Secret must contain
`AGENT_INTERNAL_TOKEN`.

## Postgres passwords

Two passwords, and they must differ.

`secrets.postgresPassword` is the database owner (`postgresql.auth.username`,
`deeptempo` by default). It is stored in its own Secret (`<release>-postgres`)
and mounted only on the in-chart Postgres and the upgrade Jobs. It is not in the
application Secret those pods load with `envFrom`.

`secrets.vigilAppPassword` is the `vigil_app` role. The backend, daemon and
workers log in as that role and receive only this password, as
`POSTGRES_PASSWORD`. The upgrade Jobs set it with `ALTER ROLE vigil_app` on
install and upgrade.

`secrets.vigilAgentPassword` is the `vigil_agent` role. agent-serve and
agent-worker log in as that role, which holds only the agent ledger, run leases
and directives, and receive this password by name. They do not load the
application Secret. The upgrade Jobs set it beside `vigil_app`'s.

None has a default, except that an unset `secrets.vigilAgentPassword` is
generated once and kept across upgrades with `lookup` (set it under
`helm template` or a GitOps controller, where `lookup` sees nothing). Set all
three (`openssl rand -hex 24`). With
`secrets.existingSecret` or `secrets.externalSecret`, that Secret must contain
`POSTGRES_APP_PASSWORD` and `POSTGRES_AGENT_PASSWORD`. Put the owner password in `postgresql.auth.existingSecret`
(or `postgresql.external.existingSecret`) rather than in the application Secret.
If the application Secret also holds `POSTGRES_PASSWORD`, the workload env
replaces that variable with `POSTGRES_APP_PASSWORD` before the process starts.
The chart refuses to render the old published default
`change-me-before-production`, and it refuses to render when any two of the
three values are equal.

A database whose owner password is still that published default must be changed
in Postgres first (`ALTER ROLE` for `postgresql.auth.username`). The chart does
not change the owner password. Set `secrets.postgresPassword` to the new owner
password and `secrets.vigilAppPassword` to a different value; the next upgrade
updates `vigil_app`.

## Schema upgrades

`python -m core.upgrade` from the backend image, logged in as the owner, is the
only thing that writes the schema. App pods only check that the database is at
their image's revision. See [docs/upgrading.md](../../../docs/upgrading.md#helm).

| Value | Default | |
|---|---|---|
| `upgrade.acknowledgeVersion` | `""` | Required on install and every upgrade with backups off: this release's version (`appVersion`). A value from an earlier upgrade refuses. With backups on, a valid pair skips the restore point instead. |
| `upgrade.acknowledgeReason` | `""` | Required with backups off: why there is no Vigil restore point. With backups on (`backups.destination.repo`) the upgrade takes one itself and needs no acknowledgement; a valid pair still overrides it and is recorded in `history.jsonl`. |
| `upgrade.stopTimeoutSeconds` | `600` | How long the upgrade waits for the release's pods to stop. |
| `upgrade.persistence.*` | 1Gi, cluster default class | `history.jsonl`, mounted on the upgrade Jobs only. Kept after `helm uninstall`. |
| `upgrade.resources` | 100m / 256Mi requests | |
| `upgrade.enabled` | `true` | `false` renders no upgrade Jobs: run the command yourself. |

- **Install.** A post-install Job takes the empty database to head. Do not use
  `--wait`: Helm waits for Ready before running post-install hooks, and the app
  pods are not Ready until the Job has run.
- **Upgrade.** A pre-upgrade Job (weight -10) runs `--check`. When it refuses,
  nothing is stopped and the previous release keeps serving. Then a second Job
  (weight 0) scales every Deployment and StatefulSet of the release except
  Postgres and Redis to 0, pauses KEDA, waits for the pods to go, ends leftover
  `vigil_app` sessions (a non-superuser owner needs `pg_signal_backend` for
  that), takes the restore point when backups are on (see the values above),
  and upgrades. Only that Job mounts a token, for a
  namespace Role that can scale and patch ScaledObjects. Nothing is
  cluster-scoped. Give `--timeout` enough time for the whole window.
- **Hook leftovers.** The upgrade Jobs, ServiceAccount, Role, RoleBinding,
  ConfigMap, NetworkPolicies and PVC are hooks, so `helm uninstall` leaves
  them. Delete them with `kubectl delete job,sa,role,rolebinding,cm,networkpolicy,pvc
  -l app.kubernetes.io/instance=<release>,app.kubernetes.io/component=upgrade`.
  The Jobs go first or the PVC stays `Terminating`: a finished Job's pods still
  hold it until they are deleted, which the Jobs do themselves 15 minutes after
  they finish. Deleting the PVC deletes `history.jsonl`, the upgrade record.
- **Network policies.** With `networkPolicies.enabled`, the upgrade Jobs reach
  the Kubernetes API through `medic.kubeApi.cidrs` and `medic.kubeApi.ports`,
  as Medic does. The API server's address and port are looked up at install; set
  both where `lookup` can't run (`helm template`, Argo CD, Flux). With a network `backups.destination.repo` they also reach it
  through `backups.egress`. With backups on they also reach Redis, and a hook
  policy admits them to the in-chart Redis, for the restore below.
- **Restore.** A failed upgrade that ran a revision leaves the workloads at 0 and
  the snapshot id in the apply Job's log (`restore point <id>`). With backups on,
  restore it with Vigil's own restore, then `helm rollback`: a one-shot Job
  whose manifest and ordered steps are in
  [docs/upgrading.md](../../../docs/upgrading.md#restoring-after-a-failed-upgrade-backups-on),
  not a chart template. It uses the upgrade Jobs' labels (their policies admit
  it), the State Directory without `backups.json`, the passphrase as a file, the
  destination's credentials, Redis, and `JWT_SECRET_KEY` from the release's
  Secret. `helm rollback` runs none of the upgrade hooks and takes no restore
  point. On a chart-rendered Secret it also puts `secrets.jwtSecretKey` back;
  the steps say what to do about that.

## Scheduled backups

Set `backups.destination.repo` to any restic repository and one pod runs
`python -m core.backup run`: an encrypted snapshot of the database, the erasure
list and the state locations every `intervalHours` (default 24), verified before
it counts. Unset, nothing renders and the last-backup gauge and `/api/storage`
line stay absent. Bifrost's data and `.env` are not in the pod (the manifest
records them as skipped); your values file and Secrets are yours to keep.

| Value | Default | |
|---|---|---|
| `backups.destination.repo` | `""` | The restic repository. Empty turns backups off. An absolute path is local; anything else (`s3:`, `rest:`) is a network destination. |
| `backups.destination.volume` | `{}` | A volume spec mounted at a local `repo`. Never under `stateDirectory`. |
| `backups.destination.passphraseSecret` | `""` | Key in `backups.existingSecret` holding the passphrase. Required. |
| `backups.destination.env` | `{}` | restic variable → key in `backups.existingSecret`, e.g. `AWS_ACCESS_KEY_ID: AWS_ACCESS_KEY_ID`. |
| `backups.destination.intervalHours`, `keepLast` | unset | Left out of `backups.json` when unset: 24 and 14. `keepLast` prunes local repositories only; remote retention is yours, by bucket rules. |
| `backups.existingSecret` | `""` | The Secret you create (or External Secrets materialises). Required with `repo`. |
| `backups.egress.*` | empty | `cidrs` and `ports` for a network destination, `podSelector` / `namespaceSelector` for an in-cluster one. Required with `networkPolicies.enabled` and a network destination, or the chart refuses to render. |
| `backups.restorePointTimeoutSeconds` | `1800` | For the pre-upgrade restore point; the scheduler ignores it. |

- Credentials are environment variables on the backup pod, not files. Keys must
  be valid environment variable names.
- The pod needs a ReadWriteMany `stateDirectory.volume`; the chart refuses the
  default emptyDir. A ReadWriteOnce claim cannot be told apart and is not
  supported.
- The pod holds the database owner password and `JWT_SECRET_KEY` (the paired
  wrapping-key snapshot needs it), mounts no Kubernetes token, and is admitted
  to Postgres, not Redis, by the NetworkPolicy.
- A repository on an in-cluster volume shares the cluster's failure.
- The upgrade Jobs take the pre-upgrade restore point from the same repository
  and need `backups.restorePointTimeoutSeconds` inside Helm's `--timeout`; see
  [docs/upgrading.md](../../../docs/upgrading.md#gitops-and-the-time-an-upgrade-takes).

## Medic add-on pack supplied with the install

Medic loads one add-on rule pack from `/etc/vigil-medic/addon/addon.json` in its
container, at each start, with no one signed in. That includes a new pod, and a
replaced one when `medic.persistence.enabled` is `false` (its data is an
`emptyDir`). Mount the file with `medic.extraVolumes` and
`medic.extraVolumeMounts`, as `daemon.extraVolumes` works:

```yaml
medic:
  extraVolumes:
    - name: medic-addon
      configMap: {name: my-addon-pack}        # key: addon.json
  extraVolumeMounts:
    - name: medic-addon
      mountPath: /etc/vigil-medic/addon
      readOnly: true
```

- Medic runs as uid 10001; the file must be readable by it (a ConfigMap's
  default mode is).
- A ConfigMap holds at most 1 MiB. A larger pack needs another volume type, or
  an image built `FROM` Vigil's Medic image with the file copied there; set
  `medic.image.repository` and `medic.image.tag` to it.
- The file loads only at start. A changed ConfigMap doesn't restart Medic by
  itself: restart it (`kubectl rollout restart deployment/<release>-medic`), and
  give a changed file a new version, since one with the stored add-on's version
  and other content isn't loaded.
- Which version wins, rolling back and what a removal holds back are in
  [Turning Medic on](../../../docs/medic/enable.md#an-add-on-pack-supplied-with-the-install).
  A removal lasts only as long as Medic's data, so on an `emptyDir` it ends at the
  next pod replacement; a lasting removal also takes the file out of the
  ConfigMap or volume.
- Whoever can write that ConfigMap or volume can change the rules Medic runs
  without `medic.admin`, and on Kubernetes the right to edit a ConfigMap can be
  granted without the right to edit the Deployment. Restrict write access to it.

## Agent shell

`agentShell` (on by default) runs the read-only case shell behind the backend's
`read_case_shell` tool: the agent image's `node dist/shell.js`, on port 6992. The
backend gets `SHELL_URL` and `SHELL_TOKEN`; with the shell off the tool leaves
the catalogue.

| Value | Default | |
|---|---|---|
| `agentShell.enabled` | `true` | Render the shell Deployment, Service and NetworkPolicy. |
| `agentShell.replicas` | `1` | Each replica runs up to 8 calls at once. |
| `agentShell.resources` | 50m / 128Mi requests, 1Gi limit | The limit also bounds `/work`, an in-memory emptyDir. |
| `secrets.agentShellToken` | generated | The bearer the backend presents to the shell, in `<fullname>-agent-shell`. |

- **No network but the backend's calls.** Its NetworkPolicy admits backend pods
  on 6992 and denies all egress, and renders whatever `networkPolicies.enabled`
  says; the chart's `-deny-all` policy leaves the shell out, as its open egress
  would undo that. Only a network plugin that enforces NetworkPolicy makes this
  real.
- **Token.** `POST /run` requires `Authorization: Bearer $SHELL_TOKEN`, so a pod
  the policy fails to keep out still cannot run commands. Generated and kept as
  `secrets.mcpRunnerToken` is (set it under `helm template` or GitOps). With
  `secrets.existingSecret` or `secrets.externalSecret.enabled` that Secret must
  carry a `SHELL_TOKEN` key; without it the shell pod does not start and
  `read_case_shell` reports unavailable. The token opens nothing but the shell.
- **Runs as root** with only SETUID, SETGID and KILL, to drop each call to its
  own uid: `baseline` Pod Security admits it, `restricted` does not. No
  credentials or service account token are mounted; `SHELL_TOKEN` is its only
  secret, and no command it runs sees it.

## MCP runner

`mcpRunner` (on by default) runs the catalog's MCP servers in their own pod,
each under its own uid, and serves them on port 6991. The backend and daemon
get `MCP_RUNNER_URL` and `MCP_RUNNER_TOKEN`. Its NetworkPolicy renders whatever
`networkPolicies.enabled` says: ingress from those two pods only, and egress to
DNS and public addresses only (plus the EKS Pod Identity agent), so no server
reaches Bifrost, the daemon or anything else in-cluster or on a private network.
It needs a network plugin that enforces NetworkPolicy.

| Value | Default | |
|---|---|---|
| `mcpRunner.enabled` | `true` | Render the runner Deployment, Service, token Secret and NetworkPolicy. |
| `mcpRunner.image.*` | `<registry>/<namespace>-mcp-runner:<appVersion>` | Built from `infra/docker/Dockerfile.mcp-runner`. |
| `mcpRunner.resources` | 100m / 256Mi requests | |
| `mcpRunner.podSecurityContext`, `mcpRunner.securityContext` | root; `drop: [ALL]`, `add: [SETUID, SETGID, KILL]` | |
| `mcpRunner.networkPolicy.extraEgress` | `[]` | Egress rules appended as-is, for a private destination an enabled server must reach (a SIEM, an egress proxy). |
| `mcpRunner.networkPolicy.exceptCidrs`, `exceptCidrs6` | `[]` | Pod, Service or node ranges on public addresses, blocked in addition to the private ranges. |
| `mcpRunner.networkPolicy.dns` | `kube-system`, `k8s-app: kube-dns` | Where the runner resolves names. NodeLocal DNSCache needs an `extraEgress` rule. |
| `secrets.mcpRunnerToken` | generated | The runner's bearer, in `<fullname>-mcp-runner`. |
| `detectionRules.volume` | unset | Volume for detection rule repositories: read-write on the backend, read-only on the runner, at `/home/vigil/security-detections`. |

- **Runs as root.** The runner needs root to drop each server to its uid, so the
  pod does not admit in a namespace that enforces the `restricted` Pod Security
  Standard. `baseline` admits it.
- **Token.** Left empty, `secrets.mcpRunnerToken` is generated on install and
  read back on upgrade. `helm template` and GitOps controllers cannot read it
  back and would rotate it on every render: set it explicitly there. With
  `secrets.existingSecret` or `secrets.externalSecret.enabled`, the chart creates
  no runner Secret, and that Secret must carry an `MCP_RUNNER_TOKEN` key.
  Without it the runner pod does not start; the backend and daemon still do.
- **A server on its own runner** is a second runner Deployment plus
  `MCP_RUNNER_URL_<SERVER>` on the backend and daemon. The chart does not
  render that yet.

## Bifrost

`bifrost` (on by default) is the model gateway. It holds the AI provider keys,
and its inference routes take no credential. So its NetworkPolicy renders
whenever Bifrost does, whatever `networkPolicies.enabled` says. It admits only
the backend, daemon, LLM worker, agent worker and agent-serve pods, on 8080,
plus `networkPolicies.probeAllowFrom`. No other pod, in this namespace or any
other, and no ingress controller, can reach it. Use `kubectl port-forward` for
its UI. Policies add up, so a policy of your own that admits more pods to
Bifrost widens this one. Only a network plugin that enforces NetworkPolicy makes
this real.

## Declared intent directory

Set `VIGIL_INTENT_DIR` on the daemon to a directory holding `INTENT.md` and
`REVISION`, and the daemon applies each new revision without a restart. Unset,
`INTENT.md` stays observe-only. The daemon is the one applier, and the backend
reads what it applied from the database; mount the directory elsewhere only
for skills (below).

| Value | Default | |
|---|---|---|
| `daemon.extraVolumes` | `[]` | The volume holding the directory. |
| `daemon.extraVolumeMounts` | `[]` | Where the daemon sees it; read-only is enough. |
| `daemon.extraEnv` | `[]` | `VIGIL_INTENT_DIR`, the mount path. |

```yaml
daemon:
  extraVolumes:
    - name: intent
      configMap:
        name: vigil-intent   # INTENT.md and REVISION, rendered by Flux or Argo CD
  extraVolumeMounts:
    - name: intent
      mountPath: /etc/vigil/intent
      readOnly: true
  extraEnv:
    - {name: VIGIL_INTENT_DIR, value: /etc/vigil/intent}
```

- **Revision.** The first line of `REVISION` names it, and the change reason of
  each `config.change` entry the apply writes says it. Vigil does not read
  `.git` and does not verify it. A GitOps controller writes the commit into the
  ConfigMap; a plain checkout writes it in a post-merge hook
  (`git rev-parse HEAD > REVISION`). Without the file the revision is `unknown`.
- **Polling.** The daemon re-reads both files every 30 seconds and acts only
  when their content changes, so a ConfigMap's symlink swap is picked up.
- **What a revision does.** It is rejected whole, naming the file and line, if
  the frontmatter does not parse, names an unknown key or has a value of the
  wrong type. Otherwise only the keys whose declared value changed are written;
  a tightening applies at once, a loosening is recorded as pending and waits
  for a person. A missing directory keeps the last revision, state `degraded`.
  `GET /api/config/intent` shows the revision, its state and the pending keys.

- **Intent without `INTENT.md`.** A directory with no `INTENT.md` reads intent
  as `degraded`; an `INTENT.md` with empty front matter declares nothing.

### Site context in the declared directory

Files under `site/*.md` in the same directory declare zones, crown jewels,
owners and blind spots by selector (format and rules: the "Enforced: a
declared directory" section of the repo's `INTENT.md`). The daemon applies
them in the same poll, on their own verdict, to the `site.applied` row, with
or without `INTENT.md`; a refused site revision names the file and line and
keeps the last good one, and never holds up an `INTENT.md` change. Unsetting
`VIGIL_INTENT_DIR` clears the site at the daemon's next start.
`GET /api/config/site` and the /mcp tool `get_site_context` (`platform.read`)
show what runs. A ConfigMap is flat, so give the files keys such as
`site-zones.md` and mount them with `items`:

```yaml
daemon:
  extraVolumes:
    - name: intent
      configMap:
        name: vigil-intent
        items:
          - {key: INTENT.md, path: INTENT.md}
          - {key: REVISION, path: REVISION}
          - {key: site-zones.md, path: site/zones.md}
```

### Remote MCP sources in the declared directory

Each `sources/<name>.md` in the same directory names one remote MCP server
reached over streamable HTTP; format and rules are in the "Remote MCP sources"
section of the repo's `INTENT.md`. The daemon applies `sources/` in the same
poll, to the `sources.applied` row. A new source, or a change to its URL,
headers or credential names, connects nothing until a person holding
`integrations.install` accepts it (Settings, or
`POST /api/config/sources/accept`); a removal applies at once.

Without a declared directory, sources are added in Settings instead and kept
in the same row. Mounting the directory later replaces those with its
`sources/`, so export them first (or write a `sources/<name>.md` for each you
keep) before you set `VIGIL_INTENT_DIR`.

- **No restart.** The backend and the daemon re-read `sources.applied` every
  10 seconds and connect an accepted source themselves, with or without the
  MCP runner; nothing is launched for it. A pending change or a removal
  disconnects it and withdraws its tools. Its tools start unclassified, so
  they ask first and never reach chat until a person classifies them.
- **On by default.** An accepted source starts switched on; switching it off
  in Settings persists across later commits.
- **Credentials.** Header templates `{{field}}` fill from
  `SOURCE_<NAME>_<FIELD>` (hyphens as underscores) at each connect, the
  encrypted store first, then the environment. With this chart's default
  emptyDir State Directory, Settings refuses to store them, so put the keys in
  `secrets.existingSecret` (or the ExternalSecret), which the backend and
  daemon read as environment. A missing one leaves the source unconnected.
- **Health.** Each source has one Integration Health row, `source-<name>`,
  written at every connect attempt with the client's error, the missing
  credential, or why it is not connected (pending, or a catalogue server of
  the same name, which always wins).
- **Egress.** Vigil enforces no egress for a source: it connects to whatever
  https URL a person accepted, through the proxy and CA bundle the catalog's
  servers get. Limit where the backend and daemon may reach with your proxy's
  allowlist or a NetworkPolicy you add.

```yaml
daemon:
  extraVolumes:
    - name: intent
      configMap:
        name: vigil-intent
        items:
          - {key: REVISION, path: REVISION}
          - {key: sources-acme.md, path: sources/acme.md}
secrets:
  existingSecret: vigil-secrets   # carries SOURCE_ACME_TOKEN beside the rest
```

### Outside tools in `INTENT.md`

The `tools` section of the declared `INTENT.md` spells each outside tool's
effect class and binding, so a redeploy or a second install comes up with the
same tool roles once a person accepts what loosens (Settings › Declared intent,
or `POST /api/config/intent/accept`). Rules are in the repo's `INTENT.md`.

```yaml
tools:
  acme:                       # sources/acme.md, or a catalogue server
    lookup_user:
      class: read
      binding: {capability: identity_lookup}
      definition_hash: 3f1c…  # required on a remote server's tool
```

A stricter class applies on the next poll; anything that widens waits for a
person, and a console change that widens a managed tool answers 409 naming
`INTENT.md` and the line.

### Skills in the declared directory

Keep skills in the same checkout (`skills/<name>/SKILL.md`) and point
`VIGIL_SKILLS_PATH` under the mount, and they are managed by it: the Skills
screen and `GET /api/skills` show the directory and its revision, and Vigil
refuses every save, upload, delete, repo install and library update there.
They change by commit; a changed skill is held until its scan clears it, as
any other. Every process that loads skills needs the mount and both settings:

```yaml
config:
  VIGIL_SKILLS_PATH: /etc/vigil/intent/skills
backend:
  extraVolumes: [{name: intent, configMap: {name: vigil-intent}}]
  extraVolumeMounts: [{name: intent, mountPath: /etc/vigil/intent, readOnly: true}]
  extraEnv: [{name: VIGIL_INTENT_DIR, value: /etc/vigil/intent}]
llmWorker:
  extraVolumes: [{name: intent, configMap: {name: vigil-intent}}]
  extraVolumeMounts: [{name: intent, mountPath: /etc/vigil/intent, readOnly: true}]
# daemon: as above.
```

A ConfigMap is flat, so a skill folder needs a volume that keeps directories
(a git-sync sidecar's emptyDir, or a ReadOnlyMany claim) rather than one
ConfigMap.
