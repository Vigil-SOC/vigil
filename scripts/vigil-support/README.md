# vigil-support

`vigil-support.sh` writes one redacted `tar.gz` that a person can attach to a
support request. It is POSIX `sh` using baseline tools only (no `jq`, no Vigil
Python), and runs on Linux and macOS. This file is the record of the bundle
format.

```
sh scripts/vigil-support/vigil-support.sh [--mode native|compose|desktop|helm] [--state-dir DIR] [--since DAYS]
                                           [--release NAME] [--namespace NS] [--medic]
sh scripts/vigil-support/vigil-support.sh survey [--mode native|compose|helm] [--release-list FILE]   # see "Deployment survey"
```

| Option | Meaning |
| --- | --- |
| `--mode` | Only look for that kind of install. `native` and `compose` mean a checkout, `desktop` means Desktop standalone, `helm` means a Helm release read from the administrator's machine (see [Helm](#helm)). |
| `--state-dir` | Vigil's State Directory. Default `$VIGIL_DIR`, else `~/.vigil` (Desktop: its app-data directory). |
| `--release`, `--namespace` | `--mode helm` only: pick the Helm release and its namespace. Either one without `--mode helm` is an error. |
| `--release-list FILE` | `survey` only: embed a release's `list.json` in the survey (see [Deployment survey](#deployment-survey)). Without `survey` it is an error. |
| `--since DAYS` | How far back journal and macOS log sources reach, and the window of the Medic section. Default 7. macOS `log show` uses 24 h unless `--since` is given. |
| `--medic` | Also collect Medic's section. See [Medic section](#medic-section). Without this flag the bundle is unchanged. |

The bundle is written to the current directory as
`vigil-support-<install|host>-<version>-<UTC yyyymmddThhmmssZ>.tar.gz`
(`install` when one install was found, `host` otherwise). If that name is taken
by a concurrent run, `-1`, `-2`, ... is appended. An earlier bundle is never
collected into a new one. With `--medic`, when the section is collected, the
same reserved name is also written beside the archive as
`<that name>.medic.json` (so a `-1` archive has a `-1` side file). That side
file is the part that can go on a public defect report. The archive, including
`medic/section.json` inside it, is for the site's own team.

## Detection

- **Native and Compose from source**: a Vigil checkout (the one holding the
  script, `$VIGIL_REPO_ROOT`, or the current directory) plus running
  `deeptempo-*` containers. `compose` when `deeptempo-backend` runs, else `native`.
- **Desktop standalone**: running containers of Compose project `vigil`.
- **Helm**: only with `--mode helm`, never probed (a stray kubeconfig on a Docker
  host would be contacted otherwise). `helm list -A -o json` (`-n NS` with
  `--namespace`), keeping releases whose chart is `vigil-*`.
- More than one install found: nothing is written, the installs are listed, and
  the exit code is 1. Pick one with `--mode` (Helm: `--release NAME --namespace NS`).
- None found: a host-only bundle that says so and records, in `manifest.json`
  under `looked`, where the script looked.

## Layout

```
SUMMARY.txt
manifest.json
configuration/
health/
logs/
system/
medic/section.json    only with --medic, and only when the section is collected
```

`configuration/`, `health/` and `logs/` hold the install's own files (below);
with no install found each is an empty directory with a `not collected` entry.
`system/` holds the host-level files in the second table.

| Path | Source |
| --- | --- |
| `configuration/env` | the checkout's `.env` (native, compose) |
| `configuration/compose-config.yml` | `docker compose -p <project> -f <files> config` (compose, desktop). The project and files come from the `com.docker.compose.project` and `...config_files` container labels, else the checkout's `infra/docker/docker-compose.yml` or the Desktop's staged copy. If interpolation fails (the Desktop injects its tokens at launch) the uninterpolated file is used. |
| `configuration/state/` | `backups.json` and `detection_sources.json` (State Directory, see below), `mcp-config.json`, `INTENT.md`, `.vigil-autostart` (checkout, else State Directory) |
| `configuration/deployment/` | native, compose: `infra/docker/` compose, OpenTelemetry, Prometheus and Bifrost config plus Grafana provisioning YAML. Desktop: its staged compose file. |
| `configuration/never-included/` | see below |
| `health/*.json`, `health/*.txt` | `curl` of the API `/api/health` (`VIGIL_API_URL`), daemon `:9091/health` and `/status`, webhook receiver `:8081/health`, agent `:6989` and `:6990` `/healthz`, Bifrost `:8080/health`, stored as returned. An endpoint that does not answer is `not collected` with curl's message. |
| `health/containers.txt` | `docker inspect --format` per container: state, restart count, start time, image. Never raw inspect, never container environments. |
| `logs/checkout/` | native, compose: everything under the checkout's `logs/`, including `.1`-`.4` rotations, PID files and `containers/` |
| `logs/state/vigil.log` | `vigil.log` in the State Directory (all modes, see below) |
| `logs/docker/<container>.log` | all modes: `docker logs --timestamps --since <DAYS> days`. On native these are Postgres, Redis and Bifrost, in addition to the snapshots `start.sh` saves under `logs/checkout/containers/`. |
| `logs/desktop/` | desktop: the app log directory (`vigil-desktop.log*` and the `containers/vigil-*.log` snapshots written on quit). Linux `<State Directory>/logs` (`~/.config/Vigil/logs`), macOS `~/Library/Logs/Vigil`. |

Containers are listed from `docker ps -a`: names `deeptempo-*` or the install's
Compose project (native, compose), project `vigil` (desktop). Lab and demo
containers (`deeptempo-splunk`, `-kafka`, `-elasticsearch`, `-kibana`,
`-misp-*`, `-pgadmin`) and any Ollama container are `not collected` with the
reason `excluded: lab/demo container; state <running state>`. A container that
cannot be read is `not collected` with docker's message.

### State Directory

Native reads `backups.json`, `detection_sources.json` and `vigil.log` from the
host State Directory. Under Compose and Desktop the State Directory is a volume
of the backend container, so without `--state-dir` they are read from there:

- The backend is the kept container with Compose service label `backend` (else
  named `deeptempo-backend`). The mount is the destination ending in `/.vigil`
  in `docker inspect --format` on its `.Mounts` (`/home/vigil/.vigil` in both
  compose files).
- Each file comes from `docker cp <backend>:<mount>/<file> -`, a TAR stream that
  works on a stopped container and runs nothing in it. The one member is
  extracted to stdout, so it goes through the usual size cap, time limit and
  redaction. A symlink or directory is `not collected`, never followed.
- No backend container, no such mount, or a file missing in the container: each
  file is `not collected` with that reason (docker's message for a missing file).
- `--state-dir` makes the host copy win; the default `~/.vigil` is not read in
  these modes, since it may be a stale native directory.
- The `backup-repository-N` entries are listed from the copied `backups.json`;
  those paths are inside the container, so they are noted as not checked.

### Helm

`--mode helm` runs on the administrator's machine (Linux or macOS) with their
current `kubectl` context and `helm`; both must be on `PATH`. No image is pulled.
Nothing is started in the cluster, except when `--medic` is set: that runs one
read-only command, `python -m services.medic section --since-days <DAYS>`,
inside the Medic container (`kubectl exec`). The port-forward helper still runs
under the same time limit and clean-up as everything else, and is gone on exit,
INT and TERM. The host is not the install, so the Docker and checkout
detection is skipped and `system/` holds only the administrator's host files.
Every command names the release's namespace with `-n`. With no release found, or
`helm` or `kubectl` missing (`<tool> not found`), the bundle is a host-only one
and `manifest.json` `looked` says what `helm list` returned.

Pods are selected with `app.kubernetes.io/instance=<release>`. The lab components
`pgadmin` and `splunk` are left out and recorded as
`excluded: lab/demo component <name>; state <phase>`.

| Path | Source |
| --- | --- |
| `configuration/helm-values.yaml`, `helm-values-all.yaml` | `helm get values <release> -n <ns> -o yaml`, user-supplied and `--all`. Read first, so the values they hold are learned and redacted everywhere else. The Secret names and key names (`existingSecret`, `existingSecretKey`, `existingSecretPasswordKey`, `userPasswordKey`) are kept. |
| `configuration/kubernetes-secrets.txt` | Secrets of the namespace: name, type and key names. Never values; `helm get manifest` is not collected. |
| `configuration/configmaps/<name>.yaml` | each ConfigMap of the release |
| `health/pods.txt`, `workloads.txt`, `pods-describe.txt` | `kubectl get pods -o wide`, `get deploy,statefulset,job,hpa`, `describe pods` |
| `health/api.json` | `/api/health` through one `kubectl port-forward` to the backend Service (local port chosen by kubectl). Its `version` is `install.api_version`. If the forward does not come up in time, `not collected` with `timed out after N s`. The other health endpoints are `not collected`: `Helm: only /api/health is read; see health/pods.txt`. |
| `logs/pods/<pod>/<container>.log` | `kubectl logs --timestamps --since <DAYS*24>h` for every pod and container (init containers too) |
| `logs/pods/<pod>/<container>.previous.log` | the same with `--previous`; `not collected`, `no previous container`, where there is none |
| `logs/pods/` | recorded with the reason that a pod replaced or rescheduled cannot be read; that needs the cluster's own log collection |
| `logs/pods/postgres/`, `logs/pods/redis/` | `not collected`, `external, not applicable`, when the release has no such pod |
| `system/tools.txt`, `nodes.txt`, `events.txt` | `kubectl version --client` and `helm version`; the NODE column of `get pods -o wide`; `kubectl get events --sort-by=.lastTimestamp` for the namespace |
| `system/host.txt`, `clock.txt`, `os-release.txt` | as above, for the administrator's machine |

The other `system/` files are `not collected`: `Helm: the host is not the install`.

A response of `forbidden` is `not collected` with the reason
`needs elevation: <first line of the cluster's message>`, which names the missing
permission. The final output then says that cluster permissions are missing,
instead of suggesting `sudo`. If `get pods` is refused, `logs/pods/` is that one
entry.

**By-hand release check** (against a real cluster, before a release): install the
chart with planted secrets (`--set secrets.postgresPassword=PLANTED-pg
--set secrets.jwtSecretKey=PLANTED-jwt`, plus `existingSecret` pointing at a
real Secret), force a container restart (for example `kubectl exec <pod> -- kill 1`; deleting the pod
creates a new one with no previous log), then run `sh vigil-support.sh --mode helm`. Check that every section above is
present or `not collected` with a reason, that `PLANTED-*` appears nowhere in the
unpacked bundle (`grep -r PLANTED`), that the Secret name from `existingSecret`
does, that `kubernetes-secrets.txt` holds no values, and that the restarted
container has a `.previous.log` from before the restart. Repeat with a
read-only user to see the `needs elevation` entries.

### Never included

Recorded as `configuration/never-included/<name>`, `not collected`, reason
`never included; present` or `never included; absent`, source the path. The
content is not read: `secrets.enc`, `master.key`, `jwt_secret`, `redis_password`,
`postgres_password`, `postgres_app_password`, `postgres_agent_password`, the State
Directory `.env`, `~/.deeptempo/.env`, the Desktop app's `config.json`, the
State Directory's `bifrost/` data, and each local backup repository named by
`backups.json` (a remote repository is noted as not checked). Passphrases live
in `secrets.enc`.

### System

| File | Source |
| --- | --- |
| `host.txt` | `hostname`, `uname -a` |
| `clock.txt` | `date` in UTC and local time, timezone abbreviation |
| `timezone-sync.txt` | `timedatectl` (Linux) or `systemsetup` (macOS) |
| `processes.txt` | `ps -ef`, the full list |
| `processes-vigil.txt` | the same list filtered to `vigil` and `deeptempo` |
| `disk.txt` | one `df -Pk` per Vigil write location that exists, each headed by its path |
| `os-release.txt` | `/etc/os-release` or `sw_vers` |
| `journal.txt` | Linux: `journalctl --since "<DAYS> days ago"` |
| `syslog.txt` | Linux: `/var/log/syslog`, else `/var/log/messages` |
| `kernel.txt` | Linux: `dmesg` |
| `macos-log.txt` | macOS: `log show`, Docker and Vigil entries only |

Logs a normal user cannot read are `not collected` with the reason
`needs elevation`; the final output says that running with `sudo` includes them.
(Helm: see above.)

Run with `sudo`, the script still examines the invoking user's install:
home-derived paths (the State Directory, the Desktop paths,
`~/.deeptempo/.env`) resolve against the invoking user's home, not root's,
the manifest's `looked` list says so, and the finished bundle is handed to
the invoking user (`SUDO_UID`:`SUDO_GID`) so they can read, review and
attach it. If the handover fails, the final output says the bundle is
root-owned and where it is. `sudo` resets `VIGIL_DIR`, so a non-default
State Directory needs `--state-dir` (or `sudo --preserve-env=VIGIL_DIR`).

## Medic section

`--medic` runs one read-only command inside Medic's own runtime and writes
nothing into Medic:

```
python -m services.medic section --since-days <DAYS>
```

`<DAYS>` is the script's `--since` (default 7). The command's stdout, when it
exits 0, is `medic/section.json` in the archive and `<archive name>.medic.json`
beside it. The side file uses the archive's reserved name and numeric suffix,
mode 0600, and under `sudo` the same `SUDO_UID`:`SUDO_GID` hand-off as the
bundle. It is not written when the section is not collected, and it is removed
if the archive is not written. The script does not parse the JSON.

The side file is the part meant for a public defect report. The archive is for
the site's own team, under the data notice: it still holds the hostname, the
process list and the logs. Nothing is uploaded; the operator shares a file.

Before the closing data notice, a collected section prints a block labelled
`Medic section (for a public report)` with the path, the `--since` window, the
byte size and the SHA-256 of those bytes, and says the incident count and the
field names are the file header. The bundle's own SHA-256 is the block after
the notice.

The section is not passed through `redact.awk` and is not tail-cut. Stdout is
kept only when every byte is printable ASCII or a newline, it is not empty,
and it is at most 1 MiB. Otherwise the item is `malformed` and neither copy is
written. A non-zero exit is `not collected` with the command's stderr line
(that line still goes through the filter). The rest of the bundle is written
either way.

Which incidents are in the file is Medic's command, not this script. It is the
set whose stored `would_have` action is `prepare_support_bundle`: today, every
lane-3 incident that was open during `--since`. A lane-1 daemon death or hang
(`pipeline.daemon-component-failed-compose`,
`pipeline.daemon-component-hung-compose`) that Medic restarted is in it too, so
the defect stays reported after the restart cleared it. Each incident has a
`fix` list, empty when nothing was run: one object per restart attempt with
`action` (the incident's L1 name), `who` (`admin` or `medic`; the session id is
never written), `level` (`L0`, `L1` or `L2`) and `result` (`cleared`,
`not_cleared`, `not_back`, `not_verified`, or `""` until verified). Vigil's lane-3 notice
(`core/platform/medic_incidents.py`, `_BUNDLE`) and the first-start summary's
defect line tell the admin to run
`sh scripts/vigil-support/vigil-support.sh --medic`, so the bundle holds the
incident the notice is about, and say the script must be from Vigil 1.1.3 or
later. A copy older than 1.1.3 does not know `--medic`: it stops on the
unknown option and writes nothing. Run without `--medic`, the script does not
collect this section.

Lane reasons in the file, and the words those notices use. `_GATE` and
`_UNKNOWN` in `core/platform/medic_incidents.py` are quoted here as they stand:

| `lane.reason` | Meaning |
| --- | --- |
| `lane1_gate_failed` | "A fix rule didn't pass Medic's safety check, so no fix was offered." |
| `unknown_signature` | "Medic saw a signature it does not recognise, so no fix was offered." |
| `rule` | A detection rule matched. The incident is on the lane that rule names. The notices have no fixed sentence for this reason; they describe the fault. |

Rights, by shape:

| Shape | How the command runs |
| --- | --- |
| Compose | `docker exec` into `deeptempo-medic` (the container already runs as uid 10001). |
| Helm | `kubectl exec` into the one Running and Ready pod labelled `app.kubernetes.io/component=medic,app.kubernetes.io/instance=<release>`, container `medic`. That needs `create` on `pods/exec`. Pod names change on every restart, so the grant cannot be narrowed to one pod name. Leave the section uncollected rather than grant that verb: the bundle is still written. A `forbidden` response is `needs elevation` with the cluster's line, same as the other Helm items. |
| Host-native | Only when this script is already root. It then runs `nice -n 10` as `vigil-medic`, with the interpreter, app dir and data dir from `scripts/medic/host-native/medic.sh` (`VIGIL_MEDIC_HOST_RUNTIME`, default `/opt/vigil-medic`; `VIGIL_MEDIC_DATA_DIR`, else `/Library/Application Support/vigil-medic` on macOS, else `/var/lib/vigil-medic`). The `medic-loop` sudo rule is not used, and the loop does not have to be running. Not root: `needs elevation`, and the script does not run sudo. This is also the path when no install was detected. |
| Desktop | `not installed`. |

No container named `deeptempo-medic`, or no Running and Ready Medic pod: `not collected`, Medic's history is still kept, and a rerun once Medic is running collects the section.

## `manifest.json`

```json
{
  "format_version": 1,
  "support_version": "0.6.0",
  "created_utc": "2026-10-05T19:14:56Z",
  "mode": "host",
  "host_os": "Linux 6.12.94",
  "install": {"found": false, "description": "no Vigil install found", "api_version": null},
  "looked": ["checkout: none at /tmp", "docker: not installed"],
  "entries": [
    {"path": "system/processes.txt", "state": "collected", "reason": "ok",
     "source": "ps -ef", "bytes": 24326, "redactions": 5},
    {"path": "system/kernel.txt", "state": "not collected", "reason": "needs elevation",
     "source": "dmesg"}
  ]
}
```

Every item appears exactly once with a `state` and a free-text `reason`.

- `state` is `collected` or `not collected`.
- A `collected` entry has `bytes` (as stored) and `redactions` (replacements by
  the filter). A source cut at its size ceiling is still `collected` and
  carries `bytes_cut`, the number of oldest bytes dropped.
- `install.api_version` is the `version` from `/api/health` when it answered
  (`VIGIL_API_URL`, default `http://localhost:6987`), else `null`.

## Deployment survey

```
sh scripts/vigil-support/vigil-support.sh survey [--mode compose]
sh scripts/vigil-support/vigil-support.sh survey --mode native
sh scripts/vigil-support/vigil-support.sh survey --mode helm [--release NAME --namespace NS]
```

Each takes `--release-list FILE` (below). `survey` writes `vigil-survey-<UTC yyyymmddThhmmssZ>.json` to the current
directory: how the containers of a Compose install or a Helm release are declared
and which ports are reachable. The running app cannot see this (Medic's Docker
proxy strips users, capabilities, privileges, mounts and ports from what it
relays). It covers Compose, Helm and native (`start.sh`, or the systemd server
built on it): `--mode desktop`, or an install that is not one of those, stops
with a "not covered yet" message and writes nothing. Compose and native are
found by the bundle's detection ("Detection"); `--mode compose` or
`--mode native` forces one in a checkout. Native is described in "Native
survey" below. Helm is chosen with `--mode helm` only, never probed (a stray
kubeconfig on a Docker host would be contacted), and is described in "Helm
survey" below; the rest of this section is the shared format and the Compose side.

**`--release-list FILE`** (any mode) records the release's list of images for a
later check of what runs against what was released. The file is the `list.json`
that `scripts/release-image-list.sh` writes and the `vigil-release:<version>`
image carries (a scratch image with no shell: it is copied out, never run).
Online:

```
id=$(docker create ghcr.io/vigil-soc/vigil-release:1.2.0 none)
docker cp "$id":/list.json ./list.json && docker rm "$id"
```

Air-gapped, use the `list.json` that travels with the release's image bundle (or
the `vigil-release` image, loaded and copied the same way) and pass its path. The
collector fetches nothing and does not interpret the list: it embeds the file's text, compacted
(newlines and indentation dropped), as `release_list`, for the reader of the
survey to use. Without the flag `release_list` is `null`. A file that cannot be
read, is empty, holds control characters, is larger than 768 KiB (the upload
takes 1 MiB) or is not an object with a non-empty `images` array is not
embedded: `release_list` is `{"state": "not_collected", "reason": "refused"}`
and the survey says why on stderr. That is a textual check, not a JSON parse.

The survey is not a support bundle and never goes into one. A bundle is for
sharing with support; this file is a list of what an attacker would want to know
(which container runs as root, holds the Docker socket, or listens on all
interfaces), so **treat it as an attack-surface map**: keep it as private as a
credential and do not attach it to a public report. It does not need
`redact.awk`; on Compose it reads `secret-names.txt` for the credential names
below. It creates no bundle, archive or temp file
outside the private work directory that is removed on exit.

**What is never read.** Facts only: settings, booleans, digests, modes and names. No
environment value, secret value or file content is written. The one file content
read is a `.env`'s, for the names of the credentials set in it (Host items). The
declared settings come from `docker compose config` (the project and files from
the container labels, else the checkout, plus `infra/docker/medic/docker-compose.medic.yml`
beside it) and only the keys below are taken from it; `environment` and
`secrets` are not. Compose's output is kept in the private work directory only.
Required variables that are unset (`POSTGRES_PASSWORD` and the like) get a
placeholder, as `scripts/release-image-list.sh` does. Everything else is
`docker ps`, `docker inspect --format` and `docker image inspect --format`,
never a whole inspect dump. Nothing goes over the network.

```json
{
  "format": "vigil-deployment-survey",
  "format_version": 1,
  "vigil_version": "1.2.0",
  "mode": "compose",
  "collected_utc": "2026-12-01T19:31:12Z",
  "elevated": false,
  "host": "vigil-host",
  "wsl2": false,
  "release_list": {"version": "1.2.0", "commit": "2c96af0...", "images": [{"ref": "ghcr.io/vigil-soc/vigil-backend:1.2.0@sha256:...", "...": "..."}]},
  "containers": [
    {"workload": "medic-dockerproxy", "container": "deeptempo-medic-dockerproxy",
     "image": "vigil-medic-dockerproxy:local", "image_digest": null, "user": "10003:10003",
     "run_as_non_root": true, "privileged": false, "allow_privilege_escalation": false,
     "caps_add": [], "caps_drop": ["ALL"], "seccomp": "default", "read_only_root": true,
     "host_network": false, "host_pid": false, "host_ipc": false,
     "host_mounts": [{"source": "/var/run/docker.sock", "read_only": true}],
     "docker_socket_mount": true,
     "networks": [{"name": "docker_medic-private", "internal": true}]}
  ],
  "ports": [{"owner": "backend", "port": 6987, "proto": "tcp", "bind": "0.0.0.0"}],
  "excluded_containers": [{"container": "deeptempo-kafka", "state": "running"}]
}
```

Format version 1 is a contract for the tools that read the file.

- **Envelope.** `vigil_version` is this script's `VERSION`. `collected_utc` is
  the run time. `elevated` is true when the script ran as root. `host` is the
  host name when it is only letters, digits, `.`, `-` and `_`, else `unknown`.
  `wsl2` is true inside WSL2 (`WSL_DISTRO_NAME` set, or "microsoft" in
  `/proc/version`: the two probes of `is_wsl` in `scripts/lib.sh`, which is not in
  the support tarball). Every string is stripped of control characters and escaped.
- **Additive: `release_list`** is `null` without `--release-list`, else the file's
  JSON as given (compacted, not parsed or rewritten), else
  `{"state": "not_collected", "reason": "refused"}`. See `--release-list` above.
  Helm has it too.
- **Additive: `checkout`** (native only; absent in the other modes) is
  `{"commit": "<40 hex>", "dirty": false}`: `git rev-parse HEAD` in the
  `start.sh` checkout, and whether `git status --porcelain` shows a change to a
  tracked file (untracked files are ignored: the survey file itself lands in the
  current directory). `null` when there is no git checkout, `git` is missing or
  fails, the checkout is not the top of its repository, or another user owns it
  (git's "dubious ownership" under `sudo`: no `safe.directory` override is made,
  so run the survey as the user who owns the checkout).
- **`containers[]`** has one entry per service of the release's image set: the
  default Compose set plus the `daemon` and `medic` profiles, one-shot services
  included, read from the declared settings whether or not the service runs.
  Lab and demo profiles are not in it.
  - `workload` is the service name; `container` is its `container_name`, else the
    name of the running container of that service, else `null`.
  - `image` is the declared image; `image_digest` the local image's repo digest
    (`sha256:...`), `null` when the image is not local or was built locally.
  - `user` is the declared `user`; empty means the image's own. `run_as_non_root`
    follows `user`, else the image's `USER`; it is `null`, never `false`, when that
    cannot be told (the image is not local, or the user is a name, not a uid).
  - `privileged`, `host_network` (`network_mode: host`), `host_pid` and `host_ipc`
    (`pid`/`ipc: host`), `read_only_root` (`read_only`) are the declared booleans.
    `allow_privilege_escalation` is false when `security_opt` has
    `no-new-privileges`. `caps_add` and `caps_drop` are `cap_add` and `cap_drop`.
    `seccomp` is the declared profile (`unconfined`, a path), else `default`.
  - `host_mounts[]` lists the bind mounts as `{source, read_only}`.
    `docker_socket_mount` is true when a bind source or target is a Docker or
    Podman socket (so a `VIGIL_MEDIC_DOCKER_SOCKET` override counts); whether that
    mount is read-only is on its `host_mounts` entry.
  - `networks[]` lists the Docker networks as `{name, internal}`; `internal` is
    `docker network inspect`'s `Internal`, `null` when the network cannot be read
    (it does not exist, or Docker refused).
- **`ports[]`** is every published port of the install's Compose project, optional
  profiles and lab containers included, whoever started them, as bound at run
  time: `owner` is the service (else container name), `port` the host port,
  `proto` `tcp` or `udp`, `bind` the host address (`0.0.0.0`, `::`,
  `127.0.0.1`, ...). A stopped container binds nothing; a project with nothing
  running gives an empty list, not `not_collected`.
- **`excluded_containers[]`** names the lab and demo containers left out of
  `containers[]` (the `Detection` list above, `ollama` included) with their
  running state, as the bundle does.
- Any of the three lists may instead be `{"state": "not_collected", "reason": R}`.
  `R` is `needs_elevation` (Docker refused this user: the survey prints
  "re-run with sudo"), `timed_out`, `refused` (any other Docker or Compose error) or
  `not_in_this_shape` (a list that does not apply).

- **Host items** (Compose and native; "Host items" below):
  `files[]`, `env_credentials[]` and `host_facts`.

When Docker refuses the user, `ports` and `excluded_containers` are
`needs_elevation`, and so are `containers` unless the Compose files were found
through the checkout: they are then still read from `docker compose config`,
which needs no daemon, with `image_digest` and the `networks[]` `internal` flags
`null`. This is never reported as "no Vigil install found". Exit 0 means a file
was written, `not_collected` lists included.
Under `sudo` the file is handed to the invoking user (`SUDO_UID`:`SUDO_GID`),
as the bundle is.

The same limits as the bundle apply to each command (20 to 60 s). The survey
refuses when more than one install is found, as the bundle does.

**Uploading it.** `POST /api/deployment-survey` (form field `file`, `platform.write`,
up to 1 MB) stores the latest survey for the Day 1 Report's Deployment Hardening
module; `GET /api/deployment-survey` says when and where it was collected. The
upload is refused with its reason when the file is not `format: "vigil-deployment-survey"`
version 1, is from another Vigil version (re-run the survey), contradicts the
install (the desktop app; `mode: helm` when the API is not in Kubernetes;
`mode: compose` when it is, or when it runs on its host; `mode: native` when it
runs in a container or in Kubernetes) or has a host, cluster, namespace or other name
outside the charsets above. The survey is read, never trusted: only known fields
are kept, and the trail records the file's SHA-256, size and mode.

### Host items

Read on the Compose host, never through a container (no `docker cp`, `docker
exec` or helper container). No file content and no value is written: a file
gives its mode, a `.env` the names of its keys whose value is non-empty.

```json
  "files": [
    {"name": "checkout/.env", "mode": "600", "owner_only": true},
    {"name": "medic/api_key", "mode": "600", "owner_only": true},
    {"name": "state", "state": "not_collected", "reason": "needs_elevation"}
  ],
  "env_credentials": [
    {"file": "checkout/.env", "names": ["SHODAN_API_KEY"]},
    {"file": "state/.env", "state": "not_collected", "reason": "needs_elevation"}
  ],
  "host_facts": {
    "disk_encryption": {"covered": false, "method": "dm-crypt", "collected_utc": "2026-12-04T05:00:01Z"},
    "time_sync": {"synchronized": true, "source": "metadata.google.internal", "collected_utc": "2026-12-04T05:00:01Z"},
    "runtime_api": {"tcp": false, "tlsverify": false, "collected_utc": "2026-12-04T05:00:02Z"}
  }
```

- **`files[]`** is `{name, mode, owner_only}` for each file that exists:
  `checkout/.env`; `medic/<file>` for each file in `VIGIL_MEDIC_SECRETS_DIR`
  (default `~/.vigil-medic/secrets`); and `state/secrets.enc`,
  `state/master.key`, `state/jwt_secret`, `state/redis_password`,
  `state/postgres_password`, `state/postgres_app_password`,
  `state/postgres_agent_password` and `state/.env` in the State Directory.
  `mode` is the octal permission bits from `stat`; `owner_only` is
  true when no group or other bit is set. On Compose the State Directory is
  read in two places, with `stat` only: `secrets.enc`, `master.key` and `.env`
  from the host side of the backend container's `/home/vigil/.vigil` mount, else
  the project's `vigil_home` volume; and `jwt_secret`, `redis_password` and the
  three `postgres_*` files from the host's State Directory (`$VIGIL_DIR`, else
  `~/.vigil` of the invoking user under sudo), where the host scripts write them
  (macOS reads it directly too). When the volume cannot be read it
  is one entry, `{"name": "state", "state": "not_collected", "reason": R}`:
  without root on Linux the volume's mountpoint under `/var/lib/docker` gives
  `needs_elevation`. When the host directory cannot be read, each of the five
  files is its own `{"name": "state/<file>", "state": "not_collected", "reason": R}`
  entry.
- **`env_credentials[]`**, for `checkout/.env` and `state/.env`: the names in
  `secret-names.txt` whose value is non-empty there (the last assignment wins).
  The upload keeps the integration credentials (the secret fields of
  `INTEGRATION_SECRET_FIELDS`) and the database passwords (`POSTGRES_PASSWORD`,
  `POSTGRES_APP_PASSWORD`, `POSTGRES_AGENT_PASSWORD`); the other keys Compose
  needs (Redis, Bifrost) are left out.
- **`host_facts`**: one object, each fact with its own `collected_utc`, or
  `{"state": "not_collected", "reason": R, "collected_utc": ...}`.
  - `disk_encryption`: `covered` is whether a `crypt` device is under the
    filesystem holding Docker's data root (`docker info`'s `DockerRootDir`,
    else `/var/lib/docker`; `findmnt --target`, then `lsblk -s`), `method`
    `dm-crypt`. On macOS, `fdesetup status`, `method` `filevault`. `null` when
    it cannot be told (the root is not on a block device: ZFS, a network share).
  - `time_sync`: `synchronized` from `timedatectl` (`NTPSynchronized`), else
    `chronyc tracking`'s leap status; `source` is chrony's reference, else
    systemd-timesyncd's server, `null` when none is named. On macOS,
    `systemsetup -getusingnetworktime` (needs an administrator) and the
    `server` of `/etc/ntp.conf`.
  - `runtime_api`: `tcp` is whether dockerd listens on a `tcp://` host, and
    `tlsverify` whether it verifies clients, read from `/proc/<dockerd>/cmdline`
    and the `hosts` and `tlsverify` keys of `/etc/docker/daemon.json` only. No
    dockerd on the host (Podman, a remote daemon) is `refused`.
- `R` is a reason above, or `in_docker_vm`: on macOS the State Directory and
  dockerd sit inside Docker Desktop's VM, which the survey does not enter.
  `needs_elevation` marks only a read that failed for want of root; the time,
  disk and dockerd reads normally need none. Inside WSL2 they are collected and
  not scored (`wsl2`).

### Native survey

```
sh scripts/vigil-support/vigil-support.sh survey --mode native
```

For `start.sh` and the systemd server built on it: the backend, frontend, daemon
and agents run on the host, and Compose runs only their dependencies. The file
is the Compose one with `"mode": "native"` and the same envelope (`host`,
`wsl2`, `elevated`). Run it on the host Vigil runs on: the Day 1 Report
compares `host` with the backend's own host name, and on a mismatch its
Deployment Hardening header says "needs a person: survey from <x>; this install
is <y>" above the results (the survey is still scored).

- **`containers[]`** holds only the services of the checkout's Compose project
  that have a running container: the dependencies `start.sh` and
  `scripts/app_up.sh` start (Postgres, Redis, Bifrost, plus any `--with`
  service and the backup loop), read as on Compose. When Docker refuses the
  user, which of them run cannot be told, so the list is `not_collected`.
- **`ports[]`** is the dependency containers' published ports, as on Compose,
  and the host's listening TCP sockets on Vigil's own ports only, never the
  host's other listeners: 6987 `backend` (`BIND_HOST`, default `127.0.0.1`),
  6988 `frontend` (the Vite dev server), 8081, 9090 and 9091 `daemon`
  (`DAEMON_BIND_HOST`), 6989 and 6990 `agent` (`AGENT_BIND_HOST`). They are
  read with `ss -ltn` on Linux and `lsof -nP -iTCP -sTCP:LISTEN` on macOS
  (which lists this user's sockets only: run it as the user who ran
  `start.sh`), filtered to those ports before anything is written. A wildcard
  address (`*`) is `0.0.0.0`, or `::` for an IPv6 socket on macOS.
- **Host items** are the Compose ones, with one difference: the State Directory
  is the host directory the bundle resolves (`$VIGIL_DIR`, else `~/.vigil` of
  the invoking user under sudo), read with `stat` directly; there is no volume,
  and `state/redis_password` is among the files.

### Helm survey

```
sh scripts/vigil-support/vigil-support.sh survey --mode helm [--release NAME] [--namespace NS]
```

The same file (`format_version` stays 1), read with your own `kubectl` and `helm`
from the release `helm list` finds (`--release`/`--namespace` narrow the search,
more than one release stops the run, as the bundle does). It is a separate
collector from the Compose one; neither needs the other's tool.

**What is never read.** The workload, Service, NetworkPolicy, RoleBinding,
namespace, Ingress, ServiceAccount, PersistentVolumeClaim, StorageClass and pod-status reads are `kubectl get -o go-template` with templates that name only the
fields below, so an env value, a Secret or ConfigMap name, and the `env`,
`envFrom` and non-hostPath `volumes` of a pod never reach the script. It never
runs `kubectl get secrets`, `helm get values` or `helm get manifest` (the
manifest holds rendered Secret contents). No image is pulled.

```json
{
  "format": "vigil-deployment-survey", "format_version": 1, "vigil_version": "1.2.0",
  "mode": "helm", "collected_utc": "2026-12-01T19:31:12Z", "elevated": false,
  "cluster": "kind-vigil", "namespace": "vigil", "release_list": null,
  "containers": [
    {"workload": "vigil-backend", "container": "backend",
     "image": "ghcr.io/vigil-soc/vigil-backend:1.2.0", "image_digest": null,
     "running_digests": ["sha256:9f0c...64 hex digits"], "user": "1000",
     "run_as_non_root": true, "privileged": false, "allow_privilege_escalation": false,
     "caps_add": [], "caps_drop": ["ALL"], "seccomp": "default", "read_only_root": false,
     "host_network": false, "host_pid": false, "host_ipc": false,
     "host_mounts": [], "docker_socket_mount": false, "networks": null,
     "labels": {"app.kubernetes.io/component": "backend", "app.kubernetes.io/instance": "vigil"},
     "automount_token": false}
  ],
  "services": [{"name": "vigil-backend", "type": "ClusterIP"}],
  "ports": [{"owner": "vigil-ui", "port": 30080, "proto": "tcp", "bind": "0.0.0.0"}],
  "excluded_containers": [{"container": "vigil-pgadmin", "state": "running"}],
  "netpols": [{"name": "vigil-deny-all", "policy_types": ["Ingress", "Egress"],
    "pod_selector": {"match_labels": {"app.kubernetes.io/instance": "vigil"},
      "match_expressions": [{"key": "app.kubernetes.io/component", "operator": "NotIn", "values": ["agent-shell"]}]}}],
  "roles": [{"binding": "vigil-upgrade", "binding_kind": "RoleBinding", "role": "vigil-upgrade",
    "role_kind": "Role", "service_account": "vigil-upgrade", "scope": "namespace"}],
  "ns_labels": {"pod-security.kubernetes.io/enforce": "baseline"},
  "ingress": [{"name": "vigil", "tls": true}],
  "volumes": [{"claim": "data-vigil-postgres-0", "workload": "vigil-postgres",
    "storage_class": "gp3", "provisioner": "ebs.csi.aws.com", "encryption": {"encrypted": "true", "kmsKeyId": "set"}}]
}
```

- **Envelope.** As for Compose, without `host` and `wsl2` (the script records
  nothing about the machine it runs on). `elevated` is always false: Helm access
  is not machine elevation. `cluster` is `kubectl config current-context`: a
  context name, not a Kubernetes object name (EKS contexts are ARNs, GKE's are
  `gke_proj_zone_name`), so it may hold letters, digits and `. - _ : / @`, up to
  253 characters. Anything else writes no file and says to rename it with
  `kubectl config rename-context`. **The upload child must accept exactly this
  charset.** `namespace` is the release's namespace.
- **`containers[]`** is read from the pod templates of the release's Deployments,
  StatefulSets, Jobs and CronJobs, declared settings whether or not a pod runs
  (a workload scaled to 0 is in it), init containers and the chart's hook Jobs
  included. Same fields as Compose, from the container's `securityContext` over
  the pod's. `workload` is the workload name. `image_digest` is the `@sha256:`
  pinned in the image reference, else `null`. `user` is the effective
  `runAsUser` (empty when unset). `run_as_non_root` is true for `runAsNonRoot`
  true or a `runAsUser` above 0, false for 0, and `null` when neither is
  declared (never false for "unknown"). `privileged` and `read_only_root` are false
  unless declared; `allow_privilege_escalation` is true unless declared false (the
  Kubernetes default). `host_network`, `host_pid` and `host_ipc` come from the pod
  spec. `host_mounts[]` is the container's volume mounts of `hostPath` volumes,
  `{source, read_only}` with the host path as `source`; `docker_socket_mount` is
  true when one is a `docker.sock` or `podman.sock`. `networks` is `null`.
  - **Additive:** `running_digests[]` are the distinct `sha256:<64 hex>` digests
    the workload's pods run this container's image at, from the `imageID` in
    each pod's status (the part after `@`; a bare `sha256:` imageID is the image
    config, not a registry digest, so it is left out). A pod belongs to the
    workload that owns it (a Deployment through its ReplicaSet, a CronJob through
    its Job); Succeeded and Failed pods and init containers that have not run
    are not counted. `[]` when no pod runs (scaled to 0); `null` when the pods
    could not be read (`kubectl` refused or timed out), and a `containers` list
    that is itself `not_collected` stays so. The read is `kubectl get pods -l
    app.kubernetes.io/instance=<release>` with a template that prints only the
    owner, phase, container name and `imageID`.
  - **Additive:** `labels`, the pod template's labels, a string map: a later
    scorer matches NetworkPolicy selectors against it.
  - **Additive:** `seccomp` is `default` for `RuntimeDefault`, `unconfined`, the
    profile path for `Localhost`, and `unset` when neither the container nor the
    pod declares one. `unset` is not the runtime default on Kubernetes.
- **`excluded_containers[]`** names the lab workloads (`pgadmin`, `splunk`) left
  out of `containers[]`, with the phase of their pod (`no pods` when none, `unknown`
  when pods could not be read). Their Services still count below.
- **`services[]`** (additive) is `{name, type}` for every Service of the release.
- **`ports[]`** is `{owner, port, proto, bind}` for NodePort and LoadBalancer
  Services only: `owner` is the Service, `port` the node port (NodePort) or the
  Service port (LoadBalancer), `bind` is always `0.0.0.0` (reachable beyond the pod
  network). `loadBalancerSourceRanges` is not read. A release with none gives `[]`.
- **`netpols[]`** (additive) is every NetworkPolicy of the namespace, the chart's
  and anyone else's, as data: `name`, `policy_types` (empty when the policy sets
  none) and `pod_selector` with the raw `match_labels` map and `match_expressions`
  list. No selector is evaluated here.
- **`roles[]`** (additive) has one entry per RoleBinding (of the namespace) or
  ClusterRoleBinding with a ServiceAccount subject that is the account of a pod of
  the release (a pod with no `serviceAccountName` uses `default`):
  `{binding, binding_kind, role, role_kind, service_account, scope}`. `scope` is
  `cluster` for a ClusterRoleBinding only; a RoleBinding to a ClusterRole is
  `namespace`. Rules are not copied. It is all or nothing: if either kind cannot
  be read the whole list is `{"state": "not_collected", "reason": "refused"}`.
- **`ns_labels`** (additive) is the namespace's `pod-security.kubernetes.io/*`
  labels only, as a string map (`{}` when none), else not collected.
- **Additive: `containers[].automount_token`** is whether the pod gets a
  service-account token: the pod template's `automountServiceAccountToken`, else
  its ServiceAccount's, else `true` (the Kubernetes default). `null` when the
  ServiceAccounts could not be read or the pod's account is not among them. Only
  each account's name and `automountServiceAccountToken` are read.
- **Additive: `ingress[]`** is `{name, tls}` for each Ingress labelled with the
  release; `tls` is whether `spec.tls` is non-empty (the chart renders it only when
  `ingress.tls` is set). `[]` when the release has none.
- **Additive: `volumes[]`** has one entry per PersistentVolumeClaim of the release
  as `{claim, workload, storage_class, provisioner, encryption}`. A claim is the
  release's when it carries `app.kubernetes.io/instance=<release>`, is named
  `<template>-<statefulset>-<n>` for a `volumeClaimTemplate` of one of its
  StatefulSets (the controller copies the selector labels, so this is a fallback),
  or is named by a pod volume of one of
  its workloads. `workload` is that StatefulSet or workload (`null` for a labelled
  claim no workload names, such as the upgrade Job's after the Job is gone).
  `storage_class` is the claim's class; when the claim names none, the class
  annotated `storageclass.kubernetes.io/is-default-class: "true"` (or its beta
  annotation), and `null` for an explicit `storageClassName: ""` (a static
  volume). `provisioner` is that
  class's. `encryption` holds only these StorageClass parameters, when set; the
  scorer decides which of them count for which provisioner
  (`core/reporting/deployment_score.py`, `_AT_REST`):

  | Parameter | Recorded as | Counts for |
  | --- | --- | --- |
  | `encrypted` | its value, lower-cased | `ebs.csi.aws.com`, `kubernetes.io/aws-ebs`, `rbd.csi.ceph.com`, `driver.longhorn.io` (when `"true"`) |
  | `kmsKeyId` | `"set"` | `ebs.csi.aws.com`, `kubernetes.io/aws-ebs` |
  | `disk-encryption-kms-key` | `"set"` | `pd.csi.storage.gke.io` |
  | `diskEncryptionSetID` | `"set"` | `disk.csi.azure.com` |
  | `diskEncryptionType` | its value | `disk.csi.azure.com` |

  No other parameter is read: some name Secrets. Key ids are never copied. An
  external database (`postgresql.enabled=false`) shows as no postgres claim and no
  postgres workload. The list is all or nothing: if the claims, the
  StorageClasses (cluster-scoped) or the workloads cannot be read it is
  `{"state": "not_collected", "reason": "refused"}` (or `timed_out`).

**Refusals.** `kubectl` saying "forbidden" is `refused`, never `needs_elevation`
(sudo does not help); `timed_out` is a command that hit its limit; any other
`kubectl` error is `refused`. A refused or timed-out list never stops the survey:
exit 0, the list marked, and the final output says some reads were refused. When
`helm list` itself is forbidden but both `--release` and `--namespace` are given,
the survey carries on from those names and the label
`app.kubernetes.io/instance=<release>`; if it then finds nothing of the release it
stops with a message and writes nothing. With no release found, no `kubectl` or
`helm`, or a context name outside the charset, it exits 1 with no file.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | A bundle (survey: a survey file) was written. Not-collected items are listed in the final output. |
| 1 | No bundle was written: several installs found (several Helm releases too), not enough free space, a missing redaction filter, a database password file that exists but cannot be read (its value could not be redacted; nothing is written), bad options, or a write failure. A survey: no release found or not covered, or a kube context name outside the allowed charset. |

## `SUMMARY.txt`

A short plain list: version, mode, host OS, UTC time; a line when the tool's
`VERSION` differs from the version `/api/health` reports; the not-collected
items with reasons; the never-included entries under their own heading
"Never included (existence only)" (they are by design, not failures; the
manifest records them as `not collected`, reason `never included; ...`); a
short paragraph on container logs (`logs/docker/` reaches back to each
container's creation, a hand-recreated container starts its log afresh, and
the snapshots Vigil saves before its own teardowns live under
`logs/checkout/containers/` or `logs/desktop/containers/`, while Vigil's own
services also log to `logs/state/vigil.log`); per-file redaction counts; the sentence that credentials in
free log text matching no known format cannot be guaranteed caught; and the data
notice.

## Redaction

Every captured byte goes through `redact.awk` with `secret-names.txt`
(`awk -f redact.awk -v names=... -v values=... -v counts=... -v name=<file>`)
before it enters the bundle. `medic/section.json` does not (see
[Medic section](#medic-section)). The `.env` and the rendered Compose config are read
first, then the three database password files in the State Directory (`postgres_password`,
`postgres_app_password`, `postgres_agent_password`; each file's first line is the value), and the filter run with `-v learn=1` prints the values worth catching
elsewhere; they go into a file in the private work directory and are passed as
`values`, so the same value is also replaced in free text such as container logs
and the process list. Only credential-class fields are learned: names ending in
`password`, `passphrase`, `secret`, `token`, `key`, `apikey`, `dsn`, `passwd` or
`pwd`, and `webhook_url`, with a value of 6+ characters, plus the password of any
`scheme://user:pass@host` URL (a URL password is a credential wherever it sits).
Comment lines are never learned, and neither are usernames, user and client IDs:
those are redacted by name where `secret-names.txt` lists them, but their values
are ordinary words elsewhere (`elastic` in an image name). A learned value is
replaced only where it stands alone: a word character at either end of it must
not touch another word character, so `hunter2hunter2` is replaced in `pw=hunter2hunter2` but not in
`hunter2hunter2x`. Longest values win, and the
replacement is never scanned again. Long flags are caught too: `--auth-token
<value>`, `--api-key=<value>` and `--password <value>` in a process list lose
the value when the flag name would be a secret name (the value ends at the next
blank; a value that is itself a `--flag` is left alone; `-p value` is not
touched). A value that is only a variable reference (`$NAME`, `${NAME}`, `${NAME:-}`, `${NAME:?...}`) is kept readable, and `${NAME:-default}` keeps the reference with the default redacted (`${NAME:-[REDACTED]}`; learned like any credential value). A key name right after a `/` is a path component, not a key, so `/backup/passphrase:ro` is kept. The values never reach the bundle, the manifest or the output. A not-collected
reason that quotes a command's error message goes through the filter too. If the filter cannot run, the item is `not collected`; the
unredacted input is never copied. `SUMMARY.txt` and `manifest.json` are written
by the script itself and hold only paths, versions and reasons.

## Safety

- `umask 077` throughout; the bundle is mode 0600 and holds plain text only.
- Work happens in a private temp directory that is removed on exit, INT and
  TERM, along with any helper processes. A reserved output name is removed too.
- Free space is checked first (1 GiB on the temp and output file systems).
  Nothing is written when it is short.
- The script never reads stdin and never prompts. `ENABLE_KEYRING` is unset,
  and nothing it runs touches the keychain or changes the install.
- Limits: 60 s per source (90 s for system logs), 5 min overall, 50 MiB raw per
  source keeping the newest bytes, 1 GiB raw per bundle. The time limit is plain
  `sh` (macOS has no `timeout`).
- `LC_ALL=C`. A symlink is followed only to a regular file inside the location
  being collected; otherwise it is recorded as `not collected`.

## Data notice

Printed at the start and end of every run, and ending `SUMMARY.txt`:

> DATA NOTICE: this bundle holds information from this machine: its hostname,
> the full process list with command lines, system logs and disk usage. Known
> credential formats and secret names are redacted, but credentials in free log
> text that match no known format cannot be guaranteed caught. Nothing is
> uploaded. Review the bundle before you share it.

When `--medic` collected a section, the end of the run first prints the
`Medic section (for a public report)` block (path, `--since` window, byte size,
SHA-256). It then prints the data notice, then the bundle path, size and
SHA-256 (`sha256sum` or `shasum -a 256`), then the not-collected items and the
never-included entries.

## `VERSION`

`VERSION` ships beside the script and follows the Vigil release (release-please
bumps it). Its first word is the version; the rest of the line is ignored.

## Overrides

The script reads these overrides, which are not for normal use:
`VIGIL_SUPPORT_SOURCE_SECS`, `VIGIL_SUPPORT_LOG_SECS`, `VIGIL_SUPPORT_TOTAL_SECS`,
`VIGIL_SUPPORT_SOURCE_MAX`, `VIGIL_SUPPORT_NOW` (the timestamp in the name) and
`VIGIL_SUPPORT_FS_ROOT` (a prefix for `/etc` and `/var/log` paths).
