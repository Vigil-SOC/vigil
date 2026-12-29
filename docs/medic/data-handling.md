# What Medic reads, keeps and sends

Medic (the System Watcher) watches this install's own health. This page says what its sensors read, what it keeps (where, for how long, about whom, who can see it, how to delete it), what leaves the install, and Medic's limits, for Docker Compose, Helm and host-native. It is for an operator, and for whoever approves turning Medic on. [Turning Medic on](enable.md) is the setup. The project's own position on data is in [PRIVACY.md](../../clients/claude-code/PRIVACY.md); this page doesn't restate it.

Medic is off by default. Where the install shapes differ, the page names them.

## What Medic reads

Medic's sensors do this:

- **Compose and Helm.**
  - They read Vigil's backend through Medic's gateway, which has a fixed list of read-only routes. Sign-in routes can never be listed.
  - They read the state and health of the services Medic watches, and the logs of some of them: seven services on Compose and five on Helm (no Bifrost or backup).
  - They read health endpoints directly on Medic's network.
- **Compose.** Medic reads containers only through its Docker proxy. The proxy serves reads only for containers in Medic's own Compose project.
- **Helm.** Medic's own ServiceAccount is read-only. Medic lists the pods and workloads in its namespace. It keeps a pod's name, state, restart count and version.
- **Host-native.** Medic reads the loopback health of the agent worker, agent serve and the daemon. It has no gateway, no log tail and no container reads.

**What Medic can't reach.** On Compose and Helm, Medic can't reach Vigil's database, Redis or Bifrost directly, because of Medic's networks.

## Redaction

- Every line is redacted before anything is stored.
- An observation that can't be redacted is dropped and counted.
- A Medic log record that can't be redacted is written as a fixed line, `log record withheld: redactor failed`.
- Redaction removes **secret shapes only**: credentials, tokens, private keys and the like. Names, emails, usernames, addresses, hostnames and alert text in Vigil's logs can be kept.
- Kept text is capped: at most 10 excerpts per decision record, of at most 500 characters each. An incident can gather more through later records.

## What Medic keeps

### In Medic's own store

- **The decision log.**
  - It keeps 90 days and is purged hourly while Medic runs. That is fixed: there is no retention setting.
  - The size cap is 1 GiB, and no shipped shape changes it. At the cap, records older than 7 days are purged early. If that isn't enough, recording stops, and Medic says so on its status.
  - On Compose and host-native, recording also stops when free disk space falls below the larger of 10% and 2 GiB.
  - On Helm the cap is 1 GiB or half the volume, whichever is smaller, and there is no free-space floor.
  - With Helm persistence off, the history lasts only as long as the pod. It survives a container restart and is lost when the pod is replaced.
- **Beside the log, and not purged:** level state, pack state and the instance id. Pack state includes who imported the active pack and the last-known-good pack it can revert to, and the add-on versions held back (id, channel and version, with no person's identity: see [Turning Medic on](enable.md#an-add-on-pack-supplied-with-the-install)). These last as long as Medic's data does.
- **Moved-aside corrupt stores:** a store that is corrupt, or whose chain doesn't verify, is moved aside. The newest two are kept until replaced.
- **Trace capture:** off on every shipped shape, with no supported switch.
- **Medic's own logs.** On host-native they are set up as [Turning Medic on](enable.md#host-native-startsh) describes. On Compose and Helm, the container runtime's log settings apply.

Where the store lives: the `medic_data` volume on Compose, the data volume on Helm (a PersistentVolumeClaim, or an `emptyDir` with persistence off), and `/var/lib/vigil-medic` on host-native (`/Library/Application Support/vigil-medic` on macOS).

### In Vigil's database

The backend keeps these about Medic. None of them is purged by age, and they outlive deleting Medic's own data.

- Medic's status: when the backend last reached it, and a small snapshot of its status.
- A record of the incident notices already sent, each with the pack's summary and fix text.
- The notices themselves, each addressed to one person (see [What the notices say](#what-the-notices-say)).
- Which Medic incident holds a supervisory suggestion (see [What Vigil does with what Medic reports](#what-vigil-does-with-what-medic-reports)).

### What is kept about people

- **The session identity** (an opaque user id, not a name or email) on feedback, pack changes, level changes (with the reason a raise requires) and fix runs, plus an optional admin comment, which is redacted.
- **Who imported the active pack and the last-known-good pack.** This isn't purged.
- **Each notice's recipient,** in Vigil's database.
- **The Medic incident kept on a suggestion** that was dismissed or replaced while held.
- **Log excerpts can name third parties,** because redaction removes secret shapes only.

### Who can see it

- **In the console:** `medic.read` views and `medic.admin` acts. By default Admin and Manager hold `medic.read`, and Admin holds `medic.admin`. An operator can change the grants, and a change is kept.
- **Outside the console:**
  - Compose: anyone with Docker access to the host.
  - Helm: anyone with Kubernetes access to Medic's pod or its volume.
  - Host-native: root, and anyone who controls the user that runs Vigil (see the sudo rule under [Limits](#limits)).

### Deleting it

| What | How |
|---|---|
| **Compose:** Medic's store | Remove the `medic_data` volume (its name carries the Compose project prefix). |
| **Compose:** secrets | Remove `~/.vigil-medic/secrets` (or `VIGIL_MEDIC_SECRETS_DIR`). Deleting `compose.env` in it turns Medic off. |
| **Helm:** Medic's store | The volume is kept on `helm uninstall`. Delete the claim by hand. |
| **Host-native:** Medic's store | Remove the data directory (`VIGIL_MEDIC_DATA_DIR`, else the path above). |
| **Moved-aside stores** | They sit in the same directory as the store, as `medic.db.corrupt-<time>` with `-wal` and `-shm` files. Remove them with it. |
| **Medic's service account** | Deactivate or delete it on Team & access. |
| **Medic's own logs** | Host-native: `logs/medic.log` and its two rotated copies. Compose and Helm: the container runtime's logs. |
| **Support-bundle side files** | They are the operator's to keep or delete. |

What Vigil's database keeps about Medic stays until it is removed from that database; Vigil has no command for it. Vigil's erasure of a person deletes the notices stored for them. Copies already emailed are outside Vigil.

**One person's records can't be erased from Medic's own store, and Vigil's erasure of a person doesn't reach it.** The log is append-only and hash-chained, so stored history isn't rewritten. In the decision log, a person's records age out at 90 days. Pack provenance lasts while that pack is active or last-known-good.

### Backup

- Vigil's backup doesn't include Medic's own store. It does include what Vigil's database keeps about Medic.
- On host-native, the State Directory backup includes Medic's API key, at its default place, `~/.vigil/medic_api_key`. If `VIGIL_MEDIC_API_KEY_FILE` points elsewhere, that file isn't backed up.
- Compose's Medic secrets directory isn't backed up. After a restore, re-mint the token as [Turning Medic on](enable.md#docker-compose) describes.

## What Medic can change

On Compose and Helm, Medic can restart soc-daemon. It changes nothing else in Vigil. [What Medic can change](enable.md#what-medic-can-change) has the detail.

## What Vigil does with what Medic reports

With Medic on, Vigil's supervisory model holds a suggestion while a related Medic incident is open, and records which incident holds it: the incident's id, title and the time it began firing. This is Vigil acting on Medic's report, not a change Medic makes.

- The hold is cleared when it releases: when Medic says the incident closed, or when Medic is off. The release happens when Vigil's supervisory check next runs. If Medic is on but can't be read, the hold stays.
- A suggestion that is dismissed or replaced while held keeps the incident's id, title and time.

## What leaves the install

**The running Medic makes no outbound connection:** no telemetry and no update checks. It talks to the services it watches, to the gateway and, on Helm, to the Kubernetes API. Rule packs arrive with the image, in an add-on file supplied with the install (read from a file in Medic's container at start), or by an admin's import.

### At install time

- **Host-native.** `./start.sh` fetches uv's installer from `astral.sh` if uv is missing. It then has uv fetch a managed Python and the locked wheels, which the lock file takes from PyPI, unless uv already has them. Host-native Medic has **no offline route**. The open air-gap epic [#5139](https://github.com/Vigil-SOC/vigil/issues/5139) leaves the host-native `start.sh` install out of its stated scope, because it installs from package registries and sites use Compose or Helm. That is its scope as stated, not a settled decision.
- **Compose.** `scripts/medic/enable-compose.sh` builds Medic's three images, unless prebuilt ones are named for all three.
- **Helm.** The cluster pulls the images the chart's values name.

### Notice email

Vigil's backend, not Medic, emails notices. It does so only where the site has set up the `smtp` mail backend, and only to active people who hold `medic.admin` and have an email address. With no such person, no notice is written.

#### What the notices say

A notice holds fixed sentences and, at most, the following. It never holds evidence excerpts, log text or a person's name.

- **Status** (Medic stopped or resumed watching): one fixed sentence, such as "Medic stopped watching (Down).", and a console link.
- **Incident opened:** the pack's summary (up to 200 characters) and fix text (up to 1000), or a line saying there is none. Watcher incidents use fixed lines instead. A notice that Medic can't see a sensor names that sensor's id. A Vigil defect adds the support-bundle command line, `sh scripts/vigil-support/vigil-support.sh --medic`. A repeating incident adds "This incident is flapping." Each ends with a console link.
- **Incident cleared:** a fixed sentence on how it cleared, the stored summary and fix text, and a link.
- **Summary** (the catch-up after first start or after notices were off): a count, two timestamps, and the same defect and bundle lines.
- **Fix** (opened, not held, not back, fixed): one fixed sentence, such as "Medic restarted soc-daemon.", or the closed reason Medic refused.

The pack text is the rule pack's own advice. The backend clips it but doesn't check what it says.

### Network limits

- **Compose:** Medic's networks are internal. Neither holds the backend, Redis, Postgres or Bifrost.
- **Helm (PROVISIONAL, as on [Turning Medic on](enable.md#helm-provisional)):** a NetworkPolicy limits Medic to the gateway, the services it watches, DNS and the Kubernetes API server's address. At start, Medic tests a blocked connection and refuses to start where it isn't blocked. That proves the cluster enforces policy, not every rule.
- **Host-native:** none.

### The support bundle's Medic section

It is opt-in: `--medic`, off by default. The side file holds a JSON allow-list of incidents the bundle's reader needs (rule, lane, timestamps, the fix taken and its result, and an evidence signal with its time, with no log excerpts). The bundle's own redaction doesn't run on it. It is written next to the archive and leaves only by an admin's hand. [The support-bundle README](../../scripts/vigil-support/README.md#medic-section) has the detail.

## Limits

- **Host-native can't be isolated.** It can reach the backend, Redis and Bifrost on loopback, so it doesn't meet the isolation rule.
- **`DEV_MODE`.**
  - Host-native refuses to start Medic.
  - On Compose and Helm, Medic starts with every sensor that reads Vigil's API off, and shows `dev_mode` on its status. Log, container and health reads go on.
  - Under `DEV_MODE`, every console request is an admin, so `medic.read` restricts nothing.
  - Don't run Medic on a `DEV_MODE` install.
- **The host-native sudo rule.** It lets the user that runs Vigil run Medic's restart loop as `vigil-medic`, so anyone who controls that user can act as `vigil-medic`.

## What this page doesn't cover

It makes no compliance or legal claim, names no vendor or support route, and describes no evidence report.
