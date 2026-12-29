# Turning Medic on

Medic (the System Watcher) watches this install's own health. On Compose and Helm it can restart soc-daemon: when a `medic.admin` clicks Run fix, or, on Compose, on its own once a `medic.admin` has raised the dead-daemon fix type to L2. It changes nothing else in Vigil (see [What Medic can change](#what-medic-can-change)). It is **off by default** on every install shape.

What Medic reads, keeps and sends, and how to delete it, is on [What Medic reads, keeps and sends](data-handling.md). This page is the setup.

`VIGIL_MEDIC_ENABLED` is the master switch everywhere (Helm: `medic.enabled`). Medic exits at start when the switch is false. The backend reads the same switch, so the console shows a Medic you turned off as **Off**, not **Down**. Only `true`, `1`, `yes` or `on` turn it on. Anything else counts as off.

With the switch on, one backend process asks Medic for its status once a minute, through the gateway, with the API key, and keeps the answer in Postgres. The console's status is **Running** while Medic answers, and **Down** once it has failed to answer for 270 seconds (4½ minutes), so a stopped Medic shows Down inside 5 minutes. A short backend restart keeps it. After 3 minutes or more with nothing polling (the backend down, or Medic switched off), the status starts over: **Unknown** until the next answer, or **Down** about 3½ minutes later if Medic still doesn't answer.

On Compose and Helm, Medic reads the backend only through its own read-only gateway. The gateway reads as a **service account**:

- a Viewer named `medic-` plus 12 random characters (`a-z0-9`), so the name can't be guessed;
- an API token that only the gateway holds, minted from the host by `python -m core.auth.service_account token <name>`, with no password at all; a site enabled before tokens that hasn't moved yet (below) still reads on a random 64-character password;
- never locked out by failed logins. A lock would let anyone who learns the name blind Medic. Failed logins are still counted and logged.
- The users API won't give it any role except Viewer, and no one can mint it a token through the console or the API: only the host command below can. Other service accounts are made on Settings › System › Users, are token-only and have an accountable person; none of them is Medic's.

On Compose and Helm the account is created by `token` (below). The older password form, `python -m core.auth.service_account ensure <name>`, refuses (exit 77) once the account has a token. It runs in the backend's environment and reads the password from stdin. Running it again with the same password changes nothing. Running it with a new password rotates the password and clears any failed-login count. Any other active Medic service account is deleted (its principal is marked deleted and the audit trail records each one), so an old name can't keep working. The command never reactivates an account: if Medic's account was deactivated, say during an incident, it refuses with exit code 77 (`<name> is deactivated; reactivate it on Team & access`) and changes nothing, and it never acts on a deleted one. A different name is refused the same way while the newest Medic account is deactivated and not deleted: exit 77, nothing created or retired, `Medic's account <name> was deactivated on Team & access; reactivate it there to turn Medic back on`. An older inactive Medic account never blocks a new name, and a current account that was deleted does not either. It refuses to convert an existing account that belongs to a person.

`python -m core.auth.service_account token <name>` is the token-only form. It creates the account with no password if it is missing, refuses on the same grounds as `ensure`, rotates the account's token (the old one keeps working for 24 hours) or mints one, and prints only the token on stdout. A password the account still has stops working the first time the backend accepts the token, and `ensure` refuses an account that has ever had a token.

## What Medic can change

Medic is not read-only while it is on. Enabling it on Compose or Helm also sets up a write right that can restart soc-daemon, and nothing else.

**What it can fix.** Each fix runs the runbook `restart-soc-daemon`, from an open incident of one of two rules:

| Shape | Incident | Fix |
|---|---|---|
| Compose | A soc-daemon component has stopped (`pipeline.daemon-component-failed-compose`) | Restart the soc-daemon container |
| Compose | A component reports running but does no work (`pipeline.daemon-component-hung-compose`) | The same restart |
| Helm | A component reports running but does no work (`pipeline.daemon-component-hung-compose`) | Delete the soc-daemon pod, so the StatefulSet recreates it. A dead component stays with the pod's liveness probe |
| Host-native | | Nothing: Medic has no write rights, and a click is refused |

A restart has a cost, which the console states next to the Run fix button: ingestion stops, and findings accepted but not yet stored are dropped. Polled and webhook sources do not resend them, and Kafka is re-read.

**Who triggers it.** A click on Run fix needs `medic.admin` (only Admin holds it by default), and a person's clicks are not capped. Medic runs a fix by itself only for the dead-daemon restart on Compose, and only at L2 (below).

**Levels.** A level applies only to the dead-daemon restart on Compose (`FIX_TYPES` in `services/medic/levels.py`):

- **L0 (observe):** a click is refused and nothing runs.
- **L1 (one click):** the default. A `medic.admin` clicks Run fix.
- **L2 (on its own):** Medic runs the same restart when the incident is routed, at most 3 times in 24 hours.

A `medic.admin` raises a level one step at a time, with a reason, and can lower it any number of steps. L2 also needs Medic's persistence on. Medic only ever lowers a level, from L2 to L1: after two failed restarts in 21 minutes, when the container does not come back, at the third restart in 24 hours, when the rule or its pack changes, or when the decision store is reset.

The hang clear has no level on either shape: it is always one click, never runs on its own, and L0 does not refuse it. Helm shows no levels at all.

**Write rights.** Each is created by enabling Medic and is granted by this file:

- **Compose:** `medic-dockerproxy` mounts the Docker socket (`infra/docker/docker-compose.yml`). Its only write route is `POST /containers/{id}/restart`, with a wait of 50 to 120 seconds, on a container labelled `soc-daemon` in Medic's own Compose project (`services/medic_dockerproxy/policy.py`, `services/medic_dockerproxy/server.py`). It allows no writes while `VIGIL_MEDIC_ENABLED` is off.
- **Helm:** the ServiceAccount `<release>-medic-restart` can `delete` only the pod `<daemon>-0` (`infra/helm/vigil/templates/medic.yaml`). It exists whenever the daemon is enabled, and no value turns it off. Medic's own ServiceAccount stays read-only.
- **Host-native:** none.

**No observe-only switch.** While Medic is on, no switch keeps it fully observe-only. On Compose an admin can set the dead-daemon fix type to L0, but the hang clear stays one click. On Helm there is no level to lower. What limits who can restart soc-daemon is who holds `medic.admin`.

## Rule packs: base and add-on

Medic runs the base pack (medic-core, bundled with Vigil) and at most one **add-on pack** beside it. An add-on holds rules only, for a particular system's metrics or logs; a suppression file, catalog or runbook in it is refused (`P-SLOT`). Its rules run in the same engine as the base pack's, under the base pack's suppression, and their incidents name the add-on's own pack.

- **Import:** `POST /v1/pack/import` with the file's sha256, as for the base pack; the manifest's `slot: addon` puts it in the add-on slot. No override is needed beside medic-core. A rule id medic-core also has, or medic-core's own pack id, is refused (`P-RULE-CLASH`).
- **Upgrades:** the two upgrade apart. A Vigil upgrade with a newer medic-core upgrades the base pack at start and leaves the add-on running; a newer add-on is imported over the old one. If a new medic-core brings a rule id the add-on also has, medic-core's rule runs and the add-on's is skipped, with a `rule_skipped` event saying so.
- **Rollback:** there is no add-on revert. Remove it (`POST /v1/pack/remove-addon`; its open incidents resolve), then import the older file.
- **At start** the add-on is checked again. If it fails, medic-core runs alone and `/v1/status` shows the add-on as not loaded.

### An add-on pack supplied with the install

An install deployed from files (Compose, Helm, GitOps) can carry its add-on pack too. Medic reads one file at **`/etc/vigil-medic/addon/addon.json`** in its container, when it starts, and loads it into the add-on slot. No one signs in and Medic makes no network call for it. Import by hand works as before, and an install with no file there behaves exactly as it did. There is no setting for the path, and host-native installs don't read it: their add-on is imported by hand.

- **Where it goes.** Mount the file at that path in the stock Medic container, or `COPY` it there in an image built `FROM` Vigil's. User 10001 (Medic's) must be able to read it.
  - **Compose:** put a Compose file of your own beside Vigil's that adds the mount, and name it in `VIGIL_MEDIC_COMPOSE_OVERRIDE`:

    ```yaml
    # /srv/vigil/medic-addon.yml
    services:
      medic:
        volumes:
          - /srv/vigil/site-checks.json:/etc/vigil-medic/addon/addon.json:ro
    ```

    Set `VIGIL_MEDIC_COMPOSE_OVERRIDE=/srv/vigil/medic-addon.yml` (colon-separated for several files) in the repo's **`.env`**. `./start.sh` and the console's service controls then add it to every command that recreates Medic. Medic's `compose.env` ignores it on purpose, and one exported in a single shell is lost at the next recreate from another: Medic then keeps running the stored add-on but can't restore it if its data is lost. A `docker compose` command typed by hand needs the extra `-f /srv/vigil/medic-addon.yml` after Vigil's and Medic's overlay.
  - **Helm:** `medic.extraVolumes` and `medic.extraVolumeMounts`, as `daemon.extraVolumes` works. See the [chart README](../../infra/helm/vigil/README.md#medic-add-on-pack-supplied-with-the-install). A ConfigMap holds at most 1 MiB, so a larger pack needs another volume type or a derived image.
- **When it loads.** Only at start. A changed file, ConfigMap or bind mount doesn't restart Medic, so restart it. A changed file also needs a **new version**: a file with the stored add-on's version and other content is not loaded.
- **Which version wins.** The base pack seeds or upgrades first, as always. Then, with the stored add-on:
  - none stored (a new install, or Medic's data was lost): the file loads, whatever its version, id or channel;
  - the file has the stored add-on's id and channel and a **newer** version: it replaces the stored one;
  - the stored add-on is the same version or newer, or has another id or channel: the stored one stays. It is shown on the Content pack tab and in `GET /v1/pack` (`supplied_addon`) as a quiet note. What an admin imported is never replaced by an older or different file;
  - the stored add-on can't be read: any valid file replaces it. It can be read but fails its checks: a valid file of the same id, channel and version, or a newer one, replaces it. An older one, or another id or channel, waits for an admin to remove the stored one.
- **Checks.** The file is held to the usual pack checks, but an expired file, or one outside this Vigil's version range, still loads and is shown as such (an import by hand still refuses both). A rule id medic-core also has is skipped, the rest loads, and each skip is recorded; a file with medic-core's own pack id is refused. A file that is unreadable, larger than 4 MiB, a directory, not an add-on or fails a check never stops Medic or medic-core and never replaces a stored add-on. It is logged once at start with its code, and `GET /v1/pack` and the tab say why it wasn't used. With no usable medic-core, nothing loads, as an import is refused then. While recording is stopped the file still loads, and its event is written when recording resumes.
- **Recorded.** Loading or replacing writes an `imported` event with the file's sha256, `source: bundled` ("came with the install" on the add-on) and no admin. A start that changes nothing writes none.
- **Rollback.** Two ways; either way the version rolled back from is then held back (below), so going forward again takes a newer version or an import by hand.
  - *By file:* put the older file in the deployment and remove the stored add-on, in either order, then restart Medic.
  - *By hand:* remove the add-on and import the older file. This needs no restart.
- **A removal holds back that version.** After an admin removes the add-on, a restart doesn't bring back the version removed, whatever file it comes in. Only that version (id, channel and version) is held back: a file with another version loads at the next start, older or newer, and the Remove dialog on the tab names it before you confirm. Importing an older version by hand than the file Medic read at its last start holds that file's version back too, and importing a held-back version by hand lifts its hold. An override import to another id or channel counts as a removal of the add-on it replaces. Medic remembers the newest 50 held-back versions.
- **A removal lasts only as long as Medic's data.** The held-back list lives in the pack state beside the decision log. With the data gone a file in the deployment loads again, so a lasting removal also takes the file out of the deployment. If the pack state can't be read at a start, earlier removals are unknown: the file loads as on a first start, and the tab says so until the next start.
- **Who can change the rules.** Whoever can write the file, or the ConfigMap or volume behind it, can change the rules Medic runs without `medic.admin`. Medic asks for no sha256 here (it records and shows the file's), and on Kubernetes the right to edit a ConfigMap can be granted without the right to edit the Deployment. Restrict write access to that source.

## Docker Compose

Medic's overlay needs **Docker Engine 28.0 or later** (tested on 28.0.4 and 29.9.3) with Compose v2. Its two networks are internal bridges that the host takes no address on (`com.docker.network.bridge.inhibit_ipv4`), so nothing on the host listening on every interface, such as sshd or a published port, can be reached from Medic or the agents. A network created by an older overlay gets the option when Compose recreates it on the next `up`.

```bash
scripts/medic/enable-compose.sh
```

The three database passwords come from the State Directory's files (`~/.vigil/postgres_password`, `postgres_app_password` and `postgres_agent_password`, or `VIGIL_DIR`), not from the environment. A value still in the repo's `.env` wins over its file and is moved into it. Other exported variables, such as `JWT_SECRET_KEY`, still win over `.env`. The script does not check that a file's password is the one the database or a running service has. On a throwaway daemon-profile stack, a wrong owner's password failed at the upgrade step, after Medic's secrets and `compose.env` were written; the backend had been recreated and then stayed down (`/api/health` did not answer) until the file was corrected and the script run again. A changed app or agent password may need any running service that uses the database, the backend included, recreated. After *Change a database password* in the README, run this script again: that section's recreate command leaves Medic's overlay and settings out.

The script is the whole enable, and it is safe to re-run. It:

1. creates the name and Medic API key as `0600` files in `~/.vigil-medic/secrets` (override with `VIGIL_MEDIC_SECRETS_DIR`, an absolute path);
2. writes `compose.env` next to them, holding the switch and this host's settings (unquoted `KEY=value` lines; from here on `start.sh` and the console add Medic's overlay, even after `--secrets-only`);
3. builds the Medic images;
4. recreates the backend with the switch on (Vigil's `.env` is passed along, as in the README);
5. mints the gateway's token into `medic_gateway_token` (`0600`), creating the service account if it is missing. The command's output goes straight into the file, never to the terminal or a command line, and a failed mint leaves the old file as it was. A file that already holds a token is kept: a plain re-run mints nothing;
6. starts `medic`, `medic-gateway` and `medic-dockerproxy`, recreating the gateway when its token is new.

It never prints a secret; its summary says whether the token was minted, rotated or kept, or is still to do (`--secrets-only` mints nothing). It refuses to run if recreating the backend would leave it without a `JWT_SECRET_KEY`.

On Linux the script also hands each file to whoever reads it, since Compose bind-mounts secret files as they are: the token (and an upgraded site's password) to the gateway (uid 10002), and the API key to `root:10010`, mode `0640`. Group 10010 belongs to Medic and the backend only (`group_add`), so the key isn't readable through gid 1000, which on Linux is often a person's own group. The gateway passes the key through without reading the file.

After the script, `./start.sh` (through `scripts/lib.sh`'s `dc`) and the console's service controls add Medic's overlay and settings themselves whenever `compose.env` exists, so a restart through them keeps Medic on its network. A `docker compose` command you type yourself needs them too. The script prints the exact command:

```bash
docker compose --env-file .env --env-file ~/.vigil-medic/secrets/compose.env \
  -f infra/docker/docker-compose.yml -f infra/docker/medic/docker-compose.medic.yml \
  --profile medic up -d
```

Without the overlay, the next `up` of the daemon or an agent takes it off Medic's network, and Medic reads DNS errors from then on: it goes blind, which it reports as "can't see", not as an incident.

To rotate the token and API key, run `scripts/medic/enable-compose.sh --rotate`. The username stays the same. The old token keeps working for 24 hours, so Medic keeps reading while the gateway is recreated. `--rotate --secrets-only` writes the new API key now and leaves the token to the next full run.

**Sites enabled before tokens.** Such a site has a `viewer_password` file and no token. It keeps reading on the password with no step on upgrade day: the gateway's token file and password file are each optional, and `./start.sh` and the console's service controls (through `scripts/lib.sh`'s `dc`) create an empty placeholder for a missing one, which the gateway treats as absent. A `docker compose` command you type yourself doesn't: before the first one after upgrading, run `./start.sh` or the enable script once, or create the empty `0600` file `medic_gateway_token` in the secrets directory yourself. Until it moves, holders of `medic.admin` see a bell line saying Medic still reads with a password, with the command that moves it. To move the site, re-run `scripts/medic/enable-compose.sh`. It mints the token and recreates the gateway; the gateway reads with the token from then on, and the backend ends the account's password the first time it accepts the token. The script never makes or rotates `viewer_password` any more, and leaves the file in place: the gateway doesn't read it while a token is readable, and a later release deletes it. The password path is a fallback for an announced window, and is removed no earlier than the release that ends that window.

**After a restore.** A database restored from before the token was minted doesn't know it, and a restore from before the move brings the password back. Mint again: delete `medic_gateway_token` from the secrets directory and re-run `scripts/medic/enable-compose.sh` (or run it with `--rotate`, which also rotates the API key).

To turn Medic off, delete `compose.env` (that file is what makes `start.sh` and the console add Medic's overlay), then run `up` without Medic's files. The backend then reads the switch as false and shows **Off**. Medic's volume and data stay; [Deleting it](data-handling.md#deleting-it) says how to remove them.

## Helm (PROVISIONAL)

The chart needs a cluster whose network plugin **enforces NetworkPolicy** (Calico, Cilium, kind's default kindnet, or a managed cluster with enforcement on). Medic checks at start and refuses to run (exit 3) where nothing enforces it, e.g. flannel. Plugins set to reject denied traffic rather than drop it are fine.

The chart mints Medic's API key at install into the Secret `<release>-medic-api-key` and keeps it across upgrades; Medic and the backend mount it as a file. The backend polls `http://<release>-medic-gateway-in:8470` once a minute and shows **Down** after 270 seconds without an answer. Where Helm can't read the cluster when it renders (`helm template`, Argo CD, Flux), create the Secret yourself (key `api_key`, 32 random bytes base64url) and set `medic.apiKey.existingSecret`; otherwise every render mints a new key. For the same reason `helm diff` and a client-side `helm upgrade --dry-run` always show the key as changed; a real `helm upgrade` keeps it.

The gateway reads its API token from the Secret `<release>-medic-gateway-token` (key `token`; set `medic.gateway.tokenSecret.name` and `.key` to use another). The chart mounts it as a file but never creates, fills or overwrites it, so `helm upgrade` keeps what you put there. Until the Secret exists the gateway runs and reports `no_credential` on its `/_gw/status`.

1. Install or upgrade with these values. No Secret needs to exist first.

   ```
   medic.enabled=true
   medic.gateway.viewer.username=medic-<12 of a-z0-9>
   ```

   Choose the name once and keep it, for example `NAME="medic-$(head -c 512 /dev/urandom | LC_ALL=C tr -dc a-z0-9 | cut -c1-12)"`. `medic.enabled` also sets `VIGIL_MEDIC_ENABLED` on the backend.

2. Once the backend is up, mint the token and store it. The chart's NOTES print this command with your release's names:

   ```bash
   kubectl -n vigil exec deploy/<release>-backend -- python -m core.auth.service_account token "$NAME" \
     | kubectl -n vigil create secret generic <release>-medic-gateway-token --from-file=token=/dev/stdin --dry-run=client -o yaml \
     | kubectl -n vigil apply -f -
   ```

   The command creates the account if it is missing. The token travels on a pipe, never on a command line. The kubelet refreshes the mounted file within about a minute, and the gateway picks it up on its next request with no restart; its `/_gw/status` then shows `credential: token`.

   To renew the token (the console warns before it expires), run the same command again. The old token keeps working for 24 hours, so the gateway never goes dark while the file catches up.

**GitOps and external secret stores.** Argo CD, Flux, External Secrets or Sealed Secrets can fill the Secret their own way: run `python -m core.auth.service_account token <name>` in the backend once, put its output in your store, and have it sync to the Secret above (or name yours with `medic.gateway.tokenSecret.name`). Don't make the chart's release own it.

**A site set up before tokens.** An earlier chart required `medic.gateway.viewer.passwordSecret` and a password set with `ensure`. Upgrade with the same values: the password Secret is still mounted (now optional), and the gateway keeps reading on the password while no token is there. Then run the command in step 2. The gateway moves to the token on its next request, and the account's password stops working once the backend first accepts the token. Until then, holders of `medic.admin` see a bell line saying Medic still reads with a password. You can then drop `medic.gateway.viewer.passwordSecret` from your values and delete that Secret.

## Host-native (`start.sh`)

Host-native Medic is opt-in only. It can reach the backend, Redis and Bifrost on loopback, so it doesn't meet the isolation rule. `./start.sh -d` prints that warning every time Medic is on.

**Before you start, check the host:**

- **Not under DEV_MODE.** With `DEV_MODE` on, every backend request is an admin with no login, so `./start.sh -d` refuses to start Medic and says so. Vigil itself still starts.
- **A supported OS.** Medic builds its own venv from `services/medic/uv.lock`. Its regex library (`google-re2`) ships prebuilt wheels only for **glibc 2.28 or later** (RHEL 8, Debian 10, Ubuntu 20.04 and later; the locked wheels are tagged `manylinux_2_27` x86_64 and `manylinux_2_26` aarch64) and **macOS 13 or later**, Python 3.12. There are no musl (Alpine) wheels. Elsewhere `uv` falls back to building from source, which needs a C++ compiler and the RE2/Abseil headers, and Medic usually doesn't start ("building its venv … failed").
- **`./start.sh -d`, not foreground.** Only daemon mode runs Medic's restart loop.

**Steps:**

1. Set `VIGIL_MEDIC_ENABLED="true"` in the repo `.env`. The host-run backend reads the switch from there.
2. Run `./start.sh -d`. With Medic on and its setup missing, it prints a one-time admin setup block, starts Vigil, and leaves Medic off. The installer and `start.sh` **never** create the OS user, its directories or the sudo rule: an admin runs the block, as printed. On Linux it looks like this (`<you>` is the user that runs Vigil):

   ```bash
   id vigil-medic >/dev/null 2>&1 || sudo useradd --system --user-group \
       --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vigil-medic
   sudo install -d -o vigil-medic -g vigil-medic -m 0700 /var/lib/vigil-medic
   sudo install -d -o <you> -m 0755 /opt/vigil-medic
   echo '<you> ALL=(vigil-medic) NOPASSWD: /opt/vigil-medic/bin/medic-loop' | sudo tee /etc/sudoers.d/vigil-medic >/dev/null
   sudo chmod 0440 /etc/sudoers.d/vigil-medic && sudo visudo -cf /etc/sudoers.d/vigil-medic
   ```

   On macOS the user is created with `dscl` instead (a hidden user and group with a free id below 500, shell `/usr/bin/false`, home `/var/empty`), and the data directory is `/Library/Application Support/vigil-medic`. Use the block `start.sh` prints: it picks the free id on your machine, and it skips the user lines if `vigil-medic` already exists, so an existing user is never re-numbered.

   The sudo rule lets `<you>` run exactly one program as `vigil-medic`: Medic's restart loop. It also means that anyone who controls `<you>` can act as `vigil-medic` (see [Limits](data-handling.md#limits)).
3. Run `./start.sh -d` again. Before starting Medic it checks, as `vigil-medic`, that Medic can't read Vigil's secrets: `~/.vigil/master.key`, `secrets.enc`, `jwt_secret`, `postgres_password`, `postgres_app_password`, `postgres_agent_password` and the repo `.env`. If it can read any of them, Medic isn't started and the exact fix is printed, for example:

   ```
   Medic not started: vigil-medic can read Vigil secrets (privilege-model check 8):
     /home/<you>/vigil/.env
   Make each readable by its owner only, then ./start.sh -d again:
     chmod 0600 /home/<you>/vigil/.env
   ```

   A `.env` copied from `env.example` is usually `0644`, so expect this once.

Medic then runs as `vigil-medic` from `/opt/vigil-medic`, with install shape `start_sh`, and reads the agent worker's readiness at `127.0.0.1:6990`, where `scripts/agent_up.sh` starts it. Its log is `logs/medic.log`, rotated to `medic.log.1` and `medic.log.2` at 10 MiB each, so it never takes more than 30 MiB; `./shutdown_all.sh` stops it.

**Resource budget.** There is no container limit on this shape, so the restart loop applies Medic's 1 vCPU / 1 GiB budget itself. Medic runs under `nice -n 10`, so Vigil wins whenever the CPU is contended (priority only, not a quota). The loop reads Medic's resident memory every 5 seconds; above 1 GiB it stops Medic, logs a line naming the RSS and the limit (`Medic (pid …) uses … MiB RSS, over the 1024 MiB limit; stopping it`), and restarts it with the usual backoff. Repeated stops count toward the same crash-loop cap as any other exit.

**Status in the console.** This shape has no gateway: the backend polls Medic's `GET /v1/status` directly on `127.0.0.1:8470`, where Medic listens (loopback only). Before it starts the backend, `./start.sh -d` sets the two backend settings, unless `.env` already gives them a value:

| Setting | Value on host-native |
|---|---|
| `VIGIL_MEDIC_API_URL` | `http://127.0.0.1:8470` |
| `VIGIL_MEDIC_API_KEY_FILE` | `~/.vigil/medic_api_key` (the State Directory, `VIGIL_DIR`) |

The key (32 random bytes, base64url) is created `0600` on the first start with Medic on and kept across restarts; a key file not in that format is replaced. `vigil-medic` can't read it there, so `start.sh` hands it to Medic's restart loop on stdin, and the loop keeps Medic's own `0600` copy at `<data dir>/run/api_key`. To rotate it, delete `~/.vigil/medic_api_key` and run `./shutdown_all.sh` then `./start.sh -d`. Medic without a usable key keeps watching with its API off (`logs/medic.log` says so), and the console reads Down.

Host-native Medic doesn't use the gateway yet, so no service account is needed. If a host-native gateway is added later, it uses the same `ensure` command with Vigil's venv: `venv/bin/python -m core.auth.service_account ensure <name> < password-file`.
