# Upgrading an existing install

`python -m core.upgrade` is the one thing that changes Vigil's database schema. It runs as the database owner (the `POSTGRES_*` settings, or `--database-url`), holds a lock so only one copy runs at a time, and prints one JSON line.

The app logs in as `vigil_app`, which reads and writes rows and cannot create objects in the `public` schema. Revision `0023_runtime_role_no_create` removes that grant. Anything of your own that creates objects as `vigil_app` now gets `permission denied for schema public`; give it its own role. A `public` schema that still grants `CREATE` to `PUBLIC` (a database first created on PostgreSQL 14 or older) leaves `vigil_app` able to create through `PUBLIC`. `--check` lists that as drift on `schema public`, and `REVOKE CREATE ON SCHEMA public FROM PUBLIC` closes it.

```bash
python -m core.upgrade --check                    # report only; writes nothing
python -m core.upgrade --restore-point <id>       # apply, naming the restore point just taken
```

Instead of a restore point you can set `VIGIL_UPGRADE_ACK_VERSION` to this release's version and `VIGIL_UPGRADE_ACK_REASON` to why you are going ahead without one. Each run that applies or refuses is appended to `$VIGIL_UPGRADE_DIR/history.jsonl`.

## Compose, the desktop app, and start.sh

`docker compose up`, the desktop stack, and `./start.sh` (and `scripts/app_up.sh`) run this command for you. It runs once Postgres is healthy and before the API, the daemon, the workers, and the agent processes start. Nothing is served while it runs: that is a maintenance window. Source events are not queued. When the stack is back, pollers re-read their lookback — 60 minutes for Splunk.

The directory is `/var/lib/vigil-upgrade` in Compose and on the desktop (the `upgrade_state` volume), and `~/.vigil-upgrade` for `start.sh`. A pre-upgrade snapshot is taken first and its id is passed in. Set the two acknowledgement variables above to go ahead without one.

A refused upgrade changes nothing and exits non-zero. This install stays down until you fix the cause or reinstall the previous release. The API, daemon, workers, and agent processes are not started.

Rolling back by image tag alone is not the way back. Restore the restore point, using the release that took it, then install the previous release.

Each snapshot, the pre-upgrade one included, is followed by a second one in the same repository, tagged `wrapping-key`, holding only `JWT_SECRET_KEY`; the snapshot's own `.env` has that line removed. A restore keeps the install's `JWT_SECRET_KEY` and falls back to the paired one if the install's does not open the restored key ring (see [compromise recovery](compromise-recovery.md)). Snapshots from before this have no pair and restore as before.

## Helm

The chart runs the command as Jobs of the backend image, logged in as the database owner, with `/var/lib/vigil-upgrade` on a 1Gi PVC that is kept across upgrades and after `helm uninstall`. What stands between an upgrade and a lost database depends on `backups.destination.repo` ([values](../infra/helm/vigil/README.md#scheduled-backups)).

**Backups on.** Set `backups.destination.repo` and the chart takes the backup itself. The apply Job takes a *restore point* (`python -m core.backup pre-upgrade`) after it has stopped the release and before a revision runs, and the post-install Job takes one before it creates the schema. The Job's log names the snapshot: `restore point <id>`. `no restore point due` means none was needed: a restart of the same version, or a valid acknowledgement. The restore point stands in for the acknowledgement, so neither value below is needed. A valid pair still overrides it, skips the snapshot and is recorded in `history.jsonl`. A snapshot that fails or outlasts `backups.restorePointTimeoutSeconds` refuses the upgrade, and the recorded scales come back.

- **What is in it.** The database, the erasure list and the State Directory, verified before the snapshot counts. Bifrost's data and `.env` are not in it. Each snapshot is followed by a second one tagged `wrapping-key`, holding only `JWT_SECRET_KEY` (see above). The upgrade Jobs do not hold that key, so a restore point logs `JWT_SECRET_KEY is not set here; no wrapping-key snapshot`. That is a warning and the restore point still counts; the scheduler pod does hold the key and takes the pair.
- **Durable State Directory.** `stateDirectory.volume` must be a ReadWriteMany claim. The chart refuses to render backups on the default emptyDir, which belongs to one pod: the erasure list and the backup status would reach no other pod, and a restore could not replace what a pod-local directory holds. On the default emptyDir there is no scheduled backup and no restore point, so use the acknowledgement below.
- **Postgres client.** The backend image carries `pg_dump`/`pg_restore` 16 and 19 and uses the lowest one at least the server's major, so restore points and backups work against servers 16 through 19. A newer server refuses (`no Postgres client fits the server (20): the newest installed is 19`); on it the restore point fails, and so does the upgrade, with the scales put back.
- **Retention.** `backups.destination.keepLast` prunes a local repository only. On `s3:` and other remote repositories retention is yours, set by bucket rules; Vigil never deletes there.

**Backups off.** Helm takes no Vigil backup. Instead, set both acknowledgement values on `helm install` and on every `helm upgrade`:

```bash
helm upgrade vigil infra/helm/vigil -n vigil --reuse-values --timeout 30m \
  --set upgrade.acknowledgeVersion=0.8.0 \
  --set upgrade.acknowledgeReason="RDS snapshot vigil-2026-10-22 taken at 09:00"
```

`upgrade.acknowledgeVersion` must equal the chart's `appVersion`, and the backend image must be that version. A value left over from an earlier upgrade (with `--reuse-values`, the previous one) refuses, as does an empty reason. That way each upgrade is acknowledged separately.

**Install.** A post-install Job takes the empty database to head and sets `vigil_app`'s and `vigil_agent`'s passwords. App pods fail their startup check until it finishes, then become Ready. Do not pass `--wait` on the first install. Helm waits for Ready before it runs post-install hooks, so the install would time out.

**Upgrade.** Two pre-upgrade Jobs run before Helm changes any manifest:

1. Weight -10 checks the acknowledgement (not with backups on), then runs `python -m core.upgrade --check`. When it refuses, Helm stops. Nothing has been stopped, and the previous release keeps serving.
2. Weight 0 records the replica count of every Deployment and StatefulSet in the release, and the KEDA pause annotation on their ScaledObjects. Postgres and Redis are left out. It pauses KEDA (`autoscaling.keda.sh/paused-replicas: "0"`) and scales the workloads to 0. That covers the API, daemon, workers, agent processes, MCP runner, Medic and its gateway, pgAdmin and Splunk. An HPA stops acting on a target at 0 replicas, so HPAs are not changed. The Job waits until those pods are gone (`upgrade.stopTimeoutSeconds`), terminates the remaining `vigil_app` sessions in the database, takes the restore point when backups are on, and runs the upgrade. Where the owner is not a superuser (Bitnami, most managed databases), ending another role's session needs `pg_signal_backend`. Without that grant, an upgrade that finds a leftover session refuses and restores. Then Helm applies the new manifests, and the new pods start at head.

From the scale-down until the new pods are Ready, nothing is served. Plan this as a maintenance window and give `--timeout` enough time for it. Source events are not queued. When the release is back, pollers re-read their lookback.

When the upgrade fails:

- **`alembic_version` unchanged.** The Job puts back the replica counts and KEDA annotations it recorded, and exits non-zero. The previous release serves again. A refusal does this, and so does an adoption that rolled back.
- **`alembic_version` changed.** A revision has run, so the workloads stay at 0 and KEDA stays paused. With backups on, the Job's log ends by naming the restore point's snapshot id: restore it as [below](#restoring-after-a-failed-upgrade-backups-on), then run `helm rollback`. With backups off, restore your own backup of the database first. Then remove the pause annotation from each ScaledObject; the Job's log prints the `kubectl annotate` command for each one. `helm rollback` does not remove an annotation it never set.

A 0.7.0 or 0.8.0 Helm database is adopted by the command, as described below. A database with any other stamp refuses at the weight -10 check, and the previous release keeps serving.

Rotating `AGENT_INTERNAL_TOKEN` is not an upgrade step. Finish that rotation, or undo it completely, before an upgrade or a rollback. A rollback of a chart-rendered Secret restores that revision's value. The procedure is [Rotating AGENT_INTERNAL_TOKEN](agent-internal-token.md).

A rollback restores the pre-upgrade database, so it loses the reservations of erased people's usernames and emails written since. Vigil's restore re-applies the erasures themselves and reserves those names again from the erasure list. With a database backup of your own that is yours to redo.

**Check only.** To see what an upgrade would do, run `--check` once as a Job of the new backend image, logged in as the owner. Do not use `helm upgrade` for this. Without the acknowledgement, a pending upgrade answers `needs_restore_point` and exits 1. With it, the answer is `apply`. For the in-chart Postgres, with release `vigil` in namespace `vigil`:

```bash
kubectl -n vigil apply -f - <<'EOF'
apiVersion: batch/v1
kind: Job
metadata:
  name: vigil-upgrade-check-only
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 3600
  template:
    metadata:
      # The upgrade Jobs' labels, so their NetworkPolicies admit this pod.
      labels:
        app.kubernetes.io/name: vigil-upgrade
        app.kubernetes.io/instance: vigil
        app.kubernetes.io/component: upgrade
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      containers:
        - name: check
          image: ghcr.io/vigil-soc/vigil-backend:0.8.0   # the release you plan to install
          command: ["python", "-m", "core.upgrade", "--check"]
          env:
            - {name: POSTGRES_HOST, value: vigil-postgres}
            - {name: POSTGRES_DB, value: deeptempo_soc}
            - {name: POSTGRES_USER, value: deeptempo}   # the owner, not vigil_app
            - name: POSTGRES_PASSWORD
              valueFrom: {secretKeyRef: {name: vigil-postgres, key: POSTGRES_PASSWORD}}
            - {name: VIGIL_UPGRADE_ACK_VERSION, value: "0.8.0"}
            - {name: VIGIL_UPGRADE_ACK_REASON, value: "check only"}
EOF
# Exit 0 or 1 both carry the report: wait for either.
until kubectl -n vigil get job/vigil-upgrade-check-only \
    -o jsonpath='{.status.succeeded}{.status.failed}' | grep -q 1; do sleep 2; done
kubectl -n vigil logs job/vigil-upgrade-check-only
```

### Restoring after a failed upgrade (backups on)

Use this when the apply Job failed after a revision ran (`alembic_version` changed). Its log ends with `Restore snapshot <id>`. With backups off, restore your own backup instead; nothing here applies. The restore is Vigil's own (`python -m core.backup restore`), run as a one-shot Job, not a chart template. It puts back the database and the State Directory as they were at the restore point (the erasure list too, then adds the ids erased since), ends every sign-in, stops restored runs, discards queued ones, expires pending approvals and re-applies erasures. Run the steps in this order, and do not skip one:

1. **Read the snapshot id and the image.** Do it first: the apply Job's pod is deleted 15 minutes after it ends (`ttlSecondsAfterFinished`). The restore must run the image that took the snapshot, which is the one the apply Job ran, because a restore refuses a snapshot taken by a newer version than its own.

   ```bash
   SNAPSHOT=$(kubectl -n vigil logs job/vigil-upgrade-apply | sed -n 's/^vigil-upgrade: restore point //p')
   IMAGE=$(kubectl -n vigil get job vigil-upgrade-apply -o jsonpath='{.spec.template.spec.containers[0].image}')
   ACTOR="your name"   # recorded as changed_by on the restore's audit row
   echo "$SNAPSHOT $IMAGE"
   ```

   Restore this snapshot and no other: never `latest`. That is advice about the database: the restore point holds the state from just before the upgrade, and an older snapshot returns an older database. The erasure list is not a reason to choose one. The restore reads the live list before it swaps the State Directory and blanks every id on it again afterwards, so a person erased after the snapshot stays erased.
2. **Suspend GitOps sync.** Argo CD: turn the application's automated sync off (`argocd app set vigil --sync-policy none`). Flux: `flux suspend helmrelease vigil -n vigil`. A controller that syncs now starts the release again, or runs the upgrade again. Resume it only when Git names the release you roll back to, or the fix.
3. **Keep KEDA paused.** The failed Job left each ScaledObject paused at 0. Leave the annotation until the last step.
4. **Scale every client to 0, with Redis up.** The Job already did, but a controller, an HPA or a person may have started something since. This includes the backup scheduler, Medic and pgAdmin. Postgres and Redis stay up: the restore needs Postgres, and needs Redis to discard queued runs.

   ```bash
   kubectl -n vigil scale deployment,statefulset --replicas=0 \
     -l 'app.kubernetes.io/instance=vigil,app.kubernetes.io/component notin (postgres,redis),app.kubernetes.io/name notin (postgresql,redis)'
   kubectl -n vigil get pods
   ```

   Anything else that holds a connection to the database must stop too (a `psql` session, a tool outside the release). The restore refuses while any other client is connected: `refusing restore: 1 other connection(s) on deeptempo_soc`. Nothing has been changed then; disconnect it and run the Job again after deleting the failed one.
5. **Run the restore.** It has the apply Job's database settings and State Directory (without the ConfigMap's `backups.json`: the restore swaps directory entries and cannot replace a mountpoint), the destination's volume or credentials, the passphrase as a file, Redis, and `JWT_SECRET_KEY` from the release's Secret (the restore rotates the key when it must). It mounts no Kubernetes token, and carries the upgrade Jobs' labels so their NetworkPolicies admit it to Postgres, Redis and a network destination. For the in-chart Postgres and Redis, release `vigil` in namespace `vigil`, with a local repository on the claim `vigil-backups`:

   ```bash
   kubectl -n vigil apply -f - <<EOF
   apiVersion: batch/v1
   kind: Job
   metadata:
     name: vigil-restore
   spec:
     backoffLimit: 0
     ttlSecondsAfterFinished: 86400
     template:
       metadata:
         # The upgrade Jobs' labels, so their NetworkPolicies admit this pod.
         labels:
           app.kubernetes.io/name: vigil-upgrade
           app.kubernetes.io/instance: vigil
           app.kubernetes.io/component: upgrade
       spec:
         restartPolicy: Never
         automountServiceAccountToken: false
         securityContext: {runAsNonRoot: true, runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000, seccompProfile: {type: RuntimeDefault}}
         containers:
           - name: restore
             image: ${IMAGE}
             securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
             command:
               - python
               - -m
               - core.backup
               - restore
               - --repo=/backups                        # backups.destination.repo
               - --passphrase-file=/run/vigil-backup/passphrase
               - --snapshot=${SNAPSHOT}
               - --actor=${ACTOR}
               - --reason=failed upgrade, restored before helm rollback
             envFrom:
               - configMapRef: {name: vigil-config, optional: true}
             env:
               - {name: HOME, value: /home/vigil}
               - {name: POSTGRES_HOST, value: vigil-postgres}
               - {name: POSTGRES_DB, value: deeptempo_soc}
               - {name: POSTGRES_USER, value: deeptempo}   # the owner, not vigil_app
               - name: POSTGRES_PASSWORD
                 valueFrom: {secretKeyRef: {name: vigil-postgres, key: POSTGRES_PASSWORD}}
               - {name: VIGIL_BACKUP_OWNER_CONNECTION, value: "1"}
               - {name: REDIS_URL, value: "redis://vigil-redis:6379/0"}
               - name: REDIS_PASSWORD
                 valueFrom: {secretKeyRef: {name: vigil-redis-auth, key: REDIS_PASSWORD}}
               - name: JWT_SECRET_KEY
                 valueFrom: {secretKeyRef: {name: vigil-secrets, key: JWT_SECRET_KEY, optional: true}}
               - {name: VIGIL_DIR, value: /var/lib/vigil}
               - {name: VIGIL_ERASURE_DIR, value: /var/lib/vigil}
               # A network destination: one entry per backups.destination.env, e.g.
               # - name: AWS_ACCESS_KEY_ID
               #   valueFrom: {secretKeyRef: {name: vigil-backups-creds, key: AWS_ACCESS_KEY_ID}}
             volumeMounts:
               - {name: vigil-state, mountPath: /var/lib/vigil}
               - {name: passphrase, mountPath: /run/vigil-backup, readOnly: true}
               - {name: backups-repo, mountPath: /backups}   # a local repository only
         volumes:
           - name: vigil-state
             persistentVolumeClaim: {claimName: vigil-state}   # stateDirectory.volume
           - name: passphrase
             secret:
               secretName: vigil-backups-creds                # backups.existingSecret
               items: [{key: RESTIC_PASSWORD, path: passphrase}]   # backups.destination.passphraseSecret
           - name: backups-repo
             persistentVolumeClaim: {claimName: vigil-backups}   # backups.destination.volume
   EOF
   until kubectl -n vigil get job/vigil-restore -o jsonpath='{.status.succeeded}{.status.failed}' | grep -q 1; do sleep 3; done
   kubectl -n vigil logs job/vigil-restore
   ```

   Where your release differs (another name or namespace, Bitnami or external Postgres and Redis, a `secrets.existingSecret`), take the `POSTGRES_*` entries from `kubectl -n vigil get job vigil-upgrade-apply -o yaml`, `REDIS_*` from the backend Deployment, and `JWT_SECRET_KEY` from the Secret the backend reads. The claim names are the chart's `stateDirectory.volume` and `backups.destination.volume` values. The Secret entry is optional because a Secret may hold no `JWT_SECRET_KEY`.

   A good run ends with the settle lines: `backup date`, `approvals expired`, `sign-ins ended`, `runs stopped`, and `queued jobs discarded`. It also keeps what it moved aside: the database as `deeptempo_soc_pre_restore_<stamp>` and the previous State Directory in `.vigil-pre-restore-<stamp>` inside it. Drop them when you no longer need them. The log may also say `restored orchestrator_workdir`: a location outside the State Directory is restored into this Pod's own filesystem and goes with it. A failed run says why, and a refusal before the swap changes nothing.
6. **Set `JWT_SECRET_KEY` right.** When the restore prints `the new JWT_SECRET_KEY is in …/secrets.enc (the State Directory); remove JWT_SECRET_KEY from the environment …`, the restore re-encrypted the secrets store under a new key it wrote into `secrets.enc` in the State Directory. An environment value outranks that file, so the key in the Secret would make the older release read the restored database with the wrong key. Remove `JWT_SECRET_KEY` from the Secret the pods read. The restore can only say it, not do it. Where the line is not printed, the key in the Secret stays as it is. How the removal meets `helm rollback` depends on who owns the Secret:
   - **`secrets.existingSecret` or an ExternalSecret.** Helm does not render it, so remove the key before the rollback and it stays removed. For a plain Secret: `kubectl -n vigil patch secret <name> --type=json -p '[{"op":"remove","path":"/data/JWT_SECRET_KEY"}]'`. With an ExternalSecret, remove it from the store it reads.
   - **The chart's own Secret (`secrets.jwtSecretKey` set).** `helm rollback` renders the Secret again from the revision you roll back to, and puts the old `JWT_SECRET_KEY` back, edit or not. So roll back first, remove the key as above, and restart what reads it at once: `kubectl -n vigil rollout restart deployment -l 'app.kubernetes.io/instance=vigil,app.kubernetes.io/component notin (postgres,redis)'`. The pods that came up with the old key hold it until then. Also drop `secrets.jwtSecretKey` from your values (or Git), or the next `helm upgrade` puts the old key back.
7. **`helm rollback`.** `helm rollback` runs none of the upgrade hooks, so it stops nothing and takes no restore point: it applies the earlier manifests to whatever database is there, and the pods start. That is why the restore comes first. Pick the last revision that was `deployed`:

   ```bash
   helm history vigil -n vigil
   helm rollback vigil <revision> -n vigil --timeout 15m
   ```
8. **Un-pause KEDA, then resume sync.** Run the `kubectl annotate` command the apply Job's log prints for each ScaledObject, or remove the annotation: `kubectl -n vigil annotate scaledobject <name> autoscaling.keda.sh/paused-replicas-`. Resume Argo CD or Flux only once Git names the revision you are now running.

Afterwards the old release serves the database as it was at the restore point. Everyone signs in again, and the restore's audit row and upgrade-history line say why. Restricted cases keep the reader list they had then (see [Restricted cases and restores](#restricted-cases-and-restores)).

### GitOps and the time an upgrade takes

- **Size the timeout.** The hooks run inside the tool's timeout: Helm's `--timeout`, a Flux HelmRelease's `spec.timeout`. With backups on, the worst case adds up as the stop wait (`upgrade.stopTimeoutSeconds`, 600), the restore point (`backups.restorePointTimeoutSeconds`, 1800), the time the revisions take on your data, and the rollout until the pods are Ready. With the defaults, that is 40 minutes before the first revision starts. Set `--timeout 60m` or more for a large database, and lower the two values if you want the upgrade to give up sooner. Once the timeout passes, Helm marks the release failed while the Job may still be running; do not start a second upgrade until it has ended.
- **Argo CD.** It runs the chart's pre-install and pre-upgrade hooks as `PreSync` on every sync, not only on a new version. A sync with no revision pending, the same image version as the last upgrade and unchanged `vigil_app`/`vigil_agent` passwords stops nothing and takes no restore point: the apply Job logs `verdict restart, passwords unchanged: nothing stopped` and the sync is an ordinary rolling update, so automated sync and self-heal are safe to leave on. The stop (and, with backups on, the restore point) happens only when a revision or a version change is pending, or when `vigil_app` or `vigil_agent` does not log in with the password the Job reads; a retried sync of such a change stops again.
- **Flux.** A HelmRelease runs the hooks as Helm does, on each upgrade it performs.

## Release notes are written once the tool confirms the release

A person's Release, Enable, Unblock or Restore now writes its analyst note when the security tool confirms it, not when it is asked for. A refused, failed, held or unconfirmed release writes none, and the 7-day hold's reason says the person asked and what became of it.

**Notes written by an earlier version may be untrue.** A note saying a host was released (or an account enabled, an address unblocked, a file restored) was written when the release was asked for, so the release may have failed. Nothing corrects them.

To check one: on the case, find the same act on the same target and read the line under it, which says whether the release worked, failed or is still waiting, and who asked. That line shows only the newest release, and the case does not show an act's ID, so where several acts match, read the act through the API by the ID in the note (`GET /approvals/{action_id}`): if its state is still the contained one, no release of it was confirmed. Withdraw a false note under *Known about these entities* on the case.

A release asked for before the upgrade and confirmed after it has two notes, the early one and the confirmed one.

## Postgres 19: the bundled database migrates on upgrade (1.4.0)

From 1.4.0 the bundled Postgres is `postgres:19-alpine` (Compose, the desktop app, `start.sh`/systemd, and the chart's in-chart StatefulSet). A 19 server cannot open 16's data, so the first start of the new release carries the database across. It runs automatically; there is nothing to run by hand.

**What happens.** The pinned 16 image exports the old cluster with `pg_dumpall`, and the 19 server loads that dump on its first start, before it takes connections. Roles, their passwords, and every row come across. Then the upgrade one-shot (or the Helm Jobs) runs as usual. The old data is never changed or removed:

- **Compose, desktop, `start.sh`.** The 16 data stays in the `postgres_data` volume; 19 uses a new `postgres_db` volume. The export is the `postgres-export` one-shot (`deeptempo-postgres-export`), which `postgres` waits on. `docker compose up` (and so `./start.sh`, `vigil-upgrade.sh` and the desktop app) stops the 16 container before the export starts; the export refuses if a server on the old data still answers.
- **Helm, in-chart Postgres.** The same PVC; 19 lives in `<pvc>/19/docker` and the old `<pvc>/pgdata` stays. The `pg-export` init container runs before the server. `helm upgrade --reuse-values` keeps your previous `postgresql.image.tag`, and with it 16: set the tag or use `--reset-then-reuse-values` to move.

**Disk space.** The export needs free space about the size of the database on the volume (Compose: where Docker keeps its volumes; Helm: the PVC). With less it refuses, logs both numbers, and changes nothing: the stack (or the pod, in `Init`) stays down until you free space and start again.

**Time.** The maintenance window grows with the database: a dump and a load of the whole of it. Postgres reports healthy only once the load is done, and `./start.sh` waits for that. Under systemd, a large database can outlast the unit's start timeout (300 s by default; `vigil-upgrade.sh` raises it to `HEALTH_WAIT`, 900 s): raise `HEALTH_WAIT`, or run the first start of the new release by hand. A start that is cut off mid-load loads again on the next one.

**Rolling back** is running the previous release. It reads the untouched 16 data, which is exactly the pre-upgrade state, so no restore is needed. Anything written on 19 is not in it. Upgrading again later carries the 16 data across again: the 19 directory from the earlier attempt is moved aside as `19/docker.stale-<UTC time>` (the log says so), never deleted.

**Removing the old data** is yours to do, once you are satisfied; Vigil never does it. Compose and `start.sh`: `docker volume rm docker_postgres_data` (the desktop app's is `vigil_postgres_data`), after which rolling back to a 16 release starts an empty database, and upgrading from that again would carry the empty database across (your 19 data is then the `19/docker.stale-*` directory). Helm: `kubectl exec` into the postgres pod and remove `/var/lib/postgresql/pgdata`. Remove any `19/docker.stale-*` directories the same way (on Compose they are in the `postgres_db` volume).

**`VIGIL_POSTGRES_IMAGE`** must now name a 19 image (a mirror of the pinned one). The export runs the pinned 16 image, `postgres:16-alpine@sha256:f2f98726…`, or the 16 image `VIGIL_POSTGRES_PREVIOUS_IMAGE` names, so air-gapped installs load or mirror both ([air-gapped](air-gapped.md) sets both).

**External and managed databases** are unaffected: nothing is exported, and they keep whatever server they run. Backups work against servers 16 through 19.

**The Bitnami subchart** (`postgresql.bitnami.enabled=true`) reads `postgresql.image.tag` too, so this release would move it to 19 with nothing to migrate its data. Before upgrading, pin `postgresql.image.tag` to the major it runs now (for example `16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d`).

## Adopting a 0.7.0 or 0.8.0 database

A database that has Vigil's tables but no `alembic_version` table was installed by 0.7.0 or 0.8.0. It is not rebuilt. In one transaction the command:

1. hands tables that `vigil_app` owns (Helm's `create_all` built some as `vigil_app`) to the owner it connects as;
2. applies the init files Helm never ran (`05`, `28`, `39`, `34_drop_skills`, and `34_mcp_credentials` when that table is missing);
3. revokes leftover grants to the `deeptempo` role (the role itself stays) and deletes the old `admin`, `analyst` and `viewer` roles that no user holds. A role that a user still holds is kept, and the report names it under `adoption.kept_roles`. Move those users to another role when you can;
4. applies the schema changes made since the release it found: from 0.7.0, files `40` to `45`, `mfa_last_totp_step` and the two `findings` noise columns; from 0.8.0, `mfa_last_totp_step`, the two `findings` noise columns, `44` and `45`;
5. re-applies `30_vigil_app_role.sql`, so `vigil_app` can log in and has grants on every table;
6. compares the result with the schema revision `0001_baseline` creates. If the two match, it records revision `0001_baseline` in the same transaction. Revisions `0004` and `0007` run after that stamp, as on a fresh install, and add the session-cutoff and conversation-generation columns. Revision `0061` then drops the session-cutoff column (`users.tokens_valid_after`) again: nothing has read it since the sign-in row became the revocation record, and fresh installs and adopted databases both reach head without it.

The command reads `system_config.schema_version` but never writes or deletes it. `--check` runs the same transaction and then rolls it back. For a database it can adopt, `--check` answers `needs_restore_point` and its reason says that adoption would run, so the pre-upgrade backup is taken as for any other upgrade.

## When it refuses

A refusal exits 1, changes nothing, and gives its reason in the `reason` field.

**Unknown drift.** After the repairs, something Vigil owns still differs from a fresh install. That could be a column, index, constraint, grant or owner on one of Vigil's tables, or a table, function or extension that a fresh install has. The `drift` field lists each object together with what was expected and what was found. It contains schema only, never row data. This refusal has **no override**. A restore point does not get past it and neither does the acknowledgement. Objects that Vigil does not own, such as a table you added or Helm's `_vigil_schema_versions`, are listed under `adoption.unowned` and never block.

**"install a 0.7.x release first".** The database has tables, but `schema_version` is missing, or is not `0.7.0` or `0.8.0`. A pre-0.7 install gives this, and so does a development build that stamped some other version. Install a 0.7.x release, start it once so it stamps the database, then run this upgrade again.

**"restore first".** The database had already reached `0001_baseline`. Then an older release (0.8 or earlier) started against it and its old init path re-stamped `schema_version`. From the baseline on, Vigil no longer writes that row. That is what happens if you roll back by image tag alone. The schema can no longer be trusted. Restore the restore point taken before the upgrade, using the release that took it, and then upgrade again. Do not roll back by changing the image tag.

## Support path

If the drift report names something you did not change, or a change you need to keep, keep running your current release. Then open an issue at <https://github.com/Vigil-SOC/vigil/issues> and attach the `--check` JSON, which holds no row data. Each case that gets reported becomes a known repair in a later release.

## How long adoption is supported

Adoption from 0.7.0 and 0.8.0 is supported until the first release that ships at least six months after the release that introduced `0001_baseline`. From that release on, an install still on 0.7.0 or 0.8.0 must first upgrade through a release that still adopts.

## Email addresses already on file

Revision `0077_email_confirmed` marks every account's email confirmed (`users.is_verified = true`). An address already on the account when you upgrade can be used for a password reset straight away. After the upgrade, only a person changing their own email leaves the new address unconfirmed, until they open the 24-hour link mailed to it. A new account's email, and an email an identity provider sets, counts as confirmed and is not sent that link.

## Idle limits of 0 to 12 hours

Both idle limits accept 0 (no idle limit) through 720 minutes (12 hours), set independently of each other. The defaults stay 15 minutes for a standard sign-in and 10 for a privileged one. A value already saved inside the previous ranges (standard 1–60, privileged 1–30, and the privileged limit not above the standard one) behaves the same after the upgrade. Nothing is migrated, and there is no second reader.

A privileged idle of 0 does not turn off Confirm it's you. That window stays 10 minutes. A nonzero privileged idle is the window, up to 12 hours.

**Rolling back** to the previous release after saving an idle of 0, a value above the previous range, or a privileged limit above the standard one makes the stored policy unreadable until an administrator saves Settings > Sessions again. That is what an unreadable policy already does:

- Sessions shows the defaults and says the stored policy could not be read.
- Token mint and rotate are refused.
- The unused-token sweep stops: no reminder and no revocation.
- The Day 1 session checks read "Could not read the session settings."

Saving Settings > Sessions again writes a policy the previous release can read, and those stop.

## Wider session-policy ranges

These ranges are wider. Every default is unchanged, and a value already inside the previous ranges behaves the same. Nothing is migrated.

| Setting | Range now | Default |
|---|---|---|
| Open sign-ins | 1–100, empty is no limit | no limit |
| Password history | 0–24 (0 keeps none; the current password is still refused) | 5 |
| Password maximum age | 1–3650 days, empty is off | off |
| Password minimum age | 0–365 days, and less than the maximum | 0 (off) |
| Dormancy | 2–3650 days, empty is off | 35 |
| Personal token maximum | 1–3650 days | 365 |
| Service-account token maximum | 1–3650 days | 365 |
| Unused-token period | 7–3650 days, empty is off | 45 |

`AUTH_PASSWORD_HISTORY_LIMIT`, where it still reaches an install with no saved policy, is carried once and clamped into 0–24. A value of exactly 5 counts as unset.

**Rolling back** to the previous release after saving a value outside the old ranges has costs until an administrator saves Settings › Sessions again. The old ranges are open sign-ins 1–10, history 4–24, maximum age 1–365, minimum age 0–7, dormancy 7–90, both token maximums 1–365, and unused tokens 7–365. The previous release:

- reads the policy as unreadable, enforces its own defaults and says so on Sessions;
- refuses token mint and rotate, and stops the unused-token sweep;
- shows "Could not read" on the Day 1 session checks;
- runs its dormancy sweep at the default of 35 days, even where dormancy was off or longer. Accounts idle past 28 days are warned within the hour and deactivated 7 days later.

**Tokens over 365 days.** A token minted for more than 365 days keeps its end after a rollback. The re-save that clears the unreadable state doesn't shorten it, because the old release compares against its own defaults.

- The clean way out comes before rolling back: save a token maximum of 365 or less, which shortens longer tokens and tells their holders.
- Afterwards, revoke such tokens, or save a maximum below 365.

## Sign-in length in minutes

Sign-in length is set in minutes, from 5 to 1440 (5 minutes to 24 hours). The default stays 12 hours (720 minutes), and the ceiling stays 24 hours. A length already saved as a whole number of hours from 1 to 24 reads as that many hours (7 hours is 420 minutes). Nothing is migrated. The console shows the length in hours and minutes.

A longer length applies to sign-ins started after the save. It does not lengthen a sign-in that is already open. A shorter length ends an open sign-in that is already past the new end, at that sign-in's next request. A sign-in whose provider MFA counted is still measured from the provider sign-in.

**Rolling back** to the previous release after saving a length under an hour, or one that is not a whole number of hours, makes the stored policy unreadable until an administrator saves Settings › Sessions again. Until then the previous release:

- reads the policy as unreadable, enforces its own defaults and says so on Sessions;
- refuses token mint and rotate, and stops the unused-token sweep;
- shows "Could not read" on the Day 1 session checks.

A whole-hour length from 1 to 24 stays readable. Saving Settings › Sessions again writes a policy the previous release can read.

## Lockout ranges and lock notices

Failed sign-ins before a lock accept 1–99 (default 3) and a timed lock length accepts 1–10080 minutes, a week (default 30). 99, not 100: failure 100 in a row locks until unlocked whatever the mode, so at 100 a timed lock would never apply. The timed length also sets a break-glass account's lock, which is always timed. Raising the threshold, turning timed locks on and shortening a timed lock are still loosenings. An install that never changed a setting still locks after 3 failures until unlocked. Nothing is migrated.

The first lock since the last full sign-in, Unlock or reset link notifies the person and their managers. A timed re-lock in the same run notifies them again only if the person has had no notice of their own lock in the last 24 hours. A lock until unlocked always notifies. The audit trail and the log still record every lock.

**Rolling back** to the previous release after saving a threshold outside 3–10 or a timed length outside 30–1440 makes the stored policy unreadable until an administrator saves Settings › Sessions again, with the costs listed under [Idle limits](#idle-limits-of-0-to-12-hours). Save values inside those ranges before rolling back.

## What the sign-in changes do on upgrade day

An upgrade from a database older than these changes does the following. Everything is read from the revisions and the sign-in code.

**Every sign-in ends once.** Revision `0042_server_enforced_sign_ins` ends every open sign-in with the reason `upgrade`, because the tokens already issued carry no refresh generation or stored browser. Everyone signs in again, once. A service account is no exception: its open sign-in ends, its password is unchanged, and whatever uses it has to sign in again. A shift change is a good time to upgrade.

**Dormancy clocks start at the upgrade.** Revision `0048_dormancy` sets every account's `dormancy_floor` to the time it ran. An account's idle time is counted from the latest of its last sign-in, its credentials' last use, its creation and that floor, so nobody is deactivated for time that passed before the rule existed. The first account can be deactivated once the session policy's `dormancy_days` (default 35) have passed since the upgrade. `null` turns the sweep off.

**Idle API tokens are reminded, then revoked (Compose and Helm).** Revision `0092_token_reminded_at` adds `mcp_credentials.reminded_at`. The session policy's `token_unused_days` (default 45, 7 to 365, `null` is off) turns the rule on for every install. A token's idle time is counted from its last use, or its creation if it was never used. The first hourly pass after the upgrade reminds each token already idle past the period, once, and tells its holder (for a service account, its accountable person or the account managers). The token is revoked no sooner than 7 days after that reminder, unless it is used first. The upgrade report counts those tokens (`tokens_to_remind`), so it is the number to expect. Directory sync's token is exempt while directory sync is on. On Compose and on Helm alike, every API replica runs the pass, and one reminder and one revocation result. Use a token that must be kept before the 7 days pass, or raise the period in Settings > Sessions (a person's act).

**Single sign-on meets Require MFA only on the provider's word (Compose and Helm).** Revision `0097_sso_mfa_met` adds `sign_ins.mfa_met` and `sign_ins.ends_at`. From the upgrade on, Require MFA and Require phishing-resistant MFA mean the same for a sign-in through the identity provider as for a password sign-in. Open sign-ins are not ended: each runs to its usual end, and the rule meets the person at their next sign-in. At that sign-in, Vigil reads the provider's verified ID token. `amr` containing `mfa`, or `acr` of `phr` or `phrh`, meets Require MFA; only `acr` `phr` or `phrh` meets Require phishing-resistant MFA. Each counts only with an `auth_time` inside the absolute sign-in length (12 hours by default), and such a sign-in ends that long after `auth_time`. A provider's own labels don't count. Otherwise a person who holds a Vigil factor is asked for it after the provider, and a covered person without one is held at "Set up two-step sign-in to continue" and sets one up there by confirming at the provider. Vigil asks every provider for `amr`, `acr` and `auth_time` and sends `max_age`; if the provider leaves them out of the ID token, add them for Vigil's client there (a claim mapper or the token configuration). Each sign-in, and its `auth.sign_in` entry, records how MFA was met (`provider_mfa`, `provider_phr`, `vigil_factor`, `step_down` or `none`); `amr` and `acr` stay on the entry as before. The upgrade report counts the active covered people who sign in only through the provider: `sso_only_with_factor` will be asked for their factor, and `sso_only_without_factor` will be held at setup unless their provider sends a qualifying claim.

**The MFA counts include people who sign in only through the provider.** The daily `auth.mfa_coverage_gap` entry's `count`, the bell's line and the Sessions confirms now count them: such a person has MFA only with a Vigil factor or when their latest SSO sign-in recorded `provider_mfa`, `provider_phr` or `step_down`, and a security key only with a Vigil key or `provider_phr`; one with no SSO sign-in since the upgrade counts as without (#4758).

**Failure counts reset.** Revision `0047_lockout_policy` sets every account's failed-login count to 0. Locks are the session policy's now (`auth.session_policy`).

**A saved lockout count outside 3–10 moves to the nearest bound.** Revision `0079_lockout_threshold` sets a saved `lockout_threshold` of 1 or 2 to 3, and of 11 through 20 to 10, and increments that policy's version. `updated_by` is left as it was. The audit trail records the move once, as the upgrade's act (`session_policy.changed`, actor `system`), with the old and the new value. A value already from 3 to 10, no saved policy, and a value outside 1–20 stay as they are, and no entry is written. The setting was then 3–10; it is now 1–99 (see [Lockout ranges](#lockout-ranges-and-lock-notices)), and the revision is unchanged.

**The first sign-in of each person, in order:**

1. The password is checked. A lock refuses it even when it is right. A good password stored as a bcrypt hash is replaced by a PBKDF2 hash at once; the password itself and `password_changed_at` do not change.
2. If the account has two-step sign-in, the code or key is checked. An old recovery code (from before the new hashing) is accepted once. The whole old set is then voided and a new set is shown once, so the person must keep those. A person who signed in with the app code gets the new set the same way, as their stored set is from the old scheme.
3. The password is checked against the breached-password list and the policy: a listed password, one past its maximum age, or one shorter than the lower of 15 and the minimum length without two-step sign-in is not accepted for a sign-in. The answer is `password_change_required` with a reset link, and the person chooses a new password. A spent code stays spent.
4. The sign-in is created. If the account is already at the sign-in limit, its oldest open sign-in ends.

**Settings that left.** These are fixed and ignored when set; the API logs one line per variable at start: `JWT_ACCESS_EXPIRATION_MINUTES` (30 minutes), `JWT_REFRESH_EXPIRATION_DAYS` (7 days), `PASSWORD_RESET_TTL_SECONDS` (3600 seconds). `AUTH_MIN_ZXCVBN_SCORE` is ignored too: it is not fixed at 3, and the strength score is set in Settings › Sessions (default 3). `AUTH_LOCKOUT_THRESHOLD`, `AUTH_LOCKOUT_DURATION_MINUTES` (now the session policy's lockout fields) and `REVOCATION_FAIL_OPEN` (Redis no longer holds revocation state) are also ignored. Remove all of them from a copied `.env` and from Helm values.

**Password hashes.** Revision `0040_password_scheme_stamp` writes the upgrade time once, to `system_config` key `auth.password_scheme_upgraded_at`; a re-run never overwrites it. Read it with:

```sql
SELECT value #>> '{}' AS password_scheme_upgraded_at
FROM system_config WHERE key = 'auth.password_scheme_upgraded_at';
```

Each bcrypt password hash is replaced at that person's first good sign-in. The old hashing ends 12 months after the date in that row. A person who has not signed in by then sets a new password with a reset link. To find accounts that have not signed in, open Settings > Users: the Last Login column shows each account's last sign-in, and "Never" for an account that has none.

## Require MFA off now means off at sign-in

Under Require MFA "off", sign-in asks nobody for a second factor, on the password and the single sign-on paths, people who have set one up included. Before, "off" meant opt-in per person: anyone with an authenticator app, recovery codes or a security key was still asked at every sign-in. No Require MFA value gives that old "off" back, and there is no new level for it. "Privileged roles" and "everyone" are unchanged. Nothing stored changes, and a rollback restores today's asking. Installs already at "off" stop asking at sign-in from the upgrade on.

- **To keep MFA at sign-in, raise Require MFA before upgrading. If you raise it afterwards, sign everyone out to end sign-ins made without a factor.** Open sign-ins are not ended: each runs to its usual end, and its privileged changes still ask for the person's factor. A single sign-on sign-in already waiting at its second step reads the setting when it finishes.
- **What each level does.** "Privileged roles" asks people who have a factor, and holds privileged people with none at setup. "Everyone" asks everyone. "Off" asks nobody.
- **The one exception is a break-glass account**, which still asks for its code and typed reason.
- **The password alone signs in anyone but a break-glass account.** Whoever can reset a person's password, including an admin who issues a copied reset link, can sign in as them, people with a factor included. Privileged changes still ask for the person's factor.
- **How such a sign-in is recorded.** A sign-in without a second factor is a password sign-in in the person's sign-in list and on the trail (single sign-on: `none`, or the provider's own `provider_mfa` or `provider_phr` when the provider met MFA). A factor-holder's password sign-in does not open the confirmation window, so their first privileged change asks for the factor.
- **Scripts.** Under "off", send no `mfa_code` with the login, or a current one. A code sent is still checked: a wrong one is refused (401), and a good one records the sign-in as MFA and opens the confirmation window. A security key can't be sent unasked.
- **Short passwords.** The one-factor recheck now applies to every sign-in without a second factor, factor-holders included under "off". A person whose password is shorter than the lower of 15 and the minimum changes it once, at their next sign-in, usually the first after the upgrade. Confirming the reset ends their other sign-ins.
- **A lost factor.** The console no longer asks for a recovery code at sign-in. Removing a lost authenticator app still takes a recovery code or an admin's reset. A person whose only factor is a security key they have lost, or whose install's keys are unavailable, signs in with the password but cannot confirm a privileged change, remove the key or add the app: their way back is an admin's MFA reset or `scripts/reset_password.py --reset-mfa`. An API client that sends a recovery code with the login works as before.
- **Old-scheme recovery codes** are replaced only when the person makes new codes, or when a code sent with the login holds, not at their next sign-in.
- **The bell.** At "off", its count of people who can sign in without MFA rises at the upgrade to every active account except break-glass accounts. The daily `auth.mfa_coverage_gap` entry, the Day 1 report's line and the lowering dialog's count keep their meaning: active accounts with no factor.

## Password minimum and strength score

The minimum length is 3–255 characters (default 16) and the strength score is a setting, 0–4 (default 3). At 0, no score is required. The minimum no longer depends on Require MFA. A policy saved before this release has no score and reads as 3, so an install that never changed a setting behaves the same. Set both in Settings › Sessions.

A sign-in without a second factor still rechecks a password shorter than the lower of 15 and the minimum (under Require MFA "off", that is every password sign-in). Raising the minimum sends a person who signs in without a second factor, with a password under that length, to a forced change at the next sign-in. A password on the breached list, and one past its maximum age, are still rechecked. An imported breached list keeps entries down to 3 characters; a list imported before this release covers short entries once it is imported again. The shipped list holds no entry under 12 characters.

An install with no saved policy that still sets `AUTH_MIN_PASSWORD_LENGTH` carries that length once, clamped into 3–255, where the variable reaches the API process. A value of exactly 12 counts as unset, so the defaults apply. `AUTH_MIN_ZXCVBN_SCORE` is not carried into the score.

**Rolling back** to the previous release has costs after either of these:

- saving a length outside 12–64, or any other value the previous release's ranges refuse;
- saving a minimum under 15, or seeding one from the host, while Require MFA is not everyone (that release refuses the combination).

Until an administrator saves Settings › Sessions again, the previous release:

- reads the policy as unreadable, enforces its own defaults (a 3-character minimum reads as 16) and says so on Sessions;
- refuses token mint and rotate, and stops the unused-token sweep;
- shows "Could not read" on the Day 1 session checks.

Also on the previous release:

- it ignores the new strength field and applies 3 silently, and a save made there drops the field;
- a person without MFA whose password is under 15 characters is sent to a forced change at sign-in;
- a password over 128 characters is a wrong password, and the way back is a reset link to a password of 128 or fewer.

## Database passwords move out of .env

The database owner's, `vigil_app`'s and `vigil_agent`'s passwords now live in owner-only files in the State Directory (`~/.vigil/postgres_password`, `postgres_app_password`, `postgres_agent_password`, beside `jwt_secret`), protected by file permissions, not encrypted (#5860). `.env` keeps none.

- **`start.sh`:** nothing to do. The first start on the new release writes each `.env` value (or one you exported) to its file, reads it back, then drops the `.env` line, and prints one line naming what moved, never a value. If a file already held a different value, the line says `.env`'s won. It runs before the pre-upgrade snapshot, so the restore point holds the files, and before anything logs in. A line it can't read one way (set twice, or an expansion such as `$OTHER`) or can't drop (a read-only `.env`) stays, and every start names it; delete it by hand. This move runs on every start, so a value written into `.env` later, or brought back by a restore of an older snapshot, moves too. The host processes it starts get `POSTGRES_PASSWORD_FILE` and no password.
- **Desktop source mode** (`scripts/app_up.sh`): nothing to do; the values move at its next start. It doesn't set the database to match, so an exported value that differs from its file is named and not used.
- **Compose without `start.sh`:** run `./start.sh secrets` once on the new release and paste the five `export` lines it prints into the shell that runs `docker compose`, now and in every later shell. A bare `up` without them stops before anything starts, naming `./start.sh secrets`. `sudo docker compose` uses root's home, so run `./start.sh secrets` as the same user.
- **Backups:** `./start.sh backup` snapshots the State Directory, so the three files come back with a restore, and the next `./start.sh` sets the roles to match them. A snapshot from before the move holds the values in `.env`; the next start moves them again. On Compose without `start.sh`, `scripts/vigil-compose.sh backup` also puts the three files in the encrypted extras bundle (`db-passwords/`), and a restore there leaves the live files alone. On a new host, decrypt the bundle and put them back in `~/.vigil` before `up`:

  ```bash
  mkdir -p ~/.vigil && chmod 700 ~/.vigil
  openssl enc -d -aes-256-cbc -pbkdf2 -pass file:~/vigil-compose-backups/passphrase \
      -in ~/vigil-compose-backups/runs/<run>/vigil-extras-<run>.tar.enc | tar -xf - -C ~/.vigil --strip-components=2 ./db-passwords
  chmod 600 ~/.vigil/postgres_*password
  ```

- **Change a password:** on `start.sh`, edit its file and run `./start.sh`. On Compose without it, `ALTER ROLE` first, then update the file, run `./start.sh secrets` and its exports, `up -d --force-recreate` the services that read it, and check `.env` holds no value for that role (README, "Change a database password").

**Rolling back.**

- **`start.sh`:** restore the restore point with the release that took it, as for any rollback. The previous release finds `.env` without values, mints new ones and sets the database to match.
- **Desktop source mode:** run `./start.sh` once on the previous release, which mints and sets the database to match, then start the app.
- **Compose without `start.sh`:** put the owner's value back into `.env` once, without printing it, then run the previous release's `./start.sh secrets`, which mints the other two; its upgrade step sets them in the database:

  ```bash
  sed -i.bak -E '/^[[:space:]]*(export[[:space:]]+)?POSTGRES_PASSWORD=/d' .env && rm -f .env.bak
  printf 'POSTGRES_PASSWORD="%s"\n' "$(cat ~/.vigil/postgres_password)" >> .env
  unset POSTGRES_PASSWORD POSTGRES_APP_PASSWORD POSTGRES_AGENT_PASSWORD
  ./start.sh secrets   # the previous release's
  ```

## BIFROST_URL and OLLAMA_URL in .env

`env.example` no longer sets `BIFROST_URL` or `OLLAMA_URL` (#5200). Each install shape now uses its own default: host-run uses localhost, Compose uses `http://bifrost:8080` and `http://host.docker.internal:11434`, and Helm sets its own. An existing `.env` is not rewritten. On a full-stack Compose install, delete the shipped `BIFROST_URL="http://localhost:8080"` and `OLLAMA_URL="http://localhost:11434"` lines from `.env`: a value there overrides the Compose defaults, and inside a container localhost is the container itself, so model calls never reach the gateway or Ollama. A host-run install may keep them.

## KAFKA_BOOTSTRAP_SERVERS in .env

On Compose, `soc-daemon` now defaults to the bundled broker's in-network address, `kafka:29092`, and `backend` carries the same Kafka values as `soc-daemon`, so Settings › Kafka shows what the daemon runs with. `env.example` no longer sets `KAFKA_BOOTSTRAP_SERVERS`: host-run uses `localhost:9092`, Compose uses `kafka:29092`. An existing `.env` and a saved Settings › Kafka row are not rewritten.

- On a Compose install, delete the shipped `KAFKA_BOOTSTRAP_SERVERS="localhost:9092"` line from `.env`: a value there overrides the Compose default, and inside a container localhost is the container itself, so `soc-daemon` never reads from the bundled broker.
- A host-run install (`./start.sh -d`) may keep it.
- If Settings › Kafka shows `localhost:9092` on Compose, change it to `kafka:29092` and save: a saved row wins over the environment.

## The bundled Kafka broker needs a login

The broker of the `kafka` profile now requires a SASL/PLAIN login on every listener, has an authorizer, and no longer creates topics on its own. `./start.sh` writes `KAFKA_SASL_PASSWORD` (Vigil's login, user `vigil`), `KAFKA_PRODUCER_PASSWORD` (user `producer`, write only) and `KAFKA_BROKER_ADMIN_PASSWORD` (the broker's own, not a client login) into `.env` when they are empty, and the broker needs them after its next start. The broker's data now lives on the `kafka_data` volume; before, it was in the container and a recreate dropped it, so recreate the topics once (see the comment on the `kafka` service in `infra/docker/docker-compose.yml`).

- An `.env` still holding the shipped `KAFKA_SECURITY_PROTOCOL="PLAINTEXT"`, an empty `KAFKA_SASL_MECHANISM`, no `KAFKA_SASL_USERNAME` and a bundled broker address has those lines commented out by `./start.sh`, so Vigil signs in with its login. Any other value is yours and stays.
- A Settings › Kafka row saved with a bundled broker address, `PLAINTEXT` and no username is read as `SASL_PLAINTEXT`, `PLAIN` and `vigil`; its address is not changed. Saving the form keeps it.
- Producers connect with `security.protocol=SASL_PLAINTEXT`, `sasl.mechanism=PLAIN` and the producer login.

## Medic's gateway token on Compose

Medic's gateway on Compose reads the backend with an API token now, in a `medic_gateway_token` file beside `viewer_password` (#4429, epic #4425). A site enabled before keeps reading on its password with no step on upgrade day: both files are optional, and `./start.sh` creates an empty placeholder for a missing one, which the gateway treats as absent (a `docker compose` command typed by hand doesn't; see `docs/medic/enable.md`). To move the site, re-run `scripts/medic/enable-compose.sh`; it mints the token and recreates the gateway, and the backend ends the account's password when it first accepts the token. Nothing moves a site on its own. The password path is kept through an announced window and is removed no earlier than the release that ends it. After restoring a database from before the mint, mint again: delete `medic_gateway_token` and re-run the script (see `docs/medic/enable.md`).

## What run scoping does to unfinished runs on upgrade day

Run scoping refuses an agent run's calls unless the run's own principal (the credential Vigil signs for it when it starts) names that run and has not expired. Revision `0065_end_unscoped_runs` ends, at the upgrade, every started run that could not make its next call under that rule.

**Which runs it ends.** Each run whose console row is still `running` or `paused` and which has started (its ledger in `agent_events` holds its `run` event) is judged by the principal stored on that event. The run is ended when that principal is missing, can't be read, names another run, or has expired. The claims are read without checking the signature: the Helm upgrade Jobs have no app Secret, and reading only ever ends a run. Each ended run:

- shows as failed in the console, with the reason `started before run scoping; run it again`;
- gets a ledger end with outcome `failed` and the same reason, unless it already has one;
- has its pending approvals rejected by `system` with that reason, each recorded on the case trail.

A run ended this way that had been running for longer than about 24 days gets no duration.

A run whose principal names it and is still live is left alone and resumes after the upgrade. So does a run queued but not yet started (it has no ledger yet), and a child run, which has no console row and follows its parent. The upgrade's history record counts the runs it ended under `reports`, as `{"revision": "0065_end_unscoped_runs", "report": {"ended_runs": N}}`. Running the upgrade again ends nothing more.

**A run outlives its credential at 30 days.** A run's principal lasts 31 days from its start, and a run may park for up to 30 days at a time, so a run still unfinished after about 30 days is near or past its credential's end. In practice the parked runs this ends are those started more than 31 days ago, plus runs from older releases on installs that skip releases.

**Before you upgrade.** To keep this from ending a run, let it finish or cancel it in the console, and let the job queue drain: stop starting runs, and wait until the workers have picked up everything queued.

**Installs that skip releases** need no extra step: the revision runs on whichever upgrade first includes it. A job still in the queue without a valid principal ends at its first pickup by the worker, but its console row stays `running` until a person cancels it.

**Rolling back.**

- Compose, desktop and `start.sh` roll back by Vigil's restore, which already stops every run (#4272) and discards agent runs still queued.
- Helm with backups on rolls back by Vigil's restore of the restore point and then `helm rollback` ([Restoring after a failed upgrade](#restoring-after-a-failed-upgrade-backups-on)), which stops every run, as Compose does. With backups off, Helm rolls back by restoring the operator's own database backup and running `helm rollback`. Vigil's run-stopping restore doesn't run then, and the restored runs carry on under the older release, which doesn't check principals.

## Restricted cases and restores

A restricted case's reader list is part of the case row, so a restore brings back the list as it was when the backup was taken. **Restoring a backup taken before a case was restricted reopens that case** to everyone who can read cases. Revisions run forward only (`core/upgrade/__init__.py`), so this holds for Vigil's restore and for a Helm rollback from your own backup alike. After a restore, restrict again any case that must stay restricted; the audit trail's `case.restrict` entries name them.

## Hidden identities and rolling back

Releases before hiding know nothing of `entities.clear`. **Rolling back shows real values to every hidden-identity person**, and it restores closing and restricting for every role holding `cases.write`: the separate `cases.close` and `cases.restrict` permissions are not read there. Deactivate or re-role those people before rolling back if that matters. See [Hidden identities](hidden-identities.md).

## What teams add to the case API

Teams (1.1.2, epic #4306) keep the case API's routes and tools and add two refusals to them. Nothing is migrated, and a caller that sets no owner and merges within one team sees no change.

**A newly set owner must hold `cases.write` and be on the case's team.** `PATCH /api/v1/cases/{id}` and the frozen `create_case` and `update_case` tools (the agent tools and the MCP ones) check the owner a save newly gives the case. The checks run in this order:

1. No such user, or a user without `cases.write`: 400 `OWNER_CANNOT_WRITE`.
2. Not a current member of the case's team: 400 `OWNER_OFF_TEAM`. An inactive person whose membership row is still there is not current. The message names `POST /api/v1/cases/{id}/move` and the `move_case` tool, which can carry the owner.

The tools answer `{"error", "code"}` with the same codes instead of an HTTP status. `create_case` judges the default team, and its `OWNER_OFF_TEAM` message holds the literal `{case_id}`, as the case does not exist yet; the route to use is `POST /api/v1/cases/{id}/move` with the real id. Saving the stored owner again, and clearing it, are not checked. `OWNER_CANNOT_WRITE` applies from the upgrade, while everyone is on the default team. `OWNER_OFF_TEAM` applies only once an admin splits teams.

**A cross-team merge needs the source team or `cases.move`.** `POST /api/v1/cases/{id}/merge` (`{id}` is the target; the body's `source_case_id` is the source) is checked only when the two cases are on different teams: the caller must be a member of the source case's team or hold `cases.move`, or the answer is 403 with `Permission denied: cases.move required`. A merge between two cases on one team is unchanged. There is no frozen MCP merge tool. This applies only once teams are split.

## Model closes follow the autonomy setting

From this release every close a model chooses passes the autonomy setting (#4819), the same check an investigation's close already made. That covers chat, `/mcp` clients (a person's or a service account's), agent tools and runs: `update_case` with `status: "closed"`, `create_case` with `status: "closed"`, and the MCP `close_case`. A close passes only where the run's workflow may act on its own, or, with no workflow (chat, `/mcp`), where the fleet's Act on reversible actions is on.

That switch is off by default, so after the upgrade these closes are left open for a person. The tool answers its usual `{"error": ...}` with the reason, writes nothing to the case but a "Left open for a person" activity, and the run carries on; `create_case` creates nothing. Turn on Act on reversible actions, or set a workflow to Act, to let them close. A ceiling that can't be read holds the close.

REST closes are unchanged: `POST /api/v1/cases/{id}/close`, a `PATCH` to status closed and a merge close as before, whichever token or service account sends them. A case created closed by a tool now also gets a closure row, with category `unspecified`.

The `case.close` audit-trail entry gains `category` and `closed_as`: `model` for a close that passed this check, `person` for a console close, `api` for everything else. The closure row's channel is unchanged, so nothing is migrated.

## The confidence threshold is retired

`respond.confidence_threshold` and `DAEMON_CONFIDENCE_THRESHOLD` released no approval since #2918, and from this release nothing reads them (#5279).

- **The variable** is ignored. An `.env`, Compose override or Helm `config:` value that still sets it starts as before; remove it when convenient.
- **A declared `INTENT.md`** (`VIGIL_INTENT_DIR`) that still names `respond.confidence_threshold` is not rejected: its other keys apply, and the daemon logs one warning naming the retired key. An applied revision that already recorded the key keeps working; the next revision that changes the file drops it from the stored row. Delete the key from the file to stop the warning.
- **Agent prompts** no longer carry an auto-approve band. An operator's stored agent whose system prompt still names `$auto_approve` renders it as `never`; edit the prompt to drop the line.
- **`python -m services.daemon.intent --replay`** (and `--since`) is gone, and passing it is a usage error. Without flags the command still prints declared values beside effective ones.

## An approval's confidence is its step score

From this release `confidence` on an approval, in `/api/v1` and in `/mcp`, carries the step score an investigation filed with its containment (`parameters.step_score.value`, a number from 0 to 1), or null (#5278). It used to carry the proposer's own claim, which is still in the `approval_actions.confidence` column but is no longer read or written. Rows filed before the upgrade, and rows no investigation filed (workflow checkpoints, rule deploys, undos, `create_approval_action`), read null. A score that is unknown also reads null; `parameters.step_score.band` tells it apart (`unknown`), and band `none` means every factor was switched off. A client that compared `confidence` with a threshold should treat null as "no score", not 0.

`create_approval_action` no longer takes `confidence`; one a caller still sends is ignored, and the action files. An agent you wrote that asks for it in its prompt can drop that line.

## Three more step-score factors, all off

This release adds three `confidence.*` switches beside `precedent`, `blind_spots` and `run_quality` (#5387): `proven_detection`, `detector_score` and `seen_before`. Each ships off, and a stored ceiling from before the upgrade, which has no key for them, reads them off, so a step score is unchanged until someone turns one on. Turn one on in Settings › Limits & autonomy, with `PUT /api/v1/autonomy`, or in a declared `INTENT.md`. The usual rule applies: on needs only `ai_autonomy.stop`; off is a loosening and needs `ai_autonomy.write` and a person.

## The guarded reader's switch, off

This release adds `agent.guarded_reader` (#7700), the first key of a new `agent.` class in `INTENT.md`, stored on the autonomy ceiling as `guarded_reader`. On, agent runs read tool output through the guarded reader, so the deciding model and its judges do not read text the subject wrote (#7701). The agent reads the switch once when a run starts and journals it on the run; a parked run that resumes keeps the value it started with. If the agent cannot read the setting (no row, an error, a timeout), the reader is on. With it on, a result the reader could not read is withheld and named in the run's declared gaps, and a benign dismissal counts as a source only a cited result the reader reported findings over, so such a dismissal more often goes to a person; each tool result costs one more model call, counted against the run's cost budget and not its call allowance. `VIGIL_GUARDS` is removed: the stored switch is the only one. It ships off, and a stored ceiling without the key reads it off, so nothing changes. Turn it on in Settings › Limits & autonomy ("Read tool output through a guarded reader"), with `PUT /api/v1/autonomy` (`guarded_reader`), or in a declared `INTENT.md`. The factors' rule applies: on needs only `ai_autonomy.stop`; off is a loosening and needs `ai_autonomy.write` and a person, and is refused while stopped or while the declared directory declares it on. Migration `0230_agent_guarded_reader` adds the view `agent_guarded_reader`, the ceiling's `guarded_reader` value only, readable by `vigil_agent`. The previous release does not know the key: remove it from a declared `INTENT.md` before rolling back. Nothing else to do on Compose or Helm.

## Automatic procedures, on

This release adds `act.auto_procedures` (#7755). It **ships on**, and a stored ceiling without the key reads it on: from the first supervisory tick after the upgrade, Vigil applies each open procedure card (Proposed calibrations, `procedure.<workflow>.<phase>`) itself, so a Compose Phase's repeated read calls are made before its agent's first model turn. A procedure makes read calls only. Whatever the switch says, Vigil ends a promotion when the workflow's version, a declared tool or the investigation model changes, and demotes it at the fifth hand-back in its last 20 runs, holding the same card back until the Vigil version, the model or the workflow version moves. To keep procedures for a person to apply, turn it off in Settings › Limits & autonomy ("Automatic procedures"), with `PUT /api/v1/autonomy` (`auto_procedures: false`), or declare `act.auto_procedures: false` in INTENT.md before upgrading.

## Automatic model changes, off

This release adds `act.auto_model_changes` (#6062). With it on, the supervisory tick applies a model card itself when the candidate is the same provider class or nearer, drops no Act workflow, isn't set in the environment or INTENT.md, still passes the model processing check, and nothing changed that function automatically in the last 21 days; it undoes its own change when the follow-up reads worse. It ships off, and a stored ceiling without the key reads it off, so nothing changes until someone turns it on. Turning it on is a loosening: refused while stopped, and a declared `false` in a managed INTENT.md waits for a person's accept.

## A rule-guide step-score factor, off

This release adds `confidence.rule_guide` (#5782). On a dismissal or blocked attempt whose case has a finding carrying a rule investigation guide, it scores the share of the guide's questions the run answered with a result it holds. It ships off, and a stored ceiling without the key reads it off, so a step score is unchanged until someone turns it on; turning it on follows the same rule as the three above. Every score now records `rule_version` 4 and stores the factor's counts (`guide_present`, `questions`, `answered`) whether it is on or not.

## An outside-influence step-score factor, off

This release adds `confidence.outside_influence` (#7709). On a dismissal or blocked attempt it reads the terminal's `outside_influence` counts, as the guarded reader labelled each cited result, and scores 1 when as many capabilities as the disposition guard's `min_sources` rest only on fields the sensor observed, never on one the subject wrote or the reader did not report. It does not apply to a containment, and reads unknown, with its reason, while the run does not send the counts or the guarded reader is off; the agent does not send them yet, so with it on every dismissal reads unknown and is held on a workflow with a bar. It ships off, and a stored ceiling without the key reads it off, so a step score is unchanged until someone turns it on; turning it on follows the same rule as the factors above. Every score now records `rule_version` 7 and stores the factor's inputs (`guarded`, `min_sources`, `declares_fields`, `reader`, `reader_prompt`, the summed counts and whether each capability is clean, `clean`, `needed`) whether it is on or not. No migration.

## Steps a rule proposes are scored without the run factors

A step a rule proposes before any run reports, such as a decoy lead's first step, is scored with `proposed_by: "rule"` (#6371). On such a step `blind_spots` and `run_quality` read as not applicable, with the reason "a rule proposed this step before any run reported", instead of unknown; their inputs are still stored. So its score is the lowest of the other factors in force, and under a workflow bar it can be released once people's precedent for its kind is high enough. A hunt's own proposals score as before. Every score now records `rule_version` 5. The lead list's yield shows, for each counted entry, people's precedent for each kind among its leads' earliest findings and the bound of "real" a step on it would score.

## Proven detection for a step on a decoy lead reads the decoy's test read

When a case's earliest finding is tied to a decoy (#6422) — the decoy named on the case's `lead` activity for that finding, or on its intake row — `proven_detection` no longer reads Caught or the Day 1 by-layer result. It reads the decoy's newest concluded test read (open tests are skipped): 1 when it passed inside the proof age (`caught_max_days`, Settings › Limits & autonomy), else 0, with `via: "decoy_test"`, the decoy's name, the test's state and when it passed. A decoy reader raises it by scheduling a test read (Declared decoys in the console, or `schedule_decoy_test` over /mcp), and the raise line says so. This applies whatever reported the decoy: **a decoy reported by a SIEM rule whose rule had a Caught pass now reads 0 until a test read of that decoy passes**, so under a workflow bar its steps are held for a person until then. Cases not tied to a decoy score as before. Every score now records `rule_version` 6.

## Defender alerts come from Microsoft Graph

From this release the Microsoft Defender integration reads alerts from Microsoft Graph `/security/alerts_v2` instead of the Defender for Endpoint `/api/alerts` (#5446). That covers polling and federation, the closed-alert history import, a re-decision's re-read of one alert, the `mde_get_alerts` tool and Settings › Integrations › Test.

- **Grant the new permission before upgrading.** On the app registration, add the Microsoft Graph application permission `SecurityAlert.Read.All` and grant admin consent. Without it every alert read fails with HTTP 403 and Test says so by name.
- **Keep the existing Defender API permissions.** Machine reads, isolate and release, the estate counts and the Day 1 Report still use the Defender for Endpoint API (`Machine.Read.All`, and `Machine.Isolate` for containment); Graph has no equivalent. Test now probes both and names each one that fails. `Alert.Read.All` on the Defender API is no longer read and can be removed.
- **More alerts arrive.** `alerts_v2` carries the whole Defender XDR stream: Defender for Identity, for Office 365 and for Cloud Apps, Entra ID Protection and the rest, not only Defender for Endpoint. Sentinel alerts are left out; the Sentinel integration owns them.
- **Nothing else changes.** Alert ids keep the same form, so stored findings, portal links and dedup are unaffected. Graph's classification values (`truePositive`, `falsePositive`, `informationalExpectedActivity`) fold to the same labels as before. No migration.

## Defender's vulnerability read runs through Microsoft Graph

Microsoft is retiring the Defender for Endpoint advanced-hunting API; it stops returning data on February 1, 2027. From this release the Known-exploited vulnerabilities module's Defender read, and its line under Settings › Integrations › Test, run the same queries through Microsoft Graph `POST /v1.0/security/runHuntingQuery` with the app credential already saved (#6439).

- **Grant the new permission before upgrading.** On the app registration, add the Microsoft Graph application permission `ThreatHunting.Read.All` and grant admin consent. Without it the Defender part of the read says "not checked": "Microsoft Defender refused the vulnerability read (403): the ThreatHunting.Read.All permission or the module licence may be missing". The last complete read is kept and served while it is under 7 days old. Test reports the same line and still never fails on it.
- **`AdvancedQuery.Read.All` is no longer used** and can be removed. Machine reads, isolate and release stay on the Defender for Endpoint API and keep their permissions.
- **Nothing else changes.** Rows, host counts, the 100,000-row stop and rate-limit waits are as before. Public cloud only.

## Alert collection is on, and it is the only way Vigil polls a source

From this release the federation runner is the only thing that polls a source (#5638). The daemon's own per-source loops for Splunk, CrowdStrike, Azure Sentinel, AWS Security Hub, Microsoft Defender, Elastic and OpenSearch are gone, and **Alert collection** is on by default. Revision `0147_federation_default_on` turns it on for an existing install and enables the row of every source whose integration is switched on, creating a missing row. A row that was already on keeps its settings; it keeps its cursor only when Alert collection was already on, and takes the catch-up cursor below when it was off, since the daemon's own loop was the one polling that source.

- **Collection resumes from the newest stored finding.** Each row the revision switches on starts from the newest finding stored from that source, no more than an hour back and never later than now, so the time the daemon was down is read. Revision `0149_federation_cursor_cap` pulls back to now any cursor already set later than now (a finding stamped in the future by its vendor), so a source that was reading empty windows resumes. With none stored it starts from now. Alerts already stored are not stored twice.
- **Turning "Alert collection" off now stops all polling.** Before, off meant the older loops took over. The revision turns it on even where it was saved off, since nobody could have chosen "collect nothing" before. `POST /ingest` still accepts pushes while it is off. With no processing queue the webhook answers 503 instead of storing a finding directly, so the sender retries.
- **A source's severity floor and cap now apply to every source**, as do its interval and instances. A row the revision creates has no floor.
- **`DAEMON_SPLUNK_POLL_INTERVAL` and `DAEMON_CROWDSTRIKE_POLL_INTERVAL` are removed.** Nothing reads them. If you had changed either, set the interval on that source in Settings › Alert collection; the defaults, 300 and 60 seconds, are what each source starts with.
- **`/status` is unchanged for federation** (`federation.polls`, `findings`, `errors`, `dropped`, `loops`), but `poller` no longer carries the per-source `*_polls`, `*_findings`, `errors`, `dropped` and `sources` keys; it keeps `webhook_findings` and `webhook_rejections`.

## Bundled integration tool servers are opt-in

From this release no bundled integration tool server is on until someone turns it on (#6552). Before, Security Detections (`security-detections`) and self-hosted Splunk (`splunk-selfhosted`) were on whenever no switch had been saved for them, so a fresh install listed both under **Settings › Integrations › Connected** even with no Splunk and no detection rules. Both stay listed under **Add integration**, and adding one there switches it on; Security Detections then offers **Fetch rules** until its rules are on disk.

- **An install already using them keeps them.** Revision `0177_mcp_bundled_opt_in` leaves a one-time marker, and the API's next start saves the switch on for each of the two that has no saved switch and is set up: Splunk with a URL, username and password (saved in Settings or set as `SPLUNK_URL`, `SPLUNK_USERNAME`, `SPLUNK_PASSWORD`), Security Detections with rules already fetched. On Compose the backend now receives those three `SPLUNK_*` values from `.env`, as `soc-daemon` already did, so a Splunk set only there counts. A fresh install takes the same one step, so Splunk set in env before the first start is on too. The change is on the audit trail as a change by `system`, and the API log says which servers it kept on.
- **Anything else is off.** If you set Splunk up later, or fetch rules after the upgrade, turn the server on under **Settings › Integrations**. `telemetry_search` and root-cause analysis read Splunk only through `splunk-selfhosted`, so they have no Splunk until it is on.
- **Saved switches are kept.** A server you switched on or off stays that way, and an accepted declared source is still on until switched off. No setting or credential is changed or deleted.

## Containment with no end time comes back for review

A containment carried out with no end time (an isolation, a block, an account disable and the rest of the acts that have an undo) now gets a review date a week later. Once it is due, it is listed in Needs you as **Containment to review** until a person keeps it with a later date, gives it an end time or releases it. Vigil never ends it by itself.

Revision `0206_containment_review` gives each containment already in force with no end time a first review date, so months of old items do not arrive at once. It reads executed acts that have an undo, are not yet undone and have no `until`, and sets `parameters.review_at` between 7 and 30 days after the upgrade: the oldest first, spread evenly. The revision changes data only, no table or column. Running it again changes nothing, as a row that has a `review_at` is skipped. It writes nothing to the audit trail.

To roll back, restore as for any revision. The `review_at` and `review_answers` keys an older release does not read stay in `approval_actions.parameters` and do no harm.

## One in 20 of an agent's dismissals is kept for a person to check

Revision `0208_dismissal_samples` adds the `dismissal_samples` table: one row per alert, drawn one in 20 when an agent dismisses it (triage's "dismiss" that stood, or a workflow run's `dismiss_finding`). It holds when it was drawn, whether triage or a run dismissed it, the run, the reason as it stood, and the answer a signed-in person gives (`real` or `noise`, empty until then), with who and when. Nothing is filled, so no alert already dismissed is in it. Undoing a dismissal, rescuing the alert, marking it again and reopening a case never delete or clear a row.

The row is its own record, not a noise mark, so `finding_precedent` never reads it, and it feeds no false-close rate and changes no autonomy. A run's `dismiss_finding` now writes a `finding.dismiss` entry to the audit trail. Rescuing or undoing a dismissal an agent made says whose it was.

To roll back, restore as for any revision. An older release never reads the table.

## A confirmed indicator's sighting is written to OpenCTI

With **Write As** set on the OpenCTI integration, a daemon task now keeps one sighting in OpenCTI for each indicator confirmed as seen on a case: from the indicator to that organization, created by it, with Vigil's count, first seen and last seen. It checks every five minutes and calls OpenCTI only for an indicator whose figures changed or whose last write failed. When the count falls to zero it removes the sighting, which needs Delete knowledge (`KNOWLEDGE_KNUPDATE_KNDELETE`) on the token's role. Each create, update and removal has an intent and an outcome on the audit trail. With Write As blank it writes nothing.

Revision `0210_opencti_sightings` adds the `opencti_sightings` table: one row per indicator, holding the organization it was written as, OpenCTI's sighting id, the figures last written and when, and the last attempt's error kind. Nothing is filled; the first tick after the upgrade writes the sightings for indicators already confirmed.

To roll back, restore as for any revision. An older release never reads the table, and the sightings already written stay in OpenCTI.

## One image registry for the Helm chart

From this release `global.imageRegistry` moves every image the chart renders, not only Vigil's own: Postgres, Redis, Bifrost, pgAdmin, Splunk, the `helm test` pod, and the Bitnami and OpenTelemetry subcharts. Its default is now empty. Unset, Vigil's images still come from `ghcr.io/vigil-soc/vigil-<component>` and the others from Docker Hub.

**Values that carry the old default `global.imageRegistry: ghcr.io` must drop it.** Left in, it moves Postgres, Redis and Bifrost to `ghcr.io/library/postgres` and the like, which do not exist, and those pods cannot pull.

**An install that sets `global.imageRegistry` must mirror the third-party images first**, at these paths, with Docker Hub's implied `library/` written out:

- `<registry>/library/postgres:19-alpine`, `<registry>/library/postgres:16-alpine` (the one-time export, `postgresql.previousImage`) and `<registry>/library/redis:7-alpine`
- `<registry>/maximhq/bifrost:v2.2.1`
- `<registry>/dpage/pgadmin4` and `<registry>/splunk/splunk`, if enabled
- `<registry>/otel/opentelemetry-collector-contrib`, if `otelCollector.enabled`

Or set that component's `image.repository` to a full reference; it is used as written (the Bitnami and OpenTelemetry subcharts still put the registry in front of theirs). Until then those pods cannot pull.

Postgres, Redis and Bifrost are pinned by digest, the same references as both Compose files, so the upgrade restarts their StatefulSets on the pinned image. Nodes that can't reach Docker Hub need it loaded or mirrored first. The digest is part of the default tag (`19-alpine@sha256:…`), so a mirror must keep it: copy the multi-arch index (`docker buildx imagetools create` or `crane copy`), not one platform. A tag you set replaces the pin, and `image.digest`, if set, replaces the tag.

`helm test` now runs from the backend image, which ships curl. `tests.image` is gone and `curlimages/curl` is no longer pulled; remove `tests:` from your values.

## Running with no route out

**The gateway's sheets.** At boot Bifrost fetches its pricing and model-parameter sheets from `getbifrost.ai`, and with no route there it exits. Set `BIFROST_LOCAL_SHEETS=true` in `.env` (Compose) or `bifrost.localSheets: true` (Helm) to read the empty sheets shipped beside `infra/docker/bifrost/config.json` instead. Left unset, the publisher's sheets are used, as before. Turning it off again on an existing gateway volume brings the publisher's pricing back, but Bifrost 2.2.1 keeps the local model-parameter sheet it stored until it is changed in the gateway's own console; Vigil's rate reads do not use that sheet. Bifrost's MCP catalogue sync is off on every install; Vigil does not use it.

With empty sheets the gateway knows no rates, so a hosted model's calls are recorded unpriced, and a run under a cost ceiling (`max_cost_usd`) is parked once too many of its calls are unpriced. A model server inside your site prices at zero instead:

- Ollama always does.
- Any other provider (an OpenAI-compatible server, a LAN gateway) does once it is stated self-hosted: Settings > AI models, the provider's card, Statements, Self-hosted: "Yes, on hardware we control". That writes `config.self_hosted: true` on every active row of the provider type, and the type prices at zero only when every active row carries it. Through the API, `PUT /api/llm/providers/{provider_id}` with `"statements": {"self_hosted": "yes"}` does the same.

A hosted model you still reach through a proxy can be priced by hand in the gateway's pricing overrides.

**OCR.** The backend image carries Tesseract's English data (`eng.traineddata`) in `/usr/share/vigil/tessdata`, which `TESSDATA_PREFIX` names, so a scanned English page is read without a download. Other languages are still fetched on first use; with no route out, put their `.traineddata` files in a folder and point `TESSDATA_PREFIX` at it. That folder must hold `eng.traineddata` too.

**Rule libraries.** A library imported from a repo cannot update without a route to its host, and says so. To keep those rules current, copy them onto the server and add them as a local source under a root listed in `VIGIL_DETECTION_LOCAL_ROOTS`.

## MISP 3.0 under `--profile misp`

The `misp` profile now runs MISP 3.0.1 (`misp-core` and `misp-nginx` v3.0.1). Moving an existing MISP 2.5 database to 3.0 is a one-way, offline migration that MISP does not run on its own. Until it runs, `https://localhost:8443` shows only MISP's upgrade page and its API does not answer Vigil's `misp` tools. A fresh install (no `misp_db` volume) needs none of this; it starts on 3.0.

The backup is the only way back: once the upgrade has run, a 2.5 image cannot open the database. A small instance upgrades in minutes; a large one can take hours, with MISP down throughout.

From the repo root, in a shell with the secrets `./start.sh secrets` prints exported (as for any `docker compose` run of this file):

1. Back up the database while it is still on 2.5:

   ```bash
   docker exec deeptempo-misp-db mariadb-dump --single-transaction --routines --triggers \
     --databases misp -umisp -pmisp > misp-backup.sql
   ```

2. Pull the 3.0 images and recreate the profile's containers:

   ```bash
   docker compose -f infra/docker/docker-compose.yml --profile misp pull misp-core misp-certs misp-nginx
   docker compose -f infra/docker/docker-compose.yml --profile misp up -d misp-core misp-certs misp-nginx
   ```

3. Once `deeptempo-misp-core` is up, check what is pending, then run the upgrade:

   ```bash
   docker exec -u www-data deeptempo-misp-core /var/www/MISP/app/Console/cake Admin migrationStatus
   docker exec -u www-data deeptempo-misp-core /var/www/MISP/app/Console/cake Admin runUpgrade
   ```

4. Restart the profile:

   ```bash
   docker compose -f infra/docker/docker-compose.yml --profile misp restart misp-core misp-nginx
   ```

Events, users and auth keys are kept, so `MISP_API_KEY` keeps working. To go back, restore `misp-backup.sql` into an empty `misp_db` volume and run the 2.5 images (`v2.5.53`).

## A close no longer ends containment that has an end time

Closing a case used to mark each act with an end time that named only closed cases as ended, so the daemon undid it. It no longer does. A timed act stays in force until its end time, or until a person releases it. Acts an earlier version already marked ended still release.

Containment in force is now one of the things a close leaves unsettled. An agent's close waits for it, and the case's close preview and the Jira prepared close list it. Containment with no end time that nobody answers for (no `parameters.responsible`, no **Keep** answer to its review; the review date Vigil stamps does not count) refuses an API token or outside MCP close unless the API caller sends `close_over_open_work`. A timed act, or one answered for, does not refuse it. When an API or MCP close that does not conclude an attack goes through, each act in force that no person has answered is due for review at once, and Needs you lists it as **Containment to review**, timed acts included. A person's close over containment with no end time and no one answering for it names the closer as responsible with a review a week out when they may approve, and otherwise puts it in Needs you at once. No migration.
