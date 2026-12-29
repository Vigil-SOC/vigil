# Installing with no route out

A site with no route to the internet installs and upgrades Vigil from a **bundle**: one release (or beta), for one architecture, built from the release's signed image list on a connected machine, carried in, checked, and loaded. `scripts/airgap.sh` does all four steps:

| Step | Where | Command |
|---|---|---|
| Build | connected | `scripts/airgap.sh build <version> --arch amd64\|arm64 [--identity <id>] [--out <dir>]` |
| Check | site, no network | `scripts/airgap.sh check <bundle> --version <v> --trusted-root <file> [--identity <id>]` |
| Load | site | `scripts/airgap.sh load <bundle> --version <v> --trusted-root <file> [--identity <id>] --compose <dir>` |
| | | `scripts/airgap.sh load <bundle> … --registry <host> [--insecure] [--release <name>] [--namespace <ns>] [-- <helm install options>]` |

**Run the copy of the script you carried in beside the bundle, never the one inside it.** The bundle's source tarball holds an `airgap.sh` too, but it is part of what is being checked. Take the script from a checkout you trust and carry it on its own.

## What the bundle holds

`build` writes `vigil-<version>-<arch>-<signer>/`, about 1.6 GB:

- `images/`: one OCI layout. Every image in the release's list, by its `linux/<arch>` manifest at the list's digest and under the list's name, with the cosign signatures of Vigil's images beside them. Also `vigil-release` and the chart, by the digests their signatures name.
- `list.json` and `vigil-<version>-source.tar.gz`, taken out of the signed `vigil-release` image.
- `vigil-<version>.tgz`: the chart, as `helm pull` writes it.
- `trusted_root.json`: the Sigstore root the build used. For reference only; `check` uses it only if you name it.
- `SHA256SUMS`: every other file.

One architecture per bundle. `load` refuses a bundle whose architecture is not the Docker host's (Compose) or every node's `kubernetes.io/arch` (Helm), before anything is loaded.

## Build (connected)

Needs skopeo, cosign v3, helm, jq, coreutils and tar. A release is signed by `release.yml` at its tag, the default identity. A beta passes its own ([SECURITY.md](../SECURITY.md)):

```bash
scripts/airgap.sh build 1.5.0-beta.20261220.32 --arch amd64 \
  --identity https://github.com/Vigil-SOC/vigil/.github/workflows/beta.yml@refs/heads/main
# ...
# wrote ./vigil-1.5.0-beta.20261220.32-amd64-Vigil-SOC-vigil-beta.yml-refs-heads-main
```

`build` verifies `vigil-release` and the chart online, copies everything, and ends by running `check` on what it wrote. A failed build leaves no partial bundle.

## Hold a root

`check` trusts two things: the identity (from `--version` or `--identity`, never from the bundle) and the Sigstore root you pass with `--trusted-root`. Keep that root at the site, outside any bundle, and refresh it when Sigstore rotates its keys.

Before you trust a root, compare its sha256 with the one Sigstore publishes. On a connected machine, `cosign initialize` fetches it through Sigstore's TUF chain into `~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json`. Its hash must match the one in Sigstore's signed TUF metadata:

```bash
sha256sum ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json
v=$(curl -s https://tuf-repo-cdn.sigstore.dev/timestamp.json | jq -r '.signed.meta["snapshot.json"].version')
t=$(curl -s "https://tuf-repo-cdn.sigstore.dev/$v.snapshot.json" | jq -r '.signed.meta["targets.json"].version')
curl -s "https://tuf-repo-cdn.sigstore.dev/$t.targets.json" | jq -r '.signed.targets["trusted_root.json"].hashes.sha256'
```

`check` prints the sha256 of the root it was given, so the same comparison works at the site. A bundle that carries a different root says so and the root is not used.

## Check (site, no network)

Needs cosign v3, jq, coreutils, tar, cmp and diff. `check` makes no network call:

```bash
scripts/airgap.sh check ./vigil-1.5.0-beta.20261220.32-amd64-Vigil-SOC-vigil-beta.yml-refs-heads-main \
  --version 1.5.0-beta.20261220.32 --trusted-root /site/trusted_root.json \
  --identity https://github.com/Vigil-SOC/vigil/.github/workflows/beta.yml@refs/heads/main
trusted root: /site/trusted_root.json (sha256 6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66)
PASS
version:   1.5.0-beta.20261220.32
identity:  https://github.com/Vigil-SOC/vigil/.github/workflows/beta.yml@refs/heads/main
arch:      linux/amd64
verified:
  sha256:15fad8f7…  ghcr.io/vigil-soc/vigil-release:1.5.0-beta.20261220.32 (signed)
  sha256:206b40c0…  ghcr.io/vigil-soc/charts/vigil:1.5.0-beta.20261220.32 (signed)
  sha256:fe831839…  ghcr.io/vigil-soc/vigil-backend:1.5.0-beta.20261220.32 (signed)
  … every image in the list
SHA256SUMS: sha256 be4e9c2b8b9659196ab9a6f11da81c3004e7732258e2ab489d646dd9b010ea75
```

Any mismatch exits non-zero and names what differed. `load` runs the same check first and loads nothing unless it passes, so running `check` on its own is optional. It is the step that lets you inspect a bundle before you touch Docker or a cluster.

## Load on Compose

Needs skopeo, Docker (Compose 2.24 or newer), jq and tar on the host, and the bundle's architecture.

```bash
scripts/airgap.sh load ./vigil-1.5.0-beta.20261220.32-amd64-… \
  --version 1.5.0-beta.20261220.32 --trusted-root /site/trusted_root.json \
  --identity https://github.com/Vigil-SOC/vigil/.github/workflows/beta.yml@refs/heads/main \
  --compose /opt/vigil/1.5.0-beta.20261220.32
```

After the check, `load`:

1. Loads each image into Docker under every name the list gives it (`ghcr.io/vigil-soc/vigil-backend:<version>`, `postgres:19-alpine`, …), at the list's platform digest.
2. Unpacks the verified source tree into the directory, which must be new or empty.
3. Writes `images.env` there: each `VIGIL_*_IMAGE` by its tag, plus `BIFROST_LOCAL_SHEETS=true`. An image loaded without a registry has no multi-arch digest to resolve, so tags are what name it.
4. Reads the release's Compose files (default set plus the `daemon` and `medic` profiles) and refuses if any image they run is not one it just loaded, or a name resolves to a different image ID. A release whose Compose pins `postgres-export` by its multi-arch digest (before `VIGIL_POSTGRES_PREVIOUS_IMAGE` existed) is refused here. It cannot start offline.

Then start it, in that directory, as [Run released images](../README.md#run-released-images) does, adding `images.env`:

```bash
./start.sh secrets               # then paste the export lines it prints
(set -a; . ./images.env; scripts/medic/enable-compose.sh)
docker compose --env-file .env --env-file images.env --env-file ~/.vigil-medic/secrets/compose.env \
  -f infra/docker/docker-compose.yml -f infra/docker/medic/docker-compose.medic.yml \
  --profile daemon --profile medic up -d --no-build
```

The Medic script starts the backend and Medic, mints Medic's token and hands each secret file to its reader. It needs the names in `images.env`, or it tries to build Medic's images; the parentheses keep them out of your shell.

Without Medic, leave out that script, its `compose.env`, its Compose file and `--profile medic`. `--no-build` turns a missing image into an error that names it, instead of a build. A `VIGIL_*_IMAGE` exported in the shell beats `images.env`, so unset any left from an earlier install; `load` warns about each one set in its own shell.

Compose checks an image when it is loaded, not when it runs. Anyone with Docker on the host can retag an image afterwards (see [Run released images](../README.md#run-released-images)).

## Load on Helm

Needs skopeo, helm, kubectl and jq, a registry inside the site that the nodes pull from, and every node of the bundle's architecture. kubectl and helm use the current context (`KUBECONFIG`).

```bash
scripts/airgap.sh load ./vigil-1.5.0-beta.20261220.32-amd64-… \
  --version 1.5.0-beta.20261220.32 --trusted-root /site/trusted_root.json \
  --identity https://github.com/Vigil-SOC/vigil/.github/workflows/beta.yml@refs/heads/main \
  --registry registry.site.example:5000 -- \
  --set secrets.postgresPassword="$(openssl rand -hex 24)" \
  --set secrets.vigilAppPassword="$(openssl rand -hex 24)" \
  --set secrets.jwtSecretKey="$(openssl rand -hex 32)" \
  --set medic.gateway.viewer.username=medic-viewer \
  --set medic.gateway.viewer.passwordSecret.name=medic-viewer \
  --set 'medic.kubeApi.cidrs[0]=<the API server address>/32' \
  --set upgrade.acknowledgeVersion=1.5.0-beta.20261220.32 \
  --set upgrade.acknowledgeReason="new install"
```

After the check, `load`:

1. Pushes each image the chart runs to `<registry>/<path>` at its platform digest (`skopeo copy --preserve-digests`), keeping the path with Docker Hub's `library/` written out: `<registry>/vigil-soc/vigil-backend`, `<registry>/library/postgres`, `<registry>/maximhq/bifrost`. Log in first with `skopeo login <registry>`. `--registry` is a host, with a port if it needs one. `--insecure` is for a registry served over plain HTTP.
2. Writes `vigil-<version>-airgap.yaml` in the current directory: `global.imageRegistry`, each image's `digest` (the platform digest pushed), and `bifrost.localSheets: true`.
3. Renders the bundle's chart with those values, Medic on, and your options. It refuses if any image would come from anywhere but the registry.
4. Runs `helm install` on the bundle's chart (`vigil-<version>.tgz`, dependencies packaged in it) with Medic on. No chart repository is reached.

Everything after `--` goes to `helm install`: your secrets, Medic's viewer and API addresses (see the [chart's README](../infra/helm/vigil/README.md)), and the upgrade acknowledgement. With backups off, the install Job refuses without `upgrade.acknowledgeVersion` and `upgrade.acknowledgeReason` ([upgrading](upgrading.md#helm)). Do not pass `--wait`.

## Upgrade

Upgrading is the same `load` with the next bundle, then the existing upgrade path. Nothing new is added.

- **Compose.** Load the new bundle into a new directory, copy `.env` from the running release's directory into it, and run the same `up` from there. `backup-pre-upgrade` takes the restore point and the `upgrade` one-shot migrates, as [upgrading](upgrading.md#compose-the-desktop-app-and-startsh) describes. Volumes belong to the Compose project, not the directory, so the data carries over.
- **Helm.** With the release installed, `load` pushes the images, writes the values file, and checks the chart's images rendered on the release's own values (as `--reuse-values` will), so the install's options need not be passed again. Then it stops and prints the upgrade command. Run it as [upgrading](upgrading.md#helm) says: the pre-upgrade Jobs check, stop and migrate. With backups off, give the acknowledgement:

  ```bash
  helm upgrade vigil ./vigil-<new>-…/vigil-<new>.tgz -n vigil --reuse-values \
    -f vigil-<new>-airgap.yaml --timeout 30m \
    --set upgrade.acknowledgeVersion=<new> --set upgrade.acknowledgeReason="<your restore point>"
  ```

## Roll back

Restore the restore point the upgrade took (see [upgrading](upgrading.md)), then load the previous bundle as above. On Helm, `helm rollback` after the restore. Changing image tags alone is not a rollback.

## A model server inside the site

With `BIFROST_LOCAL_SHEETS` / `bifrost.localSheets` on, the gateway knows no rates, so a hosted model's calls are unpriced and a run under a cost ceiling is parked. A model server inside the site prices at zero instead. Ollama always does. Any other provider, such as an OpenAI-compatible server or a LAN gateway, does once an admin states it self-hosted: Settings > AI models, the provider's card, Statements, Self-hosted: "Yes, on hardware we control" (`attest_self_hosted`; through the API, `PUT /api/llm/providers/{provider_id}` with `"statements": {"self_hosted": "yes"}`). See [Running with no route out](upgrading.md#running-with-no-route-out) for OCR languages and rule libraries.

## Loading by hand

`load` only runs standard commands, so you can run them yourself. Per image in `list.json`, with `<digest>` its `linux/<arch>` platform digest:

```bash
# Compose: into Docker under the full name (docker.io/ written out for Docker Hub), tag the
# list's name, then confirm the ID: the platform digest (or its config digest on Docker's classic store)
skopeo copy oci:<bundle>/images:<name> oci-archive:/tmp/image.tar:<full name>
docker load -i /tmp/image.tar
docker tag <full name> <name>
docker image inspect -f '{{.Id}}' <name>
# Helm: into the site's registry
skopeo copy --preserve-digests oci:<bundle>/images:<name> docker://<registry>/<path>:<tag>
```

`scripts/airgap.sh env <bundle>/list.json` prints the Compose variables. Loading by hand leaves no record: nothing shows that a check passed or which digests went in. `load` prints the check's output and every digest, so keep that output.

## What the bundle does not carry

The bundle holds what the default install runs: Compose's default set with the `daemon` and `medic` profiles, and the chart with Medic on. These are not in it and keep their own tags, pulled from their registries, so mirror them yourself if you use them:

- Compose profiles `dev`, `observability`, `splunk`, `kafka`, `elastic`, `misp` and `wazuh-sandbox`.
- The chart's optional parts: pgAdmin, Splunk, the OpenTelemetry collector, and the Bitnami Postgres and Redis subcharts. With `global.imageRegistry` set they look for `<registry>/<path>` ([upgrading](upgrading.md)).
