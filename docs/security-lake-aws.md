# AWS credentials for the Amazon Security Lake server

The Security Lake MCP server signs in with the default AWS chain of the process
it runs in. Under the MCP runner, that process gets only credential *pointers*
from the runner's environment: `AWS_PROFILE`, `AWS_CONFIG_FILE`,
`AWS_SHARED_CREDENTIALS_FILE`, `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`,
the `AWS_CONTAINER_*` variables, `AWS_REGION` and `AWS_DEFAULT_REGION`
(`AWS_POINTER_VARS` in `core/integrations/mcp/child_env.py`). It never gets
`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`, and no
other server gets any of them.

The runner gives each server its own uid, with no supplementary groups. A file
that a pointer names (a token, a config, a credentials file) is readable by the
runner's root process but usually not by that uid. So the runner reads the file
as root and writes a private copy, as the server's uid and mode 0600, into the
server's own 0700 HOME (`/var/lib/vigil/mcp/amazon-security-lake/.aws-vigil/`).
It then points the variable at the copy, and re-reads the source every 60 s, so
a rotated token or an edited config carries through. The server rebuilds its AWS session when
the config or credentials copy changes, so it stops using the keys it held before. Only paths set in the
runner's own environment are copied, and only regular files up to 1 MiB.
Paths written *inside* a config file (`web_identity_token_file`,
`credential_process`) are not copied. Set `AWS_WEB_IDENTITY_TOKEN_FILE` for
those instead.

The Settings test runs on the backend's chain, not the runner's. Give both the
same source. If the backend resolves static keys from its environment, the test
says the server will not receive them and runs no discovery.

## Compose

On an EC2 host with an instance role, nothing needs configuring.

For a shared config, mount it into `mcp-runner` read-only and name it in `.env`.
The runner has no `DAC_OVERRIDE`, so root in the container can read the file only
if root owns it. Uids for the servers come from their sorted position in the
catalog (`services/mcp_runner/catalog.py` `assign_uids`) and can change on
upgrade, so don't chown the file to one of them.

```sh
sudo install -d -m 0755 /etc/vigil/aws
sudo install -m 0640 -o root -g 1000 config /etc/vigil/aws/config   # 0600 root:root if only the runner reads it
```

```yaml
# docker-compose.override.yml
services:
  mcp-runner:
    volumes:
      - /etc/vigil/aws:/etc/vigil/aws:ro
  backend:            # so the Settings test reads the same source (uid 1000)
    volumes:
      - /etc/vigil/aws:/etc/vigil/aws:ro
    environment:
      AWS_CONFIG_FILE: /etc/vigil/aws/config
      AWS_PROFILE: ${AWS_PROFILE:-}
```

```sh
# .env
AWS_CONFIG_FILE=/etc/vigil/aws/config
AWS_PROFILE=security-lake
```

Group 1000 is the backend's user. Every server runs with its own uid as its only
group, so `0640 root:1000` gives no server access to the source file.

## Helm

- **EKS IRSA or Pod Identity.** Annotate `serviceAccount` with the role, or add
  a Pod Identity association for it. The backend uses the same service account.
  The EKS webhook injects its projected token volume and `AWS_*` env into the
  runner even with `automountServiceAccountToken: false`. The token is projected
  root-owned 0600 because the runner pod has no `fsGroup`, and the runner copies
  it as described above.
- **No webhook.** Project the token yourself with `mcpRunner.extraVolumes` /
  `extraVolumeMounts` and set `AWS_ROLE_ARN` / `AWS_WEB_IDENTITY_TOKEN_FILE` in
  `mcpRunner.extraEnv`. `values.yaml` has the example.
- **Shared config.** Mount a Secret through `mcpRunner.extraVolumes` with
  `defaultMode: 0400` and set `AWS_CONFIG_FILE` in `mcpRunner.extraEnv`. The
  backend chart has no matching volume hook, so the Settings test does not see
  that config. Prefer IRSA or Pod Identity on Helm.

## What agents are told

The tool's description is the only guidance an agent has before it writes SQL.
It is kept short: which region to name, three SQL rules, and what comes back.
The server builds it from what discovery found when it started, so restart the
server after a source is added or a table's columns change. The background
behind each rule is here, not in the description.

### Regions

- The `region` argument chooses the region whose lake is queried. It is not a
  filter on events. The description lists the readable regions and tells agents
  to start with one of them. A region that was not readable when the server
  started is read again when an agent names it.
- With a rollup region, the lake holds other regions' events too. In AWS's
  Security Lake layout the `region` column is the region AWS recorded the event
  in, and `accountid` is its account. Each allowed region's line says which
  sources have both columns. The description does not tell agents to select
  them.
- AWS records most global-service events (IAM, STS, CloudFront) under one
  region, `us-east-1` in the commercial partition, and some under others. An
  agent that filters IAM activity by the region it has in mind can miss
  relevant events, so agents are told not to narrow a search for a global
  service by event region.
- A query for a region with no lake fails with an error that names the regions
  that are readable.

### The three SQL rules

1. **The time window** goes in `start` and `end`, and stays out of the SQL. The
   server limits every source to `[start, end)` by event time. For those bounds
   it treats a `time` column as epoch milliseconds, and uses `time_dt` only when
   there is no `time`.
2. **Filters compare scalar fields.** Most OCSF columns are structs, and Athena
   refuses to compare a whole struct with a string. When `cloud_trail_mgmt` has
   an `api` column, the description quotes AWS's own example, `api.operation`.
3. **Any other time comparison takes a literal of the column's type.** Athena
   does not turn a string into a timestamp. When a source in an allowed region
   has a `time_dt` column, the description shows a `TIMESTAMP` literal for it.

Each example is worded as a condition, because the server has read the column's
name and not its type.

### What comes back

- **A region that returns rows** answers with the region, the query id, the
  range, the sources, `bytes_scanned`, `row_count`, and the rows under
  `ocsf_events`.
- **A region not allowed** still runs the query. The agent gets the query id,
  the region, the range and the source names, and nothing else: no rows,
  counts, outcome or failure reason.
- **A call refused before Athena starts a query**, by validation or because the
  region cannot be read, returns an error with the region and no query id.
  Validation refuses any table that is not one of the region's sources by short
  name or a CTE the query defined before it, so nothing outside the sources or
  the time range is read.
- **A query still running when the call ends** keeps running in Athena. The
  agent collects it with the same region and the query id. Only queries this
  server started can be collected.
