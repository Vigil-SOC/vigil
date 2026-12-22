# AWS credentials for the Amazon Security Lake server

The Security Lake MCP server signs in with the default AWS chain of the process
it runs in. Under the MCP runner, that process gets only credential *pointers*
from the runner's environment: `AWS_PROFILE`, `AWS_CONFIG_FILE`,
`AWS_SHARED_CREDENTIALS_FILE`, `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`,
the `AWS_CONTAINER_*` variables, `AWS_REGION` and `AWS_DEFAULT_REGION`
(`AWS_POINTER_VARS` in `core/integrations/mcp/child_env.py`). It never gets
`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`. Only it and `aws-security` get
them (`aws-security` through its own profile). Which processes need the base
chain, and the trust policy for an assumed role, are in
[aws-credentials.md](aws-credentials.md).

The runner gives each server its own uid, with no supplementary groups. A file
that a pointer names (a token, a config, a credentials file) is readable by the
runner's root process but usually not by that uid. So the runner reads the file
as root and writes a private copy, as the server's uid and mode 0600, into the
server's own 0700 HOME (`/var/lib/vigil/mcp/amazon-security-lake/.aws-vigil/`,
and the same under `aws-security`'s).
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

**Off AWS**, set **Authentication** to **IAM Roles Anywhere** and save a
certificate and key on the card instead: the server and the test exchange them
for the role's credentials and read no base chain, so none of the above applies.
Setting it up is in [aws-credentials.md](aws-credentials.md#iam-roles-anywhere).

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
  in, and `accountid` is its account. Each allowed region's column lists show
  which sources have both columns. The description does not tell agents to
  select them.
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
   there is no `time`. **This is a requirement on every source, custom ones
   included: a column named `time` must hold epoch milliseconds.** The server
   applies the window to it without asking, even when the source also has
   `time_dt`. If `time` is in another unit the window is wrong, and nothing an
   agent adds to its SQL, such as a `time_dt` comparison, can repair it.
2. **Filters compare scalar fields.** Most OCSF columns are structs, and Athena
   refuses to compare a whole struct with a string. When `cloud_trail_mgmt` has
   an `api` column whose `operation` field is a string, the description quotes
   AWS's own example, `api.operation`.
   When `cloud_trail_mgmt` has an array of structs or a map keyed by strings,
   the rule also shows how to read each, as an example that names the source it
   comes from, and its region when more than one region is readable:
   `CROSS JOIN UNNEST(resources) AS t(item)` then `item.uid`, and
   `unmapped['key']`. Athena unnests an array of structs to one column.
3. **Any other time comparison takes a literal of the column's type.** Athena
   does not turn a string into a timestamp, or a timestamp into a number. For a
   source where Glue reports `time` as a bigint and `time_dt` as a timestamp,
   AWS's or a custom one, the description states the two types, says to compare
   `time` with an integer in milliseconds if it holds epoch milliseconds, and to
   compare `time_dt` with a `TIMESTAMP` literal. The unit is worded as a
   condition because the catalogue does not record it. A source whose types
   differ gets the plain rule, with the `TIMESTAMP` example only when its
   `time_dt` is a timestamp. The sentence is said without a scope only when it
   holds for every source in every readable region. Otherwise it names the
   region, or the sources and their region, that it holds for. A region that
   returns no rows still runs SQL, so the sentence never speaks for one.

An example is shown only when the column's Glue type fits it. When Glue gave no
types, the example is shown by the column's name and worded as a condition.

### Column lists

For each region in `allowed_regions`, the description lists the columns agents
can name, read from Glue when the server started. Agents had been guessing field
names, and Athena's error for a wrong name does not say which names exist.

- **Marks.** `api{}` is a struct, `resources[]` an array, `unmapped<>` a map, and
  `time (bigint)` a column that is not a string. A string column is shown by its
  name alone. A struct shown as `name{}` has fields that are not listed. A short
  legend says so. When a struct is opened it adds one dot-path example
  (`api{operation} -> api.operation`), and when a list shows an array it says to
  use `UNNEST`.
- **In every source.** Columns that have the same name and the same type in
  every source of the region are listed once, on the region's line.
- **One line for each source**, with its other top-level columns.
- **Structs are opened, in every source.** A struct is shown with all its
  fields, such as `api{response{error, message, data}, operation, ...}` or
  `query{hostname, type, class}`. An agent guesses inside a struct that stays
  closed, so no source is left closed while there is room. `cloud_trail_mgmt`
  is opened first. The other sources follow, the one whose structs take least
  room first, so one wide source (`sh_findings`) does not keep the rest closed.
  The OCSF envelope (`metadata`, `observables`) stays closed.
- **Names that cannot be used as written are left out.** That is a name that is
  not a plain identifier, or one the server's scrubber would change. Inside an
  opened struct they are counted (`+1 not shown`). A name that Athena reserves
  is shown in double quotes, as SQL needs it.
- **Limits.** A region's column lists take at most 2,500 characters, and all
  regions' together at most 6,000. Top-level lists are placed first, for every
  region. Only what is left opens structs, so one region's opened structs never
  cost a later region its lists. In each source these structs are tried first:
  `api`, `dst_endpoint`, `cloud`, `actor`, `src_endpoint`. Then the rest are
  tried in Glue's order. One that does not fit stays closed, marked `name{}`, and the
  next is tried, so a large struct can stay closed while a smaller one opens.
  Two regions holding the same tables can therefore be shown at different
  depths. When even the
  top-level lists would pass a limit, sources lose their lists in reverse
  alphabetical order (`columns not shown`), then the shared list goes. The
  region, its mode and every source with its OCSF version are never dropped.
- **A region not in `allowed_regions` gets no column list**, and its line is
  unchanged.
- **A column Glue gave no type** is listed as `(unknown)`.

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
- **A query Athena refuses for a name or a type** gets an answer built from the
  catalogue, never from Athena's text. When Athena could not resolve a name and
  the statement is one plain `SELECT` on one source, the answer says which part
  is missing and lists the struct's real fields: `query.query_name is not a
  field of route53 (OCSF 1.1.0). query has: hostname, type, class.` When a
  struct stands left of a `LIKE`, Athena does not say which struct. The answer
  names it, with its fields, only when the statement leaves one candidate: every
  `LIKE` has a plain dot path on its left that the catalogue resolves, and
  exactly one of those paths is a struct (`http_request.url is a struct in waf,
  and LIKE takes strings. Compare a field inside it. http_request.url has: path,
  hostname.`). Otherwise the answer is general. Each answer is at most 300
  characters and ends with the query id and the region.
- **A query still running when the call ends** keeps running in Athena. The
  agent collects it with the same region and the query id. Only queries this
  server started can be collected.
