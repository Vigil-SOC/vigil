# Federated search: Splunk, Trino and Cribl Search

Some estates put a federated search engine in front of several log stores. Vigil
can search through three of them, and each one comes in as a tool that answers
`telemetry_search`. Hunts and investigations already use that capability. Vigil
adds no index, no store and no query engine. The engine belongs to you, and the
logs stay where they are.

| Engine | What you connect | Outbound connection |
|---|---|---|
| Splunk federated search | Nothing new: Vigil's own Splunk server | None |
| Trino | Your own `txn2/mcp-trino`, as remote server `trino` | None |
| Cribl Search | Cribl's `cribl/cribl-mcp-server`, as remote server `cribl-search` | Cribl.Cloud |

## Splunk federated search

You connect nothing new. The Splunk server in this repo
(`core/integrations/splunk/tool.py`) reads the search head's federated
providers and the federated indexes this account's roles may read:

- **The search tool's description** names each provider and its mode. For each
  standard-mode federated index it gives the provider and the dataset, and how
  to search it: `index=federated:<name>` for an events index,
  `| mstats ... WHERE index=federated:<name>` for a metrics index, and
  `| from federated:<name>` for a data model. Other dataset types are listed
  with no syntax. A transparent-mode provider needs no special syntax, so it is
  only named.
- **An empty result** from a search that named no federated index carries an
  `index_scope` note that names the standard-mode federated indexes it did not
  read. The note says the empty result is not evidence that the activity is
  absent from them. An empty result from `splunk_search_ip`,
  `splunk_search_host` or `splunk_nl_search` gets the same federated note. A
  result with rows gets no note.
- **A provider that did not answer.** When a finished job's errors say a
  provider did not answer and no rows came back, the result is a visibility gap
  (`kind: unavailable`) that names the provider. When rows came back from the
  providers that did answer, the result is served, and Splunk's message is
  added as a warning.
- **A search head with no federated provider** gets the same description and
  results it always had.

### The Splunk account's role

To read the federated providers and indexes, the account's role needs one
capability: **`list_all_objects`**. Vigil reads them from
`/services/data/federated/provider` and `/services/data/federated/index`, and
Splunk refuses both (HTTP 403) to a role without it. This was found against
Splunk 10.0.11. A role holding every admin capability was cut down one half at
a time until only `list_all_objects` was left, and with it removed the account
got 403 again.

Splunk's built-in `user` role already has `list_all_objects`, and so does any
role that imports `user` or `power`. A custom role built from scratch, for
example one with only `search`, does not have it. To grant it to the role Vigil
uses, do one of these:

- Settings › Roles › *your role* › Capabilities: tick `list_all_objects`.
- In `authorize.conf`, add `list_all_objects = enabled` under `[role_<name>]`.
- Over REST, as an admin, POST to `/services/authorization/roles/<name>`
  with `capabilities=list_all_objects`, alongside the capabilities the role
  already has. A POST replaces the list, it does not add to it.

What it does and does not grant:

- `list_all_objects` lets an account **list** settings on Splunk's
  configuration endpoints. It grants no writes. With it, the account still got
  403 when it tried to create a federated index, edit a provider or create an
  index, and it still could not read `/services/storage/passwords`.
- The provider list it opens shows each provider's host and port and its
  service account name. It does not show the service account's password.
- **It widens what Vigil can list, not what it can search.** The account still
  searches only the indexes its role allows (`srchIndexesAllowed`), and Vigil
  lists only the federated indexes those patterns cover
  (`SplunkService.allowed_index_patterns()` in `core/integrations/splunk/client.py`).
  To let Vigil search a federated index, add `federated:<name>` to the role's
  allowed indexes, or a pattern that covers it, such as `*`.

Without `list_all_objects`, Vigil sees no providers. The `splunk_execute`
description has no federated section, and an empty result has no federated
note in `index_scope`. A hunt then reads only local data and does not say that
it skipped the federated indexes. Splunk gives the same 403 to such an account
on a search head with no federation at all, so Vigil cannot tell the two cases
apart. When Splunk refuses either endpoint, the Splunk server logs one line at
INFO that names the endpoint and this capability. It logs it each time it
builds the description: once per process, or once per retry while the
description is still incomplete.

The official Splunk MCP server (`splunk-mcp`, `splunk_run_query`) has not
changed. It does not list federated indexes or add these notes, and Vigil
cannot change what it tells the agent.

## Trino

`txn2/mcp-trino` (Apache-2.0; v1.9.0 was tested) speaks stdio only, and a remote
server in Vigil must be `https` streamable HTTP. Run it behind a stdio-to-HTTP
bridge with TLS in front. The bridge and the TLS front are yours to run. Vigil
ships no Trino code.

1. **Run the server** with a Trino user that has read access only, and set
   `TRINO_TIMEOUT` below 120 seconds, for example `110` (the default is `120`).
   A query that runs past Vigil's 120-second bound becomes a visibility gap
   that names `trino`.
2. **Connect it as remote server `trino`.** Add a declared source,
   `sources/trino.md`, in the declared directory (see
   [Remote MCP sources](../INTENT.md#remote-mcp-sources-sourcesmd) and `core/sources.py`). Its `url` is the
   bridge's https address, and a header such as `Authorization` holds the
   bridge's credential, if it has one. Accept it under Settings › Integrations.
   If the bridge's certificate comes from a private CA, give Vigil that CA
   through `SSL_CERT_FILE` (Compose) or `caBundle` (Helm). The PEM replaces the
   default store, so include the public CAs too.

   ```yaml
   ---
   url: https://trino-mcp.example.internal/mcp
   headers:
     Authorization: "Bearer {{token}}"
   credentials: [token]
   ---
   Trino behind our stdio bridge. Owner: data platform team.
   ```

3. **Class `trino_trino_query` as `read`** on its row under Settings › Limits &
   autonomy. It then answers `telemetry_search`
   (`core/integrations/bindings.yaml`). It runs only read statements (SELECT,
   SHOW, DESCRIBE, EXPLAIN and WITH), so the agent also lists catalogs, schemas
   and tables with it.
4. **Leave `trino_trino_execute` unclassed.** It runs any SQL, writes included.
   A run that no person started is refused any tool that has no class
   (`unattended_refusal` in `core/response/ceiling.py`). The server's other
   tools (`trino_explain`, `trino_browse`, `trino_describe_table`,
   `trino_list_connections`) are not bound, so no hunt holds them.

The `connection` argument of `trino_query` names one of mcp-trino's own
connections (`database` unless you configured others). It is not the Vigil
server name. A wrong one fails the call, and the agent retries with the name
in the error.

A server with a different name or different tool names is bound by hand: on the
tool's class row, bind it to `telemetry_search`.

## Cribl Search

Cribl Search runs on Cribl.Cloud. This path needs an outbound connection to
Cribl, and it is off until you connect it. Vigil is complete without it.

1. **Run `cribl/cribl-mcp-server`** with `CRIBL_BASE_URL`, a Cribl API client
   ID and secret (`CRIBL_CLIENT_ID`, `CRIBL_CLIENT_SECRET`), and an
   `MCP_API_KEY` you choose. The server then requires that key in an
   `X-API-Key` header. It listens on port 3030, path `/mcp`.
2. **Put TLS in front of it.** It serves plain HTTP.
3. **Connect it as remote server `cribl-search`,** with the key as a fixed
   header:

   ```yaml
   ---
   url: https://cribl-mcp.example.internal/mcp
   headers:
     X-API-Key: "{{apikey}}"
   credentials: [apikey]
   ---
   Cribl Search through Cribl's MCP container. Owner: SOC platform team.
   ```

   Enter the key (`SOURCE_CRIBL_SEARCH_APIKEY`) and accept the source under
   Settings › Integrations.
4. **Class the three bound tools as `read`:** `cribl-search_cribl_runSearchQuery`,
   `cribl-search_cribl_getSearchJobResults` and
   `cribl-search_cribl_listDatasets`. All three answer `telemetry_search`.
   Leave the server's other tools unclassed. They are not bound, so no hunt
   holds them.

**The dataset list is not a source.** A list of datasets is context for a
search, not evidence. The investigate guard leaves
`cribl-search_cribl_listDatasets` uncounted
(`services/agent/plugins/investigate/plugin.yaml`). A benign close that cites
it does not count it toward the two independent sources the close needs, and
the refusal names it.

**Long jobs.** `cribl_runSearchQuery` starts a Search job and waits for it. A
call that runs past Vigil's 120-second bound becomes a visibility gap that names
`cribl-search`. The job was started on Cribl, and `cribl_getSearchJobResults`
reads it afterwards by its job ID. Cribl's own timeout answer does not carry
the ID. `cribl_getSearchJobs` lists recent jobs with their IDs, but it is not
bound or classed, so classing it is up to you.

**The query in the record.** With `kqlQuery`, the ledger holds the KQL, which
names the dataset. With `naturalLanguagePrompt`, Cribl writes the KQL. The
ledger then holds the prompt, and the KQL appears only in the result.

## For both engines

- **The agent picks the tool for each question.** With a SIEM and an engine
  both connected, a hunt holds every bound tool. Vigil does not merge results
  or join them across sources.
- **The record.** Each call's ledger event carries the server in
  `source_system` and the query in `arguments`. The query names the catalog or
  dataset. The tool record and the list of failed sources still group by tool
  and by server.
- **Errors are untyped.** Vigil cannot tell a refused catalog from a bad query
  on a server another project wrote. Both are a failure that Vigil cannot type.
- **Cost.** The only limit on what the engine spends is the limit you set on the
  engine. Vigil bounds each call at 120 seconds and 500 rows, and sets nothing
  on the engine.
- **Read only.** Vigil adds no check of its own on what these servers run. Give
  the server an engine account with read access only. That account is the
  control.
- **Compose and Helm** behave the same. A declared source, its credential and
  the CA bundle are set up the same way on both: the declared directory, the
  secret store or environment (`secrets.existingSecret` on Helm), and
  `SSL_CERT_FILE` or `caBundle`.
