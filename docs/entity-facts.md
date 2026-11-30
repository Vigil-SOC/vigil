# Entity facts

When triage looks at a finding, Vigil asks the identity provider, the EDR and any system of record bound to answer who its users, hosts and addresses are: name, title, groups, manager, account state, and the host's platform and containment. The answers are kept for a short time so the next finding about the same user or host does not ask again. This page says what is fetched, from where, how long it is kept, what you can see of it, and what outlives it.

Facts inform triage. Nothing branches on them: they go into the triage prompt and its stored result, never into a gate, a ceiling or a verdict.

## Seeing what is held

| Where | What |
|---|---|
| **Settings › Entity facts** | Per source: rows held, oldest and newest fetch, hit rate and last failure. The limits in force. The newest 100 rows, with their age. |
| `GET /api/v1/entity-facts?limit=100` | The same, as JSON. `limit` is 1 to 500. |
| `get_entity_facts` on `/mcp` | The same payload, read only. |

All three need `findings.read`, and none of them changes anything. A row tied to a case is shown, and counted, only if you may read that case under the restricted-case rule. A reader of open cases alone sees no row from a restricted case and no count that includes one.

The **hit rate** is the lookups triage served from a held row, out of every lookup it made, over the last time-to-live window (24 hours by default). The window is in the response as `window_hours`. It and the **last failure** come from the `entity_facts.read` entries on the audit trail, one per triage read. A failure shows its kind only (`timeout`, `connect_failed`, `not_enabled`, …): the trail never keeps the source's own error text, so neither does this view. A source that is paused after a failure shows `skipped`. A source that is not set up or turned off is asked on every read too: it counts as unanswered and shows `not_configured` or `not_enabled` as its last failure.

There are no edit or delete controls. Limits change through system config (below). Rows leave by their time to live or when their case closes.

## What is fetched, and from where

A source is any tool binding that carries a **fact read**: how entity facts calls the tool and which fields it keeps. Entra, Okta and Falcon arrive bound from shipped records in `core/integrations/bindings.yaml`. Any other connected MCP server, a declared remote source included, becomes a source when a person binds one of its tools with a fact read. No release is needed. The read takes the bindings in force each time it runs, so a source that is unbound stops being asked within 10 seconds, with no restart. Rows keep the server id (`azure-ad`, `okta`, `crowdstrike`, …) as their source, and the prompt names them by the fact read's label.

The fact read's fields are the allowlist. Only those fields are stored; anything else the source returns is dropped before the row is written. An empty field is not stored, and a field keeps a value or a list of values, never a nested object.

**Entra** (`azure-ad: aad_get_user`, bound as `identity_lookup`, for user and email entities), from Microsoft Graph `GET /users/{id}` and `/users/{id}/memberOf`:

| Field | From |
|---|---|
| display name | `displayName` |
| user principal name | `userPrincipalName`, else `mail` |
| title | `jobTitle` |
| user type | `userType` |
| account | `accountEnabled`, as enabled or disabled |
| manager | the manager's `displayName`, else `userPrincipalName` |
| groups | the group display names |

**Okta** (`okta: get_okta_user`, bound as `identity_lookup`, for user and email entities), from `get_okta_user` and `list_okta_user_groups`:

| Field | From |
|---|---|
| display name | `profile.displayName` |
| first name, last name | `profile.firstName` and `profile.lastName`, only when there is no display name |
| login | `profile.login` |
| title | `profile.title` |
| manager | `profile.manager` |
| status | `status` |
| groups | each group's `profile.name` (left out if the tool is missing or its call fails) |

Before #5422 a profile with no display name stored its first and last name joined as the display name. They are now two fields.

**Falcon** (`crowdstrike: falcon_search_hosts`, bound as `host_record`, for host entities), from `falcon_search_hosts` with the filter `hostname:'{value}'`, first match only:

| Field | From |
|---|---|
| hostname | `hostname` |
| platform | `platform_name` |
| os | `os_version` |
| containment | `status` |
| last user | `last_login_user` |
| tags | `tags` |
| host group ids | `groups` |
| last seen | `last_seen` |

A user or host the source does not know is stored as `found: false`.

### The fact read

A person binds a tool, and writes or edits its fact read, on the tool's row under **Settings › Limits & autonomy**, or with `PUT /api/v1/autonomy/tools/{tool}` and a body like `{"binding": {"capability": "host_record", "facts": {…}}}`. Each change goes on the audit trail with who made it and when. On the row, a capability binding's **Fact read…** opens it as YAML text in the form below: the row's own fact read, else the shipped one, else a template. Saving it binds the tool to its capability with that fact read, and a refusal shows under the text with nothing stored. The binding note says whether the row reads facts and whose fact read it is. If a person rebinds a shipped tool to the same capability with no `facts` key, the shipped fact read stays, so rows stored earlier keep reading. To keep the capability and read no facts, send `"facts": null` (in the console, save the editor empty). To stop entity facts reading a tool and drop its capability, bind it to nothing (`{}`). Putting the shipped binding back (`"binding": null`) brings back the shipped fact read with it. Any capability can carry a fact read; a carrier or an emulator cannot.

```yaml
label: NetBox                     # how the prompt and Settings name the source
kinds:                            # Entity Key kind -> ordered calls
  host:
    - args: {filters: {name__ie: "{value}"}}   # {value}: the key's value
      rows: results               # the list the answer holds, when enveloped
      fields:                     # label -> where it sits in the first record
        role: role.name
        site: [site.name, site.slug]            # fallback paths, first non-empty
        status: {path: status.value, map: {active: active, offline: offline}}
        tags: {path: tags, each: name}          # a path from each item of a list
    - tool: other_tool_of_this_server           # optional; default the bound tool
      args: {q: "name:'{value}'"}
      while_none: true            # tried only while nothing has been found
      fields: {role: role}
```

- **Calls** run in order. `tool` names a bare tool of the bound tool's own server, never another server's. An argument that is exactly `{value}` is passed as the key's value. Inside a longer template, `{value}` is filled with quotes and backslashes escaped, as a single-quoted query string needs.
- **Records.** With `rows`, the records are that list when the answer's first row holds it. Otherwise they are the rows themselves. Fields read the first record. A field with `each` and no `path` collects from every record.
- **Field forms.** `map` takes a carrier's map form (`{value: shown}`); a value not in the map is not stored. `unless: <label>` reads the field only when that earlier field was empty.
- **Not found** is no records, or a record stating `found: false`. Once a call finds nothing, later calls are skipped except those marked `while_none`, which run only then. `optional: true` marks a call whose failure, missing tool or empty answer only leaves its fields out.
- **Address keys** (`ip`) are asked for only where a binding answers them. Users, emails and hosts take the per-finding key limit first, and addresses fill what is left.
- **The tool's class** is checked before every call, for each tool a read would call. A tool classed reversible or irreversible is not called: the read records the source as unavailable with that reason (`classed_reversible`, `classed_irreversible`). A shipped fact read still reads through a tool nobody has classed, as the three sources always have. A fact read a person wrote does not (`unclassified`).

### Never stored

A fact read is refused when a field's label or path names something entity facts never stores: passwords and their hashes, credentials, keys, tokens and secrets, MFA and other authentication factors, PINs, seeds and recovery codes, and HR, health or compensation data (employee records, hire and birth dates, salary, payroll, benefits, medical). The refusal names the field. It applies to shipped records, which then fail to load, and to a person's binding, which is answered 422 and not stored. A stored binding that no longer passes reads as having no fact read and logs a warning; the tool keeps its capability.

**This check reads names, not meanings.** A field labelled `notes` whose path holds a password passes it. Entity facts rows go into prompts sent to whichever model provider the gateway routes to, and they are copied into triage results and run journals, which a cleanup does not reach (below). Read a fact read's paths against what the source actually answers before you bind it.

### Binding a system of record

Connect the CMDB's or inventory's MCP server, as a shipped integration or as a declared remote source. Then, on the server's search or get tool under Settings › Limits & autonomy, class the tool `read` and bind it to `host_record` (or `identity_lookup` for a directory), with a fact read that names the key kinds it answers, its arguments and the fields to keep. Label a criticality field `criticality` if the source states one. The site questions read it as the source states it; Vigil does not map it onto a scale of its own.

**Declared** rows come from no source. When a site is declared (`site/*.md` in the declared directory), each read also carries one row for every zone, crown jewel, owner or blind spot whose selector matches a key the finding or run names, `ip:` keys included: its kind, name, mission or what is unseen, zone, owner (resolved against active teams, or `unassigned: no team named …`), selector, file, line and revision. They are read from the applied revision each time, never stored in `entity_facts`, never counted against a source or the key limit, and a key the read would otherwise leave out joins it only when a declared item matched. A hunt reads these rows only (`read_entity_facts` with `declared_only`), and asks no source.

## Recommended read-only scopes

Vigil only reads. Give each source a credential that can do nothing else.

| Source | Grant |
|---|---|
| Entra | Microsoft Graph application permissions `User.Read.All` (the user and their manager) and `GroupMember.Read.All` (group names). If `memberOf` is denied, the other fields still come back. |
| Okta | An API token of a **Read-only Administrator**, or, for OAuth, `okta.users.read` and `okta.groups.read`. |
| Falcon | **Hosts: Read** for host facts, and **Alerts: Read** for alert collection and the credential read. Hosts: Read is also optional for the Day 1 Report's counts of hosts CrowdStrike still lists, and it lets agents search Falcon hosts. |

For Falcon, that same API client is also the CrowdStrike tool server's credential: agents can call that server's other tools (for example `falcon_search_detects`, which the hunt resolver prefers), and each tool needs its own scope in CrowdStrike and is refused without it.

## How long it is kept

- **Time to live: 24 hours** (`ttl_hours`). Past it a row is not served; the next read fetches it again.
- **Cleanup.** The daemon's daily cleanup sweep deletes rows past their time to live and rows whose case has closed, and writes one `entity_facts.sweep` entry with the counts. Between sweeps an expired row can still be held; the Settings view marks it "expired, next sweep".
- **Row cap: 10,000** (`max_rows`). Past it, the oldest rows go first.

Rows written by triage carry no case. Rows tied to a case will be written by runs on that case (#4742); the view already filters them by the restricted-case rule.

## The limits, and raising one

| Limit | Default | Range | Means |
|---|---|---|---|
| `ttl_hours` | 24 | 1–720 | How long a row is served |
| `max_rows` | 10000 | 100–1000000 | Rows held at most |
| `max_keys` | 10 | 1–100 | Entities looked up for one finding; addresses fill what users, emails and hosts leave |
| `calls_per_minute` | 30 | 1–1000 | Tool calls a minute, per source |
| `budget_seconds` | 5 | 1–60 | How long triage waits for the whole read, connecting included |
| `failure_skip_seconds` | 300 | 0–3600 | How long a failed source is not asked again |

They are stored as one object under the system config key `entity_facts.limits`, read on each use. A field left out reads as its default. A value outside its range also reads as the default, and is logged as an error. To change one, set the key with your name and a reason, so the change is in config history:

```bash
docker exec deeptempo-backend python -c "
from core.storage.config_service import get_config_service
get_config_service('you@example.com').set_system_config(
    'entity_facts.limits', {'max_keys': 20},
    description='Entity facts limits', change_reason='Wide findings')
"
```

Name every field you want changed from its default: the object replaces the stored one. Settings › Entity facts shows the new value, marked **Changed**, on the next load.

## What outlives the cleanup

Deleting a row from `entity_facts` does not remove every copy of what it said:

- **Triage's stored result.** The facts triage was shown are kept on the finding, under `ai_triage.result.entity_facts`, so a citation of a fact stays checkable after the row expires. They live as long as the finding.
- **A run's journal.** Once runs read entity facts (#4742), a run journals what it read in its Ledger, which is append-only and is the run's record. Facts a run journaled stay there after the row is gone.
- **The audit trail** holds counts and reason kinds per read, and the entity keys asked for in its erasable `personal` column. It holds no fact values.

A person’s erasure does not yet reach facts kept on a triage result or in a run’s journal.
