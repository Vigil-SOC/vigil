# Entity facts

When triage looks at a finding, Vigil asks the identity provider, the EDR and any system of record bound to answer who its users, hosts and addresses are: name, title, groups, manager, account state, the host's platform and containment, and, from a CMDB such as NetBox, a host's role, tenant and site and the subnet an address sits in. The answers are kept for a short time so the next finding about the same user or host does not ask again. This page says what is fetched, from where, how long it is kept, what you can see of it, and what outlives it.

Facts inform triage. Nothing branches on them: they go into the triage prompt and its stored result, never into a gate, a ceiling or a verdict. The one exception is the fields a fact read marks as `grants`: after a hunt sights a declared agent that lists `grants`, the Distil files each held grant the declaration does not list as one `agent-grant` Finding (#5808); the grants reach that Finding and nothing else. And when a stored finding pairs a declared agent with an identity another declared agent lists, the Distil files one `agent-identity` Finding per agent and identity pair (#6590); the pair reaches that Finding and nothing else. Neither is ever a gate, a ceiling, a verdict or a closure. The fields a fact read marks as `links` state **Entity Links** (`core/memory/entity_links.py`); a link in force can hold an act for a person (a declared crown jewel, or a person's reversal, on the key it joins), and never release one (#6583).

## Seeing what is held

| Where | What |
|---|---|
| **Settings › Entity facts** | Per source: rows held, oldest and newest fetch, Entity Links held and the newest stated, hit rate and last failure. The limits in force. The newest 100 rows, with their age. |
| `GET /api/v1/entity-facts?limit=100` | The same, as JSON. `limit` is 1 to 500. |
| `get_entity_facts` on `/mcp` | The same payload, read only. |

All three need `findings.read`, and none of them changes anything. A row tied to a case is shown, and counted, only if you may read that case under the restricted-case rule. A reader of open cases alone sees no row from a restricted case and no count that includes one.

The **hit rate** is the lookups triage served from a held row, out of every lookup it made, over the last time-to-live window (24 hours by default). The window is in the response as `window_hours`. It and the **last failure** come from the `entity_facts.read` entries on the audit trail, one per triage read. A failure shows its kind only (`timeout`, `connect_failed`, `not_enabled`, …): the trail never keeps the source's own error text, so neither does this view. A source that is paused after a failure shows `skipped`. A source that is not set up or turned off is asked on every read too: it counts as unanswered and shows `not_configured` or `not_enabled` as its last failure.

There are no edit or delete controls. Limits change through system config (below). Rows leave by their time to live or when their case closes.

## What is fetched, and from where

A source is any tool binding that carries a **fact read**: how entity facts calls the tool and which fields it keeps. Entra, Okta, Falcon, NetBox, Elastic and Microsoft Defender (addresses only) arrive bound from shipped records in `core/integrations/bindings.yaml`. Any other connected MCP server, a declared remote source included, becomes a source when a person binds one of its tools with a fact read. No release is needed. The read takes the bindings in force each time it runs, so a source that is unbound stops being asked within 10 seconds, with no restart. Rows keep the server id (`azure-ad`, `okta`, `crowdstrike`, …) as their source, and the prompt names them by the fact read's label.

The fact read's fields are the allowlist. Only those fields are stored; anything else the source returns is dropped before the row is written. An empty field is not stored, and a field keeps a value or a list of values, never a nested object.

**Entra** (`azure-ad: aad_get_user`, bound as `identity_lookup`, for user and email entities), from Microsoft Graph `GET /users/{id}`, `/users/{id}/memberOf`, `/roleManagement/directory/roleAssignments` and `GET /users/{id}?$select=signInActivity` (the last three read together):

| Field | From |
|---|---|
| display name | `displayName` |
| user principal name | `userPrincipalName`, else `mail` |
| title | `jobTitle` |
| user type | `userType` |
| account | `accountEnabled`, as enabled or disabled |
| manager | the manager's `displayName`, else `userPrincipalName` |
| groups | the group display names |
| directory roles | each directory role assignment as `Entra ID: role`, with ` (scope)` appended when its `directoryScopeId` is not the tenant (`/`) |
| last sign-in | `signInActivity.lastSuccessfulSignInDateTime`, the account's last successful sign-in (interactive or not). Absent for an account that never signed in or has no data yet |
| not read | the parts Graph refused, by label: `groups`, `directory roles`, `last sign-in` |

When Graph knows no user by that value, the same read asks for an application identity: `aad_get_service_principal` (also bound as `identity_lookup`) looks the value up as a service principal object id, an app id or an exact display name, from `GET /servicePrincipals`, its `owners`, `appRoleAssignments`, `oauth2PermissionGrants` and directory role assignments, and the app registration (`GET /applications(appId=…)`). The call is optional: a refusal, for example without `Application.Read.All`, leaves these fields out and the Entra source keeps answering. A person's key never reaches it.

| Field | From |
|---|---|
| display name | `displayName` |
| app id | `appId` |
| service principal type | `servicePrincipalType` (`Application`, `ManagedIdentity`, …) |
| account | `accountEnabled`, as enabled or disabled |
| owners | each owner's `userPrincipalName`, else `displayName` |
| app permissions | each app role assignment as `resource: permission`, the permission read from the resource's `appRoles` |
| delegated grants | one entry per scope of each delegated grant, as `resource: scope (admin)`, or the consenting user in place of `admin` |
| directory roles | each directory role assignment as `Entra ID: role`, with ` (scope)` appended when not tenant-wide |
| created | the app registration's `createdDateTime`, when this tenant holds the registration |
| last rotated | the latest `startDateTime` of a secret or certificate on the service principal or its registration, or `no credentials`; the credentials themselves, their ids and hints are never read out |
| next expiry | the soonest future `endDateTime` of those same secrets and certificates (with all expired, the latest), or `no credentials` |
| last sign-in | `lastSignInActivity.lastSignInDateTime` from Graph beta `reports/servicePrincipalSignInActivities` (needs `AuditLog.Read.All` and Entra ID P1/P2), or `none recorded` when Graph answered with no row |
| not read | the parts Graph refused, by label: `owners`, `app permissions`, `delegated grants`, `directory roles`, `last rotated` and `next expiry` (the app registration refused), `last sign-in` |

A part Graph refuses is left out and named under **not read**, so a refused part never reads as one the identity does not hold. A part it answered empty is simply absent. App permissions, delegated grants and directory roles are this read's `grants`: each is `resource: permission`, so one pattern can name any grant.

`disable_user` reaches a service principal too (docs/acts.md): its carrier's lookup is `aad_get_account`, not this read. It answers only the id, a name (UPN or display name) and `accountEnabled`, by object id, app id or exact display name, and needs `Application.Read.All` for a service principal; disabling or enabling one needs `Application.ReadWrite.All`. A 403 reads as `failed`, with Graph's refusal on the row.

**Okta** (`okta: get_okta_user`, bound as `identity_lookup`, for user and email entities), from `get_okta_user` and `list_okta_user_groups`:

| Field | From |
|---|---|
| display name | `profile.displayName` |
| first name, last name | `profile.firstName` and `profile.lastName`, only when there is no display name |
| login | `profile.login` |
| title | `profile.title` |
| manager | `profile.manager` |
| status | `status` |
| last login | `lastLogin`, as Okta states it; absent for a user who never logged in |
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

**NetBox** (`netbox: netbox_get_objects`, bound as `host_record`, for host and address entities), through [netbox-mcp-server](https://github.com/netboxlabs/netbox-mcp-server) 1.3.1, first match only. Paths checked against NetBox 4.7.6.

For a host, the device whose name matches case-insensitively (`name__ie`), else the virtual machine of that name:

| Field | From |
|---|---|
| role | `role.name` |
| tenant | `tenant.name` |
| site | `site.name` |
| status | `status.label`, else `status.value` |
| primary ipv4, primary ipv6 | `primary_ip4.address`, `primary_ip6.address`, as NetBox states them, mask included |

For an address, the innermost prefix containing it (`contains`, ordered `-_depth`), then the IPAM address record. An address in a known prefix that IPAM does not record still gets the prefix's fields. An address in no prefix is stored as `found: false`.

| Field | From |
|---|---|
| prefix | the prefix's `prefix` |
| vlan, vlan id | the prefix's `vlan.name` and `vlan.vid` |
| role | the prefix's `role.name` |
| site | the prefix's `scope.name` (NetBox 4.2 and later: a site, location or region), else `site.name` |
| device | the address's `assigned_object.device.name`, else `assigned_object.virtual_machine.name` (left out when IPAM has no record) |
| tenant | the address's `tenant.name` (left out the same way) |

The server's other tools are not bound; they stay reachable by name from chat.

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
grants: [role]                    # optional: the field labels that are grants
links: {primary ipv4: ip}         # optional: field label -> the key kind it links to
```

- **Calls** run in order. `tool` names a bare tool of the bound tool's own server, never another server's. An argument that is exactly `{value}` is passed as the key's value. Inside a longer template, `{value}` is filled with quotes and backslashes escaped, as a single-quoted query string needs.
- **Records.** With `rows`, the records are that list when the answer's first row holds it. Otherwise they are the rows themselves. Fields read the first record. A field with `each` and no `path` collects from every record.
- **Field forms.** `map` takes a carrier's map form (`{value: shown}`); a value not in the map is not stored. `unless: <label>` reads the field only when that earlier field was empty.
- **Not found** is no records, or a record stating `found: false`. Once a call finds nothing, later calls are skipped except those marked `while_none`, which run only then. `optional: true` marks a call whose failure, missing tool or empty answer only leaves its fields out. A call marked both that does find a record makes the entity found and keeps its fields, as Entra's service-principal lookup does after `/users/` answers 404.
- **Grants.** `grants` lists the field labels whose values are an identity's reach: its permissions, consents and roles. Each must be a label some call of the same fact read declares; any other is refused, naming it (a shipped record fails to load, and `PUT` answers 422 with nothing stored). Entra's marks `app permissions`, `delegated grants` and `directory roles`. Any connected server becomes a grant source when a person binds a fact read that marks its grant fields.
- **Links.** `links` maps field labels to the Entity Key kind their values mint: an **Entity Link** says the key read and that key name one subject. Each label must be one some call declares, and each kind one of `ENTITY_KEY_TYPES` other than `agent` (an agent is not the identity it acts as); anything else is refused as `grants` is. See [Entity Links](#entity-links).
- **Workload keys** (`workload:<namespace>/<name>`) come from a runtime sensor's alerts ([Runtime sensors](runtime-sensors.md)), case and `/` kept. A cluster inventory tool that answers them declares `workload` among its kinds and is handed the value as the alert spelled it.
- **Address keys** (`ip`) are asked for only where a binding answers them. Users, emails and hosts take the per-finding key limit first, and addresses fill what is left.
- **The tool's class** is checked before every call, for each tool a read would call. A tool classed reversible or irreversible is not called: the read records the source as unavailable with that reason (`classed_reversible`, `classed_irreversible`). A shipped fact read still reads through a tool nobody has classed, as the three sources always have. A fact read a person wrote does not (`unclassified`).

### The listing, for the Day 1 Report

A fact read may also carry a `list` part. Entity facts does not use it. The Day 1 Report's site module does: on each run, for every binding in force that carries one, it pages through what the system of record lists. Names and addresses become Entity Keys as each page is read, the records are dropped, and the report stores only counts, each naming the source and when it was read:

- records in no declared zone;
- records that share no Entity Key, on name or address, with a host Wazuh, CrowdStrike or Defender lists. The report words this as "not matched to a host Wazuh, CrowdStrike or Defender lists", naming only the sensors it read;
- records with nothing to match on, which are not counted as unmatched.

With a `role` path bound, the site module also compares each record's stated role with the roles the site declares for its keys (the `site.role` check): it agrees when it equals the role's name or one of its `also` names, ignoring case, differs when it states another, and is not stated when it states none. A literal `host:` role selector no record holds counts as not stated; hosts the source does not list are not counted under a pattern. The role is dropped with the keys; the report stores only the three counts per source and the previous run's.

A listed record is never a sighting for crown jewels heard from or placed. A source that could not be read, or that states it holds more than 10,000 records, reads not checked, never 0. With no sensor read, the match count reads not checked. Listing pages do not count against the calls-a-minute limit below. The tool's class is checked in the same way as for facts.

```yaml
list:
  calls:                          # one per kind of record; tool optional, as above
    - args: {object_type: dcim.device, filters: {}, fields: [name, primary_ip4, primary_ip6, role]}
    - args: {object_type: virtualization.virtualmachine, filters: {}, fields: [name, primary_ip4, primary_ip6, role]}
  page: {limit: limit, offset: offset, size: 100}   # the paging arguments and the page size
  rows: results                   # where each page's records sit
  total: count                    # optional: how many records the answer says it holds
  names: name                     # paths to a record's names
  addresses: [primary_ip4.address, primary_ip6.address]   # a mask is dropped
  role: role.name                 # optional: one path to the role the record states
```

NetBox's shipped record carries this listing. netbox-mcp-server 1.3.1 serves at most 100 records a call. The `names`, `addresses` and `role` paths go through the never-stored check below.

### Never stored

A fact read is refused when a field's label or path names something entity facts never stores: passwords and their hashes, credentials, keys, tokens and secrets, MFA and other authentication factors, PINs, seeds and recovery codes, and HR, health or compensation data (employee records, hire and birth dates, salary, payroll, benefits, medical). The refusal names the field. It applies to shipped records, which then fail to load, and to a person's binding, which is answered 422 and not stored. A stored binding that no longer passes reads as having no fact read and logs a warning; the tool keeps its capability.

**This check reads names, not meanings.** A field labelled `notes` whose path holds a password passes it. Entity facts rows go into prompts sent to whichever model provider the gateway routes to, and they are copied into triage results and run journals, which a cleanup does not reach (below). Read a fact read's paths against what the source actually answers before you bind it.

### Binding a system of record

NetBox ships bound. Any other CMDB or inventory is connected and bound by an operator, with no release:

1. **Connect its MCP server.** A shipped integration is set up on its card under Settings › Integrations. Any other remote server is a declared source: a file `sources/<name>.md` in the declared directory whose front matter holds `url` (a literal https URL), `headers` (with `{{field}}` naming one of the file's own credentials, for example `Authorization: "Bearer {{token}}"`) and `credentials` (`[token]`). Enter the credential, and accept the source, under Settings › Integrations. `core/sources.py` states the rules.
2. **Class its search tool read.** On the tool's row under Settings › Limits & autonomy, class it `read`. A fact read a person wrote is not called through a tool nobody has classed (`unclassified`), nor through one classed reversible or irreversible.
3. **Bind it to `host_record`** (or `identity_lookup` for a directory) on the same row, with a fact read naming the key kinds it answers, its arguments and the fields to keep.

**Criticality.** If the source states how critical a host is, keep it as a field labelled `criticality` on the `host` kind. In NetBox that is usually a custom field: rebind `netbox_get_objects` with a copy of the shipped fact read plus `criticality: custom_fields.criticality` (a person's fact read replaces the shipped one; it does not add to it). A held host row whose `criticality` reads `critical`, in any case, and that no declared crown jewel matches, is listed as a **contradicted** site question in the site proposal. That question is the only thing a stated criticality reaches. Vigil does not map it onto a scale of its own, and it never changes a rank, a verdict, a ceiling or a crown-jewel hold.

**Role.** NetBox's shipped host read keeps a device's role as `role`. A held host row whose `role` matches neither the name nor any `also` name of the role the site declares for that host, ignoring case, is a **contradicted** site question once at least two investigations in the window touched the host. The question carries the source's words and the declared role. Nothing is mapped or written back.

**Declared** rows come from no source. When a site is declared (`site/*.md` in the declared directory), each read also carries one row for every zone, crown jewel, owner or blind spot whose selector matches a key the finding or run names, `ip:` keys included: its kind, name, mission or what is unseen, zone, owner (resolved against active teams, or `unassigned: no team named …`), selector, file, line and revision. They are read from the applied revision each time, never stored in `entity_facts`, never counted against a source or the key limit, and a key the read would otherwise leave out joins it only when a declared item matched. A hunt reads these rows only (`read_entity_facts` with `declared_only`), and asks no source.

## Entity Links

When a read fetches a row from a source, each field its fact read marks under `links` mints a key: a list mints one per item, an address is read without its mask, and a value that is not well formed for its kind is skipped. Vigil keeps one link per key pair and source in `entity_links` (`core/memory/entity_links.py`), with the key whose read stated it, when it was first and last stated, and when it ended. NetBox's shipped read marks a host's `primary ipv4` and `primary ipv6` (`ip`) and an address's `device` (`host`); Entra's marks `user principal name` (`email`). Another source states links by marking its fields in its binding, with no code change.

- **Ending.** A later good read of the same key from the same source that no longer states a key ends that link (`ended_at`); stated again, it reopens. A failed read, a not-found answer and a row copied onto a case touch no link. A key is never linked to itself, and an `agent:` key is never linked.
- **Declared.** A `subjects` item in the site files links its selectors to each other, and its `not` keys split what a source states (see `INTENT.md`, Site context). Declared links are read from the applied revision, never stored.
- **Reading them.** `core.memory.entity_links.linked(keys, now_only=False)` returns every link of the keys, stated and declared, each with its source and times. A stated link a subject's `not` refuses is returned marked `refused`, with the subject. Nothing follows links yet; the held view counts them per source and lists no link.
- **Kept.** Links are not swept with the rows: an ended link stays as history, with its time.

## The entity lookup, and an address at a time

`read_entity_facts` answers "what is this" for any entity, and "which machine had this address then" for an internal address. It is a chat tool, a tool on `/mcp`, and the `entity_facts` capability under `vigil:` in `core/integrations/bindings.yaml`. It needs `findings.read`. Investigations hold it for an address at a time only: an `ip:` key with `at`. Any other key, or a call without `at`, is refused with a message saying so, and the tool's description in an investigation says the same. The engine eval found that agents did not use the whole lookup for the host the evidence led to (`services/agent/eval/REPORT.md`, 17 December 2026). Chat and `/mcp` keep the whole tool. Hunts do not hold it yet. An investigation's fact read never counts toward the sources a benign close stands on.

It takes `entities`, a list of Entity Keys (`host:web-01`, `user:alice@corp.com`, `ip:10.0.0.5`), and an optional `at` (ISO 8601; a time with no zone is UTC). The answer, at most 12,000 characters, comes in this order:

1. **declared**: what the applied site revision says about each entity (zone, role, crown jewel, owner), as the Declared rows above;
2. **facts**: what connected sources say, each with its source, when it was fetched and its age, served and stored as any read (above);
3. **addresses**, with `at` only: the address answer below, for each `ip:` key;
4. **not_known**: each source that could not answer, with its reason, and each entity nothing answered. An entity of a kind no source answers reads "not known: no connected source answers for `<kind>`". It is never dropped.

Without `at`, the answer says its facts are current. With `at`, it says the addresses are answered for that time and every other row, such as NetBox's `device` for an address, is current. Anything cut to stay within the size is counted under `left_out`. "Not known" is not "nothing to worry about", and nothing in the answer changes a verdict, closes a case or permits an action. What past investigations concluded is `recall_entity`'s, not this tool's.

**Which case.** The case is the calling run's own (the case it was started on). A call naming any other `case_id` is refused. A call from no run (chat, `/mcp`) reads only rows tied to no case. The harness's start-of-run read goes through the same tool with `entity_keys`, and is unchanged.

### The address answer

For an `ip:` key and a time, every source whose fact read has an `at` part is asked at once, inside the read's budget (`budget_seconds`). Each answer lists:

- **holders**: each host a source saw holding the address in its window, with its source, first seen and last seen. The latest address of a host is never used for a past time;
- **searched**: per source, the window it searched (`window_minutes` either side of the time) and what it searched (for Elastic, the indices);
- **answer**: `held by <host>`; `shared or reassigned: N hosts held this address in the window; none is picked`; or `not known:` with every reason.

The reasons for "not known" are: no connected source can answer; no record in the window; older than the `keeps_days` the source keeps; the source failed or refused (named, and the other sources stand); or an external address. An address is internal when it is private, in `100.64.0.0/10`, or covered by the selector of a declared zone, so a site that uses a public range inside can declare it. Loopback and link-local addresses are refused, because they identify no machine.

**Never stored.** Address answers are never written to `entity_facts`, nor cached, nor kept as history. A chat keeps the answer in its own transcript as it keeps any tool result. Address calls are counted against `calls_per_minute` apart from triage's, and a source that fails an address read is paused for address reads only, so a slow address read never spends or pauses the calls triage needs.

**The trail.** Each lookup writes one `entity_facts.read` entry, marked `"via": "lookup"`. Its address part sits under `address`, with the time, the number of addresses, and per source how many it was asked, how many holders it named and its failure kind. The addresses themselves go in the erasable `personal` column, as the other keys do. The hit rate under **Settings › Entity facts** reads `sources` only, so the address part never counts in it.

**Not covered:** address translation (NAT) between networks, VPN address pools, and joining different usernames to one person.

### The `at` part

A fact read may carry an `at` part, with or without `kinds`:

```yaml
label: Elastic
at:
  calls:                          # tool optional, as above
    - args:
        query: '{{"term": {{"host.ip": "{value}"}}}}'   # {{ }} is a literal brace
        time_gte: "{from}"        # the window's start, ISO 8601 UTC
        time_lte: "{to}"          # the window's end
        max_results: 0
        aggs:
          hosts:
            terms: {field: host.name, size: 50}
            aggs:
              first: {min: {field: "@timestamp"}}
              last: {max: {field: "@timestamp"}}
  rows: aggregations.hosts.buckets   # dotted path to the records in the answer
  host: key                          # paths into each record
  first_seen: [first.value_as_string, first.value]
  last_seen: [last.value_as_string, last.value]
  window_minutes: 60                 # either side of the time; default 60
  keeps_days: 30                     # optional: older times are not asked
  target: {arg: index, config: index_pattern, default: .alerts-security.alerts-default}
```

- `{value}` is the address, `{from}` and `{to}` the window. An argument that is exactly one of them is passed as is; inside a longer template they are filled as `{value}` is above.
- `target` names the argument that says what the call searched. When the call leaves it out, the answer names the integration's configured field (`config`), else `default`.
- The `rows`, `host`, `first_seen` and `last_seen` paths go through the never-stored check below. A bare `key`, an aggregation bucket's value, passes it.
- The tool's class is checked as for facts.

Elastic ships this part on `elastic_search_logs`, which keeps its `telemetry_search` capability. It reads the ECS `host.ip` and `host.name` of the documents in the window. An index without those fields (an alerts-only index, or a pipeline that drops them) answers "no record in the window", so the answer names the indices it searched. Point Vigil's Elastic integration (its index pattern) at the logs that carry them.

Microsoft Defender ships one too, on `mde_address_devices` (capability `host_record`, classed `read_unverified`). The tool runs one fixed advanced-hunting query through Microsoft Graph `runHuntingQuery` over `DeviceNetworkInfo`: it expands `IPAddresses`, matches the address (validated, then passed as a quoted string literal), and returns each `DeviceId`/`DeviceName` with its first and last `Timestamp` in the window. Its window is 60 minutes either side and `keeps_days` is 30, advanced hunting's retention. It needs the Microsoft Graph application permission **ThreatHunting.Read.All**; a 401 or 403 reads "Microsoft Defender refused the address read (<status>): the ThreatHunting.Read.All permission or the module licence may be missing", and Elastic's answer stands beside it. Until a run against a real tenant, its label says "unverified: not yet run against a real Microsoft Defender tenant". It is no general hunting tool, and `mde_find_machine`, which matches a machine's latest address, is never used for a past time.

No other SIEM ships an `at` part, because the field names there are the site's own. To add one for Splunk, rebind `splunk_execute` (from the Splunk integration) with a copy of its binding plus an `at` part, and adjust the index, sourcetype and fields to what your data holds:

```yaml
label: Splunk
at:
  calls:
    - args:
        spl_query: 'search index=main src_ip="{value}" | stats min(_time) as first max(_time) as last by host | eval first=strftime(first, "%Y-%m-%dT%H:%M:%SZ"), last=strftime(last, "%Y-%m-%dT%H:%M:%SZ")'
        earliest: "{from}"
        latest: "{to}"
  rows: results
  host: host
  first_seen: first
  last_seen: last
  window_minutes: 60
  keeps_days: 90
```

Read its argument names and the shape of its answer against your server before you bind it: a field that does not hold the address gives an empty answer that looks like "no record".

### The `traffic` part

A fact read may also carry a `traffic` part, with or without `kinds`. Entity facts does not use it: the daily site traffic read does, and keeps totals between declared zones and crown jewels, never an address. Elastic ships one, reading the integration's Network Index. See [Site traffic](site-traffic.md).

### The `controls` part

A tool bound to `failing_controls` answers which controls fail on a cloud resource. Its fact read carries a `controls` part, with or without `kinds`. Entity facts reads it beside the other sources, and so does the crown jewel's weak points list ([kind 5](crown-jewel-weak-points.md)). AWS Security Hub ships one, through the Vigil tool `read_failing_controls`, and Google Security Command Center one on its own `search_findings`. A posture tool a person binds in the console, or a custom integration, gets the same reads with no code change; one that reports on Azure, such as Wiz, declares `azure_resource` among its kinds. An `azure_resource:` key is lowercased, so its tool is handed the ID lowercased and must compare IDs without case, as Azure does.

```yaml
label: GCP posture                # how a row and a weak point name the tool
controls:
  kinds: [gcp_resource]           # the Entity Key kinds it reads (arn, gcp_resource, azure_resource, ...)
  list: {args: {resource: "{value}"}}                    # a key's failing controls
  one:                            # one control on that key, for confirming a fix
    tool: get_finding             # optional; default the bound tool
    args: {resource: "{value}", category: "{control}"}
  rows: findings                  # dotted path to the records in the answer
  id: category                    # paths into each record; id is required
  severity: severity
  title: description
  remediation_url: url
  resource: resource_name         # which resource a row is on; required with prefix
  alert_id: external_id           # optional: the stored alert's external_id
  severity_map: {S1: CRITICAL, S2: HIGH}   # optional, onto Vigil's five words
  scope: {arg: organization_id, config: organization_id}  # optional, as at.target
  prefix: false                   # true: the tool takes a value whose only * is last
  said:                           # optional paths into the answer itself
    set_up: set_up                # false: the integration is not set up; no row
    covers: covers                # what the read covers, shown beside the count
    more: more                    # controls past those shown
    paged: paged                  # a further page the read did not take
    remediation: remediation      # how a remediation link is named
    alerts: alerts                # the text every alert ID of the tool starts with
unverified: "unverified: …"       # optional, under controls: carried by every row
```

- **One row per tool and resource.** Each bound tool's controls show under its own label. Two tools on one resource are never merged or matched against each other. A row lists up to 10 controls, worst severity first (CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL, then any other word), with the tool's remediation link where it gives one, and says how many more were left out.
- **Not set up is no source.** A tool whose integration is not set up or switched on gives no row: its server is not in the catalogue or not enabled, or its answer says `set_up: false`. A tool that is set up but whose read fails reads "not checked: <Vigil's reason>". The reason never quotes the tool's error text.
- **Limits.** Each tool is read inside the read's budget, its call rate and the failed-source skip, as any other source. A failed call puts it on the skip and the keys after it read the same reason. One that outruns the budget reads "<label> did not answer in time".
- **Patterns.** Entity facts reads only literal keys. The weak points list asks a tool with `prefix: true` for a selector whose only `*` is last. With any other tool, that selector reads not checked and names the tool.
- **Classes.** A tool's class is checked as for `kinds` calls. `PUT` refuses a `controls` call naming a tool its server does not list while the server is connected.
- **AWS Security Hub** reads `arn:` keys. Its tool reads one page of up to 100 findings that are failed and active, in workflow NEW or NOTIFIED, with the integration's own credential, and says so beside the count. Its single-control call includes suppressed findings. Each row carries the Security Hub alert's ID, so the weak points list can link the alert's case, and no Security Hub alert counts as another source naming the resource. Its rows say "unverified: not yet run against a real AWS account".
- **Google Security Command Center** reads `gcp_resource:` keys through scc-mcp's `search_findings`: active findings of class MISCONFIGURATION on the resource, one page of up to 50, each finding's `category` as the control ID. Reads are scoped by the card's Organization ID; left blank, SCC refuses the call and the key reads not checked. Its rows carry no alert ID. Its rows say "unverified: not yet run against a real Google Cloud organization". `set_finding_mute` is never bound.

### The `vulnerability` part

A tool bound to `vulnerability_record` answers what one CVE is: data about the flaw from a vulnerability database. It never says which hosts carry the flaw, and nothing branches on it. Its fact read carries a `vulnerability` part, with or without `kinds`. Each call has the shape of one `kinds.<kind>` call, and `{value}` is the CVE ID, which every call must fill.

```yaml
label: Vulnerability-Lookup       # how the answer names the tool
vulnerability:
  calls:
    - args: {vulnerability_id: "{value}", with_kev: false}
      fields:                     # label to path; plain paths and each, as for kinds
        title: title
        description: description
        CVSS score: {path: cvss, each: score}
        references: references
        published: dates.datePublished
  unverified: "unverified: …"    # optional: carried by every answer of the tool
```

Vigil's tool `read_vulnerability_record(cve)` reads it on chat and `/mcp`, and `GET /api/v1/vulnerabilities/{cve}` answers the same over HTTP. All three need `findings.read`. The tool is bound to no capability, so a run holds it only by name.

- **A CVE ID only.** The value must look like `CVE-YYYY-NNNN`, in any case. A GHSA or EUVD ID, or free text, is refused with a message saying so (HTTP 422).
- **One entry per tool, never merged.** Each tool bound to `vulnerability_record` answers under its own label, with `read_at`, the fields its binding lists, and its `unverified` line when it has one. A listed field the answer leaves empty reads "not stated". When every listed field is empty, or the answer says `found: false`, the entry reads "no record of <CVE> at <label>".
- **Not set up.** When no tool is bound, or every bound tool's integration is not set up or switched off, the answer is one line: "the vulnerability lookup is not set up" (`set_up: false`). It is an answer, not a failure.
- **Not checked.** A timeout, a call limit, a refusal, a failed connection, an error answer, or a tool classed reversible or irreversible (or not classed, under a fact read a person wrote) reads "not checked: <Vigil's reason>". The reason never quotes the server's text, and a failed call is never read as "no record": a database must say it knows nothing of a CVE with an answer, not an error. The read uses the entity facts limits: the budget, the call rate and the failed-source skip.
- **Size.** Each text field is cut at 1,500 characters and each list at 15 items of up to 300 characters, and each cut says how much was left out.
- **Nothing is kept.** The answer is not stored, and no trail entry is added: a chat or run call is already journaled.

**VulnMCP** ships one binding: its `get_vulnerability`, under the label Vulnerability-Lookup, behind the **VulnMCP (Vulnerability-Lookup)** card in Threat Intelligence. You run Vulnerability-Lookup and VulnMCP yourself, and the card takes the server's address (`http://` or `https://`) and an optional bearer token. The binding lists the title, description, affected products, CVSS scores, severities and versions, weaknesses (CWE IDs), references, and published and updated dates. It does not list `kev.in_kev`, because VulnMCP answers `false` when its own KEV read fails, so the call passes `with_kev: false`. It does not list `id` or `link` either: VulnMCP fills both for a CVE the database does not know. `create_sighting` is classed irreversible and bound to nothing: chat offers only outside tools classed as reads, so it refuses the call, and no run holds the tool. The other VulnMCP tools are classed `read_unverified`, and none of them is bound.

**Binding another database.** To read a second database beside it, connect that server, then on its lookup tool's row under **Settings › Limits & autonomy** bind it to `vulnerability_record` and write a fact read with a `vulnerability` part like the one above. Name the tool's own argument for the CVE ID, and read the field paths against a real answer from it. Class the tool `read` on the same row, because a fact read a person wrote is never called through a tool nobody has classed. Its answers then show as a second entry under its own label.

## KEV results beside host facts

Each `host:` key also carries its KEV result from Vigil's own store (`core/reporting/kev_hosts.py`): which entries of Vigil's copy of CISA's Known Exploited Vulnerabilities catalog each set-up source last reported on that host. These rows come from no tool binding. They are never written to `entity_facts`, never counted against a limit, and they rank and inform and settle nothing. Only Vigil's copy decides what is KEV; a vendor's own KEV flag is not read.

The store is refreshed daily, on a copy change, when a source's integration is saved, and when the module is switched on. Each source is read with Vigil's own client, filtered server-side to the copy's CVE IDs, inside a 10-minute budget per pass that waits out a stated `Retry-After` / `X-RateLimit-RetryAfter`. A failed or partial read keeps the last complete one; one over 7 days old is not served.

| Source | What is read | Needs |
|---|---|---|
| Wazuh 4.8 or a later 4.x, and 5.x | The indexer's `wazuh-states-vulnerabilities-*` (agent under `agent.*` on 4.x, `wazuh.agent.*` on 5.x). A record under evaluation is kept, labelled "under evaluation in Wazuh". | An indexer user that can read that index. |
| CrowdStrike | Spotlight `combined/vulnerabilities`, `cve.id` in batches plus `status:['open','reopen']`, paged with `after`. A suppressed record is kept, labelled "suppressed in CrowdStrike". An asset Spotlight lists with no sensor is never a host, only counted as not covered by CrowdStrike's sensor. Hosts covered are the sensor hosts CrowdStrike lists. | **Vulnerabilities: Read** and a Spotlight subscription. |
| Microsoft Defender | One advanced-hunting query through Microsoft Graph `runHuntingQuery` over `DeviceTvmSoftwareVulnerabilities`, `CveId in (<copy>)`, one row per onboarded device; above 100,000 onboarded devices, partitioned on a hash of `DeviceId`. Devices not onboarded are only counted. Public cloud only. | The Microsoft Graph application permission **ThreatHunting.Read.All**, admin-consented, and MDE P2 or Defender Vulnerability Management. An install that granted the old `AdvancedQuery.Read.All` must add it. |

A labelled record is shown under its label and never counted as present. Test on each integration adds one optional line: "read <vendor>'s vulnerability records", or "vulnerability read not checked: <reason>". It never fails the check. A 401 or 403 on the read says "<vendor> refused the vulnerability read (<status>): the module licence or the read permission may be missing" (Defender's says "the ThreatHunting.Read.All permission or the module licence may be missing"). Until a run against a real tenant, every CrowdStrike and Defender result says "unverified: not yet run against a real <vendor> tenant".

## Defender blocks without an alert, beside emulated WMI steps

The same Graph permission, **ThreatHunting.Read.All**, serves one more read that
is not an entity fact. For an emulated WMI step (T1047) of a compose run, the
hourly Caught pass reads Defender's PsExec/WMI attack surface reduction rule
from the event data of the step's listed hosts. It reads only `DeviceEvents`
with `AsrPsexecWmiChildProcessBlocked` / `AsrPsexecWmiChildProcessAudited` that
`WmiPrvSE.exe` started, from 7 days and 1 hour before the step through its end.
The rows are kept with the run (`workflow_runs.event_blocks`), never in
`entity_facts` and never as Findings. An audit record never makes a step
prevented: it is only history for whether a program is unusual for the host.

The coverage read says, for each such step, whether this was read and when, or
why not. It never says that nothing was blocked when the read failed. In warn
mode a person can allow the program, and Defender's record may not show it.
Defender lists a repeated block once an hour, and whether that is per device is
unverified, so the operator resets containment and leaves an hour between runs
of the same test. Not covered: other tools and rules (the LSASS rule by name),
engagement steps, alerts already stored, and non-public clouds. Until a run
against a real tenant, every result says "unverified: not yet run against a
real Microsoft Defender tenant". [Emulators](emulators.md#blocks-without-an-alert-defenders-psexecwmi-rule)
has the rules.

## Recommended read-only scopes

Vigil only reads. Give each source a credential that can do nothing else.

| Source | Grant |
|---|---|
| Entra | Microsoft Graph application permissions `User.Read.All` (the user and their manager) and `GroupMember.Read.All` (group names). If `memberOf` is denied, the other fields still come back. Optionally `Application.Read.All` (service principals, their owners, app role assignments and delegated grants, and app registrations); without it, an app identity's key reads as not found and a person's facts are unaffected. Optionally `RoleManagement.Read.Directory` (directory role assignments); without it, `directory roles` is listed under `not read` and the other fields still come back. Optionally `AuditLog.Read.All` plus a Microsoft Entra ID P1 or P2 licence (`signInActivity`); without them `last sign-in` is listed under `not read` and the other fields still come back. The sign-in read is not retried, so a throttled (429) or refused read costs no extra wait. To carry `revoke_grant` ([acts](acts.md)), `aad_revoke_grant` and `aad_restore_grant` also need the write permissions `AppRoleAssignment.ReadWrite.All` (app permissions), `DelegatedPermissionGrant.ReadWrite.All` (delegated grants) and `RoleManagement.ReadWrite.Directory` (directory roles); without one, a revoke or Restore of that shape answers `failed` with Graph's refusal. Hunts, investigations, and chat also hold `aad_get_sign_ins` as `identity_lookup`: it reads a user's sign-ins from v1.0 `auditLogs/signIns`, or an app identity's service-principal and managed-identity sign-ins from the beta endpoint, answering named fields only (time, IP, city and country, app or service principal name and id, resource, status and failure reason, client app and user agent) and never credential fields. It needs the same permission and licence, and is unverified: not yet run against a real Entra tenant. The Day 1 Report's identity section (module `identity`, `integrations.read`) and Test's optional last line also read, with no per-user store: `AuditLog.Read.All` (with an Entra ID P1 or P2 licence) for each admin's MFA registration (`reports/authenticationMethods/userRegistrationDetails`) and every user's `signInActivity`, and `RoleManagement.Read.Directory` for the privileged role definitions and their active and PIM-eligible assignments. `AuditLog.Read.All` also opens every sign-in and directory audit log in the tenant, and `RoleManagement.Read.Directory` every role assignment in it; Vigil's reads use neither beyond those. Without either, that section reads "not checked" naming the read Entra refused, and entity facts is unaffected. Its application identity count (`identity.entra.apps`) needs `Application.Read.All` to page `applications` and `servicePrincipals` with their owners and the dates of their secrets and certificates (never `key`, a hint or a key ID), and `AuditLog.Read.All` for the beta `reports/servicePrincipalSignInActivities` report; refused, that one read leaves only the "unused" condition not checked. Test's last line tries one row of each. Health reads OK again after any successful read Vigil makes from Entra. |
| Okta | An API token of a **Read-only Administrator**. Okta admin roles are not read into live context. The Day 1 Report's identity section (module `identity`, `integrations.read`) and Test's optional last line also read, with no per-user store: the users and groups holding an admin role (`iam/assignees/users`, and each group's roles and members), each admin's factors, and every user's status and `lastLogin`, and for application identities (`identity.okta.apps`) the apps (`api/v1/apps`), API service integrations (`integrations/api/v1/api-services`) and each OAuth client's secrets (`credentials/secrets`, of which only `created` and `status` are used; `credentials/keys` is never read). An SSWS token has no scopes: the Read-only Administrator role covers the apps read; the client secrets and API service integrations reads may need an Application or Super Administrator's role, and without it only the old-credential condition reads "not checked", naming the read. Okta records no owner, last use or secret end date for an app, so those conditions read "not checked". A token that cannot read roles gives "not checked" on the admin count and Vigil never asks for a stronger one; the stale count is unaffected. It stops when `X-Rate-Limit-Remaining` falls below half of the limit, or on a 429, so live lookups keep their share. |
| AWS IAM | The Day 1 Report's identity section (module `identity`, `integrations.read`) reads, with no per-user store: the IAM credential report (key age and last use in one read) and each role's last use, for the application identity count (`identity.aws.apps`). It needs `iam:GenerateCredentialReport`, `iam:GetCredentialReport`, `iam:ListRoles` and `iam:GetRole`; a refusal names the missing action and reads "not checked". IAM records no owner, and access keys have no end date, so those conditions read "not checked". The list is in the AWS console under IAM → Users and IAM → Roles. No secret key or key ID is read. |
| Google Cloud IAM | The Day 1 Report's identity section (module `identity`, `integrations.read`) reads, with no per-key store: the saved service account key's project's service accounts and each one's user-managed keys (creation and expiry only, never key material), and last use from Policy Intelligence's `serviceAccountKeyLastAuthentication` activity, for the application identity count (`identity.gcp.apps`). The key's account needs `iam.serviceAccounts.list`, `iam.serviceAccountKeys.list` and `policyintelligence.activities.query`; a refused last-use read leaves only the "unused" condition not checked. With no service account key saved, every condition reads "not checked". The list is in the Google Cloud console under IAM & Admin → Service accounts. |
| NetBox | An API token with **Write enabled** unchecked, on a user whose permissions allow only the `view` action, on at least sites, devices, virtual machines, prefixes, IP addresses, VLANs, roles and tenants. Test lists one site. |
| Falcon | **Hosts: Read** for host facts, and **Alerts: Read** for alert collection and the credential read. Hosts: Read is also optional for the Day 1 Report's counts of hosts CrowdStrike still lists, and it lets agents search Falcon hosts. Optionally **Vulnerabilities: Read**, with Spotlight, for KEV results (above). |

| Microsoft Defender | The Microsoft Graph application permission **ThreatHunting.Read.All**, admin-consented. It serves the KEV read, the WMI block read, the address read (`mde_address_devices`) and the traffic read (`mde_network_traffic`, [Site traffic](site-traffic.md#microsoft-defender-unverified)) alike, and opens every advanced-hunting table in the tenant; Vigil's reads use only the tables named above. A 401 or 403 on a read says the permission or the licence may be missing. |

For Falcon, that same API client is also the CrowdStrike tool server's credential: agents can call that server's other tools (for example `falcon_search_detects`, which the hunt resolver prefers), and each tool needs its own scope in CrowdStrike and is refused without it.

## How long it is kept

- **Time to live: 24 hours** (`ttl_hours`). Past it a row is not served; the next read fetches it again.
- **Cleanup.** The daemon's daily cleanup sweep deletes rows past their time to live and rows whose case has closed, and writes one `entity_facts.sweep` entry with the counts. Between sweeps an expired row can still be held; the Settings view marks it "expired, next sweep".
- **Row cap: 10,000** (`max_rows`). Past it, the oldest rows go first.

Rows written by triage carry no case. A run on a case reads and writes rows tied to that case (#4742), and the view filters them by the restricted-case rule.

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
