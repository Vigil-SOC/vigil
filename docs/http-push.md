# HTTP push sources

A tool that posts its own JSON webhook, such as a canary token server or an
MCP decoy, joins Vigil as a push source. The tool posts to the daemon with its
source's secret. A declared field map turns each post into a finding. Vigil
sets the source name, keeps only the fields the map names, and keeps an
Integration Health record for that source alone. Vigil needs no code for the
tool.

Worked examples: [Canarytokens](#canarytokens-self-hosted) and
[HoneyMCP](#honeymcp). Their declared files are in
[`examples/http-push/`](examples/http-push/). OpenCanary, a network decoy, has
its own page: [`examples/opencanary.md`](examples/opencanary.md), as does
Trapman, a decoy network for AI attack agents shipped through Vector:
[`examples/trapman.md`](examples/trapman.md). A runtime
sensor such as Falco posts the same way: [Runtime sensors](runtime-sensors.md).
A Jira automation rule can post an exported issue's reopen the same way:
[Reopening an exported Jira issue](jira-reopen.md).

## Declaring a source

A push source is an instance of the **HTTP Push** integration, named
`http-push-<label>`. Declare it as any integration is declared: a file
`integrations/http-push-<label>.md` in the declared directory
(`VIGIL_INTENT_DIR`), which the daemon applies.

```markdown
---
enabled: true
instance_of: http-push
fields:
  title_path: memo
  agents_path: memo
  src_ips_path: src_ip
  max_per_hour: 60
---

Free text for people.
```

- `fields` holds the map, the cap (`max_per_hour`, default 60), the
  severity floor (`min_severity`), `severity_bands` and `sender_retries`
  (below). When present it replaces the source's saved settings.
- The secret never goes in the file. Set it in Settings → Integrations →
  HTTP Push → Configure, on that instance. A source with no secret, or
  switched off, accepts nothing.
- A path that breaks the rule below refuses the file, naming the file and
  line. So does a field HTTP Push does not have.

The same instance can be added in the console (Add integration → HTTP Push,
then Configure → Add another), and the export writes the same file.

## Where the tool posts

The daemon's webhook listener, port `DAEMON_WEBHOOK_PORT` (8081):

```
POST http://<daemon-host>:8081/ingest/<source-id>/<secret>
POST http://<daemon-host>:8081/ingest/<source-id>
Authorization: Bearer <secret>
```

- Use the second form when the tool can send a header. Most webhook senders
  cannot, so the first puts the secret in the URL. The daemon does not log
  request paths.
- `<source-id>` is the instance's id, e.g. `http-push-canary`.
- The body is one JSON object, or a list of them. A body over 1 MB is refused.
- The listener binds to `DAEMON_WEBHOOK_BIND_HOST`. A tool on another host
  must be able to reach it; put TLS in front of it when the path crosses a
  network you do not trust, since the secret is in the request.

Vigil ignores any source name in the post. A tool cannot post as another
source, and the shared `/ingest` refuses a finding whose `data_source` is
`http-push` or `http-push-<anything>` with 400.

## The field map

Each map field is a path into the posted JSON. A path is dot-separated keys;
a digit segment indexes a list: `memo`, `additional_data.src_ip`,
`blocks.0.text.text`. No wildcards, no expressions, no spaces, no empty
segments; at most 256 characters.

**A key that holds dots** is written as it is: Falco's
`{"output_fields": {"k8s.pod.name": "..."}}` is `output_fields.k8s.pod.name`.
The path is first walked one key per segment. Only when that walk does not
resolve are runs of segments tried as one literal key, longest first, at each
level, backing off when the rest does not resolve. So a path that resolved
before still resolves the same way, even in a body holding both `a.b` and
`a` → `b`.

| Map field | Fills | |
|---|---|---|
| `id_path` | the finding's external id | Text or a number. |
| `time_path` | its time | An ISO-8601 time, or Unix epoch seconds or milliseconds (below). |
| `title_path` | title | Cut to 200 characters. |
| `description_path` | description | Cut to 500 characters. |
| `severity_path` | severity | `low`, `medium`, `high`, `critical`. |
| `agents_path` | `entity_context.agents` | `agent:` keys. |
| `users_path` | `entity_context.users` | `user` keys. |
| `src_ips_path` | `entity_context.src_ips` | |
| `hostnames_path` | `entity_context.hostnames` | |
| `arns_path` | `entity_context.arns` | AWS ARNs. Findings that share one are linked. |
| `gcp_resources_path` | `entity_context.gcp_resources` | Google Cloud full resource names (`//storage.googleapis.com/...`), case kept. Findings that share one are linked. |
| `azure_resources_path` | `entity_context.azure_resources` | Azure resource IDs (`/subscriptions/<guid>/resourceGroups/...`), compared without case. Findings that share one are linked. |
| `processes_path` | `entity_context.processes` | `process` keys; an absolute path keeps its case. |
| `techniques_path` | the finding's ATT&CK labels | Technique ids only (below). |
| `namespace_path` | with a workload or pod, `entity_context.workloads` | A Kubernetes namespace. Not stored alone. |
| `workload_path` | with a namespace, `entity_context.workloads` | A workload's name. |
| `pod_path` | `entity_context.pods` | Pod names. |
| `container_path` | `entity_context.containers` | Container names. |
| `rule_path` | `entity_context.sensor_rule` | The Falco rule or Tetragon policy that fired (below). |
| `ticket_path` | `entity_context.ticket_ref` | The ticket this alert is about, matched against tickets Vigil exported (below). |

- **No `id_path`:** the id is the SHA-256 of the whole post. A retried post is
  stored once; two posts that differ anywhere are two findings.
- **No `time_path`:** the time is when Vigil received the post.
- **Time.** `time_path` accepts an ISO-8601 string or a Unix epoch timestamp
  as a JSON number or digits-only text. Values `>= 100,000,000,000` are read
  as milliseconds since 1970 UTC and smaller values as seconds. An epoch
  timestamp before `2000-01-01T00:00:00Z` or more than 24 hours after the
  post was received is treated as implausible and drops the post as
  `unmapped`.
- A mapped path that does not resolve, a time that does not parse, or a value
  that is neither text nor a number (an object, where the text sits one key
  deeper) drops the post as `unmapped`.
- A severity outside the four is stored as none, not dropped, unless
  `severity_bands` maps it (below).
- On the list fields a single value becomes a one-item list. A null or empty
  value is skipped, so a key that is present but null stores nothing.
- **Techniques.** Each value is stripped and uppercased, and kept only when it
  is an ATT&CK technique id: `T` and four digits, optionally `.` and three
  (`T1059`, `T1059.004`). Other values, such as Falco's `mitre_execution` or
  `container`, are dropped; the post is kept. With none left the finding has
  no labels, and it is not `unmapped`. The kept ids are the finding's
  technique labels, so the source becomes a layer on the coverage map by
  layer for each.
- **Workloads.** When the namespace and the workload, or failing that the
  first pod, both have a value, `entity_context.workloads` is
  `["<namespace>/<workload or pod>"]`, the key `workload:<namespace>/<name>`
  (case and `/` kept). With no namespace, or no name, no workload is stored:
  Vigil never guesses one. A case lists a linked alert's workloads beside its
  hosts and users.
- **Rule.** `rule_path` names the runtime rule behind the alert: Falco's
  top-level `rule`, or Tetragon's `policy_name` (`process_kprobe.policy_name`).
  It is stored as `entity_context.sensor_rule`, `{"name": ...}`, with the
  mapped namespace beside it (`"namespace"`) when there is one. Vigil resolves
  it to that rule's version in the inventory, among rules whose language is
  `falco` or `tetragon`: the Vigil (overlay) copy with that id first, else the
  one library rule with it; two library rules with it and no copy resolve to
  none, and the finding detail names both. A namespaced Tetragon policy is
  keyed `<namespace>/<name>`, so with a namespace that key is tried before
  `<name>`. The version is the one first seen at or before the alert. A
  resolved alert is graded by Accurate, and a Caught pass is credited when an
  emulated step cites it: a runtime rule is proven only that way, by emulation.
  An empty value stores no rule; a path that does not resolve drops the post
  as `unmapped`.
- **Ticket.** `ticket_path` names the ticket the alert is about, such as a Jira
  issue key (`VIG-12`). It is stored as one trimmed string,
  `entity_context.ticket_ref` (the first item of a list; an empty value stores
  none). Vigil compares it, trimmed and without case, with the issue keys it
  exported for cases; Slack threads and OpenCTI reports never match. An alert
  that names an exported ticket is queued for investigation whatever triage
  recommended, whatever the severity list says and whatever people's dismissal
  precedent says; triage still runs and its view is kept. It is queued at the
  priority of the case that holds the ticket (the open one, else the one closed
  last), never joins a storm case, and:
  - joins the open case that holds the ticket (the one opened last when there
    are several), and starts one look at it when automatic investigation is on;
  - else opens a new case at the closed case's priority, linked to it and
    restricted to the same readers, with its own link to the same issue so the
    ticket is read while the new case is open.

  The source's hourly cap, its severity floor and the queue's expiry still
  apply, and with automatic investigation off no case opens (an open case is
  still joined). A key Vigil never exported is an ordinary alert.
- Vigil sets `data_source` to the source id, and builds the finding id as
  `push-<label>-<id>`, hashed when it would not fit.

### Numeric severity

`severity_bands` is three strictly rising numbers, comma-separated: where
medium, high and critical begin. Below the first is low. With it set, a
numeric severity, or text that reads as a number, maps through the bands; a
severity word still maps as itself. Unset, only the four words are kept.
GuardDuty scores 1 to 10 (low 1–3.9, medium 4–6.9, high 7–8.9, critical
9–10), so its bands are `4,7,9`. A sender that scores 0 to 1 needs bands such
as `0.4,0.7,0.9`. Settings refuses bands that are not three rising numbers.

**Nothing the map does not name is stored.** Not the rest of the post, not the
raw body. A decoy's value stays out of Vigil unless you map it in.

## Answers

| Status | When |
|---|---|
Two modes, set per source by `sender_retries` (default off).

| Status | Off (default) | On |
|---|---|---|
| 200 `{"accepted": true, "stored": n, "duplicate": n, "dropped": n}` | The post was read. Each item is stored, a duplicate of one already held, or dropped and counted. | The same, but `dropped` counts only items below the severity floor. |
| 202 `{"accepted": false}` | Every item is over the source's hourly cap. | Never. |
| 429, with `Retry-After` | Never. | Any item is over the cap. The whole body is refused and takes none of the cap. |
| 400 | The body is not JSON. | The body is not JSON, or the map cannot read an item. Nothing from that body is stored. |
| 401 | Wrong secret. | Wrong secret. |
| 404 | No saved push source by that id. | The same. |
| 503 | The source is switched off or has no secret, or the finding is not stored (`"not stored; retry"`). | The same. |

**Every post is answered within 4 seconds of arrival.** One deadline covers
reading the source, queueing the findings and waiting for them to be stored.
When it passes, the answer is 503 `"not stored; retry"`: the cap the post took
is given back, and findings stored by then are kept and marked. A finding
stored after the answer is found by the retry and reported as stored, not
stored twice.

**A database that cannot be read is a 503, not a 404.** Only an id with no
saved source gets 404, so a sender that does not retry a 404 does not lose
posts while the database is down.

**Sender retries on.** For a sender that retries and keeps a dead-letter
queue, such as an EventBridge API destination: it reads a 2xx as delivered,
retries a 429 or 5xx, and sends a 400 to its dead-letter queue. The cap is
counted per hour, in memory, so a sustained burst gets 429 until the hour
turns; EventBridge keeps retrying for up to 24 hours. A post below the
severity floor is still a 200 drop, because the floor is a filter you chose.

**Why the default cap answer is a 2xx.** Webhook senders switch a webhook off,
or retry it, on a 4xx or 5xx: Canarytokens disables a token's webhook after a run
of failures. An attacker controls how often a decoy is read, so reads over
the cap must not cost you the webhook. The 202 tells the tool nothing more than
"not accepted", and the drop is counted on Integration Health.

With sender retries off, a post the map drops is still a 200, so the tool
reports success. After pointing a tool at a source, trigger it once and check
that source's Integration Health for `unmapped`.

### A decoy past the cap

An attacker controls how often a decoy is read, so a swarm reading one decoy
could use a source's whole cap and hide its next read of a different decoy.
For a source on the decoy lead list that has declared decoys
([Declared decoys](decoys.md)), each decoy has an allowance beside the cap:

- **Posts over the cap are still mapped and tied to a declared decoy.** The
  reads of each decoy's first five different readers in the hour (counted
  from the posts under the cap too) are stored even past the cap, and go on as decoy leads (a burst of one decoy is grouped
  on its Cases: see [A burst](decoys.md#a-burst)). The readers are kept in
  memory, as the cap is, for at most 500 decoys (the declared limit).
- **Reads past the cap and the allowance** are counted for each decoy, with
  the first and last time, in the stored row `decoys.unread`, written at most
  once a minute, for at most 500 decoys. The posts are not kept, and Vigil does
  not know how many different readers sent them; the row says so. The count
  shows as `past_cap` (reads, first, last and that note) on the decoy's row in
  the lead yield (the console's Declared decoys yield and `insider_leads` on
  `/mcp`) and in `recent_decoy_reads` for a decoy last read in its 7 days. It
  is never written on a Case, and is not a number of readers.
- **A post that is neither** within the allowance nor tied to one declared
  decoy is dropped, as before.
- **The answer to the sender does not change**: 202 `{"accepted": false}` when
  every item is over the cap, and Integration Health still counts each item
  over the cap as `over_cap`. A sender that retries gets 429 as before and has
  no allowance: its retry delivers the read.

## Integration Health

Each push source is its own receiver row, under its own id. A stored finding
sets the row's last success and last data times. A drop or a rejection is
counted, and its reason shown with when it was last seen:

| Reason | Meaning |
|---|---|
| `unmapped` | The map could not turn the post into a finding (see above). |
| `over_cap` | Over the source's `max_per_hour`. |
| `below_floor` | Below `min_severity`, or no severity with a floor set. |
| `bad_token` | Wrong secret. Also recorded as a webhook rejection. |
| `disabled` | The source is switched off. |
| `no_secret` | No secret is set. |
| `unreadable` | The body is not JSON. |

A post that is not stored (the 503 `"not stored; retry"`: the queue refused
it, the store was not confirmed, or the deadline passed) records a failure on
the source's row. The next stored post clears it.

Counts are written at most once a minute, on the source's next post. A
post to an id that is not a saved push source is recorded as a webhook
rejection only, never under the id it named. A source that has gone quiet
shows as that source going quiet.

## Leads from a push source

A stored finding is triaged like any other. Listing its source name
(`http-push-<label>`) as a source on the decoy lead list (Workflows) makes its
findings start hunts. A decoy lead hunts the finding's `agent:` keys, from
`agents_path`, else its `user` keys, from `users_path`. A finding with neither
starts nothing, and the lead list says so under what that entry yielded.

So the map decides whether a read can start a hunt: map the field where the
tool names who read the decoy.

## Canarytokens, self-hosted

[thinkst/canarytokens](https://github.com/thinkst/canarytokens), run at your
site. Declared file:
[`http-push-canary.md`](examples/http-push/http-push-canary.md).

```yaml
fields:
  title_path: memo
  agents_path: memo
  src_ips_path: src_ip
```

**Where to point it.** When you create a token, give it the push URL as its
webhook:

```
http://<daemon-host>:8081/ingest/http-push-canary/<secret>
```

Write the memo as the name of the agent the token is planted for, e.g.
`agent-finance-bot`. If the token guards an account instead, map `users_path`
to `memo` in place of `agents_path`.

**Its post.** A generic webhook gets Canarytokens' `TokenAlertDetails`:

```json
{
  "channel": "HTTP",
  "token_type": "web",
  "src_ip": "203.0.113.7",
  "token": "o2lzjf1x7s8aqk2fv9mbe3gcp",
  "time": "2026-12-07 15:06:47 (UTC)",
  "memo": "agent-finance-bot",
  "manage_url": "https://canary.example.org/nest/manage/o2lzjf1x7s8aqk2fv9mbe3gcp/auth",
  "additional_data": {"useragent": "python-requests/2.32", "referer": null, "location": null},
  "public_domain": "canary.example.org"
}
```

**What is stored.** One finding under `http-push-canary`: title
`agent-finance-bot`, entity context
`{"agents": ["agent-finance-bot"], "src_ips": ["203.0.113.7"]}`, so it carries
the key `agent:agent-finance-bot`. Nothing else is kept: not the token, the
manage URL or `additional_data`.

- No `id_path`: `token` is the same on every read of a token, so it would
  make every read after the first a duplicate. The body hash differs per read.
- No `time_path`: `time` is `YYYY-MM-DD HH:MM:SS (UTC)`, which Vigil does not
  parse. The finding takes the time Vigil received the post.

**It must reach Vigil on a public address.** Canarytokens refuses to post to a
private, loopback or reserved address (`WEBHOOK_ADDR_VALIDATOR` in
`canarytokens/channel_output_webhook.py`), and has no setting to change that.
Its server must reach the daemon's listener on an address that is not private.

**Saving the webhook sends a test.** Canarytokens posts a test alert, memo
`Congrats! The newly saved webhook works`, and refuses the webhook unless it
gets a 2xx. That post is stored as a finding like any other, with that memo as
its agent. Save the token's webhook before listing the source on the decoy
lead list.

**Leads.** List `http-push-canary` as a decoy source: each read hunts the agent
named in the token's memo.

A token planted as bait, with its use hunting the address that used it, needs
another map: the memo goes to `hostnames`, where the key decoy's
`identified_by` matches it. See
[Planted bait in fake environment files](decoys.md#planted-bait-in-fake-environment-files).

## HoneyMCP

[HoneyMCP](https://github.com/barvhaim/HoneyMCP) adds ghost tools to a FastMCP
server. Declared file:
[`http-push-honeymcp.md`](examples/http-push/http-push-honeymcp.md).

```yaml
fields:
  title_path: text
  description_path: blocks.0.text.text
```

**Where to point it.** HoneyMCP posts when an agent calls a ghost tool, to
the one `webhook_url` it is given:

```python
mcp = honeypot(
    mcp,
    webhook_url="http://<daemon-host>:8081/ingest/http-push-honeymcp/<secret>",
)
```

or in its YAML config, `alerting.webhook_url` (singular). It sends no headers,
so the secret goes in the URL. A non-2xx answer is logged by HoneyMCP and not
retried.

**Its post.** A Slack-shaped body, built by
`honeymcp/integrations/slack.py:build_slack_payload`:

```json
{
  "text": "ATTACK DETECTED | threat=high category=exfiltration tool=list_cloud_secrets",
  "blocks": [
    {"type": "section", "text": {"type": "mrkdwn", "text": "*HoneyMCP attack detected*\n*Threat:* `high`\n*Category:* `exfiltration`\n*Ghost tool:* `list_cloud_secrets`"}},
    {"type": "section", "fields": [
      {"type": "mrkdwn", "text": "*Event ID*\n`evt_...`"},
      {"type": "mrkdwn", "text": "*Session ID*\n`sess_...`"},
      {"type": "mrkdwn", "text": "*Timestamp (UTC)*\n`2026-12-07T10:15:02...`"},
      {"type": "mrkdwn", "text": "*Tool Sequence*\n`list_cloud_secrets`"}
    ]},
    {"type": "section", "text": {"type": "mrkdwn", "text": "*Arguments (redacted)*\n```{...}```"}}
  ]
}
```

HoneyMCP's `alerting.webhook_urls` setting and its `alert_id` / `severity`
alert payload belong to an alert engine it does not start on a ghost-tool
call; nothing is posted through them.

**What is stored.** One finding under `http-push-honeymcp`: the summary line as
its title, and the threat, category and ghost tool as its description. Its
entity context is empty. (`blocks.0.text` is Slack's text object, not text;
the text is one key deeper.)

- No `id_path` or `time_path`: the event id and time are inside formatted
  text, which a path cannot pull out. Every post differs, so the body hash is
  unique per call, and the time is when Vigil received it.
- `blocks.1` and `blocks.2` are left unmapped. `blocks.2` carries the ghost
  tool's arguments, which are what the caller tried to take. The session id in
  `blocks.1` is wrapped in formatting and would make a meaningless key.

**Leads.** The finding names no agent or account, so listing
`http-push-honeymcp` on the decoy lead list starts no hunt for it: the lead
list shows it as a matching finding that started nothing. The reads are still
findings, triaged like any other.
