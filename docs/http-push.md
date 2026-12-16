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
its own page: [`examples/opencanary.md`](examples/opencanary.md).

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

- `fields` holds the map, the cap (`max_per_hour`, default 60) and the
  severity floor (`min_severity`). When present it replaces the source's saved
  settings.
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

| Map field | Fills | |
|---|---|---|
| `id_path` | the finding's external id | Text or a number. |
| `time_path` | its time | An ISO 8601 time. |
| `title_path` | title | Cut to 200 characters. |
| `description_path` | description | Cut to 500 characters. |
| `severity_path` | severity | `low`, `medium`, `high`, `critical`. |
| `agents_path` | `entity_context.agents` | `agent:` keys. |
| `users_path` | `entity_context.users` | `user` keys. |
| `src_ips_path` | `entity_context.src_ips` | |
| `hostnames_path` | `entity_context.hostnames` | |

- **No `id_path`:** the id is the SHA-256 of the whole post. A retried post is
  stored once; two posts that differ anywhere are two findings.
- **No `time_path`:** the time is when Vigil received the post.
- A mapped path that does not resolve, a time that does not parse, or a value
  that is neither text nor a number (an object, where the text sits one key
  deeper) drops the post as `unmapped`.
- A severity outside the four is stored as none, not dropped.
- On the list fields a single value becomes a one-item list.
- Vigil sets `data_source` to the source id, and builds the finding id as
  `push-<label>-<id>`, hashed when it would not fit.

**Nothing the map does not name is stored.** Not the rest of the post, not the
raw body. A decoy's value stays out of Vigil unless you map it in.

## Answers

| Status | When |
|---|---|
| 200 `{"accepted": true, "stored": n, "duplicate": n, "dropped": n}` | The post was read. Each item is stored, a duplicate of one already held, or dropped and counted. |
| 202 `{"accepted": false}` | Every item is over the source's hourly cap. |
| 400 | The body is not JSON. |
| 401 | Wrong secret. |
| 404 | No saved push source by that id. |
| 503 | The source is switched off or has no secret, or Vigil could not store the finding (`"not stored; retry"`). |

**Why the cap answer is a 2xx.** Webhook senders switch a webhook off, or
retry it, on a 4xx or 5xx: Canarytokens disables a token's webhook after a run
of failures. An attacker controls how often a decoy is read, so reads over
the cap must not cost you the webhook. The 202 tells the tool nothing more than
"not accepted", and the drop is counted on Integration Health.

A post the map drops is still a 200, so the tool reports success. After
pointing a tool at a source, trigger it once and check that source's
Integration Health for `unmapped`.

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
