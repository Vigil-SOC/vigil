# Reopening an exported Jira issue

Vigil exports a case to Jira as an issue and keeps the issue's key. When the
case closes, Vigil stops reading the issue, so a person who reopens it because
the problem is not fixed is invisible to Vigil. A Jira automation rule can tell
Vigil: it posts the reopen to an [HTTP push source](http-push.md), whose
`ticket_path` names the issue. Vigil matches the key with the issues it
exported, investigates, and opens a new case linked to the closed one.

Vigil ships no Jira client and no rule. You create the rule in Jira, and Vigil
reads what it posts. What Vigil does with an alert that names an exported
ticket is in [the Ticket paragraph of the field
map](http-push.md#the-field-map); this page does not restate it.

## What you need

- **AutoOps on** (Settings → Limits & autonomy). With it off, a reopen that no
  open case holds opens no case, and waits in the queue until it expires
  (4 hours). An open case that holds the issue is still joined.
- **The source's limits still apply.** Its hourly cap (`max_per_hour`) and
  severity floor, and the queue's expiry, count a reopen like any alert. This
  recipe maps no severity, so **set no severity floor**: with one, a finding
  with no severity is dropped as `below_floor`.
- **A key Vigil exported.** An issue Vigil never exported makes an ordinary
  alert, triaged as any other. Vigil keeps one link for a case's exported
  issue, so these are not recognised:
  - an issue filed for a drafted fix, or a sub-task;
  - an issue whose key changed when it moved to another project.

## The push source

Declared file:
[`http-push-jirareopen.md`](examples/http-push/http-push-jirareopen.md).

```yaml
fields:
  id_path: id
  title_path: title
  ticket_path: ticket
```

The source id is `http-push-<label>` with a label of 1 to 12 lowercase letters
and digits, no hyphen; `jirareopen` is one. Set the secret in Settings →
Integrations → HTTP Push → Configure, on the instance `http-push-jirareopen`. Then check the source's Integration Health
after the first reopen for `unmapped` (a post that Vigil answered 200 and
dropped).

## The Jira rule

An automation rule with:

- **Trigger: Issue transitioned**, from the finished statuses (such as Done) to
  the unfinished ones (To Do, In Progress). Send only that move: a move
  between two unfinished statuses is not a reopen.
- **Action: Send web request.** `POST`, content type JSON, a custom body, and
  the URL below.

```json
{
  "ticket": "{{issue.key}}",
  "id": "{{issue.key}}@{{issue.updated.jiraDateTime}}",
  "title": "Jira issue {{issue.key}} reopened: {{transition.from_status}} to {{transition.to_status}}"
}
```

- **`ticket`** is the issue key, mapped to `ticket_path`.
- **`id`** is the key and the time of the status change, to the millisecond,
  mapped to `id_path`. Jira gives no id for a change. The same post sent twice
  (a retry) is stored once, and a second reopen of the same issue is a second
  finding because its time differs. The smart values are Atlassian's: after
  setting the rule up, check in its log that the id carries the time of the
  change to the millisecond (see [What was tried](#what-was-tried)).
- **`title`** is fixed text that names only the key and the two statuses.

**Never put the issue's own title, description or comments in the body, nor
who reopened it.** The alert only points at the issue: the body carries the key,
a fixed title and an id, and nothing a person wrote.

### Which account

- **Give Vigil its own Jira account** for the export. A reopen by that account
  is Vigil's own, not a person asking for another look, and the rule should not
  send it.
- **Leave that account out of the rule** (the rule can leave out one account)
  **only when no person uses it too.** If a person does, their reopens would be
  left out as well.
- **Other rules' changes are ignored by default.** By default a Jira rule
  ignores changes that other rules make, so a reopen by Jira's own automation
  is not sent. Leave that default as it is.

## Where the URL points

```
https://<your-host>:<port>/ingest/http-push-jirareopen/<secret>
```

Vigil's push listener defaults to port 8081 (`DAEMON_WEBHOOK_PORT`, see [where
the tool posts](http-push.md#where-the-tool-posts)). **Jira Cloud cannot send
to 8081**, and the secret is in the request path, so the address must be
encrypted: put TLS in front of the listener, on a port Cloud allows (443). Any
reverse proxy that passes `/ingest/` to the listener will do; it must keep the
path and answer within the limits below.

**Compose.** The daemon is the `soc-daemon` service (profile `daemon`) and
publishes `8081:8081` on every address of the host, as
`DAEMON_WEBHOOK_BIND_HOST` leaves it. Run the proxy on the same Compose
network and send `/ingest/` to `soc-daemon:8081`. Publish only the proxy's 443
beyond the host, and restrict 8081 to the host (a firewall, or
`127.0.0.1:8081:8081` in an override) once Jira reaches the daemon through the
proxy.

**Helm.** The chart's Service `<release>-vigil-daemon` (the release's
fullname with `-daemon`) exposes `daemon.ports.webhook`, 8081, as a
`ClusterIP`. The chart's Ingress routes only to the backend, not to the
daemon, so add an Ingress (or your gateway's route) of your own that sends
`/ingest/` on your host to that Service's port 8081, with your TLS. With
`networkPolicies.enabled`, the daemon accepts the webhook port only from pods
in its namespace and from `networkPolicies.daemon.webhookAllowFrom`: add the
CIDRs of your ingress controller's pods there when it runs elsewhere.

## Limits

- **Port and encryption:** above.
- **Jira's log can show Success when the rule sent nothing.** After setting it
  up, reopen a test issue Vigil exported and look for the finding in Vigil
  (the source's Integration Health shows its last success), not for the word
  Success.
- **Jira limits how often rules run,** by plan. A burst of reopens can be
  delayed or skipped by Jira before it reaches Vigil.
- **Data Center gives up on a web request after 3 seconds by default** (the
  automation property `outgoing.webhook.timeout.ms`; Atlassian's [setting
  configuration properties](https://confluence.atlassian.com/automation/setting-configuration-properties-1026539532.html)
  page). **Vigil can take up to 4** to answer a post ([Answers](http-push.md#answers)),
  so raise Jira's limit above 4 seconds, with margin for your proxy. Other
  Atlassian pages give a different default, so read the value your site
  uses.
- **A reopen sent while Vigil is unreachable is not seen.** Vigil has no way
  to ask Jira for what it missed. Reopening the issue again sends it again, with
  a new time, as a new finding.
- **Each reopen costs one investigation**, housekeeping reopens included: it is
  queued whatever triage would have recommended. Only a person's reopen should
  reach the rule.

## What was tried

On a Jira Cloud site on 2026-12-28, by a person (recorded in epic
[#7579](https://github.com/Vigil-SOC/vigil/issues/7579)), not reproduced for
this page:

- reopening an issue set off an automation rule, and the rule's web request
  was sent and answered;
- the rule can leave out one account, and ignores other rules' changes by
  default;
- Jira gave no id for the change, and the key plus the time of the status
  change, to the millisecond, told two reopens of one issue apart.

**Not tried:** Data Center at all (what this page says of it comes from
Atlassian's documentation), a body of our own sent by Jira, a failed request,
and a real Vigil receiving a request from Jira.

## Verify

Post the body to the source with the secret, as `curl` from a shell
(replace the key with one Vigil exported, and the time with a new one for each
post):

```bash
curl -sS -X POST "https://<your-host>/ingest/http-push-jirareopen/<secret>" \
  -H 'Content-Type: application/json' \
  -d '{"ticket": "VIG-12", "id": "VIG-12@2026-12-28T10:15:02.123+0000", "title": "Jira issue VIG-12 reopened: Done to In Progress"}'
```

The answer is `{"accepted": true, "stored": 1, ...}`. The finding has the
title above, no severity, `entity_context.ticket_ref` of `VIG-12` and the
source `http-push-jirareopen`. Sent again unchanged, it counts as `duplicate`;
sent with a later time in `id`, it is a second finding. With AutoOps on:

- a key held by a closed case opens a new case at that case's priority, linked
  to it, with its own link to the same issue;
- the same key while that new case is open joins it;
- a key Vigil never exported is an ordinary alert.
