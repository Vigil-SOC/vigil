# Reopening an exported Jira issue into Vigil

When a case is closed, Vigil stops reading its Jira issue. If someone then
reopens the issue because the problem is not fixed, Vigil does not learn of it
unless Jira tells it. This recipe has Jira tell it: a Jira automation rule posts
one small body to an [HTTP push source](http-push.md), the body names the
issue, and Vigil opens a new case linked to the closed one and investigates.

Vigil ships no Jira client for this and no rule. You build the rule in Jira;
Vigil reads what it posts. It works on Jira Cloud and on Jira Data Center, and
on Compose and Helm.

## What a reopen does in Vigil

The alert names the issue through the push field `ticket_path`, which Vigil
compares with the issue keys it exported. What it does with a match is in
[HTTP push, "Ticket"](http-push.md#the-field-map); in short:

- It is queued for investigation whatever triage recommended and whatever the
  severity list says, at the priority of the case that holds the ticket.
- It joins the open case that holds the issue, else opens a new case linked to
  the closed one, restricted to the same readers.
- A key Vigil never exported is an ordinary alert.

**Automatic investigation must be on** (Settings › Limits & autonomy). With it
off, no case opens for a reopen; an open case that holds the issue is still
joined.

**The source's limits still apply.** Its hourly cap (`max_per_hour`, default
60) and the queue's expiry apply to a reopen as to any alert, so a reopen over
the cap is not investigated. This recipe sets no severity and no severity
floor, so a floor never drops it.

## The source

Declare it as any push source is declared, from
[`http-push-jirareopen.md`](examples/http-push/http-push-jirareopen.md):

```yaml
fields:
  id_path: id
  title_path: title
  ticket_path: key
  max_per_hour: 60
```

The label after `http-push-` cannot hold a hyphen, hence `jirareopen`. Set its
secret in Settings → Integrations → HTTP Push → Configure, on the instance
`http-push-jirareopen`. The body it reads:

```json
{
  "key": "VIG-12",
  "title": "Jira issue VIG-12 reopened: Done to To Do",
  "id": "VIG-12-20261228143005123"
}
```

- `key` is the issue key. Vigil keeps it as `entity_context.ticket_ref`.
- `title` is fixed text naming only the key and the old and new status.
- `id` is the key plus the time of the status change to the millisecond. Jira
  gives no id for a change. A repeat of the same post is the same id and is
  counted once; a second reopen of the same issue has a later time and is a
  second finding.

**Never send** the issue's own title or description, its comments, or who
reopened it. The map stores only what it names, but a body that carries them
would put a restricted case's wording in front of everyone who can read the
alert.

## The rule in Jira

Create the rule in **Project settings → Automation** (or the global one):

1. **Trigger:** the issue transitioned. Set *From status* to your finished
   statuses and *To status* to your unfinished ones. Moving between two
   finished statuses is not a reopen, and a project with several finished
   statuses needs each pair.
2. **Condition (optional):** leave out the account Vigil uses (below).
3. **Action: Send web request.**
   - URL: `https://<address>/ingest/http-push-jirareopen/<secret>`
   - Method `POST`, header `Content-Type: application/json`
   - Body: *Custom data*:

   ```json
   {
     "key": "{{issue.key}}",
     "title": "Jira issue {{issue.key}} reopened: {{#changelog.status}}{{fromString}}{{/}} to {{issue.status.name}}",
     "id": "{{issue.key}}-{{now.format(\"yyyyMMddHHmmssSSS\")}}"
   }
   ```

   The rule runs at the moment of the move, so `now` to the millisecond is the
   change time (Atlassian gives `now` in UTC). The old status comes from
   `{{changelog.status}}`, which Atlassian documents for a transitioned issue;
   `{{fieldChange}}` is documented only for the *Field value changed* trigger.
   The new status is the issue's status once the move is made. Check the
   rendered body once with a **Log action** after the request, because a smart
   value that renders nothing makes an id that is the key alone, and a second
   reopen would then be counted as a repeat.

Send only that move. A rule that fires on every edit queues every edit of an
exported issue for investigation.

**Which account.** Give Vigil its own Jira account (the one its Jira export
uses). Leave that account out of the rule with a condition on who made the
change only when no person uses the same account too; otherwise that person's
reopens would be hidden without a sign. Vigil's own code changes no issue's
status, so nothing is lost by not leaving it out. By default Jira's rule
ignores changes made by other rules, so Jira's own automation reopens are not
sent; leave that default on.

## Where Jira posts

The push listener is the daemon's webhook port, `DAEMON_WEBHOOK_PORT`, default
**8081** (see [Where the tool posts](http-push.md#where-the-tool-posts)). Jira
Cloud cannot send to 8081, and the secret is in the request, so the operator
puts TLS in front of the listener and gives Jira an `https://` address on a
port Cloud allows (443). Cloud posts from the internet, so the address must be
reachable from it; Data Center posts from your own network and can use an
internal address.

Neither Compose nor the Helm chart does this for you.

**Compose.** The daemon publishes `8081:8081` on every interface
(`infra/docker/docker-compose.yml`). Run a TLS terminating proxy on the host,
or in front of it, that listens on 443 and passes `/ingest/` to
`<daemon-host>:8081`. Keep 8081 itself closed to the internet. The listener's
bind address is `DAEMON_WEBHOOK_BIND_HOST`.

**Helm.** The chart's Ingress routes only to the backend service. The daemon's
webhook port is a `ClusterIP` Service named `<release>-vigil-daemon`, port
`daemon.ports.webhook` (8081). Add your own Ingress, or a TLS load balancer,
for `/ingest/` to that Service. If `networkPolicies.enabled` is on, add the
address your proxy posts from to `networkPolicies.daemon.webhookAllowFrom`,
or the daemon accepts the webhook from pods in the release namespace only.

## Limits

- **A reopen sent while Vigil is unreachable is not seen.** Nothing catches up
  later, because Vigil does not read a closed case's ticket, and no source says
  that Jira sends the request again. Reopening the issue again sends it again.
- **Jira's log can show Success when the rule sent nothing.** Check the
  source's Integration Health in Vigil, not Jira's log, for a post that
  arrived (`unmapped` is the reason to look for first).
- **Jira's plan limits how often rules run.** A reopen over the limit sends
  nothing.
- **Data Center's web request timeout must be over 4 seconds.** Vigil
  answers a post within 4 seconds ([Answers](http-push.md#answers)), so a
  shorter timeout reads a slow answer as a failure. The timeout is the
  automation property `outgoing.webhook.timeout.ms`; Atlassian's
  [configuration properties](https://confluence.atlassian.com/automation/setting-configuration-properties-1026539532.html)
  page for Data Center 11.3 gives its default as 30000 (30 seconds). Older
  versions may differ, so a Jira administrator should read the site's value
  and leave room for your proxy.
- **Some tickets are not recognised.** Vigil keeps only the key of the main
  issue it exported. A ticket filed for a drafted fix, a sub-task, or an issue
  whose key changed when it moved to another project makes an ordinary alert,
  not a reopen.
- **A reopen is not told apart from another message naming the ticket.** An
  alert from any push source whose `ticket_path` names an exported issue is
  treated the same way.
- **A person's reopen is investigated even when it is a housekeeping reopen.**
  One investigation per reopen.

## What was tried

A person tried this on a Jira Cloud site on 2026-12-28, as recorded in
[#7579](https://github.com/Vigil-SOC/vigil/issues/7579); it was not
reproduced when this page was written:

- Reopening an issue set off an automation rule, and the rule's web request was
  sent and answered.
- The rule can leave out one account, and by default ignores changes that other
  rules make.
- Jira gave no id for the change. The issue key with the time of the status
  change, to the millisecond, told two reopens of one issue apart.

**Not tried:** Data Center (its timeout and rule behaviour here come from
Atlassian's documentation), a body of our own sent by Jira, and a failed
request. The smart values above are written from Atlassian's Cloud
documentation and were not run in a rule; they are the part to check first on
your site.

The Vigil side of the page was exercised by posting the example body with
`curl` to the push endpoint on a local stack with automatic investigation on,
not by a Jira rule. With a closed case holding `VIG-12` the first post opened
a new case at the closed case's priority with its own link to `VIG-12`; the
same post again was counted as a duplicate; a post with a later change time was
a second finding and joined that open case; and a key Vigil never exported
(`NOPE-99`) opened no link and joined no case.
