---
enabled: true
instance_of: http-push
fields:
  id_path: id
  title_path: title
  ticket_path: ticket
  max_per_hour: 60
---

A Jira automation rule that sends a web request when an issue moves from a
finished status to an unfinished one. The body is a fixed one: the issue key
(`ticket`, which Vigil compares with the issues it exported), an id made from
the key and the time of the status change to the millisecond (`id`, so a repeat
is stored once and a second reopen is a second finding), and a title naming
only the key and the old and new status. No severity is mapped, so set no
severity floor. Nothing else is stored: not the issue's own title or text, and
not who reopened it. See docs/jira-reopen.md.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
docs/http-push.md.
