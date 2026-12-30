---
enabled: true
instance_of: http-push
fields:
  id_path: id
  title_path: title
  ticket_path: key
  max_per_hour: 60
---

A Jira automation rule posts one small body when an issue Vigil exported moves
from a finished status to an unfinished one. `key` is the issue key and is
matched against the issues Vigil exported for cases; `title` is a fixed line
naming only the key and the old and new status; `id` is the key plus the time
of the move to the millisecond, so a repeated post is stored once and a second
reopen is a second finding. Nothing else in the post is stored. No severity or
time is mapped and no severity floor is set: the finding takes the priority of
the case that holds the ticket, and its time is when Vigil received the post.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
docs/jira-reopen.md and docs/http-push.md.
