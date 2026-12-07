---
enabled: true
instance_of: http-push
fields:
  title_path: memo
  agents_path: memo
  src_ips_path: src_ip
  max_per_hour: 60
---

Canarytokens, self-hosted (thinkst/canarytokens): each token's alert webhook
points at this source. The token's memo names the agent that holds it, and
becomes the finding's title and its `agent:` key; `src_ip` is kept as its
source IP. Nothing else in the alert is stored. No id or time is mapped: the
token is the same on every read, and Canarytokens' time does not parse.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
docs/http-push.md.
