---
enabled: true
instance_of: http-push
fields:
  title_path: node_id
  time_path: utc_time
  src_ips_path: src_host
  hostnames_path: node_id
  max_per_hour: 60
---

OpenCanary (thinkst/opencanary): its WebhookHandler posts each event here,
with `data` set to the bare string `"%(message)s"` so the event itself is the
body. The node id becomes the title and a `host:` key that names the decoy;
`src_host` is the source address the read hunts. The log type, username,
password, destination address and ports are not mapped, so they are not
stored.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
docs/examples/opencanary.md.
