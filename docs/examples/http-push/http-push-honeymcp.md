---
enabled: true
instance_of: http-push
fields:
  title_path: text
  description_path: blocks.0.text.text
  max_per_hour: 60
---

HoneyMCP (ghost tools for FastMCP): `honeypot(mcp, webhook_url=...)` posts
here when an agent calls a ghost tool. The summary line becomes the title and
the threat, category and ghost tool the description. The tool's arguments and
the session id are not mapped, so they are not stored. The finding names no
agent or account, so listing this source on the decoy lead list starts no hunt.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
docs/http-push.md.
