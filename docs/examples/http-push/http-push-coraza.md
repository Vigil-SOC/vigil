---
enabled: true
instance_of: http-push
fields:
  id_path: transaction.id
  title_path: messages.0.message
  rule_path: messages.0.data.id
  hostnames_path: transaction.server_id
  src_ips_path: transaction.client_ip
  max_per_hour: 600
---

Coraza (coraza-caddy) audit records, posted by the engine's own HTTPS audit
writer (`SecAuditLogType HTTPS`, `SecAuditLogFormat JSON`,
`SecAuditEngine RelevantOnly`, `SecAuditLogParts ABKZ`) from the `coraza_waf`
handler that holds only the rules Vigil observes. The matched rule's id is
`rule_path`, so the finding resolves to the SecLang rule; its message is the
title. The host (`server_id`, the request's host without a port) and the
client address are kept. Part K is needed: without it the record carries no
rule id. See docs/coraza.md.

The secret is set in Settings → Integrations → HTTP Push → Configure, and
goes in the `SecAuditLog` URL. See docs/http-push.md.
