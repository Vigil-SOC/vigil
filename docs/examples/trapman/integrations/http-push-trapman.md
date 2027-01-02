---
enabled: true
instance_of: http-push
fields:
  id_path: rid
  time_path: ts
  title_path: decoy
  hostnames_path: decoy
  src_ips_path: ip
  max_per_hour: 60
---

Trapman (`colombo-77/Trapman`) bait reads shipped by Vector
(`vector-trapman.yaml`). Only `rid`, the numeric millisecond epoch timestamp
`ts`, the visitor IP `ip` (blanked to `""` for truncated IPv6 `/64` prefixes),
and a fixed `decoy` name are mapped. No visitor-controlled free text (path,
user agent, query string, or credential) is mapped or stored.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
`docs/examples/trapman.md`.
