---
enabled: true
instance_of: metrics-endpoint
fields:
  url: http://trapman-metrics.trapman.svc.cluster.local:9598/metrics
  interval_seconds: 60
  metric_names: vector_component_received_events_total,trapman_log_bytes
---

Scrapes Vector's Prometheus exporter (`vector-trapman.yaml`) for Trapman's
file-source line counter (`vector_component_received_events_total`) and
`/data/events.jsonl` size in bytes (`trapman_log_bytes`).

On a single-host deployment, point `url` at Vector's reachable address (for
example `http://vector-trapman:9598/metrics`). Lower `interval_seconds` to `15`
(the minimum) for faster detection. See `docs/examples/trapman.md`.
