---
decoys:
  - name: trapman-decoy
    kind: network_service
    place: decoy-net               # a zone site/ declares
    reported_by: Trapman bait read # Route 1 (SIEM); switch to http-push-trapman for Route 2
---

Trapman decoy network (`colombo-77/Trapman`) on an internal network segment.
It is declared as one `network_service` decoy because its services have no
fixed list and each leaked credential opens the next service.

Route 1 uses the Elastic Security threshold rule name `Trapman bait read` as
`reported_by`. For Route 2 (no SIEM), set `reported_by: http-push-trapman`.
Do not set `identified_by` when only one Trapman instance reports to a rule
whose alert carries only `source.ip`; if several Trapman instances share
`http-push-trapman`, give each its own fixed `decoy` name and
`identified_by: [host:<name>]`.

See `docs/examples/trapman.md`.
