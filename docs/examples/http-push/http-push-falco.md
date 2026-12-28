---
enabled: true
instance_of: http-push
fields:
  title_path: rule
  rule_path: rule
  description_path: output
  time_path: time
  severity_path: priority
  hostnames_path: hostname
  processes_path: output_fields.proc.exepath
  techniques_path: tags
  namespace_path: output_fields.k8s.ns.name
  pod_path: output_fields.k8s.pod.name
  container_path: output_fields.container.name
  max_per_hour: 600
---

Falco (falcosecurity/falco) with `json_output: true` and `http_output` pointed
at this source. The rule is the title and Falco's output line the description.
The node, the process path, the pod, the container and the workload
(`<namespace>/<pod>`) are kept, and the ATT&CK ids among the rule's tags become
the finding's technique labels. The rule also names the Falco rule the finding
resolves to (its Vigil copy first, else the one library rule with that name),
so Accurate grades it and an emulated step citing it proves it Caught. Only
`Critical` maps to a severity. Every rule's output must carry the four
`output_fields` keys mapped here (null is fine): see docs/runtime-sensors.md.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
docs/http-push.md.
