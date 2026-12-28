---
enabled: true
instance_of: http-push
fields:
  title_path: process_kprobe.policy_name
  rule_path: process_kprobe.policy_name
  time_path: time
  hostnames_path: node_name
  processes_path: process_kprobe.process.binary
  namespace_path: process_kprobe.process.pod.namespace
  workload_path: process_kprobe.process.pod.workload
  pod_path: process_kprobe.process.pod.name
  container_path: process_kprobe.process.pod.container.name
  max_per_hour: 600
---

Tetragon (cilium/tetragon) `process_kprobe` events from one policy, posted by a
log forwarder that tails Tetragon's JSON lines (Tetragon sends no webhooks).
The policy is the title and names the TracingPolicy the finding resolves to.
The node, the process binary, the pod, the container and the workload
(`<namespace>/<workload>`, the key `contain_workload` takes) are kept. Forward
only the policy's events from a pod, so each mapped path resolves: see
docs/runtime-sensors.md.

The secret is set in Settings → Integrations → HTTP Push → Configure. See
docs/http-push.md.
