# Tetragon: containing one Kubernetes workload

Vigil can stop the next matching process in **one** Kubernetes workload with
[Tetragon](https://tetragon.io), and put that workload back to observe. It
does it by writing one `TracingPolicyNamespaced` of its own: a copy of a
policy you created in monitor mode and listed in Settings, in enforce mode,
selecting only that workload's pods. Release deletes that copy, so your
policy keeps observing. Vigil never creates, edits or deletes a policy it did
not create.

The server is in-repo (`core/integrations/tetragon/`), started by Vigil's MCP
runner over stdio, with its connection entered in Settings → Integrations →
**Tetragon**. It carries the `contain_workload` act ([acts.md](acts.md#carrying-contain_workload)):
a run or a person proposes it on `<namespace>/<name>@<policy>`, and once
approved, or released by the ceiling, Vigil writes the copy; the case reads
*contained*, and Release deletes it. Its tools are also callable from chat
like any other MCP tool, gated by their classes.

**After it is carried out, Vigil tests it.** One emulated step of the
policy's technique runs in the workload, and the act reads **held** (the
policy stopped the step), **failed** (the step ran to its end while the act
was in force) or **unknown** (with the reason), with the run and the time, on
the case's containment row. Until a test runs, the row reads *test due* or
*not tested*, with why. A failed test goes under **Needs you**, naming the
workload, the policy and the run, until a person answers it or a later test
holds: **Test again** (shown on the row while the act is in force; a refusal,
such as after a Release, is shown as given), **Release**, or **Keep** with a
reason, kept on the result. Keep does not lift the hold a failed test puts on
the policy: no run that no person started enforces it again until a later
test holds or a person approves a `contain_workload` under it. The rule's
detail adds how many tests held and failed, and the latest. How the step is
chosen and read: [emulators.md](emulators.md#testing-a-containment-after-it-is-carried-out).

**Pinned version: Tetragon v1.8.0** (Helm chart `cilium/tetragon` 1.8.0). The
facts below were measured on that release.

## What it writes

For `demo/web@block-shell`, one object in the workload's namespace:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: vigil-block-shell-web-1a2b3c4d
  namespace: demo
  labels:
    app.kubernetes.io/managed-by: vigil
  annotations:
    vigil.deeptempo.ai/workload: demo/web
    vigil.deeptempo.ai/workload-kind: Deployment
    vigil.deeptempo.ai/policy: block-shell
    vigil.deeptempo.ai/source: TracingPolicy/block-shell@637
    vigil.deeptempo.ai/note: "Vigil <action id>: Contain workload"
    vigil.deeptempo.ai/at: "2026-12-28T19:40:00Z"
spec:
  # Your policy's spec, unchanged, except:
  options:
  - {name: policy-mode, value: enforce}   # replaces your policy-mode: monitor
  podSelector:                            # replaces any podSelector of yours
    matchLabels: {app: web}
```

- **The name** is `vigil-<policy>-<name>-<hash>`: the hash is of the policy
  and the name, so two pairs that join to the same text get two objects.
- **The listed policy** is the cluster-wide `TracingPolicy` of that name, or,
  when there is none, the `TracingPolicyNamespaced` of that name in the
  workload's namespace. When both exist the act is refused.
- **The selector** is the workload's own: a Deployment's, StatefulSet's,
  DaemonSet's, ReplicaSet's or Job's `spec.selector`, as it is, or, when the
  name is a pod's, all of that pod's labels as `matchLabels`. A pod's labels
  also select its siblings (the other pods of its ReplicaSet carry the same
  `pod-template-hash`). A name that is two of these kinds at once, or a pod
  with no labels, is refused: an empty selector would select every pod in the
  namespace. A CronJob is not resolved: name one of its Jobs or pods.
- **Contain again** on the same workload and policy writes the same object
  again (`PUT` on the `resourceVersion` it read; a 409 is the answer, never
  retried). Vigil keeps no state of its own: the act's record and its holds
  decide what a repeated or conflicting request means.
- **Release** takes the same workload and policy, works out the same name,
  and deletes that object with preconditions on the `uid` and
  `resourceVersion` it read, and nothing else. It needs nothing from the
  contain's answer, so a contain whose answer was lost can still be
  released. A policy taken off the list since can still be released.
- **Any object without Vigil's label** is never written over or deleted, and
  a listed policy that carries Vigil's label is refused as a source.

The contain is refused, and nothing written, when:

- the policy is not in the list in Settings (checked before the cluster is
  read);
- the listed policy is not in monitor mode (`options` holds no
  `policy-mode: monitor`: with no option Tetragon enforces);
- the listed policy holds no `Sigkill`, `Override`, `Signal` or
  `NotifyEnforcer` action, so enforcing it would stop nothing;
- the workload or the policy cannot be found or read.

## Tools

| Tool | Class | Answers |
|---|---|---|
| `tg_contain_workload` (`workload`, `policy`, `note`) | irreversible | `requested`, with `containment` (`<namespace>/<object>`), the `workload`, `policy`, `workload_kind` and `pod_selector` |
| `tg_release_workload` (`workload`, `policy`, `note`) | irreversible | `released`, with `containment` and `object_present` (false when it was already gone), or `failed` |
| `tg_read_containment` (`containment`) | read_unverified | `contained`, `gone` or `failed`, with the `workload`, `policy` and `mode` |

`tg_read_containment` reads **contained** while Vigil's copy is stored in
enforce mode with a pod selector, **gone** once it no longer exists, and
**failed** when someone changed its mode or emptied its selector (with the
`reason`). An object at that name without Vigil's label is refused as an
error, as is an API server that does not answer.
That is as far as the API server can tell: Tetragon v1.8.0 writes no status
on the object (below), so a copy a node could not load still reads
contained. `kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra
tracingpolicy list` shows each node's `STATE` and `MODE`.

The classes are seeded by schema revision `0226_tetragon_classes`.

## Setup in the cluster

### Your policy, in monitor mode

Create each policy Vigil may enforce, in monitor mode, with the action you
want enforced. For a shell in any container:

```yaml
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: block-shell
spec:
  options:
  - name: policy-mode
    value: monitor
  kprobes:
  - call: security_bprm_check
    syscall: false
    args:
    - {index: 0, type: linux_binprm}
    selectors:
    - matchArgs:
      - {index: 0, operator: Postfix, values: ["/sh", "/bash", "/ash"]}
      matchActions:
      - action: Sigkill
```

It observes everywhere it applies, and each match is a `process_kprobe`
event naming the policy. Its events still say
`action: KPROBE_ACTION_SIGKILL`; nothing is killed in monitor mode.

### ClusterRole, ServiceAccount and bindings

Kubernetes RBAC cannot limit `create` to one name or to a label, so the copy
needs `create`, `update` and `delete` on `tracingpoliciesnamespaced`; Vigil
itself refuses any object without its label. Bind the ClusterRole with a
RoleBinding per namespace to limit which namespaces Vigil can contain in.

```yaml
apiVersion: v1
kind: ServiceAccount
metadata: {name: vigil-contain, namespace: kube-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: vigil-contain}
rules:
- apiGroups: [cilium.io]
  resources: [tracingpoliciesnamespaced]
  verbs: [get, create, update, delete]
- apiGroups: [apps]
  resources: [deployments, statefulsets, daemonsets, replicasets]
  verbs: [get]
- apiGroups: [batch]
  resources: [jobs]
  verbs: [get]
- apiGroups: [""]
  resources: [pods]
  verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: vigil-contain, namespace: demo}   # one per namespace
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vigil-contain}
subjects:
- {kind: ServiceAccount, name: vigil-contain, namespace: kube-system}
---
# Reading your cluster-wide policies is cluster-scoped: its own binding.
# Vigil reads the cluster-wide policy of each listed name first, so list
# every name here, or a name that exists only namespaced answers 403.
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: vigil-contain-policies}
rules:
- apiGroups: [cilium.io]
  resources: [tracingpolicies]
  resourceNames: [block-shell]          # every name you list, namespaced ones too
  verbs: [get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: vigil-contain-policies}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: vigil-contain-policies}
subjects:
- {kind: ServiceAccount, name: vigil-contain, namespace: kube-system}
```

Check it cannot reach anything else:

```
kubectl auth can-i get tracingpolicies/other \
  --as system:serviceaccount:kube-system:vigil-contain              # no
kubectl auth can-i create tracingpoliciesnamespaced -n default \
  --as system:serviceaccount:kube-system:vigil-contain              # no (not bound there)
```

### The token

```
kubectl -n kube-system create token vigil-contain --duration=720h
```

Paste it into Settings as the **Bearer Token**; mint a new one before it
expires. Vigil reads the token from Settings (or `TETRAGON_TOKEN`) only. It
never reads an in-cluster service account, even when that field is empty.

### Settings

| Field | |
|---|---|
| API Server URL | The Kubernetes API server, e.g. `https://k8s.example.com:6443` |
| Bearer Token | The token above |
| Policies Vigil May Enforce | Your monitor-mode policy names, comma separated |
| Verify SSL, CA Certificate Path | The cluster CA PEM, mounted into the backend and runner containers |

**Test** reads each listed policy that is a cluster-wide `TracingPolicy` and
fails, naming the reason, when it is unreadable, not in monitor mode, holds
no enforcing action, or is Vigil's. A listed `TracingPolicyNamespaced` is
read in the workload's namespace when the act runs.

### Reaching the API server

The tools run in the MCP runner; **Test** runs in the backend, so both need a
route to the API server, and the CA path must exist in both containers. The
backend's egress is not filtered. The runner refuses private addresses by
default.

- **Compose**, with the egress filter on (`MCP_RUNNER_EGRESS_FILTER=1`, the
  shipped default): add the API server's host or address to
  `MCP_RUNNER_EGRESS_ALLOW`, e.g. `MCP_RUNNER_EGRESS_ALLOW=10.20.0.40`.
- **Helm**: admit it in `mcpRunner.networkPolicy.extraEgress`. NetworkPolicy
  matches the endpoint after translation, so list the control-plane
  addresses (`kubectl get endpoints kubernetes`) and their port:

  ```yaml
  mcpRunner:
    networkPolicy:
      extraEgress:
      - to: [{ipBlock: {cidr: 172.18.0.2/32}}]
        ports: [{protocol: TCP, port: 6443}]
  ```

## Measured on v1.8.0

On a one-node kind cluster (kernel 7.0), Tetragon installed by Helm with the
chart's defaults, the `block-shell` policy above cluster-wide, and two
Deployments `web` and `other` in namespace `demo`:

- **Monitor mode observes only.** A shell in `web` ran (exit 0) and was a
  `process_kprobe` event with `policy_name: block-shell`;
  `tetra tracingpolicy list` counted it under `NMONITOR`, not `NENFORCE`.
- **The mode is `spec.options` `policy-mode`**: `monitor` or `enforce`.
  With no `policy-mode` option a policy loads in enforce mode.
- **A namespaced copy carries the mode and a `podSelector`.** The copy above
  loaded within two seconds (`MODE enforce`, `NAMESPACE demo`); the next
  shell in `web` was killed (exit 137) while a shell in `other`, same
  namespace, ran. The cluster-wide policy stayed in monitor mode and kept
  observing both.
- **Deleting the copy returns the workload to observe.** The next shell in
  `web` ran (exit 0). The listed policy's object was byte-identical before
  and after.
- **No load state reaches the API server.** The CRDs have no `status`, and
  Tetragon sets no condition, annotation or Event on the object. A copy whose
  hook does not exist read `STATE load_error`, `MODE unknown` in
  `tetra tracingpolicy list` and nothing anywhere the API server shows.
- **A shell from `kubectl exec` is caught, but its event names the node.**
  `security_bprm_check` for the first program of an exec runs in `runc`
  inside the pod's cgroup: the copy kills it (exit 137), but in monitor mode
  its event names the node and `runc`, not the pod. A shell started by a
  process already in the pod (`kubectl exec ... -- env sh`, or an exploited
  service starting one) is named by its pod and workload
  (`process.pod.workload`), so map those events to a workload. An emulator
  step run in a workload follows the same rule ([docs/emulators.md](emulators.md#workloads)).
