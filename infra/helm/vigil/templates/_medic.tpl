{{/*
Medic (System Watcher) helpers. Medic and its gateway carry their OWN label set,
never the chart's selector pair (vigil.selectorLabels): the chart's catch-all
`-deny-all` policy selects that pair and allows all egress, and policies add up,
so the standard labels would hand Medic unrestricted egress the moment
networkPolicies.enabled is turned on (C3 §4.4, "the label trap"). commonLabels
stay off the pod templates for the same reason.
*/}}

{{/* Every Medic object name is <base>-medic<suffix>. The base stays truncated
     to 44, the room the removed <base>-medic-agent-worker Service used (19),
     so an upgrade does not rename the objects that remain. */}}
{{- define "vigil.medic.base" -}}
{{- include "vigil.fullname" . | trunc 44 | trimSuffix "-" -}}
{{- end -}}

{{- define "vigil.medic.fullname" -}}
{{- printf "%s-medic" (include "vigil.medic.base" .) -}}
{{- end -}}

{{- define "vigil.medicGateway.fullname" -}}
{{- printf "%s-medic-gateway" (include "vigil.medic.base" .) -}}
{{- end -}}

{{/* Usage: include "vigil.medic.selectorLabels" (dict "context" . "component" "medic") */}}
{{- define "vigil.medic.selectorLabels" -}}
app.kubernetes.io/name: {{ printf "%s-%s" (include "vigil.name" .context) .component | trunc 63 | trimSuffix "-" }}
app.kubernetes.io/instance: {{ .context.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "vigil.medic.labels" -}}
helm.sh/chart: {{ include "vigil.chart" .context }}
{{ include "vigil.medic.selectorLabels" . }}
app.kubernetes.io/version: {{ .context.Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .context.Release.Service }}
app.kubernetes.io/part-of: vigil
{{- end -}}

{{/* Medic's own API port (X2) and the gateway's two listeners (S5-3). */}}
{{- define "vigil.medic.apiPort" -}}8470{{- end -}}
{{- define "vigil.medicGateway.outPort" -}}8471{{- end -}}
{{- define "vigil.medicGateway.inPort" -}}8470{{- end -}}

{{/*
The Kubernetes API server's CIDRs for Medic's egress policy (C3 §4.4), as a JSON
list. medic.kubeApi.cidrs wins; otherwise the `kubernetes` EndpointSlice (then
Endpoints) is looked up. `helm template` and GitOps tools can't look anything
up, so there the value is required. A rule on the `kubernetes` Service address
would silently not match on plugins that apply policy after the Service is
translated to its endpoint, hence the endpoint addresses.
*/}}
{{- define "vigil.medic.kubeApiCidrs" -}}
{{- $cidrs := list -}}
{{- /* Blank entries are ignored: `--set medic.kubeApi.cidrs={}` gives [""]. */ -}}
{{- range .Values.medic.kubeApi.cidrs -}}
{{- if . -}}{{- $cidrs = append $cidrs (toString .) -}}{{- end -}}
{{- end -}}
{{- if not $cidrs -}}
  {{- $slice := lookup "discovery.k8s.io/v1" "EndpointSlice" "default" "kubernetes" -}}
  {{- range ($slice.endpoints | default list) -}}
    {{- range .addresses -}}
      {{- $cidrs = append $cidrs (printf "%s/%s" . (ternary "128" "32" (contains ":" .))) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if not $cidrs -}}
  {{- $ep := lookup "v1" "Endpoints" "default" "kubernetes" -}}
  {{- range ($ep.subsets | default list) -}}
    {{- range .addresses -}}
      {{- $cidrs = append $cidrs (printf "%s/%s" .ip (ternary "128" "32" (contains ":" .ip))) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- if not $cidrs -}}
  {{- fail "medic.kubeApi.cidrs is required: Medic's egress policy needs the Kubernetes API server's address, and it couldn't be looked up (helm template, Argo CD and Flux can't). Set it from `kubectl get endpointslice kubernetes -n default`, e.g. --set medic.kubeApi.cidrs[0]=10.0.0.1/32" -}}
{{- end -}}
{{- range $cidrs -}}
  {{- /* A floor, not just "not /0": 0.0.0.0/1 + 128.0.0.0/1 is the internet too. */ -}}
  {{- if not (or (regexMatch "^([0-9]{1,3}\\.){3}[0-9]{1,3}/(2[4-9]|3[0-2])$" .) (regexMatch "^[0-9a-fA-F:]+/(12[0-8])$" .)) -}}
    {{- fail (printf "medic.kubeApi.cidrs: %q isn't the API server's address: give a CIDR of /24 or narrower (IPv6 /120), normally the endpoint's /32" .) -}}
  {{- end -}}
{{- end -}}
{{- toJson $cidrs -}}
{{- end -}}

{{/*
The Kubernetes API server's TCP ports for the same egress rules, as a JSON list:
medic.kubeApi.ports plus each port the `kubernetes` EndpointSlice (then
Endpoints) reports, since distributions differ (minikube 8443, MicroK8s 16443).
Added, not swapped in: `helm upgrade --reuse-values` carries an older chart's
default list. Where lookup can't run, the list alone applies.
*/}}
{{- define "vigil.medic.kubeApiPorts" -}}
{{- $ports := list -}}
{{- range .Values.medic.kubeApi.ports -}}
{{- if . -}}{{- $ports = append $ports (int .) -}}{{- end -}}
{{- end -}}
{{- $found := list -}}
{{- $slice := lookup "discovery.k8s.io/v1" "EndpointSlice" "default" "kubernetes" -}}
{{- range ($slice.ports | default list) -}}
  {{- $found = append $found (int .port) -}}
{{- end -}}
{{- if not $found -}}
  {{- $ep := lookup "v1" "Endpoints" "default" "kubernetes" -}}
  {{- range ($ep.subsets | default list) -}}
    {{- range (.ports | default list) -}}
      {{- $found = append $found (int .port) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $ports = concat $ports $found | uniq -}}
{{- if not $ports -}}
  {{- fail "medic.kubeApi.ports is empty and the API server's port couldn't be looked up: an empty rule would allow every port. Set it from `kubectl get endpointslice kubernetes -n default`" -}}
{{- end -}}
{{- toJson $ports -}}
{{- end -}}

{{/* The DNS egress rule both Medic pods share. */}}
{{- define "vigil.medic.dnsEgress" -}}
- to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: {{ .Values.medic.dns.namespace }}
      podSelector:
        matchLabels:
          {{- toYaml .Values.medic.dns.podLabels | nindent 10 }}
  ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
{{- end -}}

{{/* Fail early, with the key to set, on what a Medic install can't do without. */}}
{{- define "vigil.medic.required" -}}
{{- $ports := .Values.medic.kubeApi.ports -}}
{{- if not (and (kindIs "slice" $ports) $ports) -}}
{{- fail "medic.kubeApi.ports must be a non-empty list of TCP ports (default [443, 6443]): an empty rule would allow every port" -}}
{{- end -}}
{{- range $ports -}}
{{- if not (and (regexMatch "^[0-9]{1,5}$" (toString .)) (le (int .) 65535) (ge (int .) 1)) -}}
{{- fail (printf "medic.kubeApi.ports: %v isn't a port number (1-65535)" .) -}}
{{- end -}}
{{- end -}}
{{- if not (and (kindIs "map" .Values.medic.dns.podLabels) .Values.medic.dns.podLabels) -}}
{{- fail "medic.dns.podLabels must name the DNS pods (default k8s-app: kube-dns): empty selects every pod in medic.dns.namespace" -}}
{{- end -}}
{{- if not .Values.agentWorker.enabled -}}
{{- fail "medic.enabled needs agentWorker.enabled: Medic's one sensor reads the agent worker's /readyz, and its egress policy can only allow the chart's own agent worker pods" -}}
{{- end -}}
{{- if .Values.medic.policyProbe -}}
{{- fail "medic.policyProbe can't be set: the probe target is fixed (the gateway's inbound listener), because any other target could only weaken the NetworkPolicy proof" -}}
{{- end -}}
{{- if not (.Values.podSecurityContext).fsGroup -}}
{{- fail "medic.enabled needs podSecurityContext.fsGroup (default 1000): the backend reads Medic's API key file (0440) through that group" -}}
{{- end -}}
{{- $_ := required "medic.gateway.viewer.username is required when medic.enabled: the Viewer service account the gateway's token belongs to" .Values.medic.gateway.viewer.username -}}
{{- end -}}

{{/* The Secret holding the gateway's API token. Never rendered by the chart
     (NOTES prints the command that fills it), so an upgrade keeps it. */}}
{{- define "vigil.medicGateway.tokenSecret" -}}
{{- .Values.medic.gateway.tokenSecret.name | default (printf "%s-token" (include "vigil.medicGateway.fullname" .)) -}}
{{- end -}}

{{/*
X-Medic-Key (X2, V2-8): the Secret Medic and the backend both mount, and the
key in it. medic.apiKey.existingSecret wins; otherwise <medic>-api-key, which
medic-api-key.yaml renders. The gateway never holds it: it passes the header
through and checks only its shape.
*/}}
{{- define "vigil.medic.apiKeySecret" -}}
{{- .Values.medic.apiKey.existingSecret | default (printf "%s-api-key" (include "vigil.medic.fullname" .)) -}}
{{- end -}}

{{- define "vigil.medic.apiKeyDir" -}}/run/secrets/medic-api{{- end -}}

{{/* The key file as a volume: group-read only. Kubernetes gives a secret file
     the pod's fsGroup, so Medic (10001) and the backend (1000) each read their
     own copy and "other" reads nothing (S6-3 / V2-7). The backend's copy is
     optional: a missing Secret must not keep Vigil's API from starting; it
     reads Down instead.
     Usage: include "vigil.medic.apiKeyVolume" (dict "context" . "optional" true) */}}
{{- define "vigil.medic.apiKeyVolume" -}}
- name: medic-api-key
  secret:
    secretName: {{ include "vigil.medic.apiKeySecret" .context }}
    defaultMode: 0440
    {{- if .optional }}
    optional: true
    {{- end }}
    items:
      - key: {{ .context.Values.medic.apiKey.key }}
        path: api_key
{{- end -}}

{{- define "vigil.medic.apiKeyMount" -}}
- name: medic-api-key
  mountPath: {{ include "vigil.medic.apiKeyDir" . }}
  readOnly: true
{{- end -}}

{{- define "vigil.medic.apiKeyEnv" -}}
- name: VIGIL_MEDIC_API_KEY_FILE
  value: {{ printf "%s/api_key" (include "vigil.medic.apiKeyDir" .) | quote }}
{{- end -}}
