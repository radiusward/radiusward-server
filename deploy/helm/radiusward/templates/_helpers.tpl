{{/*
Copyright 2026 The radiusward Authors
SPDX-License-Identifier: Apache-2.0
*/}}

{{- define "radiusward.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 40 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 40 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "radiusward.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{/* selector labels of a component: node or server */}}
{{- define "radiusward.selector" -}}
app.kubernetes.io/name: {{ .root.Chart.Name }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "radiusward.image" -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}

{{/* members by StatefulSet DNS name (ADR 0062) */}}
{{- define "radiusward.members" -}}
{{- $fn := include "radiusward.fullname" . -}}
{{- $names := list -}}
{{- range $i := until (int .Values.node.replicas) -}}
{{- $names = append $names (printf "%s-node-%d.%s-node.%s.svc.%s" $fn $i $fn $.Release.Namespace $.Values.clusterDomain) -}}
{{- end -}}
{{- join "," $names -}}
{{- end -}}

{{/* sizes per profile: heap + direct (deploy/docker/entrypoint.sh) + shm + ~15 % */}}
{{- define "radiusward.preset" -}}
{{- $p := dict
  "small"    (dict "nodeMemory" "1536Mi" "nodeCpu" "1" "nodeShm" "512Mi" "serverMemory" "768Mi"  "serverCpu" "1" "serverShm" "128Mi")
  "standard" (dict "nodeMemory" "4Gi"    "nodeCpu" "2" "nodeShm" "1Gi"   "serverMemory" "1280Mi" "serverCpu" "2" "serverShm" "256Mi")
  "large"    (dict "nodeMemory" "11Gi"   "nodeCpu" "4" "nodeShm" "2Gi"   "serverMemory" "2304Mi" "serverCpu" "4" "serverShm" "256Mi") -}}
{{- toYaml (get $p .Values.profile) -}}
{{- end -}}

{{- define "radiusward.nodeResources" -}}
{{- if .Values.node.resources -}}
{{ toYaml .Values.node.resources }}
{{- else -}}
{{- $p := include "radiusward.preset" . | fromYaml -}}
requests: {cpu: {{ $p.nodeCpu | quote }}, memory: {{ $p.nodeMemory }}}
limits: {cpu: {{ $p.nodeCpu | quote }}, memory: {{ $p.nodeMemory }}}
{{- end -}}
{{- end -}}

{{- define "radiusward.serverResources" -}}
{{- if .Values.server.resources -}}
{{ toYaml .Values.server.resources }}
{{- else -}}
{{- $p := include "radiusward.preset" . | fromYaml -}}
requests: {cpu: {{ $p.serverCpu | quote }}, memory: {{ $p.serverMemory }}}
limits: {cpu: {{ $p.serverCpu | quote }}, memory: {{ $p.serverMemory }}}
{{- end -}}
{{- end -}}

{{- define "radiusward.nodeShm" -}}
{{- .Values.node.shmSize | default (include "radiusward.preset" . | fromYaml).nodeShm -}}
{{- end -}}

{{- define "radiusward.serverShm" -}}
{{- .Values.server.shmSize | default (include "radiusward.preset" . | fromYaml).serverShm -}}
{{- end -}}

{{/* pod-level security context */}}
{{- define "radiusward.podSecurity" -}}
runAsNonRoot: true
runAsUser: {{ .Values.securityContext.runAsUser }}
runAsGroup: {{ .Values.securityContext.runAsGroup }}
fsGroup: {{ .Values.securityContext.fsGroup }}
seccompProfile: {type: RuntimeDefault}
{{- end -}}

{{- define "radiusward.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities: {drop: [ALL]}
{{- end -}}

{{/* anti-affinity of a component: hard | soft | none */}}
{{- define "radiusward.affinity" -}}
{{- $sel := include "radiusward.selector" (dict "root" .root "component" .component) | fromYaml -}}
{{- if eq .mode "hard" }}
podAntiAffinity:
  requiredDuringSchedulingIgnoredDuringExecution:
    - labelSelector: {matchLabels: {{ toJson $sel }}}
      topologyKey: kubernetes.io/hostname
{{- else if eq .mode "soft" }}
podAntiAffinity:
  preferredDuringSchedulingIgnoredDuringExecution:
    - weight: 100
      podAffinityTerm:
        labelSelector: {matchLabels: {{ toJson $sel }}}
        topologyKey: kubernetes.io/hostname
{{- end }}
{{- end -}}

{{- define "radiusward.scrapeAnnotations" -}}
{{- if .Values.metrics.podAnnotations }}
prometheus.io/scrape: "true"
prometheus.io/port: "9090"
prometheus.io/path: /metrics
{{- end }}
{{- end -}}

{{/* the Secret the chart creates for passwords given in values */}}
{{- define "radiusward.secretName" -}}
{{ include "radiusward.fullname" . }}-secrets
{{- end -}}

{{/* RADIUS ports of a server Service */}}
{{/*
Every port of the virtual servers (ADR 0074): name (at most 15 characters), port, protocol, as a JSON list. The
Services, the container ports, the network policy and server.exposed.ports are all made from it, so they agree.
*/}}
{{- define "radiusward.virtualServerPorts" -}}
{{- $out := list -}}
{{- range $i, $v := .virtualServers -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9-]{0,30}$" ($v.name | default "")) -}}
{{- fail (printf "server.virtualServers[%d].name: lower-case letters, digits and -, at most 31 characters" $i) -}}
{{- end -}}
{{- if eq $v.name "default" }}{{ fail "server.virtualServers[].name: default is configured by server.* itself" }}{{ end -}}
{{- $p := printf "vs%d-" (add1 $i) -}}
{{- $ports := $v.ports | default dict -}}
{{- if $ports.acct -}}
{{- $out = append $out (dict "name" (print $p "acct") "port" $ports.acct "protocol" "UDP") -}}
{{- if $.auth.enabled -}}
{{- $out = append $out (dict "name" (print $p "auth") "port" (required (printf "server.virtualServers[%d].ports.auth is required with server.auth.enabled" $i) $ports.auth) "protocol" "UDP") -}}
{{- end -}}
{{- else if $ports.auth -}}
{{- fail (printf "server.virtualServers[%d].ports.auth: needs ports.acct, RADIUS over UDP has both ports or neither" $i) -}}
{{- else if not (or $ports.radsec $ports.dtls $ports.tcpAuth $ports.tacacsTls $ports.tacacsPlain) -}}
{{- fail (printf "server.virtualServers[%d].ports.acct is required, unless it has another transport (radsec, dtls, tcpAuth, tacacsTls or tacacsPlain)" $i) -}}
{{- end -}}
{{- with $ports.radsec }}{{ $out = append $out (dict "name" (print $p "radsec") "port" . "protocol" "TCP") }}{{ end -}}
{{- with $ports.dtls }}{{ $out = append $out (dict "name" (print $p "dtls") "port" . "protocol" "UDP") }}{{ end -}}
{{- with $ports.tcpAuth }}{{ $out = append $out (dict "name" (print $p "tcpauth") "port" . "protocol" "TCP") }}{{ end -}}
{{- with $ports.tcpAcct }}{{ $out = append $out (dict "name" (print $p "tcpacct") "port" . "protocol" "TCP") }}{{ end -}}
{{- with $ports.tacacsTls }}{{ $out = append $out (dict "name" (print $p "tacacs") "port" . "protocol" "TCP") }}{{ end -}}
{{- with $ports.tacacsPlain }}{{ $out = append $out (dict "name" (print $p "tacplain") "port" . "protocol" "TCP") }}{{ end -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{/* The container ports the Services carry, as server.exposed.ports takes them: 1812/udp,2083/tcp,... */}}
{{- define "radiusward.exposedPorts" -}}
{{- $l := list (printf "%v/udp" .ports.auth) (printf "%v/udp" .ports.acct) -}}
{{- if .coa.enabled }}{{ $l = append $l (printf "%v/udp" .coa.port) }}{{ end -}}
{{- if .radsec.enabled }}{{ $l = append $l (printf "%v/tcp" .radsec.port) }}{{ end -}}
{{- if .tacacs.enabled -}}
{{- if .tacacs.tls.existingSecret }}{{ $l = append $l (printf "%v/tcp" .tacacs.tls.containerPort) }}{{ end -}}
{{- if include "radiusward.tacacsPlain" . }}{{ $l = append $l (printf "%v/tcp" .tacacs.plain.containerPort) }}{{ end -}}
{{- end -}}
{{- range (include "radiusward.virtualServerPorts" . | fromJsonArray) -}}
{{- $l = append $l (printf "%d/%s" (int .port) (lower .protocol)) -}}
{{- end -}}
{{- join "," $l -}}
{{- end -}}

{{- define "radiusward.serverPorts" -}}
- {name: auth, port: {{ .ports.auth }}, targetPort: auth, protocol: UDP}
- {name: acct, port: {{ .ports.acct }}, targetPort: acct, protocol: UDP}
{{- if .coa.enabled }}
- {name: coa, port: {{ .coa.port }}, targetPort: coa, protocol: UDP}
{{- end }}
{{- if .radsec.enabled }}
- {name: radsec, port: {{ .radsec.port }}, targetPort: radsec, protocol: TCP}
{{- end }}
{{- if .tacacs.enabled }}
{{- if .tacacs.tls.existingSecret }}
- {name: tacacs-tls, port: {{ .tacacs.tls.port }}, targetPort: tacacs-tls, protocol: TCP}
{{- end }}
{{- if include "radiusward.tacacsPlain" . }}
- {name: tacacs-plain, port: {{ .tacacs.plain.port }}, targetPort: tacacs-plain, protocol: TCP}
{{- end }}
{{- end }}
{{- range (include "radiusward.virtualServerPorts" . | fromJsonArray) }}
- {name: {{ .name }}, port: {{ int .port }}, targetPort: {{ .name }}, protocol: {{ .protocol }}}
{{- end }}
{{- end -}}

{{/* "true" when a NAS entry has a plain TACACS+ key: the plain listener opens only then */}}
{{- define "radiusward.tacacsPlain" -}}
{{- range .nas }}{{ if or .tacacsKey .tacacsKeyExistingSecret }}true{{ break }}{{ end }}{{ end -}}
{{- end -}}
