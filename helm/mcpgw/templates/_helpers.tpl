{{- define "mcpgw.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "mcpgw.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "mcpgw.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "mcpgw.selectorLabels" -}}
app.kubernetes.io/name: {{ include "mcpgw.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "mcpgw.labels" -}}
helm.sh/chart: {{ include "mcpgw.chart" . }}
{{ include "mcpgw.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "mcpgw.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "mcpgw.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret that carries mcpgw.yaml: the operator-managed one when
configured, otherwise the chart-rendered one. */}}
{{- define "mcpgw.configSecretName" -}}
{{- if .Values.configSecret.existingSecret -}}
{{- .Values.configSecret.existingSecret -}}
{{- else -}}
{{- printf "%s-config" (include "mcpgw.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "mcpgw.redisSecretName" -}}
{{- if .Values.rateLimitStore.redis.existingSecret -}}
{{- .Values.rateLimitStore.redis.existingSecret -}}
{{- else -}}
{{- printf "%s-redis" (include "mcpgw.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "mcpgw.usesRedis" -}}
{{- eq .Values.rateLimitStore.type "redis" -}}
{{- end -}}

{{- define "mcpgw.targetPort" -}}
{{- .Values.service.targetPort | default .Values.service.port -}}
{{- end -}}

{{- define "mcpgw.probeScheme" -}}
{{- $scheme := "" -}}
{{- if .Values.probes -}}
{{- $scheme = default "" .Values.probes.scheme -}}
{{- end -}}
{{- if not $scheme -}}
{{- if dig "tls" "cert_file" "" (default (dict) .Values.config) -}}
{{- $scheme = "HTTPS" -}}
{{- end -}}
{{- end -}}
{{- $scheme -}}
{{- end -}}

{{/* Effective image reference: a digest pins the image immutably and wins over
a tag. Without either, the tag falls back to the chart's appVersion — never to
"latest". */}}
{{- define "mcpgw.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{/*
mcpgw.config renders the full mcpgw.yaml. listen, shutdown, and
(when type=redis) rate_limit_store are injected from dedicated values so they
stay single-sourced; everything else comes verbatim from .Values.config.
*/}}
{{- define "mcpgw.config" -}}
{{- $cfg := deepCopy (default (dict) .Values.config) -}}
{{- $_ := set $cfg "listen" (printf "0.0.0.0:%d" (int (include "mcpgw.targetPort" .))) -}}
{{- $_ := set $cfg "shutdown" (dict "grace" .Values.shutdown.grace "drain_signal_window" .Values.shutdown.drainSignalWindow) -}}
{{- if eq .Values.rateLimitStore.type "redis" -}}
{{- $r := .Values.rateLimitStore.redis -}}
{{- $rls := dict "type" "redis" "url" $r.url "key_prefix" $r.keyPrefix "operation_timeout" $r.operationTimeout "fail_open" $r.failOpen -}}
{{- if $r.tls.enabled -}}
{{- $tls := dict "enabled" true -}}
{{- with $r.tls.caFile }}{{- $_ := set $tls "ca_file" . -}}{{- end -}}
{{- $_ := set $rls "tls" $tls -}}
{{- end -}}
{{- $_ := set $cfg "rate_limit_store" $rls -}}
{{- end -}}
{{- toYaml $cfg -}}
{{- end -}}

{{/*
mcpgw.validate is the single render-time gate for the chart's security posture.
It is included by the Deployment (always rendered), so `helm template`,
`helm install` and `helm lint` all fail closed on an unsafe combination rather
than emitting objects and relying on the reader to notice.
*/}}
{{- define "mcpgw.validate" -}}
{{- include "mcpgw.validateShutdownBudget" . -}}
{{- include "mcpgw.validateImage" . -}}
{{- include "mcpgw.validateSecurity" . -}}
{{- include "mcpgw.validateExposure" . -}}
{{- include "mcpgw.validateRedis" . -}}
{{- include "mcpgw.validateConfigMount" . -}}
{{- include "mcpgw.validateNetworkPolicy" . -}}
{{- include "mcpgw.validateProbes" . -}}
{{- "" -}}
{{- end -}}

{{- define "mcpgw.validateImage" -}}
{{- $digest := .Values.image.digest -}}
{{- if $digest -}}
{{- if not (regexMatch "^sha256:[a-f0-9]{64}$" $digest) -}}
{{- fail (printf "image.digest=%q is not a sha256 digest (want sha256:<64 hex characters>)" $digest) -}}
{{- end -}}
{{- end -}}
{{- if not .Values.image.repository -}}
{{- fail "image.repository is required" -}}
{{- end -}}
{{- end -}}

{{/* Authentication is verified before exposure is considered. The chart cannot
read an operator-managed config Secret, so that mode needs an explicit
acknowledgement that the Secret enables auth. */}}
{{- define "mcpgw.validateSecurity" -}}
{{- $cfg := default (dict) .Values.config -}}
{{- $authEnabled := dig "auth" "enabled" false $cfg -}}
{{- if .Values.configSecret.existingSecret -}}
{{- if and (not .Values.security.acknowledgeExternalConfig) (not .Values.security.allowUnauthenticated) -}}
{{- fail "configSecret.existingSecret is set, so the chart cannot verify config.auth.enabled. Verify the Secret enables authentication, then set security.acknowledgeExternalConfig=true. If the deployment really is unauthenticated, set security.allowUnauthenticated=true instead." -}}
{{- end -}}
{{- else if and (not .Values.security.allowUnauthenticated) (not $authEnabled) -}}
{{- fail "mcpgw chart requires config.auth.enabled: true; set security.allowUnauthenticated=true only for a private test deployment or a trusted external auth proxy" -}}
{{- end -}}
{{- if and (not .Values.security.allowUnauthenticated) $authEnabled -}}
{{- $auth := default (dict) (index $cfg "auth") -}}
{{- $keys := index $auth "keys" -}}
{{- $oauth := default (dict) (index $auth "oauth") -}}
{{- if and (not $keys) (not (index $oauth "enabled")) -}}
{{- fail "config.auth.enabled is true but neither auth.keys nor auth.oauth is configured; add API keys (mcpgw key generate) or enable OAuth" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "mcpgw.validateExposure" -}}
{{- $ir := .Values.traefik.ingressRoute -}}
{{- $unauth := .Values.security.allowUnauthenticated -}}
{{- if and .Values.ingress.enabled $ir.enabled -}}
{{- fail "ingress.enabled and traefik.ingressRoute.enabled are mutually exclusive; pick one frontend" -}}
{{- end -}}
{{- $loadBalanced := or (eq .Values.service.type "LoadBalancer") (eq .Values.service.type "NodePort") -}}
{{- $exposed := or .Values.ingress.enabled $ir.enabled $loadBalanced -}}
{{- if and $unauth $exposed (not .Values.security.allowUnauthenticatedIngress) -}}
{{- fail "refusing to expose an unauthenticated gateway through ingress, Traefik, or a LoadBalancer/NodePort Service. Enable config.auth (or reference an authenticated config Secret) instead. For a trusted external auth proxy that authenticates every request, set security.allowUnauthenticatedIngress=true and keep the Service ClusterIP." -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not .Values.ingress.allowInsecure) -}}
{{- if not .Values.ingress.tls -}}
{{- fail "ingress.enabled requires at least one ingress.tls entry (hosts + secretName) so traffic is not served over plain HTTP; set ingress.allowInsecure=true only when TLS terminates in front of the cluster or the path is private" -}}
{{- end -}}
{{- range .Values.ingress.tls -}}
{{- if not .hosts -}}
{{- fail "each ingress.tls entry needs hosts; an entry without hosts does not select a certificate for the Ingress rules" -}}
{{- end -}}
{{- if and (not .secretName) (not (dig "allowDefaultCertificate" false $.Values.ingress)) -}}
{{- fail "each ingress.tls entry needs secretName (an existing TLS Secret). Set ingress.allowDefaultCertificate=true only to accept the controller's default certificate." -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $ir.enabled -}}
{{- if not $ir.tls.enabled -}}
{{- if not (dig "allowInsecure" false $ir.tls) -}}
{{- fail "traefik.ingressRoute.enabled requires traefik.ingressRoute.tls.enabled=true; set traefik.ingressRoute.tls.allowInsecure=true only when TLS terminates in front of Traefik or the path is private" -}}
{{- end -}}
{{- else if and (not $ir.tls.secretName) (not $ir.tls.certResolver) (not (dig "allowDefaultCertificate" false $ir.tls)) -}}
{{- fail "traefik.ingressRoute.tls needs an explicit certificate: set tls.secretName (an existing TLS Secret) or tls.certResolver (an ACME resolver from Traefik static config). Set tls.allowDefaultCertificate=true only to accept Traefik's default self-signed certificate." -}}
{{- end -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not .Values.ingress.className) -}}
{{- if not (dig "kubernetes.io/ingress.class" nil .Values.ingress.annotations) -}}
{{- fail "ingress.enabled needs ingress.className or the kubernetes.io/ingress.class annotation so the Ingress is not claimed by an arbitrary controller" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Redis is opt-in; when opted into, refuse a plaintext or credential-less
transport unless the operator explicitly accepts a private-network tradeoff. */}}
{{- define "mcpgw.validateRedis" -}}
{{- if eq .Values.rateLimitStore.type "redis" -}}
{{- $r := .Values.rateLimitStore.redis -}}
{{- $tlsOn := or $r.tls.enabled (hasPrefix "rediss://" $r.url) -}}
{{- if and (not $tlsOn) (not $r.allowInsecure) -}}
{{- fail "rateLimitStore.type=redis requires TLS: set rateLimitStore.redis.tls.enabled=true (with tls.caFile when the server is not signed by a public CA) or use a rediss:// URL. Set rateLimitStore.redis.allowInsecure=true only for a private, network-layer-authenticated path." -}}
{{- end -}}
{{- if and (not $r.password) (not $r.existingSecret) (not $r.allowInsecure) -}}
{{- fail "rateLimitStore.type=redis requires a password from rateLimitStore.redis.password or rateLimitStore.redis.existingSecret (plus existingSecretKey). Set rateLimitStore.redis.allowInsecure=true only for an authenticated-at-the-network-layer Redis." -}}
{{- end -}}
{{- if not $r.url -}}
{{- fail "rateLimitStore.type=redis requires rateLimitStore.redis.url" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "mcpgw.validateConfigMount" -}}
{{- if not .Values.configSecret.key -}}
{{- fail "configSecret.key must not be empty" -}}
{{- end -}}
{{- if not (regexMatch "^[-._a-zA-Z0-9]+$" .Values.configSecret.key) -}}
{{- fail (printf "configSecret.key=%q is not a valid Secret key (alphanumerics, '-', '_' and '.' only)" .Values.configSecret.key) -}}
{{- end -}}
{{- if or (not (hasPrefix "/" .Values.configFile.path)) (hasSuffix "/" .Values.configFile.path) -}}
{{- fail "configFile.path must be an absolute file path (and not end with '/')" -}}
{{- end -}}
{{- end -}}

{{- define "mcpgw.validateNetworkPolicy" -}}
{{- $np := .Values.networkPolicy -}}
{{- if and (not (eq $np.egress.enabled true)) $np.egress.extraRules -}}
{{- fail "networkPolicy.egress.extraRules set while networkPolicy.egress.enabled=false; enable egress policy or remove the rules" -}}
{{- end -}}
{{- if and (not (eq $np.egress.enabled true)) $np.egress.redisTo -}}
{{- fail "networkPolicy.egress.redisTo set while networkPolicy.egress.enabled=false; enable egress policy or remove the rules" -}}
{{- end -}}
{{- if and (not $np.enabled) (or $np.ingress.from $np.extraIngress) -}}
{{- fail "networkPolicy ingress rules are set while networkPolicy.enabled=false; enable the policy or remove the rules" -}}
{{- end -}}
{{- end -}}

{{- define "mcpgw.validateProbes" -}}
{{- $scheme := "" -}}
{{- if .Values.probes -}}
{{- $scheme = default "" .Values.probes.scheme -}}
{{- end -}}
{{- if and $scheme (not (or (eq $scheme "HTTP") (eq $scheme "HTTPS"))) -}}
{{- fail (printf "probes.scheme=%q must be HTTP or HTTPS" $scheme) -}}
{{- end -}}
{{- end -}}
