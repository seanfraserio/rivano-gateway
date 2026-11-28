{{/* Duration syntax supported by this chart: nonnegative h/m/s components,
including fractional values (e.g. 1m2.5s). Fail rather than under-budget a pod. */}}
{{- define "mcpgw.shutdownSeconds" -}}
{{- $value := toString . -}}
{{- if not (regexMatch "^([0-9]+([.][0-9]+)?[hms])+$" $value) -}}
{{- fail "shutdown durations must use nonnegative h/m/s components (e.g. 30s or 1m2.5s)" -}}
{{- end -}}
{{- $total := 0.0 -}}
{{- range regexFindAll "[0-9]+([.][0-9]+)?[hms]" $value -1 -}}
{{- $number := regexFind "[0-9]+([.][0-9]+)?" . | float64 -}}
{{- $factor := 1.0 -}}
{{- if hasSuffix "m" . -}}{{- $factor = 60.0 -}}{{- end -}}
{{- if hasSuffix "h" . -}}{{- $factor = 3600.0 -}}{{- end -}}
{{- $total = addf $total (mulf $number $factor) -}}
{{- end -}}
{{- $total -}}
{{- end -}}

{{- define "mcpgw.validateShutdownBudget" -}}
{{- $grace := include "mcpgw.shutdownSeconds" .Values.shutdown.grace | float64 -}}
{{- $window := include "mcpgw.shutdownSeconds" .Values.shutdown.drainSignalWindow | float64 -}}
{{- if le $grace 0.0 -}}{{- fail "shutdown.grace must be positive" -}}{{- end -}}
{{- $need := addf $grace $window 30.0 5.0 -}}
{{- if lt (float64 .Values.terminationGracePeriodSeconds) $need -}}
{{- fail (printf "terminationGracePeriodSeconds must be >= %.0f (ceil of HTTP grace + signal window + 30s cleanup + 5s headroom)" (ceil $need)) -}}
{{- end -}}
{{- end -}}
