{{- define "baitwire.name" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "baitwire.labels" -}}
app.kubernetes.io/name: baitwire
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}

{{- define "baitwire.selector" -}}
app.kubernetes.io/name: baitwire
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}

{{- define "baitwire.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default (printf "v%s" .Chart.AppVersion) }}
{{- end -}}
{{- end -}}

{{- define "baitwire.claim" -}}
{{- .Values.keepLevels.existingClaim | default (printf "%s-alerts" (include "baitwire.name" .)) -}}
{{- end -}}

{{- /*
The trap paths of sensor mode, as a JSON list. Each must be one that an exact rule takes:
a path with a percent sign or a space would be matched as the controller reads it, which the
chart cannot know. One that ends in /* is a trap's folder with all below it: a prefix rule.
*/ -}}
{{- define "baitwire.sensorPaths" -}}
{{- if not .Values.sensor.paths -}}
{{- fail "sensor.enabled needs sensor.paths, the plan's trap paths: baitwire edge --plan baitwire-plan.json --for helm writes them" -}}
{{- end -}}
{{- range .Values.sensor.paths -}}
{{- if not (and (kindIs "string" .) (regexMatch "^/[-A-Za-z0-9/._~!$&'()+,;=:@]*$" (trimSuffix "/*" .))) -}}
{{- fail (printf "sensor.paths: %v is not a path an exact rule takes: have baitwire edge --for helm write the list" .) -}}
{{- end -}}
{{- /* What edge refuses too: an empty part, a part that is . or .., and a path past 1024 bytes. */ -}}
{{- if or (regexMatch "//|/[.][.]?(/|$)" .) (gt (len .) 1024) -}}
{{- fail (printf "sensor.paths: %v is not a path an exact rule takes: have baitwire edge --for helm write the list" .) -}}
{{- end -}}
{{- end -}}
{{- .Values.sensor.paths | uniq | toJson -}}
{{- end -}}
