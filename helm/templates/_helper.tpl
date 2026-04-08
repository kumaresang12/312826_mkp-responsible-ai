{{- define "raiagent.fullname" -}}
{{ .Release.Name | trunc 63 | trimSuffix "-" }}
{{- end -}}
 
{{- define "raiagent.name" -}}
{{ .Chart.Name }}
{{- end -}}
 
{{- define "raiagent.namespace" -}}
{{ .Values.namespace }}
{{- end -}}
