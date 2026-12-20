{{- define "hibou.fouineEnabled" -}}
{{- $version := dig "version" "" (.Values.hibou.fouine | default dict) -}}
{{- if and $version (not (regexMatch "^(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)$" $version)) -}}
  {{- fail "hibou.fouine.version must be a stable version such as 0.5.0 without a leading v" -}}
{{- end -}}
{{- if or $version .Values.hibou.fouineScan.enabled -}}true{{- end -}}
{{- end -}}

{{- define "hibou.fouineEnv" -}}
{{- $fouine := .Values.hibou.fouine | default dict -}}
- name: HIBOU_FOUINE_SCAN_VERSION
  value: {{ dig "version" "" $fouine | quote }}
- name: HIBOU_FOUINE_SCAN_OFFLINE
  value: {{ dig "offline" false $fouine | quote }}
- name: HIBOU_FOUINE_SCAN_CACHE_DIR
  value: /var/cache/hibou/fouine
{{- with .Values.hibou.fouineScan.repositoryExclusions }}
- name: HIBOU_FOUINE_SCAN_REPOSITORY_EXCLUSIONS
  value: {{ . | mustToJson | quote }}
{{- end }}
{{- end -}}

{{- define "hibou.fouineStartupProbe" -}}
startupProbe:
  httpGet:
    path: {{ .Values.hibou.probes.liveness.path | quote }}
    port: http
  periodSeconds: 5
  failureThreshold: 61
{{- end -}}

{{- define "hibou.fouineVolume" -}}
- name: fouine-cache
  {{- with dig "existingClaim" "" (.Values.hibou.fouine | default dict) }}
  persistentVolumeClaim:
    claimName: {{ . | quote }}
  {{- else }}
  emptyDir:
    sizeLimit: 1Gi
  {{- end }}
{{- end -}}

{{- define "hibou.fouineVolumeMount" -}}
- name: fouine-cache
  mountPath: /var/cache/hibou/fouine
{{- end -}}
