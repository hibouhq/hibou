{{- define "hibou.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "hibou.workloadNamespace" -}}
{{- default (printf "%s-workloads" (include "hibou.fullname" . | trunc 53 | trimSuffix "-")) .Values.workload.namespace.name -}}
{{- end -}}

{{- define "hibou.workloadController" -}}
{{- printf "%s-workload-controller" (include "hibou.fullname" . | trunc 43 | trimSuffix "-") -}}
{{- end -}}

{{- define "hibou.workloadServiceAccount" -}}
{{- printf "%s-remediation" (include "hibou.fullname" . | trunc 51 | trimSuffix "-") -}}
{{- end -}}

{{- define "hibou.workloadBrokerURL" -}}
{{- printf "https://%s.%s.svc:8443" (include "hibou.workloadController" .) .Release.Namespace -}}
{{- end -}}

{{- define "hibou.workloadImagePullSecretNames" -}}
{{- $names := list -}}
{{- range .Values.workload.imagePullSecrets -}}
{{- $names = append $names .name -}}
{{- end -}}
{{- join "," $names -}}
{{- end -}}

{{- define "hibou.workloadImages" -}}
{{- $images := list -}}
{{- range .Values.managedRemediation.profiles -}}
{{- $images = append $images .image -}}
{{- end -}}
{{- $images | uniq | sortAlpha | toJson -}}
{{- end -}}

{{- define "hibou.multiplyQty" -}}
{{- $qty := toString .qty -}}
{{- $factor := int .factor -}}
{{- if hasSuffix "m" $qty -}}
{{- printf "%dm" (mul (int (trimSuffix "m" $qty)) $factor) -}}
{{- else if hasSuffix "Ki" $qty -}}
{{- printf "%dKi" (mul (int (trimSuffix "Ki" $qty)) $factor) -}}
{{- else if hasSuffix "Mi" $qty -}}
{{- printf "%dMi" (mul (int (trimSuffix "Mi" $qty)) $factor) -}}
{{- else if hasSuffix "Gi" $qty -}}
{{- printf "%dGi" (mul (int (trimSuffix "Gi" $qty)) $factor) -}}
{{- else -}}
{{- printf "%d" (mul (int $qty) $factor) -}}
{{- end -}}
{{- end -}}

{{- define "hibou.managedRegistries" -}}
{{- $out := list -}}
{{- $includeFiles := .includeFiles -}}
{{- range (dig "registries" (list) .root.Values.managedRemediation) -}}
{{- $item := dict "id" .id "type" .type "url" .url -}}
{{- if and $includeFiles (dig "caEnabled" false .) -}}
{{- $_ := set $item "caFile" (printf "/etc/hibou/registries/%s/ca.crt" .id) -}}
{{- end -}}
{{- if and $includeFiles (dig "tokenEnabled" false .) -}}
{{- $_ := set $item "tokenFile" (printf "/etc/hibou/registries/%s/token" .id) -}}
{{- end -}}
{{- $out = append $out $item -}}
{{- end -}}
{{- $out | toJson -}}
{{- end -}}

{{- define "hibou.workloadIsolation" -}}
{{- $isolation := default dict .Values.workload.isolation -}}
{{- default "userNamespace" $isolation.mode -}}
{{- end -}}

{{- define "hibou.validateWorkload" -}}
{{- $ids := dict -}}
{{- range .Values.managedRemediation.profiles -}}
{{- if or (not (regexMatch "^[a-z0-9][a-z0-9-]{0,62}$" .id)) (hasKey $ids .id) -}}
{{- fail "managedRemediation.profiles requires unique valid profile IDs" -}}
{{- end -}}
{{- $_ := set $ids .id true -}}
{{- end -}}
{{- if .Values.managedRemediation.enabled -}}
{{- if not (semverCompare ">=1.33.0-0" .Capabilities.KubeVersion.Version) -}}
{{- fail "managed remediation workloads require Kubernetes 1.33+ with hostUsers:false user namespace support" -}}
{{- end -}}
{{- $ns := include "hibou.workloadNamespace" . -}}
{{- if or (eq $ns .Release.Namespace) (gt (len $ns) 63) (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" $ns)) -}}
{{- fail "workload.namespace.name must be a dedicated DNS-label namespace different from the API namespace" -}}
{{- end -}}
{{- if not .Values.workload.namespace.create -}}
{{- $existing := lookup "v1" "Namespace" "" $ns -}}
{{- if $existing -}}
{{- $labels := default dict $existing.metadata.labels -}}
{{- if or (ne (index $labels "pod-security.kubernetes.io/enforce") "restricted") (not (regexMatch "^(v1\\.(3[3-9]|[4-9][0-9])|latest)$" (default "" (index $labels "pod-security.kubernetes.io/enforce-version")))) -}}
{{- fail "existing execution namespace must enforce PSA restricted at v1.33 or later before enabling workload execution" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $isolation := include "hibou.workloadIsolation" . -}}
{{- if not (has $isolation (list "userNamespace" "gvisor" "unsandboxed")) -}}
{{- fail "workload.isolation.mode must be userNamespace, gvisor or unsandboxed" -}}
{{- end -}}
{{- if and (eq $isolation "unsandboxed") (ne (default "" .Values.workload.isolation.acceptRisk) "jobs-share-host-kernel") -}}
{{- fail "workload.isolation.mode=unsandboxed runs untrusted code on the shared host kernel; set workload.isolation.acceptRisk=jobs-share-host-kernel to accept that risk" -}}
{{- end -}}
{{- if or (not .Values.workload.runtimeValidated) (and (not .Values.workload.runtimeClassName) (ne $isolation "unsandboxed")) -}}
{{- fail "workload.runtimeClassName and workload.runtimeValidated=true require operator sandbox/user namespace qualification" -}}
{{- end -}}
{{- if or (eq (len .Values.managedRemediation.profiles) 0) (gt (len .Values.managedRemediation.profiles) 32) -}}
{{- fail "managedRemediation.profiles requires one to 32 approved toolchain profiles" -}}
{{- end -}}
{{- $hasAnyNPMProfile := false -}}
{{- range .Values.managedRemediation.profiles -}}
{{- if not (regexMatch "^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}$" .image) -}}
{{- fail "managedRemediation.profiles images must be pinned by sha256 digest" -}}
{{- end -}}
{{- $hasAnyNPM := or (ne (default "" .npmPath) "") (ne (default "" .nodePath) "") (ne (default "" .toolPath) "") (ne (default "" .npmVersion) "") (ne (default "" .nodeVersion) "") -}}
{{- $hasAllNPM := and (ne (default "" .npmPath) "") (ne (default "" .nodePath) "") (ne (default "" .toolPath) "") (ne (default "" .npmVersion) "") (ne (default "" .nodeVersion) "") -}}
{{- if and $hasAnyNPM (not $hasAllNPM) -}}
{{- fail "managedRemediation.profiles must either omit all Node/npm fields (base profile) or specify all of npmPath, npmVersion, nodePath, nodeVersion and toolPath" -}}
{{- end -}}
{{- if $hasAllNPM -}}
{{- $hasAnyNPMProfile = true -}}
{{- end -}}
{{- end -}}
{{- $allowPublic := dig "allowPublicRegistries" false .Values.managedRemediation -}}
{{- $regIDs := dict -}}
{{- $regURLs := dict -}}
{{- $hasNPMRegistry := false -}}
{{- $hasMavenRegistry := false -}}
{{- $hasPyPIRegistry := false -}}
{{- range (dig "registries" (list) .Values.managedRemediation) -}}
{{- if or (not (regexMatch "^[a-z0-9][a-z0-9-]{0,62}$" .id)) (hasKey $regIDs .id) -}}
{{- fail (printf "managedRemediation.registries requires unique valid IDs (%q)" .id) -}}
{{- end -}}
{{- if not (has .type (list "npm" "maven" "pypi")) -}}
{{- fail (printf "managedRemediation.registries[%q].type must be npm, maven, or pypi" .id) -}}
{{- end -}}
{{- if or (not (regexMatch "^https://[^/@?#[:space:]]+(/[^?#[:space:]]*)?$" .url)) (contains "/../" .url) (hasSuffix "/.." .url) -}}
{{- fail (printf "managedRemediation.registries[%q].url must be a clean HTTPS URL without credentials, query or fragment" .id) -}}
{{- end -}}
{{- $lowerURL := trimSuffix "/" (lower .url) -}}
{{- $normURL := $lowerURL -}}
{{- $isPublic := false -}}
{{- if eq .type "npm" -}}
{{- $hasNPMRegistry = true -}}
{{- if regexMatch "^https://registry\\.npmjs\\.org(:[0-9]+)?(/|$)" $lowerURL -}}
{{- if not $allowPublic -}}
{{- fail "managedRemediation.registries cannot target public registry.npmjs.org unless managedRemediation.allowPublicRegistries is true" -}}
{{- end -}}
{{- if not (regexMatch "^https://registry\\.npmjs\\.org(:443)?$" $lowerURL) -}}
{{- fail "public registry.npmjs.org URL cannot include a custom port or path" -}}
{{- end -}}
{{- $normURL = "https://registry.npmjs.org" -}}
{{- $isPublic = true -}}
{{- end -}}
{{- else if eq .type "maven" -}}
{{- $hasMavenRegistry = true -}}
{{- if regexMatch "^https://(repo|repo1)\\.maven\\.apache\\.org(:[0-9]+)?(/|$)" $lowerURL -}}
{{- if not $allowPublic -}}
{{- fail "managedRemediation.registries cannot target public Maven Central unless managedRemediation.allowPublicRegistries is true" -}}
{{- end -}}
{{- if not (regexMatch "^https://(repo|repo1)\\.maven\\.apache\\.org(:443)?/maven2$" $lowerURL) -}}
{{- fail "public Maven Central URL must target https://repo.maven.apache.org/maven2 without custom port or extra path" -}}
{{- end -}}
{{- $normURL = "https://repo.maven.apache.org/maven2" -}}
{{- $isPublic = true -}}
{{- end -}}
{{- else if eq .type "pypi" -}}
{{- $hasPyPIRegistry = true -}}
{{- if regexMatch "^https://files\\.pythonhosted\\.org(:[0-9]+)?(/|$)" $lowerURL -}}
{{- fail "files.pythonhosted.org is a file host, not a PyPI Simple index URL" -}}
{{- end -}}
{{- if regexMatch "^https://pypi\\.org(:[0-9]+)?(/|$)" $lowerURL -}}
{{- if not $allowPublic -}}
{{- fail "managedRemediation.registries cannot target public pypi.org unless managedRemediation.allowPublicRegistries is true" -}}
{{- end -}}
{{- if not (regexMatch "^https://pypi\\.org(:443)?/simple$" $lowerURL) -}}
{{- fail "public pypi.org URL must target https://pypi.org/simple without custom port or extra path" -}}
{{- end -}}
{{- $normURL = "https://pypi.org/simple" -}}
{{- $isPublic = true -}}
{{- end -}}
{{- end -}}
{{- if and (has .id (list "public-npm" "public-maven" "public-pypi")) (not $isPublic) -}}
{{- fail (printf "managedRemediation.registries[%q].id is reserved for canonical public registries" .id) -}}
{{- end -}}
{{- $typeKey := printf "%s:%s" .type $normURL -}}
{{- if hasKey $regURLs $typeKey -}}
{{- fail (printf "duplicate managedRemediation.registries URL %q for %s" .url .type) -}}
{{- end -}}
{{- $_ := set $regIDs .id true -}}
{{- $_ := set $regURLs $typeKey true -}}
{{- if and (or (dig "tokenEnabled" false .) (dig "caEnabled" false .)) (not (dig "existingSecret" "" .)) -}}
{{- fail (printf "managedRemediation.registries[%q].existingSecret is required for token/CA file mounts" .id) -}}
{{- end -}}
{{- end -}}
{{- if and (not $allowPublic) (not (or (and $hasAnyNPMProfile $hasNPMRegistry) $hasMavenRegistry $hasPyPIRegistry)) -}}
{{- if not $hasAnyNPMProfile -}}
{{- fail "managedRemediation requires at least one Node/npm profile or an approved Maven/PyPI registry when allowPublicRegistries is false" -}}
{{- end -}}
{{- fail "managedRemediation requires at least one approved registry in managedRemediation.registries when allowPublicRegistries is false" -}}
{{- end -}}
{{- if and (eq (include "hibou.artifactBackend" .) "filesystem") (ne (include "hibou.artifactFilesystemPersistenceIsRWX" .) "true") -}}
{{- fail "managed workloads require shared artifact storage: use bundled/external S3 or artifact.filesystem.persistence.enabled=true with accessMode=ReadWriteMany; controller-local filesystem and RWO are unsupported" -}}
{{- end -}}
{{- if eq (include "hibou.artifactBackend" .) "filesystem" -}}
{{- $artifactPath := include "hibou.artifactFilesystemPath" . -}}
{{- if or (not (hasPrefix "/" $artifactPath)) (eq $artifactPath "/") (eq $artifactPath "/scratch") (hasPrefix "/etc/hibou" $artifactPath) (contains "/../" $artifactPath) (hasSuffix "/.." $artifactPath) -}}
{{- fail "shared artifact filesystem path must be an absolute non-root directory that does not shadow controller scratch/TLS/credential mounts" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.workload.runtimeClassName (not (regexMatch "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" .Values.workload.runtimeClassName)) -}}
{{- fail "workload.runtimeClassName must be a DNS label" -}}
{{- end -}}
{{- if or (not .Values.workload.tls.existingSecret) (not (contains "-----BEGIN CERTIFICATE-----" .Values.workload.caBundle)) -}}
{{- fail "workload.tls.existingSecret and workload.caBundle public PEM are required" -}}
{{- end -}}
{{- if or (not .Values.workload.tls.certKey) (not .Values.workload.tls.keyKey) -}}
{{- fail "workload.tls.certKey and keyKey are required" -}}
{{- end -}}
{{- if or (lt (int .Values.workload.deadlineSeconds) 1) (gt (int .Values.workload.deadlineSeconds) 1800) -}}
{{- fail "workload.deadlineSeconds must be between 1 and 1800" -}}
{{- end -}}
{{- range $group := list .Values.workload.job.resources.requests .Values.workload.job.resources.limits .Values.workload.controller.resources.requests .Values.workload.controller.resources.limits -}}
{{- if ne (len $group) 3 -}}{{- fail "workload job/controller resources must specify exactly cpu, memory, ephemeral-storage requests and limits" -}}{{- end -}}
{{- range $resource := list "cpu" "memory" "ephemeral-storage" -}}
{{- if not (regexMatch "^[1-9][0-9]*(m|Ki|Mi|Gi)?$" (toString (index $group $resource))) -}}{{- fail "workload job/controller resources require positive bounded quantities" -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- if or (lt (int .Values.workload.quota.jobs) 1) (gt (int .Values.workload.quota.jobs) 100) (lt (int .Values.workload.quota.pods) 1) (gt (int .Values.workload.quota.pods) 100) -}}
{{- fail "workload quota jobs/pods must be between 1 and 100" -}}
{{- end -}}
{{- $maxConc := int (dig "maxConcurrent" 1 .Values.workload.controller) -}}
{{- if or (lt $maxConc 1) (gt $maxConc 16) (gt $maxConc (int .Values.workload.quota.jobs)) (gt $maxConc (int .Values.workload.quota.pods)) -}}
{{- fail "workload.controller.maxConcurrent must be between 1 and 16 and not exceed workload.quota.jobs/pods" -}}
{{- end -}}
{{- if and .Values.workload.dns.enabled (or (not .Values.workload.dns.namespace) (not .Values.workload.dns.podSelector)) -}}
{{- fail "workload DNS requires both namespace and nonempty podSelector" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "hibou.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "hibou.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "hibou.labels" -}}
app.kubernetes.io/name: {{ include "hibou.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "hibou.selectorLabels" -}}
app.kubernetes.io/name: {{ include "hibou.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "hibou.sessionSecretName" -}}
{{- if .Values.hibou.sessionSecretExistingSecret -}}
{{- .Values.hibou.sessionSecretExistingSecret -}}
{{- else -}}
{{- printf "%s-session" (include "hibou.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "hibou.postgresqlServiceName" -}}
{{- printf "%s-postgresql" (include "hibou.fullname" .) -}}
{{- end -}}

{{- define "hibou.postgresqlSecretName" -}}
{{- if .Values.postgresql.auth.existingSecret -}}
{{- .Values.postgresql.auth.existingSecret -}}
{{- else if .Values.cnpg.cluster.enabled -}}
{{- printf "%s-pg-app" (include "hibou.fullname" .) -}}
{{- else -}}
{{- printf "%s-postgresql" (include "hibou.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "hibou.postgresqlSecretKey" -}}
{{- if .Values.cnpg.cluster.enabled -}}
uri
{{- else -}}
url
{{- end -}}
{{- end -}}

{{- define "hibou.trivyServiceName" -}}
{{- printf "%s-trivy" (include "hibou.fullname" .) -}}
{{- end -}}

{{- define "hibou.seaweedfsServiceName" -}}
{{- printf "%s-seaweedfs" (include "hibou.fullname" .) -}}
{{- end -}}

{{- define "hibou.seaweedfsSecretName" -}}
{{- if .Values.seaweedfs.accessKeyExistingSecret -}}
{{- .Values.seaweedfs.accessKeyExistingSecret -}}
{{- else -}}
{{- printf "%s-seaweedfs" (include "hibou.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "hibou.artifactBackend" -}}
{{- if .Values.artifact.backend -}}
{{- .Values.artifact.backend -}}
{{- else if .Values.seaweedfs.enabled -}}
s3
{{- else -}}
filesystem
{{- end -}}
{{- end -}}

{{- define "hibou.artifactFilesystemPath" -}}
{{- default "/data/artifacts" .Values.artifact.path -}}
{{- end -}}

{{- define "hibou.artifactFilesystemPVCName" -}}
{{- printf "%s-artifact-filesystem" (include "hibou.fullname" .) -}}
{{- end -}}

{{- define "hibou.artifactFilesystemPersistenceEnabled" -}}
{{- if and (eq (include "hibou.artifactBackend" .) "filesystem") .Values.artifact.filesystem.persistence.enabled -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- define "hibou.artifactFilesystemPersistenceIsRWX" -}}
{{- if and (eq (include "hibou.artifactFilesystemPersistenceEnabled" .) "true") (eq .Values.artifact.filesystem.persistence.accessMode "ReadWriteMany") -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- define "hibou.artifactUsesBundledSeaweedFS" -}}
{{- if and (eq (include "hibou.artifactBackend" .) "s3") .Values.seaweedfs.enabled (eq (trim .Values.artifact.s3.endpoint) "") -}}
true
{{- else -}}
false
{{- end -}}
{{- end -}}

{{- define "hibou.artifactS3Endpoint" -}}
{{- if eq (include "hibou.artifactBackend" .) "s3" -}}
{{- if eq (include "hibou.artifactUsesBundledSeaweedFS" .) "true" -}}
{{- printf "http://%s:8333" (include "hibou.seaweedfsServiceName" .) -}}
{{- else -}}
{{- required "artifact.s3.endpoint must be set when artifact.backend=s3 and bundled SeaweedFS is not in use" .Values.artifact.s3.endpoint -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "hibou.artifactS3Bucket" -}}
{{- if eq (include "hibou.artifactUsesBundledSeaweedFS" .) "true" -}}
{{- default .Values.seaweedfs.bucket .Values.artifact.s3.bucket -}}
{{- else -}}
{{- required "artifact.s3.bucket must be set when artifact.backend=s3" .Values.artifact.s3.bucket -}}
{{- end -}}
{{- end -}}

{{- define "hibou.artifactS3CredentialsSecretName" -}}
{{- if eq (include "hibou.artifactUsesBundledSeaweedFS" .) "true" -}}
{{- include "hibou.seaweedfsSecretName" . -}}
{{- else if .Values.artifact.s3.existingSecret -}}
{{- .Values.artifact.s3.existingSecret -}}
{{- else -}}
{{- printf "%s-artifact-s3" (include "hibou.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "hibou.databaseURL" -}}
{{- if .Values.hibou.database.url -}}
{{- .Values.hibou.database.url -}}
{{- else if .Values.cnpg.cluster.enabled -}}
{{/* CNPG: connection details from the generated app secret */}}
{{- else -}}
{{/* Database URL is read from the secret at runtime, not baked into templates */}}
{{- end -}}
{{- end -}}

{{- define "hibou.trivyURL" -}}
{{- if .Values.hibou.trivy.url -}}
{{- .Values.hibou.trivy.url -}}
{{- else if .Values.trivy.enabled -}}
{{- printf "http://%s:4954" (include "hibou.trivyServiceName" .) -}}
{{- else -}}
{{- required "hibou.trivy.url must be set when trivy.enabled=false" .Values.hibou.trivy.url -}}
{{- end -}}
{{- end -}}

{{- define "hibou.baseURL" -}}
{{- if .Values.hibou.baseURL -}}
{{- .Values.hibou.baseURL -}}
{{- else if and .Values.ingress.enabled .Values.ingress.hostname -}}
{{- if .Values.ingress.tls.enabled -}}
{{- printf "https://%s" .Values.ingress.hostname -}}
{{- else -}}
{{- printf "http://%s" .Values.ingress.hostname -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "hibou.cnpgClusterName" -}}
{{- printf "%s-pg" (include "hibou.fullname" .) -}}
{{- end -}}

{{- define "hibou.cnpgServiceName" -}}
{{- printf "%s-pg-rw" (include "hibou.fullname" .) -}}
{{- end -}}

{{- define "hibou.totalReplicas" -}}
{{- $workerReplicas := 0 -}}
{{- if .Values.hibou.worker.enabled -}}
{{- $workerReplicas = int .Values.hibou.worker.replicas -}}
{{- end -}}
{{- add (int .Values.hibou.replicas) $workerReplicas -}}
{{- end -}}

{{- define "hibou.validateStatelessness" -}}
{{- $totalReplicas := int (include "hibou.totalReplicas" .) -}}
{{- if gt $totalReplicas 1 -}}
  {{- if eq (include "hibou.artifactBackend" .) "filesystem" -}}
    {{- if ne (include "hibou.artifactFilesystemPersistenceIsRWX" .) "true" -}}
      {{- fail "unsafe multi-replica configuration: filesystem artifact storage is single-replica only unless artifact.filesystem.persistence.enabled=true with artifact.filesystem.persistence.accessMode=ReadWriteMany. Enable the RWX PVC option, bundled SeaweedFS, or artifact.backend=s3 with a shared S3-compatible endpoint before scaling Hibou or worker replicas." -}}
    {{- end -}}
  {{- end -}}
  {{- if not .Values.hibou.sessionSecretExistingSecret -}}
    {{- $sessionSecret := trim .Values.hibou.sessionSecret -}}
    {{- if eq $sessionSecret "change-me-in-production" -}}
      {{- fail "unsafe multi-replica configuration: hibou.sessionSecret is set to the shipped default. Use hibou.sessionSecretExistingSecret or set hibou.sessionSecret to a stable random value shared by every replica." -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $shutdown := .Values.hibou.shutdown -}}
{{- if le (int $shutdown.terminationGracePeriodSeconds) (add (int $shutdown.timeoutSeconds) (int $shutdown.preStopSleepSeconds)) -}}
  {{- fail "hibou.shutdown.terminationGracePeriodSeconds must be greater than hibou.shutdown.timeoutSeconds + hibou.shutdown.preStopSleepSeconds so pods outlive preStop and app drain time." -}}
{{- end -}}
{{- end -}}

{{- define "hibou.podAntiAffinity" -}}
{{- $root := .root -}}
{{- $component := .component -}}
{{- if $root.Values.hibou.podAntiAffinity.enabled }}
affinity:
  podAntiAffinity:
    {{- if eq $root.Values.hibou.podAntiAffinity.type "hard" }}
    requiredDuringSchedulingIgnoredDuringExecution:
      - labelSelector:
          matchLabels:
            {{- include "hibou.selectorLabels" $root | nindent 12 }}
            app.kubernetes.io/component: {{ $component }}
        topologyKey: {{ $root.Values.hibou.podAntiAffinity.topologyKey | quote }}
    {{- else }}
    preferredDuringSchedulingIgnoredDuringExecution:
      - weight: {{ $root.Values.hibou.podAntiAffinity.weight }}
        podAffinityTerm:
          labelSelector:
            matchLabels:
              {{- include "hibou.selectorLabels" $root | nindent 14 }}
              app.kubernetes.io/component: {{ $component }}
          topologyKey: {{ $root.Values.hibou.podAntiAffinity.topologyKey | quote }}
    {{- end }}
{{- end }}
{{- end -}}

{{/*
Guard the API pod's scratch volume against the clone it would have to hold.

The CVE feed sweep keeps a ~10 MB blobless clone there, which is why scratch is
always mounted and why its default sizeLimit is small. Secret scanning on the
same pod clones whole repositories instead — up to secretScan.maxRepoMB, default
2048 MB — so enabling it without raising the limit gives a volume that fills and
a pod that is evicted. That is the Trivy-DB DiskPressure failure again, and it is
cheaper to refuse the install than to debug it on a node.

Fails rather than raising the limit silently: ephemeral-storage requests decide
where the scheduler can place the pod, so the operator has to see the number.
*/}}
{{- define "hibou.validateScratchForSecretScan" -}}
{{- if .Values.hibou.background.secretScan -}}
{{- $limit := .Values.hibou.scratch.sizeLimit | toString -}}
{{- $value := regexFind "^[0-9]+" $limit | int -}}
{{- $megabytes := 0 -}}
{{- if hasSuffix "Gi" $limit -}}
{{- $megabytes = mul $value 1024 -}}
{{- else if hasSuffix "Mi" $limit -}}
{{- $megabytes = $value -}}
{{- else -}}
{{- fail (printf "hibou.scratch.sizeLimit %q must be expressed in Mi or Gi so it can be checked against the repository clones secret scanning writes there." $limit) -}}
{{- end -}}
{{- $needed := 2048 -}}
{{- if .Values.hibou.secretScan.maxRepoMB -}}
{{- $needed = .Values.hibou.secretScan.maxRepoMB | int -}}
{{- end -}}
{{- if lt $megabytes $needed -}}
{{- fail (printf "hibou.background.secretScan is enabled on the request-serving pod, but hibou.scratch.sizeLimit is %s (%d Mi) and a single repository clone may reach %d Mi. Raise hibou.scratch.sizeLimit and hibou.resources.requests.ephemeral-storage together, or run secret scanning on a worker (hibou.worker.enabled with hibou.worker.background.secretScan)." $limit $megabytes $needed) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* Dedicated metrics port, or "0" when metrics are disabled or served on the
application port. */}}
{{- define "hibou.image" -}}
{{- printf "%s:%s" .Values.hibou.image.repository (.Values.hibou.image.tag | default .Chart.AppVersion | toString) -}}
{{- end -}}

{{- define "hibou.metricsPort" -}}
{{- if .Values.hibou.metrics.enabled -}}{{ .Values.hibou.metrics.port | int }}{{- else -}}0{{- end -}}
{{- end -}}

{{/*
GOMEMLIMIT in bytes: percent of a container memory limit. Empty when there is
no limit, the percentage is 0, or the quantity uses an unsupported suffix.
Usage: include "hibou.goMemLimit" (dict "resources" .Values.hibou.resources "percent" .Values.hibou.goMemLimitPercent)
*/}}
{{- define "hibou.goMemLimit" -}}
{{- $percent := .percent | default 0 | float64 -}}
{{- $limit := "" -}}
{{- with .resources }}{{ with .limits }}{{ with .memory }}{{ $limit = toString . }}{{ end }}{{ end }}{{ end -}}
{{- if and $limit (gt $percent 0.0) -}}
{{- $number := regexFind "^[0-9]+(\\.[0-9]+)?" $limit -}}
{{- $unit := trimPrefix $number $limit -}}
{{- $multipliers := dict "" 1.0 "Ki" 1024.0 "Mi" 1048576.0 "Gi" 1073741824.0 "Ti" 1099511627776.0 "k" 1000.0 "K" 1000.0 "M" 1000000.0 "G" 1000000000.0 "T" 1000000000000.0 -}}
{{- if and $number (hasKey $multipliers $unit) -}}
{{- mulf ($number | float64) (index $multipliers $unit) $percent 0.01 | floor | int64 -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
NetworkPolicy `from` peer selecting this release's pods of the given components.
Usage: include "hibou.componentPeer" (dict "root" . "components" (list "server" "worker"))
*/}}
{{- define "hibou.componentPeer" -}}
- podSelector:
    matchLabels:
      {{- include "hibou.selectorLabels" .root | nindent 6 }}
    matchExpressions:
      - key: app.kubernetes.io/component
        operator: In
        values: {{ toJson .components }}
{{- end -}}

{{/*
The MCP listener port, or 0 when MCP is off.
*/}}
{{- define "hibou.mcpPort" -}}
{{- if dig "mcp" "enabled" false .Values.hibou -}}{{ dig "mcp" "port" 8081 .Values.hibou | int }}{{- else -}}0{{- end -}}
{{- end -}}

{{/*
Convert a Kubernetes byte quantity (e.g. 10Gi, 512Mi, 1000000) to integer bytes.
Returns empty string if empty or unsupported.
*/}}
{{- define "hibou.quantityBytes" -}}
{{- $q := toString (. | default "") | trim -}}
{{- if $q -}}
{{- $number := regexFind "^[0-9]+(\\.[0-9]+)?" $q -}}
{{- $unit := trimPrefix $number $q -}}
{{- $multipliers := dict "" 1.0 "Ki" 1024.0 "Mi" 1048576.0 "Gi" 1073741824.0 "Ti" 1099511627776.0 "k" 1000.0 "K" 1000.0 "M" 1000000.0 "G" 1000000000.0 "T" 1000000000000.0 -}}
{{- if and $number (hasKey $multipliers $unit) -}}
{{- mulf ($number | float64) (index $multipliers $unit) | floor | int64 -}}
{{- end -}}
{{- end -}}
{{- end -}}

