{{/* vim: set filetype=mustache: */}}

{{- define "cvecatcher.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "cvecatcher.fullname" -}}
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

{{- define "cvecatcher.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Ordered component list: key in values -> kebab name used for resources and images. */}}
{{- define "cvecatcher.components" -}}
worker: worker
api: api
webhookBridge: webhook-bridge
web: web
{{- end -}}

{{- define "cvecatcher.labels" -}}
helm.sh/chart: {{ include "cvecatcher.chart" . }}
app.kubernetes.io/name: {{ include "cvecatcher.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: cvecatcher
{{- end -}}

{{- define "cvecatcher.selectorLabels" -}}
app.kubernetes.io/name: {{ include "cvecatcher.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Usage: include "cvecatcher.componentSelectorLabels" (dict "root" $ "component" "worker") */}}
{{- define "cvecatcher.componentSelectorLabels" -}}
{{ include "cvecatcher.selectorLabels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "cvecatcher.componentLabels" -}}
{{ include "cvecatcher.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "cvecatcher.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "cvecatcher.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Usage: include "cvecatcher.image" (dict "root" $ "key" "webhookBridge" "component" "webhook-bridge") */}}
{{- define "cvecatcher.image" -}}
{{- $img := .root.Values.image -}}
{{- $repo := printf "%s/%s%s" (trimSuffix "/" $img.registry) $img.prefix .component -}}
{{- $digest := get ($img.digests | default dict) .key -}}
{{- if $digest -}}
{{- printf "%s@%s" $repo $digest -}}
{{- else -}}
{{- printf "%s:%s" $repo (default .root.Chart.AppVersion $img.tag) -}}
{{- end -}}
{{- end -}}

{{- define "cvecatcher.awsRegion" -}}
{{- if .Values.awsRegion -}}
{{- .Values.awsRegion -}}
{{- else if eq .Values.region "eu" -}}
eu-central-1
{{- else -}}
us-east-1
{{- end -}}
{{- end -}}

{{/* Fail fast on inconsistent configuration (schema covers shape; this covers cross-field rules). */}}
{{- define "cvecatcher.validate" -}}
{{- if and (eq .Values.kms.mode "aws") (not .Values.kms.aws.keyArn) -}}
{{- fail "kms.mode=aws requires kms.aws.keyArn" -}}
{{- end -}}
{{- if and (eq .Values.kms.mode "local") (not .Values.kms.local.existingSecret) -}}
{{- fail "kms.mode=local requires kms.local.existingSecret (a Secret with the master key)" -}}
{{- end -}}
{{- if not .Values.postgres.existingSecret -}}
{{- fail "postgres.existingSecret is required (Secret holding the Postgres URL)" -}}
{{- end -}}
{{- if and .Values.airgap.enabled (ne .Values.ai.provider "disabled") -}}
{{- fail "airgap.enabled=true requires ai.provider=disabled (air-gapped installs are deterministic-only)" -}}
{{- end -}}
{{- if and .Values.airgap.enabled (eq .Values.kms.mode "aws") (not .Values.networkPolicy.extraEgress) .Values.networkPolicy.enabled -}}
{{- fail "airgap.enabled=true with kms.mode=aws needs networkPolicy.extraEgress for the KMS VPC endpoint" -}}
{{- end -}}
{{- if and (eq .Values.ai.provider "anthropic-api") (not .Values.ai.existingSecret) -}}
{{- fail "ai.provider=anthropic-api requires ai.existingSecret (Secret with the API key)" -}}
{{- end -}}
{{- if and (eq .Values.ai.provider "vertex-eu") (not .Values.ai.vertex.projectId) -}}
{{- fail "ai.provider=vertex-eu requires ai.vertex.projectId" -}}
{{- end -}}
{{- if and (eq .Values.region "us") (has .Values.ai.provider (list "bedrock-eu" "vertex-eu")) -}}
{{- fail (printf "ai.provider=%s keeps AI calls in the EU, but region=us; pick a provider in the tenant's region" .Values.ai.provider) -}}
{{- end -}}
{{- if eq .Values.postgres.migrations.mode "job" -}}
{{- if not .Values.postgres.migrations.ownerSecret -}}
{{- fail "postgres.migrations.mode=job requires postgres.migrations.ownerSecret (Secret with the owner's URL)" -}}
{{- end -}}
{{- if not .Values.postgres.migrations.rolePasswordsSecret -}}
{{- fail "postgres.migrations.mode=job requires postgres.migrations.rolePasswordsSecret (VC_DB_*_PASSWORD keys)" -}}
{{- end -}}
{{- range $k := list "worker" "api" "webhookBridge" -}}
{{- if and (index $.Values $k).enabled (not (index $.Values.postgres.logins $k).existingSecret) -}}
{{- fail (printf "postgres.migrations.mode=job requires postgres.logins.%s.existingSecret (that app's own login URL)" $k) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and .Values.temporal.tls.enabled (not .Values.temporal.tls.secretName) -}}
{{- fail "temporal.tls.enabled=true requires temporal.tls.secretName" -}}
{{- end -}}
{{- $products := list -}}
{{- range .Values.entitlements -}}
{{- if has .product $products -}}
{{- fail (printf "entitlements: product %q listed twice" .product) -}}
{{- end -}}
{{- $products = append $products .product -}}
{{- end -}}
{{- end -}}

{{/*
Least privilege: which secrets each component receives.
  db: DATABASE_URL   kms: KMS key material   ai: AI provider credentials
*/}}
{{- define "cvecatcher.secretNeeds" -}}
worker: { db: true, kms: true, ai: true }
api: { db: true, kms: true, ai: false }
webhookBridge: { db: true, kms: true, ai: false }
web: { db: false, kms: false, ai: false }
{{- end -}}

{{/* Shared env. Usage: include "cvecatcher.env" (dict "root" $ "key" "worker" "component" "worker") */}}
{{- define "cvecatcher.env" -}}
{{- $needs := index (include "cvecatcher.secretNeeds" .root | fromYaml) .key -}}
- name: VC_COMPONENT
  value: {{ .component | quote }}
- name: VC_TENANT_ID
  value: {{ .root.Values.tenant.id | quote }}
- name: VC_TENANT_NAME
  value: {{ .root.Values.tenant.name | quote }}
- name: VC_REGION
  value: {{ .root.Values.region | quote }}
- name: VC_ENTITLEMENTS
  value: {{ .root.Values.entitlements | default list | toJson | quote }}
- name: VC_TEMPORAL_ADDRESS
  value: {{ .root.Values.temporal.address | quote }}
- name: VC_TEMPORAL_NAMESPACE
  value: {{ .root.Values.temporal.namespace | quote }}
- name: VC_TEMPORAL_TASK_QUEUE
  value: {{ .root.Values.temporal.taskQueue | quote }}
{{- if .root.Values.temporal.tls.enabled }}
- name: VC_TEMPORAL_TLS_DIR
  value: /etc/cvecatcher/temporal-tls
- name: VC_TEMPORAL_TLS_SERVER_NAME
  value: {{ .root.Values.temporal.tls.serverName | quote }}
{{- end }}
{{- if $needs.db }}
{{- $jobMode := eq .root.Values.postgres.migrations.mode "job" }}
{{- $login := ternary (index .root.Values.postgres.logins .key) (dict "existingSecret" .root.Values.postgres.existingSecret "secretKey" .root.Values.postgres.secretKey) $jobMode }}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ $login.existingSecret }}
      key: {{ $login.secretKey }}
{{- if and $jobMode (eq .key "worker") }}
- name: VC_MIGRATIONS
  value: "external"
{{- end }}
{{- end }}
- name: VC_KMS_MODE
  value: {{ .root.Values.kms.mode | quote }}
{{- if not $needs.kms }}
{{- else if eq .root.Values.kms.mode "local" }}
- name: VC_KMS_LOCAL_MASTER_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .root.Values.kms.local.existingSecret }}
      key: {{ .root.Values.kms.local.secretKey }}
{{- else }}
- name: VC_KMS_AWS_KEY_ARN
  value: {{ .root.Values.kms.aws.keyArn | quote }}
- name: AWS_REGION
  value: {{ default (include "cvecatcher.awsRegion" .root) .root.Values.kms.aws.region | quote }}
{{- end }}
- name: VC_AI_PROVIDER
  value: {{ .root.Values.ai.provider | quote }}
- name: VC_AI_TOKEN_BUDGET
  value: {{ .root.Values.ai.tokenBudget | int64 | quote }}
{{- if not $needs.ai }}
{{- else if eq .root.Values.ai.provider "anthropic-api" }}
- name: ANTHROPIC_API_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .root.Values.ai.existingSecret }}
      key: {{ .root.Values.ai.secretKey }}
{{- else if eq .root.Values.ai.provider "bedrock-eu" }}
- name: VC_AI_BEDROCK_REGION
  value: {{ .root.Values.ai.bedrock.region | quote }}
{{- else if eq .root.Values.ai.provider "vertex-eu" }}
- name: VC_AI_VERTEX_PROJECT_ID
  value: {{ .root.Values.ai.vertex.projectId | quote }}
- name: VC_AI_VERTEX_LOCATION
  value: {{ .root.Values.ai.vertex.location | quote }}
{{- end }}
- name: VC_AIRGAP
  value: {{ .root.Values.airgap.enabled | quote }}
- name: LOG_LEVEL
  value: {{ .root.Values.logLevel | quote }}
{{- with .root.Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end -}}
