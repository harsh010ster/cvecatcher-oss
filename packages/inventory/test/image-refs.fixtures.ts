/**
 * Small IaC fixtures for image-refs.test.ts. The Helm charts are trimmed excerpts of prometheus-community/helm-charts
 * at cfc5f651 (Apache-2.0), keeping exactly the idioms the dogfood report (a test scan of helm-charts) lists as
 * the reasons a naive values.yaml read gets 20% of references wrong.
 */
import type { RepoFile } from '../src/image-refs.js';

const f = (path: string, content: string): RepoFile => ({ path, content });

/** node-exporter: empty tag -> `printf "v%s" .Chart.AppVersion`, `-distroless` via ternary, helm-test busybox. */
export const NODE_EXPORTER: RepoFile[] = [
  f('charts/prometheus-node-exporter/Chart.yaml', `apiVersion: v2
name: prometheus-node-exporter
description: A Helm chart for prometheus node-exporter
version: 6.0.0
# renovate: github=prometheus/node_exporter
appVersion: 1.13.1
type: application
`),
  f('charts/prometheus-node-exporter/values.yaml', `# Default values for prometheus-node-exporter.
image:
  registry: quay.io
  repository: prometheus/node-exporter
  # Overrides the image tag whose default is {{ printf "v%s" .Chart.AppVersion }}
  tag: ""
  # Use the distroless image variant.
  distroless: false
  pullPolicy: IfNotPresent
  digest: ""

global:
  # To help compatibility with other charts which use global.imagePullSecrets.
  imagePullSecrets: []
  imageRegistry: ""

kubeRBACProxy:
  enabled: false
  image:
    registry: quay.io
    repository: brancz/kube-rbac-proxy
    tag: v0.23.1
    sha: ""
`),
  f('charts/prometheus-node-exporter/templates/_helpers.tpl', `{{/*
The image to use
*/}}
{{- define "prometheus-node-exporter.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s/%s:%s%s@%s" .Values.image.registry .Values.image.repository (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) (ternary "-distroless" "" .Values.image.distroless) .Values.image.digest }}
{{- else }}
{{- printf "%s/%s:%s%s" .Values.image.registry .Values.image.repository (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) (ternary "-distroless" "" .Values.image.distroless) }}
{{- end }}
{{- end }}
`),
  f('charts/prometheus-node-exporter/templates/tests/test-connection.yaml', `apiVersion: v1
kind: Pod
metadata:
  name: "{{ include "prometheus-node-exporter.fullname" . }}-test-connection"
  annotations:
    "helm.sh/hook": test
spec:
  containers:
    - name: wget
      image: busybox
      command: ['wget']
  restartPolicy: Never
`),
  f('charts/prometheus-node-exporter/ci/distroless-values.yaml', `image:
  distroless: true
`),
];

/** kube-prometheus-stack: operator tag from appVersion (already "v"), thanosImage, busybox sha, kubectl from the cluster. */
export const KUBE_PROMETHEUS_STACK: RepoFile[] = [
  f('charts/kube-prometheus-stack/Chart.yaml', `apiVersion: v2
name: kube-prometheus-stack
version: 94.2.0
# renovate: github=prometheus-operator/prometheus-operator
appVersion: v0.95.2
dependencies:
  - name: crds
    version: "0.0.0"
    condition: crds.enabled
  - name: prometheus-node-exporter
    version: "6.0.0"
    repository: oci://ghcr.io/prometheus-community/charts
    condition: nodeExporter.enabled
  - name: grafana
    version: "14.6.1"
    repository: oci://ghcr.io/grafana-community/helm-charts
    condition: grafana.enabled
`),
  f('charts/kube-prometheus-stack/values.yaml', `crds:
  enabled: true
  upgradeJob:
    enabled: false
    image:
      busybox:
        registry: docker.io
        repository: busybox
        tag: "latest"
        sha: ""
      kubectl:
        registry: registry.k8s.io
        repository: kubectl
        tag: ""  # defaults to the Kubernetes version
        sha: ""

nodeExporter:
  enabled: true

prometheus-node-exporter:
  image:
    distroless: true

grafana:
  enabled: true

prometheusOperator:
  image:
    registry: quay.io
    repository: prometheus-operator/prometheus-operator
    # if not set appVersion field from Chart.yaml is used
    tag: ""
    sha: ""
  thanosImage:
    registry: quay.io
    repository: thanos/thanos
    tag: v0.42.5
    sha: ""

prometheus:
  prometheusSpec:
    image:
      registry: quay.io
      repository: prometheus/prometheus
      tag: v3.16.0-distroless
      sha: ""
`),
  f('charts/kube-prometheus-stack/templates/prometheus-operator/deployment.yaml', `{{- $operatorRegistry := .Values.global.imageRegistry | default .Values.prometheusOperator.image.registry -}}
spec:
  template:
    spec:
      containers:
        - name: kube-prometheus-stack
          {{- if .Values.prometheusOperator.image.sha }}
          image: "{{ $operatorRegistry }}/{{ .Values.prometheusOperator.image.repository }}:{{ .Values.prometheusOperator.image.tag | default .Chart.AppVersion }}@sha256:{{ .Values.prometheusOperator.image.sha }}"
          {{- else }}
          image: "{{ $operatorRegistry }}/{{ .Values.prometheusOperator.image.repository }}:{{ .Values.prometheusOperator.image.tag | default .Chart.AppVersion }}"
          {{- end }}
`),
  f('charts/kube-prometheus-stack/charts/crds/Chart.yaml', `apiVersion: v2
name: crds
version: 0.0.0
`),
  f('charts/kube-prometheus-stack/charts/crds/templates/upgrade/job.yaml', `{{- if .Values.upgradeJob.enabled }}
spec:
  template:
    spec:
      initContainers:
        - name: busybox
          {{- $busyboxRegistry := .Values.global.imageRegistry | default .Values.upgradeJob.image.busybox.registry -}}
          image: "{{ $busyboxRegistry }}/{{ .Values.upgradeJob.image.busybox.repository }}:{{ .Values.upgradeJob.image.busybox.tag }}"
      containers:
        - name: kubectl
          {{- $kubectlRegistry := .Values.global.imageRegistry | default .Values.upgradeJob.image.kubectl.registry -}}
          {{- $defaultKubernetesVersion := regexFind "v\\\\d+\\\\.\\\\d+\\\\.\\\\d+" .Capabilities.KubeVersion.Version -}}
          image: "{{ $kubectlRegistry }}/{{ .Values.upgradeJob.image.kubectl.repository }}:{{ .Values.upgradeJob.image.kubectl.tag | default $defaultKubernetesVersion }}"
{{- end }}
`),
];

/** Non-standard value schemas: druid `image.name`, mysql `cloudsqlproxy.image.repo`, modbus date tags. */
export const ODD_SCHEMAS: RepoFile[] = [
  f('charts/prometheus-druid-exporter/Chart.yaml', `apiVersion: v2
name: prometheus-druid-exporter
version: 1.2.0
appVersion: "v0.11"
`),
  f('charts/prometheus-druid-exporter/values.yaml', `image:
  name: "quay.io/opstree/druid-exporter"
  tag: "v0.11"
  pullPolicy: IfNotPresent
`),
  f('charts/prometheus-druid-exporter/templates/deployment.yaml', `spec:
  containers:
    - image: "{{ .Values.image.name }}:{{ .Values.image.tag }}"
`),
  f('charts/prometheus-mysql-exporter/Chart.yaml', `apiVersion: v2
name: prometheus-mysql-exporter
version: 2.13.0
appVersion: v0.21.0
`),
  f('charts/prometheus-mysql-exporter/values.yaml', `image:
  registry: quay.io
  repository: prometheus/mysqld-exporter
  ## if not set charts appVersion var is used
  tag: ""

cloudsqlproxy:
  enabled: false
  image:
    repo: "gcr.io/cloud-sql-connectors/cloud-sql-proxy"
    tag: "2.14.0"
    pullPolicy: "IfNotPresent"
`),
  f('charts/prometheus-mysql-exporter/templates/deployment.yaml', `spec:
  containers:
    - image: "{{ .Values.image.registry }}/{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}"
    {{- if .Values.cloudsqlproxy.enabled }}
    - image: "{{ .Values.cloudsqlproxy.image.repo }}:{{ .Values.cloudsqlproxy.image.tag }}"
    {{- end }}
`),
  f('charts/prometheus-modbus-exporter/Chart.yaml', `apiVersion: v2
name: prometheus-modbus-exporter
version: 0.1.3
appVersion: "0.4.1"
`),
  f('charts/prometheus-modbus-exporter/values.yaml', `image:
  registry: docker.io
  # repository: richih/modbus_exporter
  repository: openenergyprojects/modbus_exporter
  pullPolicy: IfNotPresent
  # Overrides the image tag whose default is the chart appVersion.
  tag: "20230617_a144551"
`),
];

export const DOCKERFILE = f('services/api/Dockerfile', `# syntax=docker/dockerfile:1
ARG NODE_VERSION=22.10.0
ARG BASE=node:\${NODE_VERSION}-alpine3.20
FROM --platform=$BUILDPLATFORM \${BASE} AS build
RUN npm ci
FROM build AS test
RUN npm test
FROM gcr.io/distroless/nodejs22-debian12@sha256:${'a'.repeat(64)} AS runtime
COPY --from=build /app /app
FROM \${UNSET_IMAGE}
FROM scratch
`);

export const COMPOSE = f('deploy/docker-compose.yml', `services:
  db:
    image: postgres:16.4-alpine
    environment:
      POSTGRES_PASSWORD: example
  cache:
    image: "redis:\${REDIS_TAG:-7.4.1}"
  app:
    build: .
  proxy:
    image: \${PROXY_IMAGE}
`);

export const K8S = f('k8s/app.yaml', `apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      initContainers:
      - name: migrate
        image: ghcr.io/acme/migrate:1.4.0
      containers:
        - name: api
          image: ghcr.io/acme/api:2.3.1
          ports:
            - containerPort: 8080
        - name: sidecar
          image: envoyproxy/envoy:v1.31.2 # proxy
---
apiVersion: batch/v1
kind: CronJob
metadata:
  name: nightly
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: report
              image: 'busybox:1.36'
---
apiVersion: monitoring.coreos.com/v1
kind: Prometheus
metadata:
  name: main
spec:
  image: quay.io/prometheus/prometheus:v3.16.0
`);
