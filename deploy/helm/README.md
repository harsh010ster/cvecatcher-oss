# deploy/helm: the cvecatcher chart

Hosting shape A (self-hosted, single-tenant) on Kubernetes >= 1.27.

```sh
git clone https://github.com/harsh010ster/cvecatcher-oss
cd cvecatcher-oss
kubectl create ns cvecatcher
kubectl label ns cvecatcher pod-security.kubernetes.io/enforce=restricted
kubectl -n cvecatcher create secret generic cvecatcher-postgres --from-literal=url='postgres://...'
kubectl -n cvecatcher create secret generic cvecatcher-kms --from-literal=master-key="$(openssl rand -base64 32)"
helm dependency build deploy/helm/cvecatcher       # only needed for the optional bundled deps
helm install cvecatcher deploy/helm/cvecatcher -n cvecatcher \
  --set temporal.address=temporal-frontend.temporal.svc:7233 \
  --set temporal.namespace=cvecatcher-default
```

Offline: see [`../airgap/README.md`](../airgap/README.md) and `cvecatcher/values-airgap.yaml`.
Evaluation with Temporal + Postgres inside the release: `cvecatcher/values-bundled.yaml`.

## What it deploys

| Component | Kind | Exposed | Secrets it receives |
|---|---|---|---|
| worker | Deployment (no Service) | no | Postgres URL, KMS key, AI key (if any) |
| api | Deployment + Service | ingress `/api` (and web pods) | Postgres URL, KMS key |
| webhook-bridge | Deployment + Service | ingress, own host | Postgres URL, KMS key |
| web | Deployment + Service | ingress `/` | none |

Plus: ConfigMap, ServiceAccount (token not automounted), PodDisruptionBudgets, NetworkPolicies,
optional Ingress, optional Namespace with Pod Security labels, and optional bundled Temporal
(`temporal` 1.8.0 from go.temporal.io) / Postgres (`bitnami/postgresql` 18.12.28), both **disabled by default**.

## Key values

| Value | Default | Meaning |
|---|---|---|
| `temporal.address` / `temporal.namespace` | `temporal-frontend.temporal.svc.cluster.local:7233` / `cvecatcher-default` | Temporal frontend and the tenant's namespace |
| `temporal.tls.*` | off | mTLS client cert Secret, mounted at `/etc/cvecatcher/temporal-tls` |
| `postgres.existingSecret` / `secretKey` | `cvecatcher-postgres` / `url` | Secret with the Postgres URL (`DATABASE_URL`) |
| `kms.mode` | `local` | `local` (master key Secret) or `aws` (`kms.aws.keyArn`, IRSA via `serviceAccount.annotations`) |
| `region` | `eu` | tenant region pin (`eu` \| `us`); also defaults `AWS_REGION` |
| `ai.provider` | `disabled` | `anthropic-api` \| `bedrock-eu` \| `vertex-eu` \| `disabled` |
| `entitlements` | `[{product: detect}]` | `detect \| watch \| fix \| comply \| vendor`, optional `trial`/`expiresAt` |
| `airgap.enabled` | `false` | forces AI off, drops internet egress, mounts the feed PVC |
| `image.registry` / `image.tag` / `image.digests` | ghcr.io/harsh010ster / appVersion / – | per-component digests override tags |
| `networkPolicy.*` | enabled | default-deny + per-component allow rules; see below |

The full shape is enforced by `values.schema.json`; cross-field rules (e.g. `kms.mode=aws` needs
a key ARN, air-gap needs `ai.provider=disabled`, EU-only AI providers can't serve `region=us`,
duplicate entitlements) fail at render time in `_helpers.tpl` (`cvecatcher.validate`).

### Migrations and database logins

`postgres.migrations.mode` picks who runs the migrations:

- `start` (default, unchanged): the worker runs them at every start, logging in with `postgres.existingSecret` like
  every app. That login needs CREATE on the database and on schema `public`.
- `job`: a `pre-install,pre-upgrade` hook Job (`<release>-cvecatcher-migrate`, the worker image) logs in as the
  database owner (`postgres.migrations.ownerSecret`), applies every package migration, then creates or updates the
  least-privilege logins `vc_api`, `vc_worker` and `vc_bridge` with their passwords from
  `postgres.migrations.rolePasswordsSecret` (keys `VC_DB_API_PASSWORD`, `VC_DB_WORKER_PASSWORD`,
  `VC_DB_BRIDGE_PASSWORD`). The scripts are `files/migrate.mjs` and `files/roles.mjs`, copies of
  `deploy/prod/migrate/` (`deploy/docker/tests/check-prod.mjs` fails when they drift). Each app then logs in with its
  own Secret (`postgres.logins.{worker,api,webhookBridge}`), and the worker gets `VC_MIGRATIONS=external`: it checks
  that nothing is pending and refuses to start otherwise, with no DDL rights. Only the Job sees the owner URL.

```sh
kubectl create secret generic vc-pg-owner  --from-literal=url='postgres://cvecatcher:...@db/cvecatcher?sslmode=verify-full'
kubectl create secret generic vc-pg-roles  --from-literal=VC_DB_API_PASSWORD=... --from-literal=VC_DB_WORKER_PASSWORD=... --from-literal=VC_DB_BRIDGE_PASSWORD=...
kubectl create secret generic vc-pg-worker --from-literal=url='postgres://vc_worker:<VC_DB_WORKER_PASSWORD>@db/cvecatcher?sslmode=verify-full'
# likewise vc-pg-api (vc_api) and vc-pg-bridge (vc_bridge); then -f deploy/helm/tests/values/migrate-job.yaml
```

### Environment contract (what the apps read)

`VC_COMPONENT`, `VC_TENANT_ID`, `VC_TENANT_NAME`, `VC_REGION`, `VC_ENTITLEMENTS` (JSON array of
`Entitlement`), `VC_TEMPORAL_ADDRESS`, `VC_TEMPORAL_NAMESPACE`, `VC_TEMPORAL_TASK_QUEUE`,
`VC_TEMPORAL_TLS_DIR`, `VC_TEMPORAL_TLS_SERVER_NAME`, `DATABASE_URL`, `VC_MIGRATIONS` (worker, job mode), `VC_KMS_MODE`,
`VC_KMS_LOCAL_MASTER_KEY` | `VC_KMS_AWS_KEY_ARN` + `AWS_REGION`, `VC_AI_PROVIDER`,
`VC_AI_TOKEN_BUDGET`, `ANTHROPIC_API_KEY` | `VC_AI_BEDROCK_REGION` | `VC_AI_VERTEX_PROJECT_ID` +
`VC_AI_VERTEX_LOCATION`, `VC_AIRGAP`, `VC_FEED_MIRROR_DIR`, `VC_WORKER_MAX_CONCURRENT_ACTIVITIES`,
`PORT`, `LOG_LEVEL`, plus ConfigMap keys `VC_HOSTING_SHAPE`, `VC_API_URL`,
`VC_WEBHOOK_PUBLIC_HOST`, `VC_TEMPORAL_CODEC_ENDPOINT`.
This is not yet a typed contract in `@cvecatcher/contracts`.

## Security posture

- **Pod Security `restricted`:** non-root uid 10001, `seccompProfile: RuntimeDefault`, no privilege
  escalation, all capabilities dropped, read-only root FS; `/tmp` (and the worker's `/work`) are
  size-limited `emptyDir`s. The schema rejects values that weaken these.
- **Least privilege secrets:** components only get the Secrets they need (table above); secrets
  are always `secretKeyRef`, never literals in values.
- **NetworkPolicies:** default-deny for all chart pods, then per component: DNS; Temporal
  (`temporal.port`) and Postgres (`postgres.port`), optionally pinned with `temporalPeers` /
  `postgresPeers`; HTTPS to the internet excluding private ranges and the cloud metadata IP
  (never in air-gap mode); web may only reach the api. The worker accepts no ingress.
- **Resources:** every container has CPU/memory requests and limits; the worker also bounds
  ephemeral storage.
- Bundled Temporal/Postgres are third-party charts and are **not** guaranteed to satisfy
  `restricted`; use them for evaluation only.

## Tests

```sh
deploy/helm/tests/run.sh            # helm lint --strict, helm template scenarios + assertions
deploy/helm/tests/run.sh --offline  # same, without fetching the bundled dependency charts
```

`tests/test_chart.py` renders the chart for: defaults, AWS KMS + Bedrock + trial entitlements,
Anthropic API key, air-gap, ingress + digests + Temporal mTLS + namespace, a disabled component,
the bundled-deps example, the migrate Job with per-app logins, and 20 invalid configurations that must be rejected. It asserts the
restricted PSS fields, resources, secret scoping, NetworkPolicy shape and env contract. If
`kubeconform` is installed, rendered manifests are also validated against the Kubernetes schemas.
Requirements: helm >= 3.14, python3 + PyYAML.
