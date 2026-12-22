# apps/worker: the composition root

One deployable worker that wires every package from config, so a shape-A install runs Stages 1 and 2 unattended.

```sh
# env contract: deploy/helm/README.md (parsed by parseDeploymentConfig from platform-core)
VC_COMPONENT=worker VC_TENANT_ID=acme VC_REGION=eu DATABASE_URL=postgres://... \
VC_KMS_LOCAL_MASTER_KEY="$(openssl rand -base64 32)" \
VC_TEMPORAL_ADDRESS=temporal:7233 VC_TEMPORAL_NAMESPACE=cvecatcher-acme \
node --experimental-strip-types apps/worker/src/main.ts
```

## Startup sequence (`src/main.ts`)

1. `parseDeploymentConfig(env)`; logs `describeDeploymentConfig()` (no secrets) and which optional integrations are set.
2. `/healthz` + `/readyz` listen on `$PORT` straight away (readiness stays 503 until all workers run).
3. `createPgDb` + `migrate` over every table-owning package (`migrationDirs()`: platform-core, advisory-plane,
   inventory, ai, ownership).
4. `composeWorker` (`src/compose.ts`, no process side effects):
   KMS (`LocalKms` / `AwsKms` per `VC_KMS_MODE`) -> `TenantPayloadCodec` (the Temporal data converter, so Temporal and
   its database only see ciphertext) -> repositories -> registries (`src/registries.ts`: feeds, ecosystems with the
   scheme registry, reachability analyzers with `AiReachabilityAnalyzer` appended only when AI is enabled, AI
   providers, notifiers, remediators, ownership and inventory sources) -> activities -> worker plan + schedules.
5. Startup warnings, e.g. **EU tenant on `anthropic-api` needs a zero-data-retention agreement**.
6. Tenant bootstrap: shape A defines the tenant in config, so it is upserted (region pinned, entitlements replaced).
7. Temporal Schedules, create-or-update; then one Temporal Worker per task queue. SIGTERM drains the workers.

## Task queues and entitlement gating

| Queue | When | Workflows | Activities |
|---|---|---|---|
| `vc-advisory` | always | detect module (`advisorySyncWorkflow`) | `AdvisoryActivities` |
| `vc-detect` | always (detect is always on) | detect module | platform, advisory reads, inventory, detect + triage, notify |
| `vc-watch` | `watch` entitlement | watch module | platform, watch, notify |
| `vc-fix` | `fix` entitlement | fix module | platform, fix, notify |
| `vc-ai` | always | none (activity-only) | the AI-capable activities of the entitled products, at 1/4 of the concurrency |

Entitlements come from `VC_ENTITLEMENTS` (shape A) and are evaluated once at startup (`activeProducts`): expired
trials do not count, and a product that is not held is **not even constructed**. Changing entitlements rolls the pods.
Workflows independently re-check entitlements at workflow time via `PlatformActivities.hasEntitlement`.

## Schedules (`src/schedules.ts`)

Pure definitions (snapshot-tested), all UTC, overlap `SKIP`:

| Schedule | Cron | Workflow |
|---|---|---|
| `vc-advisory-sync-<feed>` | hourly, staggered (osv :05, ghsa :15, nvd :25, vendor-csaf :45); kev 06:10, epss 07:20 daily | `advisorySyncWorkflow` on `vc-advisory` |
| `vc-inventory-<tenant>` | 02:30 daily | `inventoryWorkflow` on `vc-detect` |
| `vc-detect-<tenant>` | hourly at :40 | `detectWorkflow` on `vc-detect` |

`ensureSchedules` is idempotent: each schedule's action memo holds a hash of its definition. Unchanged = no RPC,
changed or hand-made = update (keeps an operator's pause), missing = create (a creation race with another replica
falls back to update).

## Air-gapped mode

`VC_AIRGAP=true` (config forces `VC_AI_PROVIDER=disabled`). Feeds read the `deploy/airgap` bundle in
`VC_FEED_MIRROR_DIR` (`src/airgap/`): OSV bulk zips (own small ZIP64-capable reader), NVD page files, and the
WP-05 KEV/EPSS feeds over a file-backed `MirrorHttpClient` that can never reach the network. Cursors carry the bundle
id, so loading a new bundle re-ingests it. GHSA and vendor CSAF have no offline source and are not registered.

## Product modules (`src/products.ts`)

The worker reaches detect, watch and fix through this one file: `<product>WorkflowsPath` and
`create<Product>Activities(deps)`. `ProductDeps` holds everything the worker builds for them.

## Design notes

- `PlatformActivities`: entitlements at workflow time, findings through `FindingRepository` (RLS), and every
  `transitionFinding` appended to the audit chain (ids and states only; AI-derived verdicts use the `ai` actor).
- `ActivityContextFactory`: region from `TenantRepository` (cached: regions never change), refuses unknown tenants and
  tenants pinned to another region, logger is `child({ tenant_id })`.
- Settings not yet in the Helm env contract (`src/extra-env.ts`, TODO(contract-change)): `GITHUB_APP_ID` +
  `GITHUB_APP_PRIVATE_KEY`, `GITHUB_TOKEN`, `NVD_API_KEY`, `VC_DEPENDENCY_TRACK_URL`, `VC_OWNERSHIP_CONFIG_REPO`.
  Missing ones degrade with a startup warning.
- `VC_TEMPORAL_TASK_QUEUE` is ignored (warned): workflows route by the contract `TASK_QUEUES`.

## Tests

All hermetic (PGlite, fakes, no Temporal server, no network): config -> wiring (`compose.test.ts`), worker plan and
entitlement gating (`plan.test.ts`), schedule snapshot and idempotency (`schedules.test.ts`), platform activities and
context factory (`activities.test.ts`), `runWorker` end to end with health endpoints (`main.test.ts`), offline feeds
(`airgap.test.ts`).

## Hosted mode: every Git host, plans, email

`VC_HOSTED=1` turns the worker into the hosted product's worker. Self-hosted (unset) is unchanged: no new queue,
schedule, service or wrapper is constructed, and the golden parity suite stays green.

| Setting | Meaning |
|---|---|
| `VC_HOSTED=1` | hosted mode |
| `VC_APP_BASE_URL` | web app origin for links in email (required in hosted mode; same variable as apps/api) |
| `VC_EMAIL_*` | the mailer (same variables as apps/api, `emailConfigFromEnv`); absent = no email, startup warning |
| `VC_BILLING_LIMITS`, `VC_BILLING_TRIAL_*` | plan limits (`planCatalogFromEnv`, same as apps/api) |
| `VC_GIT_<GITLAB\|BITBUCKET\|AZURE_DEVOPS\|GITEA>_TOKEN_URL` / `_CLIENT_ID` / `_CLIENT_SECRET` | OAuth apps that refresh `oauth` Git connections (optional) |
| `VC_GITHUB_API_URL` | GHES API base for the GitHub host client (optional) |

**Git hosts** (`src/hosts/`). `TargetGitRouter` is the `GitHostRegistry` everything per target goes through:
GitHub targets (`Target.provider` absent or `github`) are served by the worker's own `GitHubClient` exactly as before
(the router only delegates); every other provider by platform-core's `createGitHostRegistry` over
`PgGitConnectionStore`.
- Inventory: `HostRoutingInventorySource` keeps the original `CdxgenRepoSource` for GitHub and builds the same source
  over the target's host client otherwise. `isGitCoverageGapError` (no connection, ambiguous, bad credential,
  unsupported host) becomes a `not-inventoried` coverage gap; the previous SBOM's components are kept, so an
  unreachable host never reads as "fixed".
- Ownership: CODEOWNERS (host-specific paths) and repo teams through the target's client; an unreachable host falls
  through to the next source.
- Detect (reachability checkout), Watch (manifest constraints): `git.forTarget(target)`.
- Fix: `HostRenovateRemediator` runs Renovate with the host's platform (`gitlab`, `bitbucket`, `azure`, `gitea`),
  endpoint and the connection's credential (resolved and refreshed by `GitConnectionResolver`). It rewrites only the
  platform fields of `RENOVATE_CONFIG` and the token env; the PR reference carries the host's provider and web URL.
  `HostLockfileEditRemediator` pushes our own pin edits with the credential in git env (never argv or the remote URL)
  and opens the PR with `GitHostClient.openPullRequest`. Merging a host PR uses the target's client; a CI result that
  never arrived (no webhook) is read once from `commitStatus` of the PR branch. Host CI webhooks still signal
  `ciResult` first. ai-patch stays GitHub-only (it dispatches the Claude Code GitHub Action).

**Plans** (`src/hosted/`). A worker-owned queue `vc-hosted` runs `hostedMaintenanceWorkflow` hourly
(`vc-hosted-maintenance`): `billing.sweep()` (trial reminders and expiry), then a reconcile that gives each workspace
of this region (not the deployment tenant, which keeps its static schedules) its plan's schedules, idempotently
(`ensureSchedules` hashes):

| Schedule | Cron |
|---|---|
| `vc-rescan-<tenant>` | `plannedRescanWorkflow` at the plan's `rescanIntervalMinutes`: free weekly, team daily, business hourly (rounded up to every N hours dividing 24, never below hourly); staggered per tenant |
| `vc-digest-<tenant>` | `weeklyDigestWorkflow`, Mondays 06:00-08:59 UTC (only with a mailer) |
| `vc-detect-<tenant>` | the detect daemon keep-alive, as for the deployment tenant |

`plannedRescanWorkflow` asks `billing.rescanPolicy` per target at run time and starts `inventoryWorkflow` (child, on
`vc-detect`) for the targets within the plan; over-limit targets are counted as paused. Auto-merge happens only when
the plan has `autoFix` (Fix's `evaluateAutoMerge`); products are all constructed and gated per workspace at workflow
time by entitlements, which billing mirrors from the plan.

**Email.** The `EmailNotifier` is registered next to Slack: urgent findings (exploited, critical, high) go to the
owning team right away, the rest to the digest; Watch moving an alerted finding to FIX_AVAILABLE sends `fix-released`.
Teams without an email channel get `email: 'members'` in hosted mode. Team members are the workspace's owners, admins
and members from the accounts store (no team-to-user assignment exists yet). The digest (`buildDigest` +
`sendWeeklyDigest`) covers the previous Monday-to-Monday week and is idempotent per team, week and member.

Tests: `test/multihost.test.ts` (a GitLab target end to end: inventory, findings, Renovate MR, merge, plan gate, CI
from commit status, coverage gaps), `test/hosted.test.ts` (schedule intervals per plan, reconcile idempotency,
over-limit targets, digest, alerts, self-hosted unchanged), `test/hosts.test.ts` (routing, Renovate platforms,
lockfile edit on a host).
