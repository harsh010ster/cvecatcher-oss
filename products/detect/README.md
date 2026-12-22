# @cvecatcher/detect

Detect answers "which vulnerabilities really hit us, and which team owns each one?" unattended: advisory sync,
inventory, matching, ownership, scoring, reachability triage and the per-finding lifecycle that hands over to
Watch and Fix.

## Module shape (apps/worker relies on it)

```ts
import { createDetectActivities, detectWorkflowsPath, type DetectActivityDeps } from '@cvecatcher/detect';
import { createAdvisoryActivities } from '@cvecatcher/advisory-plane';

const detectActivities = createDetectActivities({
  contextFor,                 // ActivityContextFactory
  clock, tenants, advisories, targets, sboms, findings,
  ownership,                  // OwnershipResolver
  reachability: [govulncheck, osvCallAnalysis], // deterministic analyzers, in chain order
  aiProviders, redactor, verdictCache, aiCallLog, // AI is built per tenant from these
  github, dependencyTrack,
  // optional: matcher (DefaultMatcher), scorer (DefaultScorer), vex (OpenVexBuilder)
});
await Worker.create({
  taskQueue: TASK_QUEUES.detect, workflowsPath: detectWorkflowsPath,
  activities: { ...detectActivities, ...platformActivities, ...inventoryActivities, ...notifyActivities, ...advisoryActivities },
});
```

`DetectActivityDeps` lists only contract interfaces (plus `ActivityContextFactory` and the contract `FactoryRegistry`).

**Advisory activities wiring:** workflows call `AdvisoryActivities` (from `createAdvisoryActivities` in
`@cvecatcher/advisory-plane`) on their own task queue. Register them on `vc-advisory` (advisorySyncWorkflow) **and**
on `vc-detect` (detectWorkflow reads `listAdvisoriesModifiedSince`, the lifecycle reads `getAdvisory`); they only
touch public advisory data. The detect workers also need `PlatformActivities`, `InventoryActivities` and
`NotifyActivities`.

## Workflows (`src/workflows`, deterministic)

Workflow modules import only `@temporalio/workflow` and `@cvecatcher/contracts` (enforced by
`test/workflow-imports.test.ts`). Workflow time comes from the sandboxed `Date` (`workflowNow()`), never `Date.now()`.
Every contract input works as is; each workflow accepts a few optional extra fields (`*Options` types) for tuning.

| workflow | id | what it does |
|---|---|---|
| `advisorySyncWorkflow(AdvisorySyncInput)` | `advisory-sync:{source}` on `vc-advisory` | `fetchAdvisoryPage` until `hasMore=false`; `continueAsNew` with the cursor every `maxPagesPerRun` (100) pages or when Temporal suggests it. Default returns when caught up (Schedule mode). With `pollInterval` it sleeps and `continueAsNew`s with the cursor forever (daemon mode). |
| `inventoryWorkflow(InventoryInput)` | `inventory:{tenant}` | `listTargets` -> `generateAndStoreSbom` per target (`concurrency`, default 4) -> upload changed SBOMs to Dependency-Track -> signal detect `targetsChanged` with the changed ids (starts detect, abandoned, if it is not running). |
| `detectWorkflow(DetectInput)` | `detect:{tenant}` | One round per run: changed targets (input / `targetsChanged`) are re-matched against all advisories; advisories modified since the keyset cursor are matched against every target. Per (advisory, asset): `resolveOwner` -> `scoreCandidate` -> signal-with-start `findingLifecycleWorkflow` (`lifecycle:{findingId(tenant, advisory, asset, team)}`). Waits `pollInterval` (1h) or a `targetsChanged` signal, then `continueAsNew` with cursor + pending targets. `once: true` returns after catching up. Query `detectStatus`. |
| `findingLifecycleWorkflow(LifecycleInput)` | `lifecycle:{findingId}` | Thin parent, see below. |
| `triageWorkflow(TriageInput)` | `triage:{findingId}` | `analyzeReachability`; affected -> `AFFECTED` + notify; not_affected -> `NOT_AFFECTED` + `pushVex`; needs_human -> `NEEDS_HUMAN` + notify, then waits (no timeout; optional `humanReminderInterval`) for `humanVerdict`. A human verdict always wins. Idempotent on already-triaged findings. |

Every state change goes through `PlatformActivities.transitionFinding` with workflow time as `updatedAt`, is checked
against the contract state machine first, and is audited (`finding.transition`, actor `ai` for AI verdicts,
`human` with the personal-ref id for human ones). The human's free-text note is never stored.

### findingLifecycleWorkflow

- Creates the finding (`NEW`, aliases from `getAdvisory`, `targetRef` from `listTargets`) or, when restarted by
  detect, re-opens a `FIXED` one / refreshes priority.
- `NEW`/`NEEDS_HUMAN` -> child `triageWorkflow` (same task queue). `humanVerdict` sent to the lifecycle is forwarded
  to the running triage.
- `AFFECTED` + `hasEntitlement(tenant, 'watch', workflowTime)` -> child `WORKFLOWS.fixWatch` on `vc-watch`.
  The fix it returns + `'fix'` entitlement -> child `WORKFLOWS.remediation` on `vc-fix`. Children are started by name.
- `entitlementChanged`: re-check; granting watch later starts fix-watch for an already-AFFECTED finding without
  re-triage; revoking cancels the running child of that product.
- `reobserved`: refresh priority; a `FIXED` finding is re-opened (`FIXED -> NEW`) and re-triaged.
- `inventoryConfirmed { assetStillPresent: false }` -> `FIXED` from any open state (cancels a running child). After
  remediation the lifecycle also polls `assetPresent` daily in case no signal arrives.
- `humanVerdict` outside triage: "not affected" closes an open finding (VEX pushed); "affected" re-opens `NOT_AFFECTED`.
- `assign`: stores `assigneeRef` (audited as the human).
- Queries `state` and `finding`. Terminal and idle for `idleTimeout` (30 days): completes; detect restarts it on the
  next match. `continueAsNew` (with progress in `carry`) when Temporal suggests it.

## Activities (`src/activities`)

- `matchTarget`: latest SBOM; `'all'` = `AdvisoryStore.query` per distinct package / CPE vendor+product, else the
  listed advisories (canonical id or alias); `DefaultMatcher` (sorted, deterministic). No SBOM = no candidates.
- `resolveOwner`: `OwnershipResolver` with the target.
- `scoreCandidate`: `priorityFactors(advisory, asset, target)` + `DefaultScorer`.
- `analyzeReachability`: checkout via `GitHubClient.checkout(target.ref, sbom.sourceRevision)` (repos only; a failed
  checkout just skips source-based analyzers), `runReachabilityChain` over the deterministic analyzers, then
  `AiReachabilityAnalyzer` (redactor -> verdict cache -> budget -> provider -> call log) when the tenant's provider is
  enabled, registered and the monthly token budget is not spent. `sourceRevision` is passed on the request.
- `pushVex`: `OpenVexBuilder` (comply) -> `DependencyTrackClient.pushVex(..., { sourceRevision })`. The document id and
  timestamp derive from the finding, so retries push byte-identical JSON.

Logs carry ids, counts and verdict labels only (no source, tokens or personal data).

## Tests

- `test/activities.test.ts`: activities on `buildFakeWorld()` (fixture repos, real matcher/scorer/AI analyzer/VEX).
- `test/workflows.test.ts`: `TestWorkflowEnvironment.createTimeSkipping` via `@cvecatcher/testkit` with the fake
  world's activities (some mocked) and stand-in Watch/Fix children (`test/workflows/index.ts`): entitlement gating,
  human-verdict wait, re-observation / re-open, FIXED on inventoryConfirmed, child cancellation, detect cursor +
  continueAsNew, inventory -> detect, advisory paging. Runs when `TEMPORAL_TEST_SERVER_PATH` is set (or
  `VC_TEMPORAL_DOWNLOAD=1`), like the testkit's own server test.
- `test/replay.test.ts`: `Worker.runReplayHistory` over recorded histories in `test/fixtures` (no server needed), so
  determinism regressions fail CI. Re-record with
  `TEMPORAL_TEST_SERVER_PATH=... VC_RECORD_HISTORY=1 pnpm --filter @cvecatcher/detect test` after an intentional,
  `patched()`-gated change.
- `test/workflow-imports.test.ts`: workflow modules import only the allowed packages and use no `Date.now`/`Math.random`.

## Design notes / open questions

- Workflow code cannot `signalWithStart`: detect signals `reobserved` to `lifecycle:{id}` and starts it (abandoned
  child, `ALLOW_DUPLICATE` reuse) only when the signal fails; a lost start race falls back to signalling.
- `targetsChanged` (inventory -> detect) and `detectStatus` are defined locally (`src/workflows/signals.ts`) until
  they exist in contracts.
- detect is a long-running per-tenant loop (signalled by inventory). If apps/worker drives it from an hourly Schedule
  instead, pass `once: true`; the cursor then restarts from `null` each run (correct, but re-matches everything).

## Cross-tenant match cache

Many tenants depend on the same package@version, and which advisories affect `npm:lodash@4.17.20` depends only on
public advisory data. With `DetectActivityDeps.matchCache` set, a full match (`advisoryIds === 'all'`, i.e.
`matchTarget` / `matchTargetPage`) computes each package@version **once per advisory snapshot** and shares the
result across tenants; everything per-tenant (scoring with the tenant's target, owners, triage, findings) is unchanged.

```ts
import { PgMatchCacheStore } from '@cvecatcher/detect';
createDetectActivities({ ...deps, matchCache: { store: new PgMatchCacheStore(db) }, meter }); // off when matchCache is absent
```

- **Core** (pure, `packages/matching/src/match-cache.ts`): `matchThroughCache` groups the SBOM's components by
  *match identity* (the fields the candidate lookup and the matcher read: ecosystem, name, version, versionStatus,
  purl, CPE, vendor/product, distro), reads cached entries for the current snapshot, runs the candidate lookup only
  for the missing identities (each store query once) and ONE matcher call over one synthetic asset per missing
  identity, then rebuilds the tenant's candidates from its own assets in DefaultMatcher's order and dedupe rule.
- **Table** `advisory.match_cache` (`migrations/detect_0200_match_cache.sql`): public data, no tenant column, no RLS,
  accessed only through `db.withPublic`. `key` = sha256 of (cache format, matcher id, match identity): no package
  name, asset id, target, path or tenant is stored in clear (a CHECK rejects non-hex keys). Value = sorted candidate
  advisory ids, `range_hash` (sha256 over the candidates' id/modified/withdrawn/affected), the hits
  (advisoryId, matchedBy, affectedIndex) and `advisory_revision`.
- **Invalidation**: `advisory_revision` = `AdvisoryStore.headCursor()` read before the match; an entry of any other
  revision is a miss, so any advisory write invalidates every entry (coarser than per package, always correct). The
  head is read again after computing; if it moved, nothing is written (no newer data under an older label).
  `PgMatchCacheStore.pruneStale(head)` drops old snapshots (call it periodically, e.g. after advisory sync).
- **Metering**: with `meter` set, every candidate query records `cpu_ms` / `detect.candidate_query` and every
  matcher call `cpu_ms` / `detect.matcher` (events = calls, amount = ms), with and without the cache.
- **Equivalence**: candidates and priorities are byte-identical (canonicalJson) with and without the cache, cold and
  warm, on the golden corpus (`test/match-cache-golden.test.ts`) and the multi-tenant world
  (`test/match-cache-bench.test.ts`), plus order independence, duplicate asset ids, OS/CPE/withdrawn/undecided cases
  (`packages/matching/test/match-cache.test.ts`).
- Not cached: matches against a given advisory list (advisory-driven rounds) and `matchDeltaPage` (WP-75 delta).

### Measurements

Detect sweep = every tenant's target fully matched through `matchTargetPage('all')` + every candidate scored with
`scoreCandidate`; advisories in `PgAdvisoryStore` on PGlite (in-process; a networked Postgres adds a round trip to
every candidate query, so the uncached path gets slower, not faster). Wall time on the CI-class container, one run.

**Synthetic world** (brief size: 50 tenants, each using a random 80% of 5,000 package@versions over npm/PyPI/Maven/Go
plus CPE-only components; 2,176 advisories naming ~20% of the packages plus distractors; 200,174 assets, 38,234
candidates). `MATCH_CACHE_BENCH=full pnpm --filter @cvecatcher/detect exec vitest run test/match-cache-bench.test.ts`:

| sweep | candidate queries | matcher calls | match | score | detect (match + score) |
|---|---:|---:|---:|---:|---:|
| no cache | 120,094 (151.5 s) | 50 (58.5 s) | 215.7 s | 44.1 s | **259.8 s** |
| cache cold (empty table) | 3,297 (3.8 s) | 5 (1.2 s) | 10.4 s | 44.6 s | **55.1 s (-78.8%)** |
| cache warm (same snapshot) | 0 | 0 | 5.7 s | 47.9 s | **53.6 s (-79.4%)** |
| after one advisory write | 3,297 (4.3 s) | 5 (1.4 s) | 11.7 s | 47.8 s | 59.5 s (all entries stale: cold again) |

**Golden corpus** (each case's worker SBOM held by 3 tenants; `test/match-cache-golden.test.ts`; no-cache = best of 2):

| case | components | advisories | no cache: queries / detect | cold: queries / detect | warm: queries / detect |
|---|---:|---:|---|---|---|
| alacritty | 287 | 35 | 762 / 1,570 ms | 254 / 399 ms | 0 / 66 ms |
| containerd | 164 | 299 | 453 / 917 ms | 151 / 399 ms | 0 / 104 ms |
| pipenv | 185 | 181 | 255 / 1,493 ms | 85 / 375 ms | 0 / 174 ms |
| superset | 578 | 766 | 1,167 / 7,266 ms | 389 / 2,097 ms | 0 / 404 ms |

**Verdict:** the gain is far above the brief's ~20% threshold: the candidate lookup (one DB query per distinct
package per tenant) and the matcher (assets x candidate advisories per tenant) were ~83% of measured detect time, and
the cache removes almost all of it once one tenant has seen a package@version. Scoring (per candidate, per tenant)
is now the dominant cost. Caveats: the measured "detect" excludes owner resolution, lifecycle workflows, findings
writes and Temporal overhead, so the share of total detect time is lower; and the snapshot is global, so while
advisory sync writes continuously, entries go stale between tenants' rounds (a cold sweep costs ~1/20 of the
uncached one here, so even a cache that is cold every round pays off). The cache is enabled by passing `matchCache`;
apps/worker wiring (and a periodic `pruneStale`) is the integrator's step.
