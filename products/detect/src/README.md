# detect (src): WP-41 additions

The package README (`products/detect/README.md`) is outside WP-41's paths; these notes belong there at integration.

## Paged matching: `matchTargetPage`

`matchTarget` (contract) returns every candidate of a target in one activity result. On a large repository that reached
~800 KB (Temporal warns at 512 KB; the hard limit is 2 MB). `detectWorkflow` now calls the extra activity
`matchTargetPage(tenantId, targetId, advisoryIds, { after, size })`, which returns `{ candidates, next, total }`:

- The candidates are those of `matchTarget`, one per (advisory, asset) with the lowest `affectedIndex`, ordered by
  `matchKey` = `advisoryId \0 assetId`.
- `next` is a keyset cursor (the last key returned). A later page never repeats or skips a key that exists in both
  computations, even if the SBOM or advisories changed in between, or another worker serves the page.
- Default page size 100 (`DetectOptions.matchPageSize`), max 500. About 100 KB per page.
- Each worker process keeps the last 16 full matches in an LRU (`matchCacheSize`), so the matcher runs once per
  paged match. Another worker recomputes; matching is deterministic.
- Workflow versioning: the paged path is gated by `patched('wp41-paged-match')`. Histories from before WP-41 replay
  the old single-result path (`test/fixtures/detect-once.history.json`); `detect-paged.history.json` covers the new one.
- `createDetectActivities` returns the new activity alongside the contract ones, so `apps/worker` registers it with
  no changes (`asMap(a.detect)`). Other `DetectActivities` implementations (testkit's fake world) can add
  `matchTargetPage: pagedMatchTarget(matchTarget)`.
- Contract-change request: add `matchTargetPage` / `MatchPage` to `DetectActivities` in `@cvecatcher/contracts/temporal`
  (the types are in `src/workflows/paging.ts` until then).

## Coverage gaps in the worker

Some components can't be checked: an ecosystem without a version scheme in `@cvecatcher/matching` (NuGet, Hex,
Packagist, crates.io and RubyGems today), or no ecosystem at all, and no CPE either. A full match (`'all'`: a new
SBOM, a new daemon) records these per SBOM, like the CLI's `unsupportedCoverage` (same wording) plus the inventory's
`Sbom.coverageGaps`:

- they are logged;
- and, when `DetectActivityDeps.audit` is set (apps/worker spreads its `AuditLog` into the deps), audited as
  `detect.coverage_gaps` on subject `target` with
  `{ sbomId, sourceRevision, components, unchecked: { ecosystem: count }, gaps: string[] }`.

The record holds counts only, no finding, component or person data, so a target with no findings is never read as
"not affected". `supportedEcosystems` overrides which ecosystems count as checkable; new version schemes are picked
up automatically.

## Coverage-gap telemetry

The same activity that audits `detect.coverage_gaps` also writes **content-free statistics** of every full match
when `DetectActivityDeps.coverageStats` is set (apps/worker: `new PgCoverageStatsStore(db)`). Scans without gaps are
recorded too: a 100% scan is a point of the trend. A store failure is logged (error name only) and never fails the
detect round.

```ts
import { migrateDetect, PgCoverageStatsStore, createDetectActivities } from '@cvecatcher/detect';
await migrateDetect(db); // until MIGRATION_PREFIX knows products/detect, see below
const coverageStats = new PgCoverageStatsStore(db);
createDetectActivities({ ...deps, coverageStats });
await coverageStats.current(ctx);            // latest scan per target, per ecosystem, gap buckets
await coverageStats.trend(ctx, { limit: 30 }); // last 30 scans per target, oldest first
await coverageStats.platformGaps();          // cross-tenant backlog, no tenant ids (platform admin only)
```

Design decisions:

- **What is kept** (`coverageStatsFor`, pure, sorted, byte-identical for identical input): per scan (= SBOM id) the
  total/checked components per ecosystem key (`CoverageSummary.byEcosystem`), and gap buckets
  `(kind, ecosystem key, file basename) -> entries, components`. Ecosystem keys are short identifiers (anything else
  becomes `other`); a gap without an ecosystem keeps its purl type as `pkg:<type>`.
- **What is never kept**: paths beyond the basename (a DB check rejects `/` and `\`), gap `detail` text, package
  names, versions, repo names, source revisions.
- **Idempotent**: re-recording the same SBOM (lifecycle rounds, retries) replaces its counts and keeps its first
  `recorded_at`, so the trend has one point per SBOM.
- **Tenancy**: `detect_coverage_scans`, `detect_coverage_ecosystems`, `detect_coverage_gaps` have RLS (FORCE) and
  grants to `vc_app`; all tenant reads/writes go through `db.withTenant`.
- **Cross-tenant view**: the only cross-tenant read is the SECURITY DEFINER function `detect_coverage_gap_rollup`,
  owned by the `vc_coverage_rollup` role (BYPASSRLS, SELECT on two tables only, `vc_app` may only EXECUTE it). It
  aggregates the latest scan of every target and returns kinds, ecosystem keys, basenames and tenant/target counts,
  never ids. Basenames seen in fewer than `minTenants` (default 2) tenants are collapsed into `*`, so a file name
  unique to one customer cannot leak.
- `InMemoryCoverageStatsStore` has the same semantics (tests, fakes); both stores run the same test suite.
- `migrateDetect(db)` exists only because `MIGRATION_PREFIX` (contracts) has no `products/detect` entry, so
  platform-core's `migrate()` rejects `detect_*.sql`. Once it does, pass `detectMigrationsDir` to `migrate()`.

## Check history and daily checks

Contract: `CheckRecord` / `CheckHistoryRepository` (v0.12).

- **One record per check, quiet ones included.** After step 1 of each round, `detectWorkflow` calls `recordCheck` for
  every target it matched: kind `scan` for targets inventory changed (or the first full match), `daily-match` for the
  daily re-match. Advisory rounds (step 2, hourly) record nothing; what they find shows up as "new" in the next check.
- **Daily re-match.** Once every `dailyCheckHours` (default 24; `lastDailyCheckAt` is carried over continueAsNew) every
  target is re-matched against all advisories. The first daily check runs one interval after the patch is first seen,
  so a rollout does not re-match every workspace at once.
- **Exact diff.** `recordCheck` compares with the previous check's stored state (`CheckHistoryStore.latestState`;
  platform-core's `PgCheckHistoryRepository` stores it): new = matched now and not before (a finding fixed earlier and
  matched again is new again, the timeline calls it "back again"); fixed = matched before, not now; escalated = became
  exploited (KEV, malicious) or EPSS rose by more than 0.1. A delta scan carries the untouched assets' findings
  over from the previous state (finding ids embed the asset id) and falls back to a full match when a delta cannot be
  read. The first check of a target has no diff. The check id is derived from workflow time, so a retried activity
  rewrites the same row with the same diff.
- **Daily-check e-mails.** After a `daily-match`, `DailyCheckEmail.decide` (wire notify's `checkEmail`) picks: `alert`
  (now exploited, or new critical with a fix) -> `DailyCheckEmail.alert` sends the existing finding alert; `digest` and
  `none` send nothing now (the weekly summary is unchanged). A new finding whose lifecycle has not written it yet is
  waited for briefly, then left to its lifecycle. Scans send no daily-check e-mail.
- **Patch** `wp124-check-history`; a worker without `recordCheck` answers NotFoundError and the daemon goes on.
- **Wiring (apps/worker):** `createDetectActivities({ ..., checkHistory: new PgCheckHistoryRepository(db, { historyDays }),
  checkEmail: { decide: checkEmail, alert } })`, and a daily `prune(now)` for retention (default 90 days).

## Free fix advice

The fix advice (target version, command, file and line, the `FixRecipe`) is free on every
plan; Watch keeps the alert when a fix ships and instant alerts, Fix the automatic pull request.

- `findingLifecycleWorkflow` (patch `wp124-free-fix-advice`): an AFFECTED finding of a workspace without Watch (and no
  package-watch daemon) calls Watch's `checkFixAvailability` on the vc-watch queue at most once a day
  (`fixAdviceIntervalHours`). A fix moves the finding to FIX_AVAILABLE with the FixCandidate and its recipe, audited,
  with no notification and no AI release risk. Without a Watch worker the call times out waiting to start and the
  finding stays AFFECTED.
- The package-watch daemon (products/watch, same patch id) checks packages for every workspace and only notifies and
  classifies release risk with Watch.

## No endless scans

- **SBOM activity options** (`workflows/scan-failure.ts`, patch `wp128-scan-budgets`): `generateAndStoreSbom` runs with
  a 2-minute heartbeat timeout (the inventory activity heartbeats during fetch and inventory, so a dead or out-of-memory
  worker is noticed in minutes) and 3 attempts instead of 10; `ScanTooLargeError` and `ScanStageTimeoutError`
  (@cvecatcher/inventory scan-limits.ts) are never retried.
- **One target fails, the others finish.** `inventoryWorkflow` catches a target's final failure, records its plain
  reason for the scan tracker (`recordScanFailure`, NotFoundError on an older worker: skipped), signals detect for the
  targets that worked, then fails with `ApplicationFailure.nonRetryable(reason, 'ScanFailed')`: "This repository is too
  large for one scan: 45,000 packages; the limit is 50,000", "Fetching the files took too long (more than 10 minutes)",
  or "The scanner stopped responding (it may have run out of memory) ...". Never a raw error message.
- **Deploys.** Every deploy recreates the worker. The worker drains running activities for 20 s on SIGTERM
  (apps/worker `WORKER_SHUTDOWN_GRACE_MS`, below compose's 30 s stop_grace_period); an attempt cut off anyway is
  retried after the 2-minute heartbeat timeout, not the 30-minute start-to-close (test/inventory-dead-worker.test.ts).
- **Done.** A `scan` check (`recordCheck`) marks the target's progress done with its package count (`scanProgress`,
  @cvecatcher/inventory ScanProgressStore, structurally `ScanDoneSink`); errors never fail the check. The match stage
  itself is bounded by paging; the API shows a scan still "matching" after its budget as failed.
