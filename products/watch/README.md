# @cvecatcher/watch

cvecatcher **Watch**: "is there a fix yet, which version should we take, and will it break us?", unattended.

```ts
import { watchWorkflowsPath, createWatchActivities, countFixable } from '@cvecatcher/watch';

// apps/worker, vc-watch task queue
Worker.create({
  taskQueue: TASK_QUEUES.watch,
  workflowsPath: watchWorkflowsPath,
  activities: {
    ...createWatchActivities({ findings, advisories, ecosystems, releaseRisk, context /* ActivityContextFactory */,
      manifests: { targets, github, sboms } /* optional: manifest constraint */ }),
    ...platformActivities, // getFinding, transitionFinding, audit
    ...notifyActivities,   // notifyOwner
  },
});
```

## Module shape

| export | what |
|---|---|
| `watchWorkflowsPath` | absolute path of `src/workflows/index.ts` (bundle it; it exports `fixWatchWorkflow`) |
| `createWatchActivities(deps: WatchActivityDeps): WatchActivities` | `checkFixAvailability`, `classifyReleaseRisk` over contract interfaces only |
| `countFixable(findings, opts?)` | pure upsell teaser: `{ open, fixable, byTier }`, counts only |
| `fixWatchStatusQuery`, `FixWatchStatus` | Watch-local query: phase, checks, last check time, release signals, fix |
| `FixWatchWorkflowInput` | `FixWatchInput` + optional `continueAsNewAfter` / `checksBefore` (internal, carried across continueAsNew) |

`fixWatchWorkflow` calls `WatchActivities`, `PlatformActivities` (`getFinding`, `transitionFinding`, `audit`) and
`NotifyActivities` (`notifyOwner`) on its own task queue, so the vc-watch worker must register all three.

## fixWatchWorkflow(FixWatchInput) -> FixWatchResult

1. `getFinding` (missing = non-retryable `FindingNotFoundError`). Already `FIX_AVAILABLE` with a fix: return it (idempotent restart).
2. Loop: `checkFixAvailability(at = workflow time)`. No fix: durable timer of `intervalHours` (default 6, invalid -> 6,
   capped at 30 days) via `condition(() => released, interval)`. A `registryReleased` signal whose `packageName` matches
   the asset (case-insensitive, PEP 503 separators) cuts it short. Signals for other packages are ignored. A signal that
   arrives during a check makes the next wait return at once, so it is never lost.
3. Every `continueAsNewAfter` checks (default 100, about 1,200 events), or when Temporal suggests it, `continueAsNew`
   with the same input plus the check count. It never continues-as-new while a release signal is unconsumed.
4. Fix found: `classifyReleaseRisk`, then `fix.risk = risk`. Re-read the finding (it may have changed during a weeks-long
   watch). If `AFFECTED -> FIX_AVAILABLE` is allowed, transition with `{ fix, updatedAt: workflow time }`, audit
   `watch.fix_available` (versions, bump, risk summary, `aiDerived`), and `notifyOwner({ kind: 'state_changed', aiDerived })`,
   which updates the owner's existing message in place. Otherwise (closed or already further along) change nothing and
   still return the fix, so the parent can decide.

Activity retry: 30s initial, x2 backoff, 30 min max, `NON_RETRYABLE` from contracts. A registry outage only delays the
watch, it never fails it.

## Activities

- `checkFixAvailability`: loads the finding (tenant-checked) and its advisory, following alias merges via `findByAlias`.
  Picks the `EcosystemAdapter` by `asset.ecosystem` (none registered, or a CPE asset: `null`). Passes the other
  advisories on the same package (`AdvisoryStore.query`, sorted by id, own advisory excluded) to `minimalSafeUpgrade`, so
  `remainingAdvisories` is filled. That list comes back de-duplicated and sorted. Returns `null` when no fix exists.
  With `manifests` wired, it reads the direct manifest at the SBOM's source revision (`GitHubClient.readFile` +
  `parseManifest`) so the adapter prefers a version within the constraint. Failures there are logged by error name only
  and never fail the check.
- `classifyReleaseRisk`: `EcosystemAdapter.releaseNotes`, then `ReleaseRiskClassifier.classify` with `bump` and
  `ecosystem` (contracts v0.2). If the notes fetch fails, it classifies with empty notes. If the classifier throws,
  it returns `fallbackReleaseRisk(bump)` = `{ breaking: bump === 'major', confidence: 0, source: 'none' }`, which never
  unlocks auto-merge.

## Upsell teaser

`countFixable(findings, { advisories? })` counts AFFECTED/FIX_AVAILABLE findings (de-duplicated by id) that have a fix.
A finding has a fix when it is `FIX_AVAILABLE`, has `finding.fix`, or (for tenants without Watch, where no watch ever
runs) its advisory publishes a `fixed` event for the package. The result has no versions or fix details.

## Tests

- `test/activities.test.ts`: `buildFakeWorld` fixtures (lodash, requests): minimal safe upgrade, remainingAdvisories,
  no-fix, adapter selection, manifest constraint, classifier inputs and fallbacks, no secrets in logs.
- `test/workflow.test.ts`: time-skipping server through testkit `createTestEnv`. Covers the 6h durable timer, signal
  cut-short (and ignoring other packages), continueAsNew chain carrying `checksBefore`, idempotent restart, missing
  finding, and a finding closed mid-watch. It runs when `TEMPORAL_TEST_SERVER_PATH` is set or `VC_TEMPORAL_DOWNLOAD=1`
  (the same gate as testkit). Add `VC_RECORD_HISTORY=1` to refresh the replay fixtures.
- `test/replay.test.ts` (always runs, no server): bundles the workflows and replays the recorded `timer` and `signal`
  histories. A change to the command sequence fails here: use `patched()`.
- `test/teaser.test.ts`: `countFixable`.
