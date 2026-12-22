// @cvecatcher/watch: fixWatchWorkflow + WatchActivities + the upsell teaser count.
// PackageWatchWorkflow (one daemon per tenant), its keepalive and the fix-watch hand-over.
import { fileURLToPath } from 'node:url';

/** Absolute path of the workflows module, for Worker.create({ workflowsPath }) / bundleWorkflowCode. */
export const watchWorkflowsPath: string = fileURLToPath(new URL('./workflows/index.ts', import.meta.url));

export {
  createWatchActivities,
  DEFAULT_FINDINGS_PAGE_SIZE,
  DEFAULT_MAX_FIXES_PER_CALL,
  fallbackReleaseRisk,
  memoizeListVersions,
  type PagedWatchingFinder,
  type WatchActivityDeps,
} from './activities/index.js';
export {
  createPackageWatchHandoverActivities,
  temporalFixWatchDirectory,
  type FixWatchDirectory,
  type HandoverDeps,
  type TemporalClientLike as HandoverTemporalClientLike,
} from './activities/handover.js';
export { countFixable, FIXABLE_STATES, type CountFixableOptions, type FixableCounts } from './teaser.js';
// Types/constants only from the workflow module (safe outside the workflow sandbox).
export {
  DEFAULT_CONTINUE_AS_NEW_AFTER,
  DEFAULT_INTERVAL_HOURS,
  fixWatchStatusQuery,
  samePackage,
  type FixWatchPhase,
  type FixWatchStatus,
  type FixWatchWorkflowInput,
} from './workflows/status.js';
export {
  DEFAULT_FIX_BATCH_LIMIT,
  DEFAULT_PACKAGE_CHECKS_PER_RUN,
  DEFAULT_PACKAGE_CONCURRENCY,
  DEFAULT_SWEEP_INTERVAL_HOURS,
  packageKey,
  packageWatchStatusQuery,
  sortPackages,
  type HandoverResult,
  type PackageWatchHandoverActivities,
  type PackageWatchPhase,
  type PackageWatchStatus,
  type PackageWatchTotals,
  type PackageWatchWorkflowInput,
} from './workflows/package-watch-status.js';
export * from './remediation/index.js';
// The package-watch daemon computes fix advice for every plan (alerts and release risk stay with Watch).
export { FREE_FIX_ADVICE_PATCH } from './workflows/package-watch-status.js';
