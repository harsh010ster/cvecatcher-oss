// @cvecatcher/detect: advisory sync, inventory, detect, lifecycle and triage workflows + activities.
import { fileURLToPath } from 'node:url';

/** Absolute path of the workflows module, for Temporal bundling (Worker.create({ workflowsPath }) / bundleWorkflowCode). */
export const detectWorkflowsPath: string = fileURLToPath(new URL('./workflows/index.ts', import.meta.url));

export {
  createDetectActivities, advisoryQueries, coverageGapMessages, pagedMatchTarget, uncheckedComponents, uniqueByKey, VEX_AUTHOR,
  type DetectActivityDeps,
} from './activities/index.js';
// WP-71 coverage-gap telemetry (stats store, migrations).
export * from './coverage-stats/index.js';
// WP-41 paged matching (an extra detect activity until the contract carries it).
export {
  DEFAULT_MATCH_PAGE_SIZE, MAX_MATCH_PAGE_SIZE, matchKey, PAGED_MATCH_PATCH,
  type DetectPagingActivities, type MatchPage, type MatchPageCursor, type MatchPageRequest,
} from './workflows/paging.js';
export type {
  AdvisorySyncOptions, AdvisorySyncResult, DetectOptions, DetectResult, DetectStatus, InventoryOptions, LifecycleCarry,
  LifecycleOptions, TargetsChangedSignal, TriageOptions,
} from './workflows/index.js';
// Signal/query definitions are plain objects (no workflow code runs on import), safe for clients to use.
export { detectStatus, targetsChanged } from './workflows/signals.js';
// WP-83 cross-tenant match cache (advisory.match_cache; off unless DetectActivityDeps.matchCache is set).
export * from './match-cache/index.js';
// WP-124 check history (one CheckRecord per scan and daily re-match) and daily-check e-mails; free fix advice patch id.
export {
  assetIdOfFinding, carryOver, createCheckActivities, diffStates, EPSS_ESCALATION, fixableIds, hasFix, newlyFixable, stateOf,
  type CheckActivityDeps, type CheckEmailChanges, type CheckEmailDecision, type CheckHistoryStore, type CheckStateLike, type DailyCheckEmail, type FixAvailableInput,
  type ScanReportSink, type ScanSnapshotInput,
} from './activities/checks.js';
export {
  CHECK_HISTORY_PATCH, checkIdFor, DEFAULT_DAILY_CHECK_HOURS, FREE_FIX_ADVICE_PATCH,
  type CheckedFinding, type CheckHistoryActivities, type RecordCheckInput, type RecordCheckResult,
} from './workflows/checks.js';
// WP-129 customer cross-check vs the repo's own Dependabot alerts (opt-in, hosted).
export * from './crosscheck/index.js';
