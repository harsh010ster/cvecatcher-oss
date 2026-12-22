// WP-129 customer cross-check: our findings vs the repo's own open Dependabot alerts (hosted, opt-in, read-only).
export {
  canonicalAdvisoryId, compareWithDependabot, countCrosscheck, crosscheckFindingOf, normalizeCrosscheckPackage, recallVsDependabot,
  sortCrosscheckRows, unconfirmedFindings, UNCONFIRMED_LABEL,
  type CompareInput, type CrosscheckComponent, type CrosscheckCounts, type CrosscheckFinding, type CrosscheckRow, type CrosscheckVerdict,
  type DependabotAlertLike, type UnconfirmedFinding,
} from './compare.js';
export {
  InMemoryCrosscheckStore, PgCrosscheckStore,
  type CrosscheckRun, type CrosscheckRunStatus, type CrosscheckStore, type CrosscheckWindow, type EcosystemRecallCell, type MissClusterCell,
} from './store.js';
export {
  CROSSCHECK_FINDING_STATES, openFindingsOfTarget, runCrosscheck,
  type CrosscheckDeps, type CrosscheckInput, type CrosscheckOutcome, type DependabotAlertsResultLike, type DependabotAlertsSource,
} from './activity.js';
export {
  CROSSCHECK_MIN_WORKSPACES, CROSSCHECK_TOP_MISSES, crosscheckWeeklyReport, learningItemsOf,
  type CrosscheckLearningItem, type CrosscheckWeeklyReport,
} from './weekly.js';
