// Finding triage (not affected, snooze, accepted risk, assign) with history. See ./README.md.
// Integrator: add `export * from './triage/index.js'; // WP-94` to packages/platform-core/src/index.ts.
export {
  PgTriageStore,
  TriageValidationError,
  triageKey,
  isActive,
  validateSuppression,
  notAffectedVerdict,
  SUPPRESSION_KINDS,
  SUPPRESSION_JUSTIFICATIONS,
  MAX_REASON_CHARS as TRIAGE_MAX_REASON_CHARS,
  TRIAGE_ANALYZER,
  SUPPRESSIONS_FIELD_ENCRYPTION,
  type Assignee,
  type Assignment,
  type SuppressionKind,
  type SuppressionJustification,
  type TriageEvent,
  type TriageKey,
} from './store.js';
export { applySuppressions, actionableFindings, type SuppressionMode, type SuppressionReader } from './read.js';
