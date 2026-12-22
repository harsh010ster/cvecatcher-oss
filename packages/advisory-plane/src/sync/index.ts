// Advisory sync activities (AdvisoryActivities). See README.md in this directory.
export { createAdvisoryActivities, type AdvisoryActivitiesDeps } from './activities.js';
// Corpus completeness self-check (advisory-missing learning items).
export {
  checkCorpusCompleteness, fetchUpstreamSample, pickSample, upstreamRecords,
  type AdvisoryMissingItem, type AdvisoryMissingReason, type CompletenessGroup, type CompletenessReport, type CompletenessSample, type UpstreamRecord, type UpstreamSource,
} from './completeness.js';
