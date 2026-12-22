import { FEATURE_FLAG_KEYS, type FeatureFlags } from '../src/api/types.js';

/** Every switchable capability off: GitHub only, no Slack, no exports, no fix pull requests. */
export const ALL_FLAGS_OFF = Object.fromEntries(FEATURE_FLAG_KEYS.map((k) => [k, false])) as FeatureFlags;
