// Feature flags (contracts v0.10 FeatureFlags) over Postgres, defaults from configuration. See ./README.md.
// Integrator: add `export * from './flags/index.js'; // WP-105` to packages/platform-core/src/index.ts.
export { BUILT_IN_FLAG_DEFAULTS, flagDefaultsFromEnv, flagEnvName, isFeatureFlagKey } from './defaults.js';
export {
  DEFAULT_FLAG_CACHE_TTL_MS,
  FeatureFlagError,
  PgFeatureFlags,
  type FeatureFlagChange,
  type FeatureFlagOverview,
  type PgFeatureFlagsOptions,
} from './pg.js';
