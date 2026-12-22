// WP-71 coverage-gap telemetry: content-free coverage statistics per scan, tenant trend and platform gap backlog.
export {
  coverageStatsFor, safeBasename, safeKey, DEFAULT_MIN_TENANTS, DEFAULT_TREND_LIMIT, MAX_TREND_LIMIT,
  type CoverageGapKind, type CoverageGapStat, type CoverageQuery, type CoverageScanStats, type CoverageStatsStore,
  type CoverageTrendPoint, type PlatformGapStat,
} from './stats.js';
export { recordCoverageStats } from './record.js';
export { detectMigrationsDir, InMemoryCoverageStatsStore, migrateDetect, PgCoverageStatsStore } from './store.js';
