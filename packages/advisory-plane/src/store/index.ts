// Advisory store (public data, schema "advisory"). See README.md in this directory.
// CPE helpers (./cpe.ts) stay internal to avoid name clashes in the package barrel.
export { PgAdvisoryStore, ADVISORY_PLANE_MIGRATIONS_DIR, affectedIndexRows, canonicalRepoKey } from './pg-store.js';
export { mergeAdvisoryRecords, canonicalAdvisoryRank, affectedRangeKey, sourceRecordIds, type AdvisoryWithWithdrawals } from './merge.js';
export { storeNoticeCoverage } from './notice-coverage.js';
