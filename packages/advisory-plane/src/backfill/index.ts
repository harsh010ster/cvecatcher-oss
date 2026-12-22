// One-time backfill of the advisory plane.
export { importOsvBulk, packageKey, type DumpFreshness, type OsvBulkImportOptions, type OsvBulkImportResult, type OsvBulkEcosystemResult } from './osv-bulk.js';
export { backfillEnrichments, tryBackfillEnrichments, type EnrichmentBackfillOutcome } from './enrichment.js';
// Short error classes for gaps and warnings.
export { describeError, OsvDumpHttpError } from './errors.js';
// OS packages (deb / apk / rpm): dumps per distro release, binary + source package keys.
export {
  assetAdvisoryQueries, assetDistro, assetPackageKeys, normalizeDistroRelease, osPackageNames, osvDumpForDistro, osvDumpsForAssets, type OsDumpPlan,
} from './os.js';
// NVD by CPE for the CLI (and worker), with cache, freshness and named gaps.
export { importNvdByCpe, nvdCpeProductsFor, type NvdCpeImportOptions, type NvdCpeImportResult, type NvdCpeProduct, type NvdCpeProductResult } from './nvd-cpe.js';
