// WP-76 CI upload ingestion. The package barrel (src/index.ts) is integrator-owned: add
//   export * from './upload/index.js';
export * from './limits.js';
export * from './spdx.js';
export * from './sbom.js';
// dependencyFingerprint of files.ts is the same rule as sources.ts's; the package barrel exports that one.
export { fileSetHash, gitBlobSha, nodeUploadTempDirs, validateUploadedFiles, withUploadedFiles, writeUploadedFiles, type TempDirs, type UploadedFile } from './files.js';
export * from './source.js';
export * from './pipeline.js';
export * from './ingest.js';
// Existing-SBOM discovery (repo files, release assets, GitHub dependency graph) as secondary evidence.
export * from './discovery.js';
