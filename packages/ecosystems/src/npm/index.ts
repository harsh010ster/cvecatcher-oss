// Npm adapter. The shared helpers below are also used by the PyPI adapter.
export { NpmAdapter, npmPackagePath, type NpmAdapterOptions, type NpmPackument } from './adapter.js';
export { parseNpmManifest, ManifestParseError } from './manifest.js';
export { computeMinimalSafeUpgrade, sortPackageVersions, evaluableRanges, type MinimalSafeUpgradeInput } from './upgrade.js';
export {
  fetchGitHubReleaseNotes, parseGitHubRepo, tagToVersion, capUtf8, RELEASE_NOTES_MAX_BYTES,
  type GitHubReleaseOptions, type GitHubRepo,
} from './github-releases.js';
export { RegistryError } from './http.js';
// Lockfile importers (direct flags per importer, per-workspace attribution, scope, provenance).
export {
  parseNpmLockfile, parseYarnV1, parseJsonc, mergeScopes, splitDescriptor, NPM_LOCKFILE_NAMES, NO_FILES,
  type LockfileDeclaration, type ManifestFiles, type DeclarationScope,
} from './lockfiles.js';
// Pnpm >= 11 multi-document lockfiles, deno.lock, bun.lockb.
export { stripDenoPeerSuffix } from './lockfiles.js';
export { parsePnpmDocuments, isEnvDocument, resolveCatalogSpecifier, type PnpmDocuments } from './pnpm-documents.js';
export { bunLockbGraph, bunLockbBytes } from './bun-lockb.js';
