// Composer / Packagist adapter.
export {
  ComposerAdapter, PACKAGIST_REPO, expandComposerMetadata, isComposerBranchVersion, isComposerPrerelease,
  type ComposerAdapterOptions, type ComposerVersionEntry,
} from './adapter.js';
export { composerDevPackages, isPlatformPackage, normalizeComposerName, parseComposerManifest } from './manifest.js';
