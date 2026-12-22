// Hackage (Haskell) adapter.
export {
  changelogSince, HACKAGE_URL, HACKAGE_USER_AGENT, HackageAdapter, parsePreferredVersions, RELEASE_NOTES_MAX_CHARS,
  type HackageAdapterOptions,
} from './adapter.js';
export {
  gitPinPackageNames, hackageManifestKind, HackageManifestError, isHackagePackageName, parseCabalFile, parseCabalFreeze,
  parsePackageIdentifier, parseStackLock, readCabalFile, readCabalProject, readFreeze, readStackLock, readStackYaml,
  resolveCabalProject,
  type CabalDependency, type CabalManifestOptions, type CabalPackage, type CabalProject, type CabalProjectContext,
  type CabalSection, type CabalSectionKind, type FreezeEntry, type HackageDeclaration, type HaskellGitPin,
  type HaskellProjectFiles, type StackLock, type StackLockGitPackage, type StackLockSnapshot, type StackYaml,
} from './manifest.js';
