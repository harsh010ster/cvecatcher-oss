// CRAN (R) adapter.
export {
  CranAdapter, CRAN_USER_AGENT, CRANDB_URL, cranPackagePath, parseCrandbDoc,
  type CranAdapterOptions, type CranRelease, type CrandbPackageDoc,
} from './adapter.js';
export {
  CranManifestError, isCranManifest, parseDcf, parseDcfRecords, parseDependencyField, parseDescription, parsePackratLock,
  parseRenvJson, parseRenvLock, parseRenvLockfile, R_BASE_PACKAGES, R_PACKAGE_NAME, readDescription, readPackratLock,
  readRenvLock, remotePackageName,
  type Description, type DescriptionDependency, type RenvLock, type RenvLockOptions, type RenvPackage, type RenvSourceKind,
} from './manifest.js';
