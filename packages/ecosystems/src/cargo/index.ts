// Crates.io (Cargo) adapter.
export {
  CargoAdapter, CARGO_USER_AGENT, CRATES_IO_SPARSE_INDEX, crateIndexPath, parseCrateIndex,
  type CargoAdapterOptions, type CrateIndexEntry,
} from './adapter.js';
export {
  CargoManifestError, cargoLockCoverageGaps, CRATES_IO_SOURCES, isCratesIo, parseCargoLock, parseCargoToml, readCargoLock,
  type CargoLockPackage, type CargoTomlOptions,
} from './manifest.js';
