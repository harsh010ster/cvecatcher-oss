// NuGet ecosystem adapter. See ./README.md.
export { NuGetAdapter, isNuGetPrereleaseVersion, sameNuGetPackage, type NuGetAdapterOptions } from './adapter.js';
export {
  parseNuGetManifest, parsePackagesLockJson, parsePackagesConfig, centralVersions, exactNuGetVersion, normalizeNuGetId,
  isNuGetManifest, isPackagesLockJson, isDirectoryPackagesProps, isPackagesConfig,
} from './manifest.js';
export { parseNuGetManifestWithFiles, type NuGetFilesResult } from './files.js';
export { evaluateNuGetCheckout, evaluateNuGetProject, type NuGetCheckout, type NuGetDirectPackage, type NuGetFile, type NuGetProject } from './project.js';
export { NuGetGraphResolver, type NuGetResolveDeps, type ResolvedNuGetPackage } from './resolve.js';
export {
  NuGetRegistry, NUGET_FLAT_CONTAINER, NUGET_REGISTRATION, toCatalogEntry,
  type NuGetCatalogEntry, type NuGetDependencyGroup, type NuGetRegistryOptions,
} from './registry.js';
export { nearestGroup, parseFramework, type Framework, type FrameworkFamily } from './framework.js';
export {
  parseMsBuildFile, expandProperties, resolveImport, PropertyBag, type MsBuildFile, type MsBuildItem, type MsBuildImport,
} from './msbuild.js';
