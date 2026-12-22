// SwiftPM adapter (ecosystem 'swift', OSV "SwiftURL").
export {
  parseGitRefAdvertisement, SwiftAdapter, SWIFT_USER_AGENT, tagsToVersions,
  type GitTagRef, type SwiftAdapterOptions,
} from './adapter.js';
export {
  canonicalRequirement, parsePackageResolved, parseSwiftLockfileWithFiles, parseSwiftPackage, pinName, readPackageResolved,
  readPackageSwift, readPbxprojPackages, stripSwiftComments, SwiftManifestError, SWIFT_LOCKFILE_RE, workspaceProjects,
  type PackageResolved, type SwiftDeclaration, type SwiftDependencyDecl, type SwiftPin, type SwiftPinKind, type SwiftSiblingFiles,
} from './manifest.js';
export {
  isFetchableIdentity, isGitRevision, normalizeSwiftPackageName, sameSwiftPackage, SWIFT_URL_ALIASES, swiftPackageIdentity,
  swiftTagVersion,
} from './identity.js';
