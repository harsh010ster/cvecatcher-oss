// Renovate + base-image remediators and PR body rendering.
export {
  RenovateRemediator,
  BaseImageBumpRemediator,
  MissingSecretError,
  RenovateVersionMismatchError,
  type RenovateRemediatorOptions,
} from './renovate.js';
export {
  RENOVATE_VERSION,
  BRANCH_PREFIX,
  ECOSYSTEM_MANAGERS,
  buildPackageConfig,
  buildBaseImageConfig,
  findingMarker,
  parseFindingMarker,
  parseFindingMarkers,
  remediationChange,
  ignorePathsFor,
  RENOVATE_DEFAULT_IGNORE_PATHS,
  LOCKFILE,
  LOCKFILE_MANAGERS,
  managersFor,
  UNSUPPORTED_ECOSYSTEMS,
  renovateUnsupportedReason,
  type RemediationChange,
  imageNameVariants,
  exactVersionPattern,
  type RenovateConfig,
  type RenovatePackageRule,
  type RenovateRunOptions,
} from './renovate-config.js';
export {
  parseRenovateLog,
  findPullRequest,
  webBaseFromEndpoint,
  RenovateRunError,
  repositoryResult,
  isTargetOrNewer,
  upgradeReachesTarget,
  type RenovateLogLine,
  type RenovatePrResult,
} from './renovate-log.js';
export { renderPrBody, renderGroupPrBody, advisoryLinks, isAiDerived } from './pr-body.js';
// Dockerfile FROM bumps for base-image findings.
export {
  DockerfileBaseImageRemediator, baseImageChange, renderBaseImagePrBody, renderBaseImageNote, sameBaseImageVariant, isDockerfilePath,
  toDockerfileRequest, type BaseImageChange,
} from './base-image.js';
// Our own pinned-version bump where Renovate has no manager (Hackage freeze files).
export { LockfileEditRemediator, bumpCabalFreeze, LOCKFILE_EDITORS, type LockfileEditRemediatorOptions, type PinEdit } from './lockfile-edit.js';
// Fix on every Git host (PR/MR URL shapes, Renovate platforms, host credentials).
export {
  pullRequestUrl, renovatePlatform, cloneUrl, gitAuthorization, hostBase, isPrHost, providerOf, defaultTokenSecret, PR_HOSTS,
  type PrHostKey, type HostAccess, type HostAccessResolver, type RenovatePlatform, type RenovatePlatformName,
} from './hosts.js';
