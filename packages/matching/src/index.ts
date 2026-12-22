// @cvecatcher/matching: pure version schemes, CPE matching, advisory matcher and priority scorer.
export { InvalidConstraintError, InvalidVersionError } from './errors.js';
export { isAffectedOsv, type OrderedScheme } from './schemes/osv.js';
export { compareSemVer, parseSemVer, type SemVer } from './schemes/semver.js';
export { NpmVersionScheme, npmSatisfies, parseNpmRange, parseNpmVersion } from './schemes/npm.js';
export { GoVersionScheme, isGoPseudoVersion, parseGoVersion } from './schemes/go.js';
export { PypiVersionScheme, comparePep440, formatPep440, parsePep440, pep440Satisfies, type Pep440Version } from './schemes/pypi.js';
export { MavenVersionScheme, compareMaven, parseMavenRange } from './schemes/maven.js';
export { GenericVersionScheme, compareGeneric, parseGenericVersion } from './schemes/generic.js';
export { createSchemeRegistry, type KeyedVersionScheme, type SchemeRegistry, type SchemeRegistryOptions } from './schemes/registry.js';
export {
  CPE_ATTRIBUTES, DefaultCpeMatcher, attributeMatches, cpeAttributeValue, formatCpe, parseCpe, quoteCpeValue, withVersionIfAny,
  type CpeAttribute, type CpeValue, type ParsedCpe,
} from './cpe.js';
export { normalizePackageName, normalizePypiName, parsePurl, purlEcosystem, samePackage, type PurlIdentity } from './purl.js';
export { DefaultMatcher, type DefaultMatcherOptions } from './matcher.js';
export { DefaultScorer, SCORE_FLOORS, SCORE_WEIGHTS, TIER_THRESHOLDS, priorityFactors, tierFor } from './scorer.js';

// Wave 4 wiring (WP-33..39).
export { coerceBoundFor, evaluateAffected, isAffectedTolerant, rangeIssuesOf } from './ranges.js';
export type { MatchReport, MatchResult, UndecidedMatch, AdvisoryRangeIssue } from './matcher.js';
export {
  CargoVersionScheme, advisoryInformational, cargoRequirementMatches, cargoSatisfies, parseCargoBound, parseCargoRequirement,
  parseCargoVersion, rustsecInformational, type CargoComparator, type CargoOp, type RustsecInformational,
} from './schemes/cargo.js';
export {
  RubyGemsVersionScheme, compareGemVersion, gemSatisfies, parseGemRequirement, parseGemVersion, type GemRequirement, type GemVersion,
} from './schemes/rubygems.js';
export {
  ComposerVersionScheme, composerSatisfies, composerStability, isComposerBranch, normalizeComposerVersion, parseComposerConstraint, phpVersionCompare,
} from './schemes/composer.js';
export { HexVersionScheme, hexSatisfies, parseHexRequirement, parseHexVersion } from './schemes/hex.js';
export { canonicalAssetCpe, cpeAliasVariants, DEFAULT_CPE_ALIASES, isPlainReleaseVersion, type CpeAliasGroup, type DefaultCpeMatcherOptions } from './cpe.js';
export {
  NuGetVersionScheme, compareNuGet, normalizeNuGetId, normalizeNuGetVersion, nugetSatisfies, parseNuGetRange, parseNuGetVersion, type NuGetVersion,
} from './schemes/nuget.js';
// OS package version schemes and distro-aware matching helpers.
export { DebVersionScheme, compareDebPart, compareDebVersions, debSatisfies, parseDebVersion, type DebVersion } from './schemes/deb.js';
export { ApkVersionScheme, apkSatisfies, compareApkVersions, isValidApkVersion } from './schemes/apk.js';
export { RpmVersionScheme, compareRpmVersions, parseRpmVersion, rpmSatisfies, rpmvercmp, type RpmVersion } from './schemes/rpm.js';
export { distroFromQualifier, isKernelHeaders, isOsEcosystem, normalizeDistro, osSourcePackage, purlQualifiers, sameDistro } from './matcher.js';
// Wave 5 (WP-49..52): Hackage, CRAN, Pub, SwiftPM version schemes.
export { HackageVersionScheme, compareHackageVersions, hackageBumpType, hackageRangeMatches, hackageSatisfies, parseHackageRange, parseHackageVersion, type HackageRange, type HackageVersion } from './schemes/hackage.js';
export { CranVersionScheme, compareCranVersions, cranSatisfies, parseCranRequirement, parseCranVersion, type CranComparator } from './schemes/cran.js';
export { PubVersionScheme, comparePubVersions, parsePubBound, parsePubConstraint, parsePubVersion, pubConstraintAllows, pubSatisfies, type PubConstraint, type PubRange, type PubVersion } from './schemes/pub.js';
export { SwiftVersionScheme, normalizeSwiftPackageName, swiftPackageIdentity, sameSwiftPackage, parseSwiftVersion, formatSwiftVersion, parseSwiftRequirement, swiftSatisfies, isGitRevision, SWIFT_URL_ALIASES, type SwiftRequirement, type SwiftComparator } from './schemes/swift.js';
// Wave 6 speed: memoized version schemes (isAffected per range, compare, isValid).
export { memoizeScheme, memoizeSchemeRegistry } from './schemes/memo.js';
// Wave 6 D: one definition of coverage for CLI and worker.
export { assessCoverage, formatCoverage, purlTypeOfAsset, isDirectOnlyAsset, DIRECT_ONLY_SUFFIX, INCOMPLETE_LOCK_CONFIGURATION, type CoverageAssessment } from './coverage.js';
// Wave 6 B: one candidate-advisory lookup for CLI and worker (incl. OS source packages and CPE).
export { advisoryQueries as candidateAdvisoryQueries, collectCandidateAdvisories, type AdvisoryQuery, type GitAwareAdvisoryStore } from './candidates.js';
// Cross-tenant match cache core (store: products/detect/src/match-cache). Off in the worker until the key is HMAC'd.
export * from './match-cache.js';
// Confidence labels, Go assumed toolchain, OSV GIT ranges for commit-pinned components.
export {
  MATCH_CONFIDENCES, assumedGoToolchainVersion, capPriorityForConfidence, isAssumedGoToolchainAsset, isUnreviewedRange, labelCandidates, matchConfidence,
  type LabelledMatchCandidate, type MatchConfidence, type MatchConfidenceLabel, type ReviewedAffectedRange,
} from './confidence.js';
export {
  assetGitRef, canonicalGitRepo, evaluateGitAffected, evaluateGitRange, gitRangesFor, hasGitRanges, isFullCommitHash,
  type GitCommitOracle, type GitEvaluation, type GitRef, type GitVerdict, type GitVersionRange,
} from './git-ranges.js';
