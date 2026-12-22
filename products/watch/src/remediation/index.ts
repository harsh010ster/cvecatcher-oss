// Remediation planning (parent bumps, version families, relocations). Pure helpers + the activity hook.
export { planRemediation, isRelocation, rangesFor, affectedBy, type WatchRemediationDeps, type TargetFileReader, type PlanInput } from './remediate.js';
export { selectParentVersion, isPrerelease, findCoUpgrades, type CoUpgrade, type CoUpgradeInput, type PlannedFix, type ParentMetadata, type ParentSelection, type ParentSelectionInput, type DependencyRanges, type Rejection } from './parent-bump.js';
export {
  parseLockfileGraph, parsePnpmLockGraph, parseNpmLockGraph, parseYarnV1Graph, parseYarnBerryGraph, isYarnBerry, yarnWorkspaceDirs, parentChains, lockedVersions, lockfileKind, splitPnpmKey, parseYamlBlocks,
  type DependencyGraph, type LockfileSiblings, type DirectDependency, type GraphNode, type ParentChain,
} from './lockfile-graph.js';
export { createNpmParentMetadata, npmPackumentUrl, RegistryMetadataError, type NpmMetadataOptions } from './npm-metadata.js';
export { detectFamily, alignedTarget, catalogRefs, gradleVariableRefs, bomImports, type VersionFamily, type BuildFile } from './families.js';
export { KNOWN_RENAMES, knownRename, parsePomRelocation, type Relocation } from './relocations.js';
export {
  planMavenParent, planMavenParentBump,
  type MavenParentMetadata, type MavenProjectGraph, type MavenDeclarationContext, type MavenParentPlan, type MavenParentOutcome, type MavenOverrideReason,
} from './maven-parent.js';

// Copy-ready fix recipes (file, line, command) for every plan.
export { buildFixRecipe, shq, type RecipeInput, type RecipeAdapterLike, type RecipeFileReader } from './recipe.js';
