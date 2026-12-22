// Maven ecosystem adapter. See ./README.md.
export { MavenAdapter, MAVEN_CENTRAL, isMavenPrerelease, mavenMetadataPath, mavenVariant, parseGradleLockfile, gradleCatalogIndex, parseGradleVersionCatalog, parseMavenMetadata, parsePom } from './adapter.js';
export type { MavenAdapterOptions } from './adapter.js';
// Thrown by the Maven, Go and OCI adapters on unexpected registry statuses.
export { RegistryResponseError } from './upgrade.js';
export { catalogAccessor, configurationScope, gradleVariables, interpolateGradle, parseConventionPlugin, parseGradleBuild, parseGradleBuildDetailed, type CatalogIndex, type GradleDependency, type GradleProjectDependency } from './gradle-build.js';
export { createMavenGraphResolver, depsDevRequirements, resolveMavenGraph, type MavenGraphResolver, resolveMavenTree, type MavenGraphDeps, type MavenGraphResult, type ManagedDependency, type MavenTreeInput, type MavenTreeRoot, type Requirement, type ResolvedMavenPackage } from './resolve.js';
export { isMavenPlaceholder } from './adapter.js';
export { EffectivePomBuilder, interpolate as interpolatePom, readRawPom, repositoryPomSource, type EffectivePom, type EffectivePomContext, type PomDependency, type PomSource, type RawPom, type RepositoryPomSourceOptions } from './pom-model.js';
export { createMavenProjectResolver, type MavenPomFile, type MavenProjectResolver, type MavenProjectResolverDeps, type MavenResolvedPackage } from './pom-project.js';
export { androidFlavor, baselineUnit, createGradleProjectResolver, declarationKind, type GradleProjectFiles, type GradleProjectResolver, type GradleResolvedPackage } from './gradle-project.js';
// Gradle lockfile fidelity (every line, configurations -> scope) and Maven range normalisation.
export { GRADLE_LOCKFILE, gradleConfigurationScope, gradleLockScope, gradleLockDeclarations, mavenHardVersion, type GradleLockEntry } from './adapter.js';
export { parseMavenRange, inMavenRange, mavenVersionNormaliser, type MavenRangeInterval, type MavenVersionNormaliser } from './resolve.js';
// Static sbt and Clojure (deps.edn / project.clj) resolution; sbt, clojure and lein are never run.
export {
  createSbtProjectResolver, parseSbtBuild, withRepositoryFallback, publicRepositoryUrl, PUBLIC_REPOSITORY_HOSTS, CLOJARS, scalaBinaryVersion,
  type SbtBuildModel, type SbtDependency, type SbtProjectResolver, type SbtProjectResolverDeps, type SbtResolvedPackage,
} from './sbt.js';
export {
  createClojureProjectResolver, parseDepsEdn, parseProjectClj, readEdn, resolveToolsDeps,
  type ClojureProjectModel, type ClojureProjectResolver, type ClojureProjectResolverDeps, type ClojureResolvedPackage, type ClojureScope,
} from './deps-edn.js';
// Transitive closure of one artifact version and the module graph, for Maven parent bumps (Watch).
export {
  resolveSubtree, createMavenSubtreeCache, createMavenSubtreeMetadata, createMavenSubtreeResolver, resolveMavenProjectGraph, createMavenParentMetadata,
  type MavenSubtree, type MavenSubtreeCache, type MavenSubtreeContext, type MavenProjectGraphDeps,
} from './resolve.js';

