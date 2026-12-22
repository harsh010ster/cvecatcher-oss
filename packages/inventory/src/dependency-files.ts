/**
 * contracts v0.6 (incremental inventory): which repository files the
 * inventory can read. Everything else (source code) is never fetched: a dependency-file checkout
 * (GitHubClient.checkoutFiles) holds only paths this predicate accepts, and a push that changes none of them needs
 * no inventory run.
 *
 * Union of: the ecosystem table's manifest and lockfile patterns, every census rule (files we name as gaps must be
 * present to be named), and the build files the static resolvers read (Maven, Gradle, sbt, Clojure, Go, .NET,
 * Python build metadata, Dockerfiles for base images). Vendored C/C++ detection reads source trees and needs a full
 * checkout; it is not covered here (see the design note).
 */
import { ECOSYSTEMS, ECOSYSTEM_INFO, type EcosystemInfo } from '@cvecatcher/contracts';
import { CENSUS_RULES } from './census.js';
import { DEFAULT_SKIP_DIRS } from './reconcile.js';

const base = (p: string) => p.slice(p.lastIndexOf('/') + 1);

/** Build and metadata files read by resolvers, adapters' sibling lookups and cdxgen (for families still on it). */
const BUILD_FILES: readonly RegExp[] = [
  // JVM: Maven, Gradle (+ catalogs, properties, wrapper props for the Gradle version), sbt, Clojure
  /(^|\/)pom\.xml$/, /(^|\/)(build|settings)\.gradle(\.kts)?$/, /(^|\/)gradle\.properties$/, /(^|\/)gradle\/[^/]+\.versions\.toml$/,
  /(^|\/)gradle\.lockfile$/, /(^|\/)gradle\/dependency-locks\/[^/]+\.lockfile$/, /(^|\/)build\.sbt$/, /(^|\/)project\/[^/]+\.(sbt|scala|properties)$/,
  /(^|\/)(deps\.edn|project\.clj|shadow-cljs\.edn)$/,
  // Go
  /(^|\/)go\.(mod|sum|work)$/, /(^|\/)vendor\/modules\.txt$/,
  // .NET
  /\.(csproj|fsproj|vbproj)$/, /(^|\/)(Directory\.(Packages|Build)\.props|packages\.config|global\.json|NuGet\.config)$/i, /(^|\/)packages(\.[^/]+)?\.lock\.json$/,
  // Python build metadata and requirement files
  /(^|\/)(pyproject\.toml|setup\.py|setup\.cfg|Pipfile|Pipfile\.lock|poetry\.lock|uv\.lock|pdm\.lock|pylock(\.[^/]+)?\.toml)$/, /(^|\/)[^/]*requirements[^/]*\.(txt|in)$/, /(^|\/)requirements\/[^/]+\.(txt|in)$/,
  // JS workspace metadata the lockfile importers read next to lockfiles
  /(^|\/)(package\.json|pnpm-workspace\.yaml|\.yarnrc\.yml|lerna\.json|deno\.jsonc?)$/,
  // Ruby, PHP, Elixir, Rust, Swift, Dart, R, Haskell
  /(^|\/)(Gemfile|Gemfile\.lock|gems\.rb|gems\.locked|[^/]+\.gemspec)$/, /(^|\/)composer\.(json|lock)$/, /(^|\/)mix\.(exs|lock)$/,
  /(^|\/)Cargo\.(toml|lock)$/, /(^|\/)Package\.(swift|resolved)$/, /(^|\/)pubspec\.(yaml|lock)$/, /(^|\/)(renv\.lock|DESCRIPTION)$/,
  /\.cabal$/, /(^|\/)(cabal\.project(\.freeze|\.local)?|stack\.yaml(\.lock)?)$/,
];

const TABLE: readonly RegExp[] = ECOSYSTEMS.flatMap((e) => {
  const info = ECOSYSTEM_INFO[e] as EcosystemInfo;
  return [info.manifests, info.lockfiles].filter((r): r is RegExp => r instanceof RegExp);
});

/** True when any directory of the path is one the inventory never descends into (node_modules, .git, ...). */
function inSkippedDir(path: string): boolean {
  const dirs = path.split('/').slice(0, -1);
  return dirs.some((d) => DEFAULT_SKIP_DIRS.has(d) && !(d === 'vendor' && base(path) === 'modules.txt'));
}

/**
 * True for a repo-relative path the inventory reads or names (manifest, lockfile, build file, census-listed file).
 * Pure and cheap: called for every path of a tree listing and every path of a push.
 */
export function isDependencyFile(path: string): boolean {
  const p = path.replace(/^\.?\//, '');
  if (!p || inSkippedDir(p)) return false;
  return TABLE.some((r) => r.test(p)) || BUILD_FILES.some((r) => r.test(p)) || CENSUS_RULES.some((r) => r.matches(p));
}
