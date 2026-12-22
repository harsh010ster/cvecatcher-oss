/**
 * How each component of an exported SBOM was found, so the document is honest about certainty.
 *
 * The internal Asset has no explicit evidence field yet (contract-change request in the WP-133 PR), so the label is
 * derived from facts the inventory already records:
 *   - estimated:   the version is a range or unknown (Asset.versionStatus 'range' | 'unresolved'); never a fact.
 *   - package-db:  an OS package read from an image's package database (deb/apk/rpm, or an image asset).
 *   - lockfile:    read from a lockfile (or a fully pinned list such as go.mod / packages.lock.json).
 *   - manifest:    a direct dependency pinned exactly in a manifest (requirements.txt `==`, pom.xml version).
 *   - resolved:    a transitive dependency of a manifest without a lockfile: computed by our static resolvers
 *                  (Maven/Gradle/sbt/deps.dev), not read from a file.
 *   - fingerprint: identified from file evidence, not declared by a package manager: vendored copies (vendor/,
 *                  third_party/, deps/ ...), committed binaries (.jar, .so, .dll, .whl ...), library sources and minified
 *                  JavaScript copies. Any other file is a dependency file one of our readers understood (requirements/
 *                  base.txt, CMake/Flatpak pins, ...), so it counts as declared (manifest / resolved), never as a guess.
 */
import type { Asset } from '@cvecatcher/contracts';

export type ComponentProvenance = 'lockfile' | 'manifest' | 'resolved' | 'estimated' | 'fingerprint' | 'package-db';

export const PROVENANCE_LABELS: readonly ComponentProvenance[] = ['lockfile', 'manifest', 'resolved', 'estimated', 'fingerprint', 'package-db'];

export const PROVENANCE_DESCRIPTION: Readonly<Record<ComponentProvenance, string>> = {
  lockfile: 'exact version read from a lockfile',
  manifest: 'exact version declared in a manifest',
  resolved: 'transitive dependency computed by static resolution (no lockfile)',
  estimated: 'version is a range or unknown; not an exact fact',
  fingerprint: 'identified from file evidence (vendored copy, binary, build script), not declared by a package manager',
  'package-db': 'read from an operating-system package database',
};

/** Lockfiles and fully pinned dependency lists (basename, lower case). */
const LOCKFILES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'deno.lock',
  'poetry.lock', 'pipfile.lock', 'pdm.lock', 'uv.lock', 'pylock.toml',
  'cargo.lock', 'go.mod', 'go.sum', 'gemfile.lock', 'gems.locked', 'composer.lock',
  'gradle.lockfile', 'packages.lock.json', 'paket.lock', 'project.assets.json',
  'mix.lock', 'pubspec.lock', 'package.resolved', 'podfile.lock', 'cartfile.resolved', 'conan.lock',
  'flake.lock', 'rebar.lock', 'stack.yaml.lock', 'cabal.project.freeze', 'renv.lock', 'manifest.toml', 'deps.lock',
]);

/** Package-manager manifests that declare dependencies (basename, lower case, or a pattern). */
const MANIFESTS = new Set([
  'package.json', 'pyproject.toml', 'setup.py', 'setup.cfg', 'pipfile', 'environment.yml', 'environment.yaml',
  'cargo.toml', 'gemfile', 'gems.rb', 'composer.json', 'pom.xml', 'build.gradle', 'build.gradle.kts', 'settings.gradle',
  'settings.gradle.kts', 'libs.versions.toml', 'build.sbt', 'deps.edn', 'project.clj', 'mix.exs', 'pubspec.yaml',
  'package.swift', 'podfile', 'cartfile', 'conanfile.txt', 'conanfile.py', 'vcpkg.json', 'directory.packages.props',
  'packages.config', 'paket.dependencies', 'rebar.config', 'description', 'cpanfile', 'dockerfile', 'docker-compose.yml',
  'docker-compose.yaml', 'compose.yml', 'compose.yaml', 'chart.yaml', 'go.work',
]);
const MANIFEST_PATTERNS: readonly RegExp[] = [
  /^requirements.*\.(txt|in)$/, /\.csproj$/, /\.fsproj$/, /\.vbproj$/, /\.gemspec$/, /\.cabal$/, /^dockerfile\./, /\.dockerfile$/,
  /^constraints.*\.txt$/,
];
/** File evidence: binaries, library sources and minified copies, or anything inside a vendored tree. */
const EVIDENCE_FILE = /\.(jar|war|ear|aar|so(\.\d+)*|dll|dylib|exe|a|lib|node|whl|egg|gem|nupkg|h|hh|hpp|hxx|c|cc|cpp|cxx|js|mjs|cjs|wasm)$/i;
const VENDORED_DIR = /(^|\/)(vendor|vendored|third_party|third-party|thirdparty|3rdparty|deps|external|extern|bundled)\//i;
const OS_PURL = /^pkg:(deb|apk|rpm|alpm|alpine)\//;
/** GitHub Actions workflows reference actions by tag: a declaration, like a manifest. */
const WORKFLOW = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/;

function basename(p: string): string {
  return p.slice(p.lastIndexOf('/') + 1).toLowerCase();
}

export function isLockfilePath(path: string): boolean {
  return LOCKFILES.has(basename(path));
}

export function isManifestPath(path: string): boolean {
  const b = basename(path);
  return MANIFESTS.has(b) || MANIFEST_PATTERNS.some((re) => re.test(b)) || WORKFLOW.test(path);
}

export function componentProvenance(asset: Asset): ComponentProvenance {
  if (asset.versionStatus === 'range' || asset.versionStatus === 'unresolved') return 'estimated';
  if (asset.kind === 'image' || asset.distro || (asset.purl && OS_PURL.test(asset.purl))) return 'package-db';
  const path = asset.location.manifestPath;
  if (!path) return asset.location.direct ? 'manifest' : 'resolved';
  if (isLockfilePath(path)) return 'lockfile';
  if (isManifestPath(path)) return asset.location.direct ? 'manifest' : 'resolved';
  if (EVIDENCE_FILE.test(path) || VENDORED_DIR.test(path)) return 'fingerprint';
  return asset.location.direct ? 'manifest' : 'resolved';
}

/** Count of components per label (all labels present, zero included), for indexes and reports. */
export function provenanceCounts(assets: readonly Asset[]): Record<ComponentProvenance, number> {
  const out = Object.fromEntries(PROVENANCE_LABELS.map((l) => [l, 0])) as Record<ComponentProvenance, number>;
  for (const a of assets) out[componentProvenance(a)]++;
  return out;
}
