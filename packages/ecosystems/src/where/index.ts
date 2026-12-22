/**
 * WP-122 "where to fix": manifest lines, dependency chains and the manifest that declares a lockfile's packages.
 * Exposed to inventory and Watch as optional EcosystemAdapter methods (`declarationLines`, `dependencyChains`,
 * `declaringManifests`; see withWhereToFix), since neither package depends on @cvecatcher/ecosystems.
 */
import { cargoLockGraph } from '../cargo/manifest.js';
import { composerLockGraph, composerRootRequire } from '../composer/manifest.js';
import { npmLockfileGraph, type ManifestFiles, NO_FILES } from '../npm/lockfiles.js';
import { pypiLockfileGraph } from '../pypi/lockfiles.js';
import { gemfileLockGraph } from '../rubygems/manifest.js';
import { chainsFromGraph, type ChainOptions, type PackageChains } from './chains.js';
import { declarationCandidates, mixLockGraph, nugetLockGraph } from './declared.js';
import { declarationLines, type DeclarationLines } from './lines.js';
import { isPackagesLockJson } from '../nuget/manifest.js';

export { chainsFromGraph, chainIndex, MAX_CHAINS, DEFAULT_CHAIN_WORK, type ChainGraph, type ChainGraphNode, type ChainOptions, type PackageChains } from './chains.js';
export * from './lines.js';
export { declarationCandidates, mixLockGraph, nugetLockGraph } from './declared.js';

const basename = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const dirPrefix = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '');

/**
 * Dependency chains of every transitive package of a lockfile that records its graph; undefined for files that do not
 * (Pipfile.lock and pubspec.lock are flat, go.sum and gradle.lockfile record no edges) or are not lockfiles.
 * WP-125 adds NuGet packages.lock.json and mix.lock.
 */
export function lockfileChains(path: string, content: string | Uint8Array, files: ManifestFiles = NO_FILES, opts?: ChainOptions): PackageChains[] | undefined {
  const f = basename(path);
  const text = () => (typeof content === 'string' ? content : new TextDecoder().decode(content));
  if (['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', 'deno.lock'].includes(f)) {
    return chainsFromGraph(npmLockfileGraph(path, content, files).graph, opts);
  }
  if (f === 'Pipfile.lock') return undefined;
  if (['uv.lock', 'poetry.lock', 'pdm.lock'].includes(f) || /^pylock(\.[^.]+)?\.toml$/.test(f)) {
    return chainsFromGraph(pypiLockfileGraph(path, text(), files), opts);
  }
  if (f === 'Cargo.lock') return chainsFromGraph(cargoLockGraph(path, text()), opts);
  if (f === 'Gemfile.lock' || f === 'gems.locked') return chainsFromGraph(gemfileLockGraph(text(), path), opts);
  if (f === 'composer.lock') {
    const json = files.read(`${dirPrefix(path)}composer.json`);
    let roots: string[] | undefined;
    try { roots = json !== undefined ? composerRootRequire(`${dirPrefix(path)}composer.json`, json) : undefined; } catch { roots = undefined; }
    return chainsFromGraph(composerLockGraph(path, text(), roots), opts);
  }
  if (f === 'mix.lock') return chainsFromGraph(mixLockGraph(path, text(), files), opts);
  if (isPackagesLockJson(path)) return chainsFromGraph(nugetLockGraph(text()), opts);
  return undefined;
}

/**
 * The manifests that declare the direct dependencies recorded in a lockfile, in preference order (same directory).
 * A manifest path is returned as itself. Empty when unknown (packages.lock.json: the project file name varies).
 */
export function declaringManifests(path: string): string[] {
  const dir = dirPrefix(path);
  const f = basename(path);
  const at = (...names: string[]) => names.map((n) => `${dir}${n}`);
  if (['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'].includes(f)) return at('package.json');
  if (f === 'deno.lock') return at('deno.json', 'deno.jsonc', 'package.json');
  if (['uv.lock', 'poetry.lock', 'pdm.lock'].includes(f)) return at('pyproject.toml');
  if (f === 'Pipfile.lock') return at('Pipfile');
  if (/^pylock(\.[^.]+)?\.toml$/.test(f)) return at('pyproject.toml', 'Pipfile');
  if (f === 'Cargo.lock') return at('Cargo.toml');
  if (f === 'Gemfile.lock') return at('Gemfile');
  if (f === 'gems.locked') return at('gems.rb');
  if (f === 'composer.lock') return at('composer.json');
  if (f === 'mix.lock') return at('mix.exs');
  if (f === 'go.sum') return at('go.mod');
  if (f === 'gradle.lockfile') return at('build.gradle.kts', 'build.gradle');
  return declarationLines(path, '') ? [path] : [];
}

/** The optional adapter methods WP-122 adds (structural: inventory and Watch read them without importing this package). */
export interface WhereToFixMethods {
  /** name (as written) -> 1-based line of its declaration; undefined when `path` is not a manifest this can read. */
  declarationLines(path: string, content: string): DeclarationLines | undefined;
  /** Chains of every transitive package of a lockfile; undefined when the file records no graph. */
  dependencyChains(path: string, content: string | Uint8Array, files?: ManifestFiles): PackageChains[] | undefined;
  /** See declaringManifests. */
  declaringManifests(path: string): string[];
  /** Files that may declare the direct dependencies attributed to `path` (see declarationCandidates). */
  declarationCandidates(path: string, content: string | Uint8Array | undefined, files?: ManifestFiles): string[];
}

export const WHERE_TO_FIX: WhereToFixMethods = {
  declarationLines,
  dependencyChains: (path, content, files) => lockfileChains(path, content, files ?? NO_FILES),
  declaringManifests,
  declarationCandidates: (path, content, files) => declarationCandidates(path, content, files ?? NO_FILES),
};
