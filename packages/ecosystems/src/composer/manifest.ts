import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { isRecord } from '../npm/http.js';
import { ManifestParseError } from '../npm/manifest.js';
import { cmpStr } from '../npm/upgrade.js';

type StrMap = Map<string, string>;

/** A package as composer.lock records it (`packages` / `packages-dev`). */
interface LockedPackage {
  name: string;
  version: string;
  dev: boolean;
  require: StrMap;
}

function basename(p: string): string {
  return p.split(/[\\/]/).pop() ?? p;
}

function parseJson(path: string, content: string): Record<string, unknown> {
  let v: unknown;
  try { v = JSON.parse(content); } catch { throw new ManifestParseError(path, 'invalid JSON'); }
  if (!isRecord(v)) throw new ManifestParseError(path, 'expected a JSON object');
  return v;
}

/**
 * Packagist package names are "vendor/name", case-insensitive (Packagist stores them lower-case).
 * Anything without a slash is a platform package (php, php-64bit, hhvm, ext-*, lib-*, composer,
 * composer-plugin-api, composer-runtime-api) that no registry or advisory describes.
 */
export function isPlatformPackage(name: string): boolean {
  return !name.includes('/');
}

const COMPOSER_NAME = /^[a-z0-9]+(?:[_.-][a-z0-9]+)*\/[a-z0-9]+(?:(?:[_.]|-{1,2})[a-z0-9]+)*$/;

/** Lower-cased Packagist name, or null for platform packages and malformed names. */
export function normalizeComposerName(name: string): string | null {
  const n = name.trim().toLowerCase();
  if (isPlatformPackage(n)) return null;
  // Packagist's pattern, written without nested optional quantifiers: "([_.-]?[a-z0-9]+)*" backtracks exponentially on a
  // long name that fails at its last character (WP-67 fuzzing: 40 letters took minutes).
  return COMPOSER_NAME.test(n) ? n : null;
}

/** Non-platform `require`-style map, keys lower-cased; the first spelling of a name wins. */
function requireMap(v: unknown): StrMap {
  const out: StrMap = new Map();
  if (!isRecord(v)) return out;
  for (const [k, c] of Object.entries(v)) {
    const n = normalizeComposerName(k);
    if (n && typeof c === 'string' && !out.has(n)) out.set(n, c.trim());
  }
  return out;
}

function readLock(path: string, content: string): LockedPackage[] {
  const lock = parseJson(path, content);
  if (!Array.isArray(lock.packages) && !Array.isArray(lock['packages-dev'])) {
    throw new ManifestParseError(path, 'not a composer.lock (no "packages")');
  }
  const out: LockedPackage[] = [];
  for (const [field, dev] of [['packages', false], ['packages-dev', true]] as const) {
    const list = lock[field];
    if (!Array.isArray(list)) continue;
    for (const p of list) {
      if (!isRecord(p) || typeof p.name !== 'string' || typeof p.version !== 'string') continue;
      const name = normalizeComposerName(p.name);
      if (!name || p.version.trim() === '') continue;
      out.push({ name, version: p.version.trim(), dev, require: requireMap(p.require) });
    }
  }
  return out;
}

/**
 * Parse composer.json (optionally with its composer.lock), or a composer.lock on its own.
 *
 * - composer.json: `require` and `require-dev` are the direct dependencies (constraint as written, names
 *   lower-cased; platform packages such as php, ext-*, lib-*, composer-plugin-api are skipped). With a lockfile,
 *   `resolved` is the locked version and every other locked package is listed as transitive.
 * - composer.lock alone: every locked package (`packages` and `packages-dev`) with its exact version. The lock does not
 *   record the root's requirements, so `direct` is true for packages that no other locked package requires (sound
 *   but possibly incomplete: a root requirement that is also a transitive one stays `direct: false`).
 * - Transitive `constraint`: the range the dependents ask for when they all agree, else the exact version.
 * - Versions are kept as written ("v9.52.16", "dev-master"), so they compare equal to the SBOM's; the version scheme
 *   handles the "v" prefix, and branch versions are left unresolved by matching.
 * - Output is sorted (name, direct first, resolved, constraint) and de-duplicated, so it is deterministic.
 */
export function parseComposerManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
  const file = basename(manifestPath).toLowerCase();
  let declared: StrMap | null = null;
  let locked: LockedPackage[] | null = null;
  if (file.endsWith('.lock')) {
    locked = readLock(manifestPath, content);
  } else {
    const json = parseJson(manifestPath, content);
    declared = requireMap(json.require);
    for (const [n, c] of requireMap(json['require-dev'])) if (!declared.has(n)) declared.set(n, c);
    if (lockfile) locked = readLock(lockfile.path, lockfile.content);
  }

  const lockedByName = new Map<string, LockedPackage>();
  const parentRanges = new Map<string, string[]>();
  for (const p of locked ?? []) {
    if (!lockedByName.has(p.name)) lockedByName.set(p.name, p);
    for (const [dep, range] of p.require) {
      // Appended in place: copying the list per dependent was quadratic in the number of dependents.
      const list = parentRanges.get(dep);
      if (list) list.push(range);
      else parentRanges.set(dep, [range]);
    }
  }

  const out: ManifestDeclaration[] = [];
  const seen = new Set<string>();
  if (declared) {
    for (const [name, constraint] of declared) {
      const resolved = lockedByName.get(name)?.version;
      out.push({ name, constraint, ...(resolved ? { resolved } : {}), direct: true, manifestPath });
      seen.add(name);
    }
  }
  for (const p of locked ?? []) {
    if (seen.has(p.name)) continue;
    seen.add(p.name);
    const ranges = [...new Set(parentRanges.get(p.name) ?? [])];
    const direct = declared === null && ranges.length === 0;
    const constraint = ranges.length === 1 ? ranges[0]! : p.version;
    out.push({ name: p.name, constraint, resolved: p.version, direct, manifestPath });
  }
  return out.sort((a, b) =>
    cmpStr(a.name, b.name) || Number(b.direct) - Number(a.direct) || cmpStr(a.resolved ?? '', b.resolved ?? '') || cmpStr(a.constraint, b.constraint));
}

/** Names of the `packages-dev` entries of a composer.lock (dev-only installs), sorted. */
export function composerDevPackages(lockPath: string, content: string): string[] {
  const all = readLock(lockPath, content);
  const runtime = new Set(all.filter((p) => !p.dev).map((p) => p.name));
  return [...new Set(all.filter((p) => p.dev && !runtime.has(p.name)).map((p) => p.name))].sort(cmpStr);
}

/**
 * Composer.lock as a dependency graph for chains (AssetLocation.introducedBy). Roots are composer.json's
 * `require` + `require-dev` when given; otherwise the locked packages no other locked package requires (the same rule
 * parseComposerManifest uses for a lock on its own).
 */
export function composerLockGraph(
  lockPath: string, content: string, rootRequire?: readonly string[],
): { nodes: Map<string, { name: string; version: string; children: Set<string> }>; importers: { deps: { node: string }[] }[] } {
  const locked = readLock(lockPath, content);
  const nodes = new Map<string, { name: string; version: string; children: Set<string> }>();
  for (const p of locked) if (!nodes.has(p.name)) nodes.set(p.name, { name: p.name, version: p.version, children: new Set() });
  const incoming = new Set<string>();
  for (const p of locked) for (const dep of p.require.keys()) {
    if (!nodes.has(dep)) continue;
    nodes.get(p.name)!.children.add(dep);
    incoming.add(dep);
  }
  const roots = rootRequire
    ? rootRequire.map((n) => normalizeComposerName(n)).filter((n): n is string => !!n && nodes.has(n))
    : [...nodes.keys()].filter((n) => !incoming.has(n));
  return { nodes, importers: [{ deps: roots.map((node) => ({ node })) }] };
}

/** composer.json `require` + `require-dev` names (platform packages dropped). */
export function composerRootRequire(path: string, content: string): string[] {
  const json = parseJson(path, content);
  return [...new Set([...requireMap(json.require).keys(), ...requireMap(json['require-dev']).keys()])];
}
