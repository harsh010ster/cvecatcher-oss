/**
 * pubspec.lock / pubspec.yaml parsing for reconcile and Fix.
 * Pure: output depends only on the inputs and is sorted (name, then constraint).
 */
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { parse as parseYaml } from 'yaml';
import { assertYamlDepth } from '../npm/yaml-guard.js';

/** Hosts whose packages are pub.dev packages: pub.dev itself, its legacy name, and the official China mirror. */
export const PUB_DEV_HOSTS: readonly string[] = ['pub.dev', 'pub.dartlang.org', 'pub.flutter-io.cn'];

export type PubSource = 'hosted' | 'git' | 'path' | 'sdk';

/**
 * A pub declaration. `scope` and `nonRegistry` are what inventory reconcile reads beyond ManifestDeclaration
 * (`ReconcileDeclaration`); `source` is informational.
 * TODO(contract-change): `scope` exists on ManifestDeclaration since v0.4, `nonRegistry` is still requested.
 */
export interface PubDeclaration extends ManifestDeclaration {
  scope?: 'runtime' | 'development';
  /** git / path / sdk / private-hosted package: the version is not a pub.dev release and must never be matched. */
  nonRegistry?: boolean;
  source: PubSource | 'unknown';
}

export class PubManifestError extends Error {
  constructor(readonly manifestPath: string, message: string) {
    super(`pub: ${manifestPath}: ${message}`);
    this.name = 'PubManifestError';
  }
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : undefined);
const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function load(manifestPath: string, content: string): unknown {
  assertYamlDepth(content, (reason) => new PubManifestError(manifestPath, reason));
  try {
    return parseYaml(content, { uniqueKeys: false });
  } catch (e) {
    throw new PubManifestError(manifestPath, `invalid YAML: ${(e as Error).message}`);
  }
}

/** True when a hosted URL is pub.dev (or a mirror of it). A missing URL means the default host, pub.dev. */
export function isPubDevUrl(url: string | undefined, publicHosts: readonly string[] = PUB_DEV_HOSTS): boolean {
  if (url === undefined || url === '') return true;
  try {
    const u = new URL(url);
    return (u.protocol === 'https:' || u.protocol === 'http:') && publicHosts.includes(u.hostname.toLowerCase()) && /^\/?$/.test(u.pathname);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------- pubspec.lock
export interface PubLockPackage {
  name: string;
  version: string;
  /** "direct main" | "direct dev" | "direct overridden" | "transitive". */
  dependency: string;
  source: string;
  /** hosted: registry URL; git: repository URL. */
  url?: string;
  /** git: resolved commit (`resolved-ref`, else `ref`); path/sdk: the path or SDK name. */
  ref?: string;
  /** git: sub-directory of the package in the repository, when not ".". */
  path?: string;
}

export interface PubspecLock {
  packages: PubLockPackage[];
  /** `sdks:` (e.g. { dart: ">=3.13.0 <4.0.0", flutter: "3.47.9" }), sorted by name. */
  sdks: Record<string, string>;
}

/** Reads a pubspec.lock. Malformed entries (no version) are skipped; throws PubManifestError on invalid YAML. */
export function readPubspecLock(manifestPath: string, content: string): PubspecLock {
  const doc = load(manifestPath, content);
  if (doc === null || doc === undefined) return { packages: [], sdks: {} };
  if (!isObj(doc)) throw new PubManifestError(manifestPath, 'not a pubspec.lock (top level is not a map)');
  const packages: PubLockPackage[] = [];
  if (doc.packages !== undefined && doc.packages !== null) {
    if (!isObj(doc.packages)) throw new PubManifestError(manifestPath, '`packages` is not a map');
    for (const [name, raw] of Object.entries(doc.packages)) {
      if (!isObj(raw)) continue;
      const version = str(raw.version);
      if (!version) continue;
      const source = str(raw.source) ?? 'unknown';
      const d = raw.description;
      const p: PubLockPackage = { name, version, dependency: str(raw.dependency) ?? 'transitive', source };
      if (source === 'hosted') {
        // Lockfiles before Dart 2.15 may give the URL as a string description... or omit it (pub.dev).
        const url = isObj(d) ? str(d.url) : undefined;
        if (url) p.url = url;
      } else if (source === 'git') {
        if (isObj(d)) {
          const url = str(d.url), ref = str(d['resolved-ref']) ?? str(d.ref), path = str(d.path);
          if (url) p.url = url;
          if (ref) p.ref = ref;
          if (path && path !== '.') p.path = path;
        } else if (str(d)) p.url = str(d);
      } else if (source === 'path') {
        const path = isObj(d) ? str(d.path) : str(d);
        if (path) p.ref = path;
      } else if (source === 'sdk') {
        const sdk = str(d);
        if (sdk) p.ref = sdk;
      }
      packages.push(p);
    }
  }
  const sdks: Record<string, string> = {};
  if (isObj(doc.sdks)) for (const k of Object.keys(doc.sdks).sort()) { const v = str(doc.sdks[k]); if (v) sdks[k] = v; }
  packages.sort((a, b) => cmpStr(a.name, b.name));
  return { packages, sdks };
}

/** Constraint text recorded for a package that is not a pub.dev release (never parsed as a version constraint). */
function nonRegistryConstraint(p: Pick<PubLockPackage, 'source' | 'url' | 'ref' | 'path'>): string {
  switch (p.source) {
    case 'git': return `git:${p.url ?? ''}${p.ref ? `#${p.ref}` : ''}${p.path ? `:${p.path}` : ''}`;
    case 'path': return `path:${p.ref ?? ''}`;
    case 'sdk': return `sdk:${p.ref ?? ''}`;
    case 'hosted': return `hosted:${p.url ?? ''}`;
    default: return `${p.source}:`;
  }
}

function lockScope(dependency: string): { direct: boolean; scope?: 'runtime' | 'development' } {
  switch (dependency.trim()) {
    case 'direct main': case 'direct overridden': return { direct: true, scope: 'runtime' };
    case 'direct dev': return { direct: true, scope: 'development' };
    default: return { direct: dependency.trim().startsWith('direct') };
  }
}

export interface PubParseOptions {
  /** Hosts that serve pub.dev's packages (default PUB_DEV_HOSTS). Anything else is a private registry. */
  publicHosts?: readonly string[];
}

const isRegistry = (p: PubLockPackage, publicHosts: readonly string[]) => p.source === 'hosted' && isPubDevUrl(p.url, publicHosts);

/**
 * pubspec.lock, authoritative lockfile mode (inventory reconcile `parseLockfile`): one declaration per package, all
 * with `resolved` = the locked version. pub.dev packages have `constraint` = the exact version (pub syntax); git,
 * path, sdk and private-hosted packages are flagged `nonRegistry` (reconcile marks them `versionStatus: 'unresolved'`,
 * so the matcher skips them) and carry a descriptive constraint ("git:<url>#<commit>", "sdk:flutter", ...).
 * `direct main` / `direct overridden` are direct runtime, `direct dev` direct development, `transitive` transitive
 * (pubspec.lock has no dependency graph, so a transitive package's scope is unknown).
 */
export function parsePubspecLockAll(manifestPath: string, content: string, opts: PubParseOptions = {}): PubDeclaration[] {
  const publicHosts = opts.publicHosts ?? PUB_DEV_HOSTS;
  const out: PubDeclaration[] = [];
  for (const p of readPubspecLock(manifestPath, content).packages) {
    const { direct, scope } = lockScope(p.dependency);
    const registry = isRegistry(p, publicHosts);
    const source = (['hosted', 'git', 'path', 'sdk'] as const).find((s) => s === p.source) ?? 'unknown';
    out.push({
      name: p.name, constraint: registry ? p.version : nonRegistryConstraint(p), resolved: p.version, direct, manifestPath,
      ...(scope ? { scope } : {}), ...(registry ? {} : { nonRegistry: true }), source,
    });
  }
  return out.sort((a, b) => cmpStr(a.name, b.name));
}

/**
 * pubspec.lock, plain manifest mode (`parseManifest`): as parsePubspecLockAll, but a non-registry package has no
 * `resolved`, so even a reconcile mode that ignores `nonRegistry` can never add or correct it to a matchable
 * pub.dev version (the Flutter SDK's `flutter 0.0.0`, a git fork's `3.0.0-wip`, the app's own path packages).
 */
export function parsePubspecLock(manifestPath: string, content: string, opts: PubParseOptions = {}): PubDeclaration[] {
  return parsePubspecLockAll(manifestPath, content, opts).map((d) => {
    if (!d.nonRegistry) return d;
    const { resolved: _resolved, ...rest } = d;
    return rest;
  });
}

/** The SDK pins of a lockfile: `sdk` packages and the `sdks:` constraints. No OSV ecosystem covers them. */
export interface PubSdkPins {
  /** SDK packages (flutter, flutter_test, sky_engine, ...), sorted. */
  packages: string[];
  /** `sdks:` constraints, e.g. { dart: ">=3.13.0 <4.0.0", flutter: "3.47.9" }. */
  sdks: Record<string, string>;
}
export function pubSdkPins(manifestPath: string, content: string): PubSdkPins {
  const lock = readPubspecLock(manifestPath, content);
  return { packages: lock.packages.filter((p) => p.source === 'sdk').map((p) => p.name), sdks: lock.sdks };
}

/**
 * A coverage-gap line for the SDK pins of a lockfile, or undefined when it pins none. The Flutter/Dart SDK has no OSV
 * ecosystem, so this is reported instead of inventing a match (dogfood immich, gap 6).
 */
export function pubSdkCoverageGap(manifestPath: string, content: string): string | undefined {
  const { packages, sdks } = pubSdkPins(manifestPath, content);
  const names = Object.keys(sdks);
  if (packages.length === 0 && names.length === 0) return undefined;
  const pins = names.map((k) => `${k === 'dart' ? 'Dart' : k === 'flutter' ? 'Flutter' : k} ${sdks[k]}`).join(', ');
  return `${manifestPath}: ${pins ? `SDK ${pins}` : 'SDK'}${packages.length ? ` (${packages.length} sdk packages)` : ''} not checked: no advisory source for the Dart/Flutter SDK`;
}

// ---------------------------------------------------------------- pubspec.yaml
const SECTIONS = [
  ['dependencies', 'runtime'], ['dev_dependencies', 'development'], ['dependency_overrides', 'runtime'],
] as const;

/**
 * pubspec.yaml: `dependencies` (runtime), `dev_dependencies` (development) and `dependency_overrides` (runtime), all
 * `direct`. A bare `foo:` means "any". Hosted dependencies keep their constraint as written (pub syntax, e.g.
 * "^1.2.3"); a private `hosted:` URL, `git`, `path` and `sdk` dependencies are flagged `nonRegistry` with a
 * descriptive constraint and never get `resolved`. With a pubspec.lock, `resolved` is the locked version of a pub.dev
 * package (a lockfile holds one version per package). One declaration per (name, constraint).
 */
export function parsePubspecYaml(
  manifestPath: string, content: string, lockfile?: { path: string; content: string }, opts: PubParseOptions = {},
): PubDeclaration[] {
  const publicHosts = opts.publicHosts ?? PUB_DEV_HOSTS;
  const doc = load(manifestPath, content);
  if (doc === null || doc === undefined) return [];
  if (!isObj(doc)) throw new PubManifestError(manifestPath, 'not a pubspec.yaml (top level is not a map)');
  const locked = new Map<string, PubLockPackage>();
  if (lockfile) for (const p of readPubspecLock(lockfile.path, lockfile.content).packages) locked.set(p.name, p);

  const byKey = new Map<string, PubDeclaration>();
  for (const [section, scope] of SECTIONS) {
    const deps = doc[section];
    if (!isObj(deps)) continue;
    for (const [name, spec] of Object.entries(deps)) {
      let decl: PubDeclaration;
      if (spec === null || spec === undefined || typeof spec === 'string' || typeof spec === 'number') {
        decl = { name, constraint: spec === null || spec === undefined ? 'any' : String(spec).trim(), direct: true, manifestPath, scope, source: 'hosted' };
      } else if (isObj(spec)) {
        const nr = nonRegistrySpec(spec, publicHosts);
        if (nr) {
          decl = { name, constraint: nr.constraint, direct: true, manifestPath, scope, nonRegistry: true, source: nr.source };
        } else {
          decl = { name, constraint: str(spec.version)?.trim() ?? 'any', direct: true, manifestPath, scope, source: 'hosted' };
        }
      } else continue;
      if (!decl.nonRegistry) {
        const l = locked.get(name);
        if (l && isRegistry(l, publicHosts)) decl.resolved = l.version;
      }
      const k = `${name}\0${decl.constraint}`;
      const prev = byKey.get(k);
      // The same constraint in two sections: runtime wins over development.
      if (!prev || (prev.scope === 'development' && scope === 'runtime')) byKey.set(k, decl);
    }
  }
  return [...byKey.values()].sort((a, b) => cmpStr(a.name, b.name) || cmpStr(a.constraint, b.constraint));
}

function nonRegistrySpec(spec: Obj, publicHosts: readonly string[]): { constraint: string; source: PubSource } | null {
  if (spec.git !== undefined) {
    const g = spec.git;
    const url = isObj(g) ? str(g.url) : str(g);
    const ref = isObj(g) ? str(g.ref) : undefined;
    const path = isObj(g) ? str(g.path) : undefined;
    return { constraint: nonRegistryConstraint({ source: 'git', ...(url ? { url } : {}), ...(ref ? { ref } : {}), ...(path && path !== '.' ? { path } : {}) }), source: 'git' };
  }
  if (spec.path !== undefined) return { constraint: `path:${str(spec.path) ?? ''}`, source: 'path' };
  if (spec.sdk !== undefined) return { constraint: `sdk:${str(spec.sdk) ?? ''}`, source: 'sdk' };
  if (spec.hosted !== undefined) {
    const h = spec.hosted;
    // `hosted: <url>` (Dart >= 2.15) or `hosted: { name, url }`; a bare `hosted: <name>` (old syntax) is pub.dev.
    const url = isObj(h) ? str(h.url) : str(h)?.includes('://') ? str(h) : undefined;
    if (!isPubDevUrl(url, publicHosts)) return { constraint: `hosted:${url ?? ''}`, source: 'hosted' };
  }
  return null;
}
