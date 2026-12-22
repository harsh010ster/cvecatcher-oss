/**
 * Cargo.toml / Cargo.lock parsing for reconcile and Fix.
 * Pure: output depends only on the inputs and is sorted (name, then version).
 */
import type { ManifestDeclaration, VersionScheme } from '@cvecatcher/contracts';
import { parseToml, type TomlTable, type TomlValue } from '../pypi/toml.js';

/** `source` values of crates.io packages in Cargo.lock (git index, and the sparse protocol since Cargo 1.68). */
export const CRATES_IO_SOURCES: ReadonlySet<string> = new Set([
  'registry+https://github.com/rust-lang/crates.io-index',
  'sparse+https://index.crates.io/',
]);

export class CargoManifestError extends Error {
  constructor(readonly manifestPath: string, message: string) {
    super(`cargo: ${manifestPath}: ${message}`);
    this.name = 'CargoManifestError';
  }
}

const isTable = (v: TomlValue | undefined): v is TomlTable => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: TomlValue | undefined): string | undefined => (typeof v === 'string' ? v : undefined);
const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function parse(manifestPath: string, content: string): TomlTable {
  try {
    return parseToml(content);
  } catch (e) {
    throw new CargoManifestError(manifestPath, (e as Error).message);
  }
}

// ---------------------------------------------------------------- Cargo.lock
export interface CargoLockPackage {
  name: string;
  version: string;
  /** Absent for workspace members and path dependencies. */
  source?: string;
  dependencies: string[];
}

export function readCargoLock(manifestPath: string, content: string): CargoLockPackage[] {
  const doc = parse(manifestPath, content);
  const pkgs = doc.package;
  if (pkgs === undefined) return [];
  if (!Array.isArray(pkgs)) throw new CargoManifestError(manifestPath, '[[package]] is not an array of tables');
  const out: CargoLockPackage[] = [];
  for (const p of pkgs) {
    if (!isTable(p)) continue;
    const name = str(p.name), version = str(p.version);
    if (!name || !version) continue;
    const source = str(p.source);
    const deps = Array.isArray(p.dependencies) ? p.dependencies.filter((d): d is string => typeof d === 'string') : [];
    out.push({ name, version, ...(source !== undefined ? { source } : {}), dependencies: deps });
  }
  return out;
}

export const isCratesIo = (p: CargoLockPackage) => p.source !== undefined && CRATES_IO_SOURCES.has(p.source);

/**
 * Resolves a Cargo.lock dependency entry ("name", "name version" or "name version (source)") to the package it names.
 * Cargo writes the version (and source) only when the name alone is ambiguous.
 */
function resolveLockDep(entry: string, index: LockIndex): CargoLockPackage | undefined {
  const m = LOCK_DEP.exec(entry.trim());
  if (!m) return undefined;
  const [, name, version, source] = m;
  const candidates = (version === undefined ? index.byName.get(name!) : index.byNameVersion.get(`${name}\0${version}`)) ?? [];
  if (source === undefined) return candidates.length === 1 ? candidates[0] : undefined;
  let hit: CargoLockPackage | undefined;
  for (const p of candidates) {
    if (p.source !== source) continue;
    if (hit) return undefined;
    hit = p;
  }
  return hit;
}

interface LockIndex {
  byName: Map<string, CargoLockPackage[]>;
  byNameVersion: Map<string, CargoLockPackage[]>;
}
const LOCK_DEP = /^(\S+)(?: (\S+))?(?: \((.+)\))?$/;

function push<K, V>(m: Map<K, V[]>, k: K, v: V): void {
  const list = m.get(k);
  if (list) list.push(v);
  else m.set(k, [v]);
}

/** Packages by name (scanning every package per dependency entry was quadratic on large lockfiles). */
function indexByName(pkgs: readonly CargoLockPackage[]): Map<string, CargoLockPackage[]> {
  const out = new Map<string, CargoLockPackage[]>();
  for (const p of pkgs) push(out, p.name, p);
  return out;
}

function indexLock(pkgs: readonly CargoLockPackage[]): LockIndex {
  const byNameVersion = new Map<string, CargoLockPackage[]>();
  for (const p of pkgs) push(byNameVersion, `${p.name}\0${p.version}`, p);
  return { byName: indexByName(pkgs), byNameVersion };
}

/**
 * Cargo.lock: one declaration per crates.io package (name, version), exact (`constraint` "=<version>").
 * Packages without `source` (workspace members, path crates) are first-party and are not emitted; git and
 * alternative-registry packages are not crates.io and are not emitted either.
 * `direct` = a dependency of some first-party package (Cargo.lock lists normal, build and dev dependencies there).
 */
export function parseCargoLock(manifestPath: string, content: string): ManifestDeclaration[] {
  const pkgs = readCargoLock(manifestPath, content);
  const direct = new Set<CargoLockPackage>();
  const index = indexLock(pkgs);
  for (const local of pkgs.filter((p) => p.source === undefined)) {
    for (const d of local.dependencies) {
      const hit = resolveLockDep(d, index);
      if (hit) direct.add(hit);
    }
  }
  const seen = new Set<string>();
  const out: ManifestDeclaration[] = [];
  for (const p of pkgs) {
    if (!isCratesIo(p)) continue;
    const k = `${p.name}\0${p.version}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({ name: p.name, constraint: `=${p.version}`, resolved: p.version, direct: direct.has(p), manifestPath });
  }
  return out.sort((a, b) => cmpStr(a.name, b.name) || cmpStr(a.resolved!, b.resolved!));
}

/**
 * Coverage gaps of a Cargo.lock: packages from git or an alternative registry are not crates.io releases, so crates.io
 * advisories cannot be matched against them (dogfood alacritty: x11-clipboard from git). Workspace members are first-party.
 */
export function cargoLockCoverageGaps(lockPath: string, content: string): string[] {
  const pkgs = readCargoLock(lockPath, content).filter((p) => p.source !== undefined && !isCratesIo(p));
  const names = (ps: CargoLockPackage[]) => [...new Set(ps.map((p) => p.name))].sort(cmpStr);
  const git = names(pkgs.filter((p) => p.source!.startsWith('git+')));
  const other = names(pkgs.filter((p) => !p.source!.startsWith('git+')));
  const gaps: string[] = [];
  if (git.length) gaps.push(`${lockPath}: ${git.length} crates from git have no crates.io release and were not checked (${listNames(git)})`);
  if (other.length) gaps.push(`${lockPath}: ${other.length} crates from an alternative registry are not covered by public advisories (${listNames(other)})`);
  return gaps;
}

/** At most 20 names in one gap line (a hostile lockfile with 10^5 git crates made a megabyte-long gap). */
export function listNames(names: readonly string[], max = 20): string {
  const shown = names.slice(0, max).map((n) => (n.length > 100 ? `${n.slice(0, 97)}...` : n));
  return names.length > max ? `${shown.join(', ')}, and ${names.length - max} more` : shown.join(', ');
}

// ---------------------------------------------------------------- Cargo.toml
const DEP_SECTIONS = ['dependencies', 'dev-dependencies', 'dev_dependencies', 'build-dependencies', 'build_dependencies'] as const;

export interface CargoTomlOptions {
  /** Content of the workspace root Cargo.toml, to resolve `{ workspace = true }` in member manifests. */
  workspaceManifest?: string;
  /** Scheme used to pick the locked version that satisfies a requirement when Cargo.lock holds several. */
  scheme?: VersionScheme;
}

interface RawDep { key: string; spec: TomlValue }

function depEntries(doc: TomlTable): RawDep[] {
  const out: RawDep[] = [];
  const collect = (t: TomlTable) => {
    for (const sec of DEP_SECTIONS) {
      const deps = t[sec];
      if (isTable(deps)) for (const [key, spec] of Object.entries(deps)) out.push({ key, spec });
    }
  };
  collect(doc);
  // [target.'cfg(unix)'.dependencies], [target.x86_64-pc-windows-msvc.dev-dependencies], ...
  if (isTable(doc.target)) for (const t of Object.values(doc.target)) if (isTable(t)) collect(t);
  return out;
}

/** Merges a member's `{ workspace = true, features = [...] }` with the root `[workspace.dependencies]` entry. */
function inherit(spec: TomlTable, key: string, ws: TomlTable | undefined): TomlTable | null {
  const base = ws?.[key];
  if (base === undefined) return null;
  const merged: TomlTable = typeof base === 'string' ? { version: base } : isTable(base) ? { ...base } : {};
  for (const [k, v] of Object.entries(spec)) if (k !== 'workspace') merged[k] = v;
  return merged;
}

/**
 * Cargo.toml: [dependencies], [dev-dependencies], [build-dependencies] and their [target.'cfg(..)'.*] variants, all
 * `direct`. Renamed dependencies (`foo = { package = "real", ... }`) are reported under the real crate name.
 * Skipped: `path` dependencies (first-party), `git` dependencies and alternative `registry` dependencies (not
 * crates.io). `{ workspace = true }` is resolved from this file's [workspace.dependencies] or
 * `opts.workspaceManifest`; when neither has it the declaration keeps an empty constraint (unknown requirement).
 * `[workspace.dependencies]` alone declares nothing. With a lockfile, `resolved` is the highest locked version of the
 * crate that satisfies the requirement.
 */
export function parseCargoToml(
  manifestPath: string, content: string, lockfile?: { path: string; content: string }, opts: CargoTomlOptions = {},
): ManifestDeclaration[] {
  const doc = parse(manifestPath, content);
  const wsOwn = isTable(doc.workspace) && isTable(doc.workspace.dependencies) ? doc.workspace.dependencies : undefined;
  let wsDeps = wsOwn;
  if (!wsDeps && opts.workspaceManifest !== undefined) {
    const root = parse('(workspace root)', opts.workspaceManifest);
    if (isTable(root.workspace) && isTable(root.workspace.dependencies)) wsDeps = root.workspace.dependencies;
  }
  const locked = indexByName(lockfile ? readCargoLock(lockfile.path, lockfile.content).filter(isCratesIo) : []);

  const byKey = new Map<string, ManifestDeclaration>();
  for (const { key, spec: rawSpec } of depEntries(doc)) {
    let spec: TomlTable;
    if (typeof rawSpec === 'string') spec = { version: rawSpec };
    else if (isTable(rawSpec)) spec = rawSpec;
    else continue;
    let unresolvedWorkspace = false;
    if (spec.workspace === true) {
      const merged = inherit(spec, key, wsDeps);
      if (merged) spec = merged;
      else unresolvedWorkspace = true;
    }
    if (spec.path !== undefined || spec.git !== undefined || spec.registry !== undefined || spec['registry-index'] !== undefined) continue;
    const name = str(spec.package) ?? key;
    const constraint = unresolvedWorkspace ? '' : (str(spec.version) ?? '*').trim();
    const decl: ManifestDeclaration = { name, constraint, direct: true, manifestPath };
    const resolved = resolveLocked(name, constraint, locked, opts.scheme);
    if (resolved) decl.resolved = resolved;
    const k = `${name}\0${constraint}`;
    if (!byKey.has(k)) byKey.set(k, decl);
  }
  return [...byKey.values()].sort((a, b) => cmpStr(a.name, b.name) || cmpStr(a.constraint, b.constraint));
}

function resolveLocked(name: string, constraint: string, locked: ReadonlyMap<string, readonly CargoLockPackage[]>, scheme: VersionScheme | undefined): string | undefined {
  const versions = [...new Set((locked.get(name) ?? []).map((p) => p.version))];
  if (versions.length === 0) return undefined;
  if (versions.length === 1 && (!scheme || constraint === '')) return versions[0];
  if (!scheme) return undefined;
  const valid = versions.filter((v) => scheme.isValid(v));
  const ok = constraint === '' ? valid : valid.filter((v) => {
    try { return scheme.satisfies(v, constraint); } catch { return false; }
  });
  return ok.sort((a, b) => scheme.compare(b, a))[0];
}

/**
 * Cargo.lock as a dependency graph for chains (AssetLocation.introducedBy). Nodes are the non-first-party
 * packages (crates.io, git, alternative registries); the importer's direct dependencies are what first-party packages
 * (workspace members, path crates) depend on, the same rule parseCargoLock uses for `direct`.
 */
export function cargoLockGraph(manifestPath: string, content: string): { nodes: Map<string, { name: string; version: string; children: Set<string> }>; importers: { deps: { node: string }[] }[] } {
  const pkgs = readCargoLock(manifestPath, content);
  const index = indexLock(pkgs);
  const idOf = new Map<CargoLockPackage, string>(pkgs.map((p) => [p, `${p.name} ${p.version} ${p.source ?? ''}`]));
  const nodes = new Map<string, { name: string; version: string; children: Set<string> }>();
  for (const p of pkgs) if (p.source !== undefined) nodes.set(idOf.get(p)!, { name: p.name, version: p.version, children: new Set() });
  const roots: { node: string }[] = [];
  for (const p of pkgs) {
    for (const d of p.dependencies) {
      const hit = resolveLockDep(d, index);
      if (!hit || hit.source === undefined) continue;
      if (p.source === undefined) roots.push({ node: idOf.get(hit)! });
      else nodes.get(idOf.get(p)!)!.children.add(idOf.get(hit)!);
    }
  }
  return { nodes, importers: [{ deps: roots }] };
}
