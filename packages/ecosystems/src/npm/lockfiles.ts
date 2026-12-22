/**
 * npm-family lockfile importers: every installed package of a lockfile, with
 *   - per-workspace attribution: a direct dependency of workspace member `<dir>/<member>` is declared on
 *     `<dir>/<member>/package.json`; direct dependencies of the root project stay on the lockfile itself;
 *   - direct/transitive from the importers (root + workspace members), never from a tool's flattened graph;
 *   - usage scope (runtime / development / optional) from the lockfile's own flags when it has them
 *     (package-lock `dev`/`optional`, pnpm v5/v6 `dev`), else from reachability over the dependency graph
 *     (reachable from a runtime root = runtime; only from dev roots = development);
 *   - `nonRegistry` for git / URL tarball dependencies (a registry advisory must not match them);
 *   - workspace / link / file packages are first-party and never declared.
 * Supported: package-lock.json / npm-shrinkwrap.json v1-v3, yarn.lock v1 and berry (v4+ metadata), bun.lock (text),
 * bun.lockb (binary, format v2), pnpm-lock.yaml v5.x, v6, v9 (single- or multi-document, pnpm >= 11), deno.lock v3-v5.
 * Pure apart from the injected file reader; output is sorted and deterministic.
 */
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { parse as parseYaml } from 'yaml';
import { assertYamlDepth } from './yaml-guard.js';
import { isRecord } from './http.js';
import { ManifestParseError } from './errors.js';
import { cmpStr } from './upgrade.js';
import { parsePnpmDocuments, resolveCatalogSpecifier } from './pnpm-documents.js';
import { bunLockbGraph } from './bun-lockb.js';

export type DeclarationScope = 'runtime' | 'development' | 'optional';

/**
 * A ManifestDeclaration plus what lockfiles know about usage and provenance.
 * TODO(contract-change): `scope` and `nonRegistry` belong on ManifestDeclaration (contracts v0.4 request in the
 * WP-31 PR). Until then they travel as extra fields that @cvecatcher/inventory reconcile reads defensively.
 */
export interface LockfileDeclaration extends ManifestDeclaration {
  scope?: DeclarationScope;
  /** git / URL / tarball source: the version is not a registry version. */
  nonRegistry?: boolean;
}

/** Read-only, repo-relative access to sibling files (workspace package.json, pyproject.toml, ...). */
export interface ManifestFiles {
  /** File content, or undefined when missing / unreadable / outside the repository. */
  read(relPath: string): string | undefined;
  /** Names of the sub-directories of a repo-relative directory ('' = repository root). */
  listDirs(relDir: string): string[];
  /** Names of the regular files of a repo-relative directory, when the caller can list them (optional). */
  listFiles?(relDir: string): string[];
}

export const NO_FILES: ManifestFiles = { read: () => undefined, listDirs: () => [] };

export type DepField = 'dependencies' | 'devDependencies' | 'optionalDependencies' | 'peerDependencies';
const DEP_FIELDS: readonly DepField[] = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];

const FIELD_SCOPE: Record<DepField, DeclarationScope> = {
  dependencies: 'runtime', peerDependencies: 'runtime', optionalDependencies: 'optional', devDependencies: 'development',
};
const SCOPE_RANK: Record<DeclarationScope, number> = { runtime: 3, optional: 2, development: 1 };

/** The stronger of two scopes: runtime > optional > development; unknown (undefined) counts as runtime. */
export function mergeScopes(a: DeclarationScope | undefined, b: DeclarationScope | undefined): DeclarationScope | undefined {
  if (a === undefined || b === undefined) return undefined;
  return SCOPE_RANK[a] >= SCOPE_RANK[b] ? a : b;
}

// ---------------------------------------------------------------- generic graph
export interface GraphNode {
  name: string;
  version: string;
  children: Set<string>;
  /** Scope stated by the lockfile itself (package-lock dev/optional, pnpm v5/v6 dev). */
  flagScope?: DeclarationScope;
  nonRegistry?: boolean;
}
export interface RootDep {
  node: string;
  field: DepField;
  constraint: string;
}
export interface GraphImporter {
  /** Directory relative to the lockfile's directory; '' = the root project. */
  path: string;
  deps: RootDep[];
}
export interface LockGraph {
  nodes: Map<string, GraphNode>;
  importers: GraphImporter[];
}

export function dirOf(p: string): string {
  const i = p.lastIndexOf('/');
  return i < 0 ? '' : p.slice(0, i);
}
export function joinRel(...parts: string[]): string {
  const segs: string[] = [];
  for (const part of parts) for (const s of part.split('/')) {
    if (!s || s === '.') continue;
    if (s === '..') segs.pop();
    else segs.push(s);
  }
  return segs.join('/');
}
function basename(p: string): string {
  return p.split(/[\\/]/).pop() ?? p;
}

function reach(graph: LockGraph, roots: Iterable<string>): Set<string> {
  const seen = new Set<string>();
  const stack = [...roots];
  while (stack.length) {
    const k = stack.pop()!;
    if (seen.has(k)) continue;
    seen.add(k);
    for (const c of graph.nodes.get(k)?.children ?? []) if (!seen.has(c)) stack.push(c);
  }
  return seen;
}

/**
 * Graph -> declarations (see the module comment for the attribution rules). Shared with the PyPI lockfiles, whose
 * workspace members declare their dependencies in `<member>/pyproject.toml` (memberFile).
 */
export function declarationsFromGraph(
  lockPath: string, graph: LockGraph, memberFile: string | ((importerPath: string) => string) = 'package.json',
): LockfileDeclaration[] {
  const lockDir = dirOf(lockPath);
  const fileOf = typeof memberFile === 'string' ? () => memberFile : memberFile;
  const manifestOf = (imp: GraphImporter) => (imp.path === '' ? lockPath : joinRel(lockDir, imp.path, fileOf(imp.path)));
  const runtimeRoots: string[] = [];
  const devRoots: string[] = [];
  const optionalRoots: string[] = [];
  for (const imp of graph.importers) for (const d of imp.deps) {
    (d.field === 'devDependencies' ? devRoots : d.field === 'optionalDependencies' ? optionalRoots : runtimeRoots).push(d.node);
  }
  const runtime = reach(graph, runtimeRoots);
  const optional = reach(graph, optionalRoots);
  const dev = reach(graph, devRoots);
  const scopeOf = (k: string, n: GraphNode): DeclarationScope | undefined =>
    n.flagScope ?? (runtime.has(k) ? 'runtime' : optional.has(k) ? 'optional' : dev.has(k) ? 'development' : undefined);

  const hasIncoming = new Set<string>();
  for (const n of graph.nodes.values()) for (const c of n.children) hasIncoming.add(c);
  const memberDirect = new Set<string>();
  for (const imp of graph.importers) if (imp.path !== '') for (const d of imp.deps) memberDirect.add(d.node);

  const out = new Map<string, LockfileDeclaration>();
  const add = (d: LockfileDeclaration) => {
    const k = `${d.manifestPath}\0${d.name}\0${d.resolved}`;
    const prev = out.get(k);
    if (!prev) { out.set(k, d); return; }
    prev.direct ||= d.direct;
    const s = mergeScopes(prev.scope, d.scope);
    if (s) prev.scope = s;
    else delete prev.scope;
    if (d.direct && !prev.direct) prev.constraint = d.constraint;
  };
  const decl = (n: GraphNode, manifestPath: string, direct: boolean, constraint: string, scope: DeclarationScope | undefined): LockfileDeclaration => ({
    name: n.name, constraint, resolved: n.version, direct, manifestPath,
    ...(scope ? { scope } : {}), ...(n.nonRegistry ? { nonRegistry: true } : {}),
  });

  for (const imp of graph.importers) for (const d of imp.deps) {
    const n = graph.nodes.get(d.node);
    if (!n) continue;
    const declared = FIELD_SCOPE[d.field];
    // On the root lockfile path the same asset also stands for transitive copies: keep the stronger scope.
    const scope = imp.path === '' ? mergeScopes(declared, scopeOf(d.node, n) ?? declared) : declared;
    add(decl(n, manifestOf(imp), true, d.constraint, scope));
  }
  for (const [k, n] of graph.nodes) {
    // A member's direct dependency lives on the member's package.json; it stays on the lockfile only when
    // something else in the tree also pulls it in.
    if (memberDirect.has(k) && !hasIncoming.has(k)) continue;
    add(decl(n, lockPath, false, n.version, scopeOf(k, n)));
  }
  return [...out.values()].sort((a, b) =>
    cmpStr(a.name, b.name) || cmpStr(a.resolved ?? '', b.resolved ?? '') || cmpStr(a.manifestPath, b.manifestPath) || Number(b.direct) - Number(a.direct));
}

// ---------------------------------------------------------------- helpers
function strMap(v: unknown): Record<string, string> {
  if (!isRecord(v)) return {};
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(v)) if (typeof val === 'string') out[k] = val;
  return out;
}
function parseJsonObject(path: string, content: string): Record<string, unknown> {
  let v: unknown;
  try { v = JSON.parse(content); } catch { throw new ManifestParseError(path, 'invalid JSON'); }
  if (!isRecord(v)) throw new ManifestParseError(path, 'expected a JSON object');
  return v;
}
function readPackageJson(files: ManifestFiles, relPath: string): Record<string, unknown> | undefined {
  const c = files.read(relPath);
  if (c === undefined) return undefined;
  try {
    const v: unknown = JSON.parse(c);
    return isRecord(v) ? v : undefined;
  } catch {
    return undefined;
  }
}
/** "name@range" -> [name, range]; scoped names keep their leading "@". */
export function splitDescriptor(desc: string): [string, string] {
  const at = desc.indexOf('@', 1);
  return at < 0 ? [desc, ''] : [desc.slice(0, at), desc.slice(at + 1)];
}
/** Local, first-party sources: never packages. */
const LOCAL_PROTOCOL = /^(link|file|workspace|portal|exec):/;
/** A tarball URL from an npm-protocol registry has "/-/" in its path; anything else (git, codeload, gists) does not. */
function nonRegistryResolved(resolved: string | undefined): boolean {
  if (!resolved) return false;
  if (/^(git\+|git:|github:|gitlab:|bitbucket:|ssh:)/.test(resolved)) return true;
  if (/^https?:\/\//.test(resolved)) return !resolved.includes('/-/') || /codeload\.github\.com|\/tarball\//.test(resolved);
  return false;
}
/** A version range that is a git / URL reference rather than a semver range. */
function nonRegistryRange(range: string): boolean {
  return /^(git\+|git:|github:|gitlab:|bitbucket:|https?:\/\/|ssh:)/.test(range) || /^[\w.-]+\/[\w.-]+(#.*)?$/.test(range);
}

/** Workspace member directories from package.json "workspaces" (array, or { packages: [...] }); globs: literal, "*", "**". */
function workspaceDirs(rootPkg: Record<string, unknown> | undefined, baseDir: string, files: ManifestFiles): string[] {
  const ws = rootPkg?.workspaces;
  const patterns = Array.isArray(ws) ? ws : isRecord(ws) && Array.isArray(ws.packages) ? ws.packages : [];
  const out = new Set<string>();
  for (const pat of patterns) {
    if (typeof pat !== 'string' || pat.startsWith('!')) continue;
    const segs = pat.replace(/^\.\//, '').replace(/\/+$/, '').split('/').filter(Boolean);
    if (segs.some((s) => s === '..')) continue;
    const expand = (rel: string, i: number, depth: number) => {
      if (depth > 8) return;
      if (i === segs.length) {
        if (files.read(joinRel(baseDir, rel, 'package.json')) !== undefined) out.add(rel);
        return;
      }
      const s = segs[i]!;
      if (s === '**') {
        expand(rel, i + 1, depth);
        for (const d of files.listDirs(joinRel(baseDir, rel))) if (d !== 'node_modules' && !d.startsWith('.')) expand(joinRel(rel, d), i, depth + 1);
      } else if (s.includes('*')) {
        const re = new RegExp(`^${s.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
        for (const d of files.listDirs(joinRel(baseDir, rel))) if (d !== 'node_modules' && re.test(d)) expand(joinRel(rel, d), i + 1, depth + 1);
      } else {
        expand(joinRel(rel, s), i + 1, depth);
      }
    };
    expand('', 0, 0);
  }
  return [...out].sort(cmpStr);
}

/** dependencies > optional > dev > peer: a package listed twice counts in the strongest field. */
const STRONGEST_FIELD_FIRST: readonly DepField[] = ['dependencies', 'optionalDependencies', 'devDependencies', 'peerDependencies'];
/**
 * npm's own precedence (arborist loads peer, prod, optional, then dev edges, and a later edge replaces an earlier one):
 * a package in both `dependencies` and `devDependencies` is a dev dependency, which the lockfile's `dev: true` confirms
 * (golden immich-web: happy-dom).
 */
const NPM_FIELD_PRECEDENCE: readonly DepField[] = ['devDependencies', 'optionalDependencies', 'dependencies', 'peerDependencies'];

function depsOf(pkg: Record<string, unknown> | undefined, order: readonly DepField[] = STRONGEST_FIELD_FIRST): { name: string; range: string; field: DepField }[] {
  const out: { name: string; range: string; field: DepField }[] = [];
  const seen = new Set<string>();
  for (const f of order) {
    for (const [name, range] of Object.entries(strMap(pkg?.[f]))) {
      if (seen.has(name)) continue;
      seen.add(name);
      out.push({ name, range, field: f });
    }
  }
  return out;
}

// ---------------------------------------------------------------- package-lock.json / npm-shrinkwrap.json
interface PkgLockEntry {
  name?: string;
  version?: string;
  resolved?: string;
  link?: boolean;
  dev?: boolean;
  optional?: boolean;
  devOptional?: boolean;
  dependencies?: unknown;
  devDependencies?: unknown;
  optionalDependencies?: unknown;
  peerDependencies?: unknown;
}
interface PkgLockV1Dep {
  version?: string;
  resolved?: string;
  dev?: boolean;
  optional?: boolean;
  requires?: unknown;
  dependencies?: Record<string, PkgLockV1Dep>;
}

function flagScope(e: { dev?: boolean; optional?: boolean; devOptional?: boolean }): DeclarationScope {
  return e.dev || e.devOptional ? 'development' : e.optional ? 'optional' : 'runtime';
}

function packageLockGraph(lockPath: string, content: string, files: ManifestFiles): LockGraph {
  const lock = parseJsonObject(lockPath, content);
  const nodes = new Map<string, GraphNode>();
  const importers: GraphImporter[] = [];
  if (isRecord(lock.packages)) {
    const packages = lock.packages as Record<string, unknown>;
    const entry = (k: string): PkgLockEntry | undefined => (isRecord(packages[k]) ? (packages[k] as PkgLockEntry) : undefined);
    // Node resolution: walk up from <from>/node_modules/<dep>. A link target outside the lockfile's directory
    // ("../sdk", a `file:` dependency) never resolves into the lockfile's own node_modules: npm does not install a
    // link target's dependencies (install-links=false), and Node would look in ../sdk/node_modules, ../node_modules,
    // never in <lockdir>/node_modules (golden immich-web: web/package-lock.json and ../open-api/typescript-sdk).
    const resolve = (from: string, dep: string): string | null => {
      let base = from;
      for (;;) {
        const k = base ? `${base}/node_modules/${dep}` : `node_modules/${dep}`;
        if (entry(k)) return k;
        if (!base) return null;
        const i = base.lastIndexOf('/node_modules/');
        if (i >= 0) base = base.slice(0, i);
        else if (base === '..' || base.startsWith('../')) {
          const up = base.slice(0, Math.max(base.lastIndexOf('/'), 0));
          if (!up || /^(\.\.\/)*\.\.$/.test(base)) return null;
          base = up;
        } else base = '';
      }
    };
    const isPackageKey = (k: string) => k.includes('node_modules/');
    for (const [k, raw] of Object.entries(packages)) {
      if (!isRecord(raw) || !isPackageKey(k)) continue;
      const e = raw as PkgLockEntry;
      if (e.link || typeof e.version !== 'string' || LOCAL_PROTOCOL.test(e.version)) continue;
      const installName = k.slice(k.lastIndexOf('node_modules/') + 'node_modules/'.length);
      const name = typeof e.name === 'string' && e.name ? e.name : installName;
      nodes.set(k, {
        name, version: e.version, children: new Set(), flagScope: flagScope(e),
        ...(nonRegistryResolved(e.resolved) || nonRegistryRange(e.version) ? { nonRegistry: true } : {}),
      });
    }
    for (const [k, n] of nodes) {
      const e = entry(k)!;
      for (const f of DEP_FIELDS) for (const dep of Object.keys(strMap(e[f]))) {
        const c = resolve(k, dep);
        if (c && nodes.has(c)) n.children.add(c);
      }
    }
    // Importers: the root ("") and workspace sources (keys outside node_modules).
    for (const [k, raw] of Object.entries(packages)) {
      if (!isRecord(raw) || isPackageKey(k)) continue;
      const deps: RootDep[] = [];
      for (const d of depsOf(raw, NPM_FIELD_PRECEDENCE)) {
        const c = resolve(k, d.name);
        if (c && nodes.has(c)) deps.push({ node: c, field: d.field, constraint: d.range });
      }
      importers.push({ path: k, deps });
    }
    return { nodes, importers };
  }
  if (isRecord(lock.dependencies)) {
    // v1: nested tree; a package's `requires` resolve against its own nested deps, then its ancestors'.
    const walk = (deps: Record<string, PkgLockV1Dep>, prefix: string, scopes: Record<string, string>[]) => {
      const level: Record<string, string> = {};
      for (const [name, d] of Object.entries(deps)) {
        if (!isRecord(d) || typeof d.version !== 'string' || LOCAL_PROTOCOL.test(d.version)) continue;
        const id = `${prefix}${name}`;
        level[name] = id;
        nodes.set(id, {
          name, version: d.version, children: new Set(), flagScope: flagScope(d),
          ...(nonRegistryResolved(typeof d.resolved === 'string' ? d.resolved : undefined) || nonRegistryRange(d.version) ? { nonRegistry: true } : {}),
        });
      }
      const chain = [level, ...scopes];
      for (const [name, d] of Object.entries(deps)) {
        const id = level[name];
        if (!id || !isRecord(d)) continue;
        const own: Record<string, string>[] = [];
        if (isRecord(d.dependencies)) own.push(walk(d.dependencies as Record<string, PkgLockV1Dep>, `${id}/`, chain));
        for (const req of Object.keys(strMap(d.requires))) {
          const target = [...own, ...chain].find((s) => s[req])?.[req];
          if (target) nodes.get(id)!.children.add(target);
        }
      }
      return level;
    };
    const top = walk(lock.dependencies as Record<string, PkgLockV1Dep>, '', []);
    const pkg = readPackageJson(files, joinRel(dirOf(lockPath), 'package.json'));
    const deps: RootDep[] = [];
    for (const d of depsOf(pkg, NPM_FIELD_PRECEDENCE)) if (top[d.name]) deps.push({ node: top[d.name]!, field: d.field, constraint: d.range });
    importers.push({ path: '', deps });
    return { nodes, importers };
  }
  throw new ManifestParseError(lockPath, 'not an npm lockfile (no "packages" or "dependencies")');
}

// ---------------------------------------------------------------- yarn.lock v1
/**
 * Descriptor lookup with a fallback for lockfiles that lag behind package.json (the range was edited without
 * re-locking): when the exact descriptor is missing and the lockfile holds exactly one version of the package,
 * that version is what installs.
 */
function descriptorResolver(byDescriptor: Map<string, string>, nodes: Map<string, GraphNode>) {
  const byName = new Map<string, Set<string>>();
  for (const [id, n] of nodes) byName.set(n.name, (byName.get(n.name) ?? new Set()).add(id));
  return (name: string, ...ranges: string[]): string | undefined => {
    for (const r of ranges) {
      const id = byDescriptor.get(`${name}@${r}`);
      if (id) return nodes.has(id) ? id : undefined;
    }
    if (ranges.some((r) => LOCAL_PROTOCOL.test(r))) return undefined;
    const only = byName.get(name);
    return only?.size === 1 ? [...only][0] : undefined;
  };
}

interface YarnV1Entry {
  descriptors: string[];
  version?: string;
  resolved?: string;
  deps: Record<string, string>;
}

function unquote(s: string): string {
  const t = s.trim();
  return t.length >= 2 && t.startsWith('"') && t.endsWith('"') ? t.slice(1, -1).replace(/\\"/g, '"') : t;
}
/** Splits `key value` where either may be quoted. */
function splitKeyValue(line: string): [string, string] {
  const t = line.trim();
  if (t.startsWith('"')) {
    const end = t.indexOf('"', 1);
    return [t.slice(1, end), unquote(t.slice(end + 1))];
  }
  const sp = t.search(/\s/);
  return sp < 0 ? [t, ''] : [t.slice(0, sp), unquote(t.slice(sp + 1))];
}

export function parseYarnV1(lockPath: string, content: string): YarnV1Entry[] {
  const entries: YarnV1Entry[] = [];
  let cur: YarnV1Entry | null = null;
  let section: string | null = null;
  for (const raw of content.replace(/\r\n/g, '\n').split('\n')) {
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    if (indent === 0) {
      if (!line.endsWith(':')) throw new ManifestParseError(lockPath, 'unexpected top-level line in yarn.lock');
      const descriptors = line.slice(0, -1).split(/,\s*/).map(unquote).filter(Boolean);
      cur = { descriptors, deps: {} };
      entries.push(cur);
      section = null;
    } else if (!cur) {
      throw new ManifestParseError(lockPath, 'indented line before the first entry');
    } else if (indent <= 2) {
      if (line.endsWith(':')) { section = unquote(line.slice(0, -1)); continue; }
      section = null;
      const [k, v] = splitKeyValue(line);
      if (k === 'version') cur.version = v;
      else if (k === 'resolved') cur.resolved = v;
    } else if (section === 'dependencies' || section === 'optionalDependencies') {
      const [k, v] = splitKeyValue(line);
      cur.deps[k] = v;
    }
  }
  return entries;
}

function yarnV1Graph(lockPath: string, content: string, files: ManifestFiles): LockGraph {
  const entries = parseYarnV1(lockPath, content);
  const nodes = new Map<string, GraphNode>();
  const byDescriptor = new Map<string, string>();
  const ids: (string | undefined)[] = [];
  entries.forEach((e, i) => {
    if (!e.version) return;
    const [name0, range0] = splitDescriptor(e.descriptors[0] ?? '');
    if (!name0) return;
    // "alias@npm:real@^1" entries install `real`.
    const name = range0.startsWith('npm:') ? splitDescriptor(range0.slice(4))[0] : name0;
    // yarn v1 does not know `workspace:`: when no workspace provides the package it fetches the registry release
    // (dogfood excalidraw examples/with-nextjs: "@excalidraw/excalidraw@workspace:^" resolved to the 0.17.2 tarball).
    if (LOCAL_PROTOCOL.test(range0) && !(range0.startsWith('workspace:') && e.resolved && /^https?:\/\//.test(e.resolved) && !nonRegistryResolved(e.resolved))) return;
    const id = `${name}@${e.version}#${i}`;
    nodes.set(id, {
      name, version: e.version, children: new Set(),
      ...(nonRegistryResolved(e.resolved) || e.descriptors.some((d) => nonRegistryRange(splitDescriptor(d)[1])) ? { nonRegistry: true } : {}),
    });
    ids[i] = id;
    for (const d of e.descriptors) byDescriptor.set(d, id);
  });
  entries.forEach((e, i) => {
    const n = ids[i] ? nodes.get(ids[i]!) : undefined;
    if (!n) return;
    for (const [dep, range] of Object.entries(e.deps)) {
      const c = byDescriptor.get(`${dep}@${range}`);
      if (c) n.children.add(c);
    }
  });
  const baseDir = dirOf(lockPath);
  const rootPkg = readPackageJson(files, joinRel(baseDir, 'package.json'));
  const importers: GraphImporter[] = [];
  const resolveRoot = descriptorResolver(byDescriptor, nodes);
  for (const path of ['', ...workspaceDirs(rootPkg, baseDir, files)]) {
    const pkg = path === '' ? rootPkg : readPackageJson(files, joinRel(baseDir, path, 'package.json'));
    if (!pkg) continue;
    const deps: RootDep[] = [];
    for (const d of depsOf(pkg)) {
      const c = resolveRoot(d.name, d.range);
      if (c) deps.push({ node: c, field: d.field, constraint: d.range });
    }
    importers.push({ path, deps });
  }
  return { nodes, importers };
}

// ---------------------------------------------------------------- yarn berry (yarn.lock with __metadata)
/** "name@npm:1.2.3" -> ["name", "npm:1.2.3"]; patch: wrappers are unwrapped to the patched package's protocol. */
function berryResolution(res: string): { name: string; protocol: string } {
  const [name, ref] = splitDescriptor(res);
  const inner = ref.startsWith('patch:') ? decodeURIComponent(splitDescriptor(ref.slice('patch:'.length))[1]) : ref;
  const protocol = /^([a-z+]+):/.exec(inner)?.[1] ?? '';
  return { name, protocol };
}

/** "ts@patch:ts@npm%3A6.0.3#optional!builtin<compat/typescript>::version=6.0.3&hash=…" -> "ts@npm:6.0.3"; otherwise undefined. */
function berryPatchBase(res: string): string | undefined {
  const [name, ref] = splitDescriptor(res);
  if (!ref.startsWith('patch:')) return undefined;
  const inner = splitDescriptor(ref.slice('patch:'.length))[1];
  let decoded: string;
  try { decoded = decodeURIComponent(inner.split('#')[0]!); } catch { return undefined; }
  return /^[a-z+]+:/.test(decoded) ? `${name}@${decoded}` : undefined;
}

function yarnBerryGraph(lockPath: string, doc: Record<string, unknown>, files: ManifestFiles): LockGraph {
  const nodes = new Map<string, GraphNode>();
  const byDescriptor = new Map<string, string>();
  const workspaces: { path: string; id: string; deps: Record<string, string>; peer: Record<string, string> }[] = [];
  for (const [key, raw] of Object.entries(doc)) {
    if (key === '__metadata' || !isRecord(raw)) continue;
    const resolution = typeof raw.resolution === 'string' ? raw.resolution : undefined;
    const version = typeof raw.version === 'string' ? raw.version : undefined;
    if (!resolution) continue;
    const descriptors = key.split(/,\s*/).map((d) => d.trim()).filter(Boolean);
    const { name, protocol } = berryResolution(resolution);
    const id = resolution;
    for (const d of descriptors) byDescriptor.set(d, id);
    if (protocol === 'workspace') {
      workspaces.push({ path: splitDescriptor(resolution)[1].slice('workspace:'.length), id, deps: strMap(raw.dependencies), peer: strMap(raw.peerDependencies) });
      continue;
    }
    if (!version || ['link', 'portal', 'file', 'exec'].includes(protocol) || version.startsWith('0.0.0-use.local')) continue;
    nodes.set(id, { name, version, children: new Set(), ...(protocol !== 'npm' ? { nonRegistry: true } : {}) });
  }
  for (const [key, raw] of Object.entries(doc)) {
    if (key === '__metadata' || !isRecord(raw) || typeof raw.resolution !== 'string') continue;
    const n = nodes.get(raw.resolution);
    if (!n) continue;
    for (const [dep, range] of Object.entries({ ...strMap(raw.dependencies), ...strMap(raw.optionalDependencies) })) {
      const c = byDescriptor.get(`${dep}@${range}`);
      if (c && nodes.has(c)) n.children.add(c);
    }
    // A patch is built from its base package ("typescript@npm:6.0.3"), which berry also locks, and dependents name the
    // base descriptor while the patched copy is what installs: both share one reachability (prettier 3.10.1:
    // typescript@patch:…<compat/typescript>).
    const base = berryPatchBase(raw.resolution);
    if (base && base !== raw.resolution && nodes.has(base)) {
      n.children.add(base);
      nodes.get(base)!.children.add(raw.resolution);
    }
  }
  const baseDir = dirOf(lockPath);
  const importers: GraphImporter[] = [];
  const resolveRoot = descriptorResolver(byDescriptor, nodes);
  for (const ws of workspaces.sort((a, b) => cmpStr(a.path, b.path))) {
    const path = ws.path === '.' ? '' : joinRel(ws.path);
    // Berry merges dev dependencies into the workspace entry: the member's package.json says which are dev.
    const pkg = readPackageJson(files, joinRel(baseDir, path, 'package.json'));
    const fieldOf = new Map(depsOf(pkg).map((d) => [d.name, d.field]));
    const deps: RootDep[] = [];
    for (const [dep, range] of Object.entries(ws.deps)) {
      const c = resolveRoot(dep, range, `npm:${range}`);
      if (c) deps.push({ node: c, field: fieldOf.get(dep) ?? 'dependencies', constraint: range.replace(/^npm:/, '') });
    }
    importers.push({ path, deps });
  }
  return { nodes, importers };
}

// ---------------------------------------------------------------- bun.lock (text, JSONC with trailing commas)
/** JSON with comments and trailing commas (bun.lock). */
export function parseJsonc(path: string, content: string): unknown {
  let out = '';
  let i = 0;
  while (i < content.length) {
    const ch = content[i]!;
    if (ch === '"') {
      let j = i + 1;
      while (j < content.length && content[j] !== '"') j += content[j] === '\\' ? 2 : 1;
      out += content.slice(i, j + 1);
      i = j + 1;
    } else if (ch === '/' && content[i + 1] === '/') {
      while (i < content.length && content[i] !== '\n') i++;
    } else if (ch === '/' && content[i + 1] === '*') {
      const end = content.indexOf('*/', i + 2);
      i = end < 0 ? content.length : end + 2;
    } else if (ch === ',') {
      let j = i + 1;
      while (j < content.length && /\s/.test(content[j]!)) j++;
      if (content[j] !== '}' && content[j] !== ']') out += ch;
      i++;
    } else {
      out += ch;
      i++;
    }
  }
  try {
    return JSON.parse(out);
  } catch {
    throw new ManifestParseError(path, 'invalid JSON');
  }
}

/** "a/@s/b/c" -> ["a", "@s/b", "c"] */
function bunKeySegments(key: string): string[] {
  const parts = key.split('/');
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) out.push(parts[i]!.startsWith('@') && i + 1 < parts.length ? `${parts[i]}/${parts[++i]}` : parts[i]!);
  return out;
}

function bunGraph(lockPath: string, content: string): LockGraph {
  const doc = parseJsonc(lockPath, content);
  if (!isRecord(doc) || !isRecord(doc.packages)) throw new ManifestParseError(lockPath, 'not a bun lockfile');
  const packages = doc.packages as Record<string, unknown>;
  const nodes = new Map<string, GraphNode>();
  const meta = new Map<string, Record<string, unknown>>();
  for (const [key, raw] of Object.entries(packages)) {
    if (!Array.isArray(raw) || typeof raw[0] !== 'string') continue;
    const [name, ref] = splitDescriptor(raw[0]);
    if (!name || !ref || LOCAL_PROTOCOL.test(ref) || ref.startsWith('root:')) continue;
    const nonRegistry = ref.includes(':') && !ref.startsWith('npm:');
    nodes.set(key, { name, version: ref.replace(/^npm:/, ''), children: new Set(), ...(nonRegistry ? { nonRegistry: true } : {}) });
    const m = raw.find((x, i) => i > 0 && isRecord(x));
    if (isRecord(m)) meta.set(key, m);
  }
  // A dependency of package <key> resolves to "<key>/<dep>", then up the key's ancestry, then "<dep>".
  const resolve = (fromSegs: string[], dep: string): string | undefined => {
    for (let n = fromSegs.length; n >= 0; n--) {
      const k = [...fromSegs.slice(0, n), dep].join('/');
      if (nodes.has(k)) return k;
    }
    return undefined;
  };
  for (const [key, n] of nodes) {
    const m = meta.get(key);
    for (const f of DEP_FIELDS) for (const dep of Object.keys(strMap(m?.[f]))) {
      const c = resolve(bunKeySegments(key), dep);
      if (c && c !== key) n.children.add(c);
    }
  }
  const importers: GraphImporter[] = [];
  const workspaces = isRecord(doc.workspaces) ? (doc.workspaces as Record<string, unknown>) : {};
  for (const path of Object.keys(workspaces).sort(cmpStr)) {
    const ws = workspaces[path];
    if (!isRecord(ws)) continue;
    const wsName = typeof ws.name === 'string' ? ws.name : '';
    const deps: RootDep[] = [];
    for (const d of depsOf(ws)) {
      const c = (path !== '' && wsName ? resolve([wsName], d.name) : undefined) ?? resolve([], d.name);
      if (c) deps.push({ node: c, field: d.field, constraint: d.range });
    }
    importers.push({ path: joinRel(path), deps });
  }
  return { nodes, importers };
}

// ---------------------------------------------------------------- pnpm-lock.yaml (v5.x, v6, v9)
const PNPM_IMPORTER_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;

/** Snapshot/package key -> { name, version } for v5 ("/name/1.2.3_peer"), v6 ("/name@1.2.3(peer)") and v9 ("name@1.2.3(peer)"). */
function pnpmKeyNameVersion(key: string): { name: string; version: string } | null {
  const k = key.replace(/^\//, '').split('(')[0]!;
  const v6 = /^((?:@[^/@]+\/)?[^/@]+)@([^/].*)$/.exec(k);
  if (v6) return { name: v6[1]!, version: v6[2]! };
  // v5: "@scope/name/1.2.3_peer" | "name/1.2.3_peer"
  const segs = k.split('/');
  const scoped = k.startsWith('@');
  const name = scoped ? segs.slice(0, 2).join('/') : segs[0];
  const version = (scoped ? segs[2] : segs[1])?.split('_')[0];
  return name && version && segs.length === (scoped ? 3 : 2) ? { name, version } : null;
}

/**
 * One pnpm lockfile document as a graph. Node keys get `prefix` so documents never collide; `tooling` marks every
 * node development-scoped (pnpm's own env document) and ignores its importers (never direct).
 */
function pnpmDocGraph(doc: Record<string, unknown>, prefix: string, tooling: boolean): LockGraph {
  const packages = isRecord(doc.packages) ? (doc.packages as Record<string, unknown>) : {};
  const snapshots = isRecord(doc.snapshots) ? (doc.snapshots as Record<string, unknown>) : undefined;
  const graphSrc = snapshots ?? packages;
  const nodes = new Map<string, GraphNode>();
  const canon = (k: string) => prefix + k.replace(/^\//, '');
  for (const [key, raw] of Object.entries(graphSrc)) {
    const nv = pnpmKeyNameVersion(key);
    if (!nv || LOCAL_PROTOCOL.test(nv.version)) continue;
    const bare = key.replace(/^\//, '');
    const pkgMeta = packages[key] ?? packages[`/${bare}`] ?? packages[key.split('(')[0]!] ?? packages[`/${bare.split('(')[0]}`];
    const e = isRecord(raw) ? raw : {};
    const m = isRecord(pkgMeta) ? pkgMeta : e;
    const resolution = isRecord(m.resolution) ? m.resolution : {};
    // WP-70 B1: a tarball from an npm-protocol registry (".../-/name-1.2.3.tgz", e.g. registry.npmmirror.com) IS the
    // registry release; only git / codeload / non-registry URLs are not (jeecgboot: 1,352 of 1,741 packages were lost).
    const tarball = typeof resolution.tarball === 'string' ? resolution.tarball : undefined;
    const nonRegistry = (tarball !== undefined && nonRegistryResolved(tarball)) || resolution.type === 'git' || typeof resolution.repo === 'string' || /:\/\/|^github|^git/.test(nv.version);
    const dev = typeof m.dev === 'boolean' ? m.dev : undefined;
    const flag: DeclarationScope | undefined = tooling ? 'development' : dev !== undefined ? (dev ? 'development' : m.optional === true ? 'optional' : 'runtime') : undefined;
    nodes.set(canon(key), {
      name: nv.name, version: nonRegistry && typeof m.version === 'string' ? m.version : nv.version, children: new Set(),
      ...(flag ? { flagScope: flag } : {}),
      ...(nonRegistry ? { nonRegistry: true } : {}),
    });
  }
  /** Reference from an importer/snapshot ("1.2.3(peer)", "name@1.2.3" alias, "/name/1.2.3") -> node key. */
  const lookup = (name: string, ref: string): string | undefined => {
    if (LOCAL_PROTOCOL.test(ref)) return undefined;
    const candidates = [`${name}@${ref}`, ref, `${name}/${ref}`];
    return candidates.map(canon).find((c) => nodes.has(c));
  };
  for (const [key, raw] of Object.entries(graphSrc)) {
    const n = nodes.get(canon(key));
    if (!n || !isRecord(raw)) continue;
    for (const f of ['dependencies', 'optionalDependencies'] as const) for (const [dep, ref] of Object.entries(strMap(raw[f]))) {
      const c = lookup(dep, ref);
      if (c && c !== canon(key)) n.children.add(c);
    }
  }
  const importers: GraphImporter[] = [];
  if (tooling) return { nodes, importers };
  const importersSrc: [string, Record<string, unknown>][] = isRecord(doc.importers)
    ? Object.entries(doc.importers as Record<string, unknown>).filter((e): e is [string, Record<string, unknown>] => isRecord(e[1]))
    : [['.', doc]];
  for (const [path, imp] of importersSrc.sort((a, b) => cmpStr(a[0], b[0]))) {
    const specifiers = strMap(imp.specifiers);
    const deps: RootDep[] = [];
    for (const field of PNPM_IMPORTER_FIELDS) {
      const m = imp[field];
      if (!isRecord(m)) continue;
      for (const [name, v] of Object.entries(m)) {
        const ref = typeof v === 'string' ? v : isRecord(v) && typeof v.version === 'string' ? v.version : undefined;
        if (!ref) continue;
        const c = lookup(name, ref);
        if (!c) continue;
        const spec = isRecord(v) && typeof v.specifier === 'string' ? v.specifier : specifiers[name] ?? ref.split('(')[0]!;
        deps.push({ node: c, field, constraint: resolveCatalogSpecifier(doc, name, spec) });
      }
    }
    importers.push({ path: path === '.' ? '' : joinRel(path), deps });
  }
  return { nodes, importers };
}

/**
 * pnpm-lock.yaml v5.x/v6/v9, single- or multi-document (pnpm >= 11). The project document gives importers and the
 * graph; pnpm's env document (packageManagerDependencies: `pnpm`, `@pnpm/exe.*`) is tooling: its packages are listed
 * as development-scoped, never direct.
 */
function pnpmGraph(lockPath: string, content: string): LockGraph {
  const { project, env } = parsePnpmDocuments(lockPath, content);
  const graph = pnpmDocGraph(project, '', false);
  env.forEach((doc, i) => {
    for (const [k, n] of pnpmDocGraph(doc, `\0env${i}:`, true).nodes) graph.nodes.set(k, n);
  });
  return graph;
}

// ---------------------------------------------------------------- deno.lock (v2, v3, v4, v5)
/** Deno appends resolved peers to npm versions ("7.3.1_@types+node@24.9.2_picomatch@4.0.3"); "_" is not legal in SemVer. */
export function stripDenoPeerSuffix(version: string): string {
  const i = version.indexOf('_');
  return i < 0 ? version : version.slice(0, i);
}

/**
 * deno.lock: the `npm` section is the installed graph (keys "name@version[_peers]"); `workspace.dependencies`,
 * `workspace.packageJson.dependencies` and `workspace.members.<dir>.{dependencies,packageJson.dependencies}` are the
 * importers, resolved through `specifiers` ("npm:vite@^7.1.4" -> "7.3.1_picomatch@4.0.3"). `jsr:` packages are not
 * npm packages and have no advisory source yet: they are not declared. Remote (https) modules likewise.
 */
function denoGraph(lockPath: string, content: string, files: ManifestFiles): { graph: LockGraph; memberFile: (path: string) => string } {
  const doc = parseJsonObject(lockPath, content);
  if (typeof doc.version !== 'string') throw new ManifestParseError(lockPath, 'not a deno lockfile');
  // v2 (Deno 1.3x): { version: "2", remote, npm: { specifiers: { "chalk@5": "chalk@5.3.0" }, packages: { "chalk@5.3.0": {…} } } }.
  // Its specifiers are the root's npm imports, without the "npm:" prefix (golden hono: benchmarks/routers-deno).
  const v2 = doc.version === '2' && isRecord(doc.npm) && isRecord((doc.npm as Record<string, unknown>).packages) ? (doc.npm as Record<string, unknown>) : undefined;
  const legacy = isRecord(doc.packages) ? (doc.packages as Record<string, unknown>) : {};
  const specifiers = v2
    ? Object.fromEntries(Object.entries(strMap(v2.specifiers)).map(([k, v]) => [`npm:${k}`, `npm:${v}`]))
    : strMap(doc.specifiers ?? legacy.specifiers);
  const npm = v2 ? (v2.packages as Record<string, unknown>)
    : isRecord(doc.npm) ? (doc.npm as Record<string, unknown>) : isRecord(legacy.npm) ? (legacy.npm as Record<string, unknown>) : {};
  const nodes = new Map<string, GraphNode>();
  const byName = new Map<string, string[]>();
  for (const key of Object.keys(npm).sort(cmpStr)) {
    const [name, raw] = splitDescriptor(key);
    if (!name || !raw) continue;
    nodes.set(key, { name, version: stripDenoPeerSuffix(raw), children: new Set() });
    byName.set(name, [...(byName.get(name) ?? []), key]);
  }
  /** "name" (v5, unambiguous), "name@1.2.3[_peers]", "alias@npm:real@1.2.3" -> node key. */
  const resolveRef = (ref: string): string | undefined => {
    let r = ref.replace(/^npm:/, '');
    const alias = splitDescriptor(r)[1];
    if (alias.startsWith('npm:')) r = alias.slice(4);
    if (nodes.has(r)) return r;
    const [name, version] = splitDescriptor(r);
    const keys = byName.get(name) ?? [];
    if (!version) return keys.length === 1 ? keys[0] : undefined;
    return keys.find((k) => k.startsWith(`${name}@${version}_`)) ?? (keys.length === 1 && stripDenoPeerSuffix(splitDescriptor(keys[0]!)[1]) === version ? keys[0] : undefined);
  };
  for (const [key, raw] of Object.entries(npm)) {
    const n = nodes.get(key);
    if (!n || !isRecord(raw)) continue;
    const refs: string[] = [];
    for (const f of ['dependencies', 'optionalDependencies'] as const) {
      const deps = raw[f];
      if (Array.isArray(deps)) for (const d of deps) { if (typeof d === 'string') refs.push(d); }
      // v3/v4: { alias: "name@version_peers" }
      else for (const [alias, v] of Object.entries(strMap(deps))) refs.push(v.includes('@', 1) ? v : `${alias}@${v}`);
    }
    for (const ref of refs) {
      const c = resolveRef(ref);
      if (c && c !== key) n.children.add(c);
    }
  }
  /** "npm:vite@^7.1.4" -> node key via specifiers; jsr:/https: -> undefined. */
  const resolveSpecifier = (spec: string): { node: string; name: string; constraint: string } | undefined => {
    if (!spec.startsWith('npm:')) return undefined;
    const [name, range] = splitDescriptor(spec.slice(4));
    const locked = specifiers[spec];
    if (!name || locked === undefined) return undefined;
    // v3: "npm:chalk@5.3.0"; v4/v5: "5.3.0_peer".
    const node = locked.startsWith('npm:') ? resolveRef(locked) : resolveRef(`${name}@${locked}`);
    return node ? { node, name, constraint: range || '*' } : undefined;
  };
  const lockDir = dirOf(lockPath);
  const importer = (path: string, ws: unknown): GraphImporter => {
    const deps: RootDep[] = [];
    const seen = new Set<string>();
    const pkgFields = new Map(depsOf(readPackageJson(files, joinRel(lockDir, path, 'package.json'))).map((d) => [d.name, d.field]));
    const add = (list: unknown, fromPackageJson: boolean) => {
      if (!Array.isArray(list)) return;
      for (const spec of list) {
        if (typeof spec !== 'string') continue;
        const d = resolveSpecifier(spec);
        if (!d || seen.has(d.node)) continue;
        seen.add(d.node);
        deps.push({ node: d.node, field: (fromPackageJson ? pkgFields.get(d.name) : undefined) ?? 'dependencies', constraint: d.constraint });
      }
    };
    if (isRecord(ws)) {
      add(ws.dependencies, false);
      if (isRecord(ws.packageJson)) add(ws.packageJson.dependencies, true);
    }
    return { path, deps };
  };
  // v2 has no workspace section: every npm specifier is an import of the root.
  const workspace = isRecord(doc.workspace) ? doc.workspace : v2 ? { dependencies: Object.keys(specifiers).sort(cmpStr) } : {};
  const importers: GraphImporter[] = [importer('', workspace)];
  const members = isRecord(workspace.members) ? workspace.members : {};
  for (const path of Object.keys(members).sort(cmpStr)) {
    const rel = joinRel(path);
    if (rel && !path.split('/').includes('..')) importers.push(importer(rel, members[path]));
  }
  // A member declares its imports in deno.json (or deno.jsonc); package.json-only members in package.json.
  const memberFile = (path: string) => {
    const base = joinRel(lockDir, path);
    if (files.read(joinRel(base, 'deno.json')) !== undefined) return 'deno.json';
    if (files.read(joinRel(base, 'deno.jsonc')) !== undefined) return 'deno.jsonc';
    return files.read(joinRel(base, 'package.json')) !== undefined ? 'package.json' : 'deno.json';
  };
  return { graph: { nodes, importers }, memberFile };
}

// ---------------------------------------------------------------- entry point
export const NPM_LOCKFILE_NAMES: ReadonlySet<string> = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'bun.lock', 'bun.lockb', 'pnpm-lock.yaml', 'deno.lock',
]);

/**
 * All packages of an npm-family lockfile as declarations (direct per importer, attributed per workspace member,
 * with scope and provenance). `files` reads sibling package.json files (yarn, package-lock v1, berry dev flags).
 * `content` is text, except for the binary bun.lockb: pass its bytes (or a string read with the latin1 encoding).
 */
export function parseNpmLockfile(lockPath: string, content: string | Uint8Array, files: ManifestFiles = NO_FILES): LockfileDeclaration[] {
  const g = npmLockfileGraph(lockPath, content, files);
  return declarationsFromGraph(lockPath, g.graph, g.memberFile ?? 'package.json');
}

/**
 * The resolved graph of an npm-family lockfile (the same one parseNpmLockfile attributes from), for
 * dependency chains (AssetLocation.introducedBy). `memberFile` is set for deno.lock (members may use deno.json).
 */
export function npmLockfileGraph(
  lockPath: string, content: string | Uint8Array, files: ManifestFiles = NO_FILES,
): { graph: LockGraph; memberFile?: (path: string) => string } {
  const file = basename(lockPath);
  if (file === 'bun.lockb') return { graph: bunLockbGraph(lockPath, content) };
  const text = typeof content === 'string' ? content : new TextDecoder().decode(content);
  let graph: LockGraph;
  if (file === 'package-lock.json' || file === 'npm-shrinkwrap.json') graph = packageLockGraph(lockPath, text, files);
  else if (file === 'pnpm-lock.yaml') graph = pnpmGraph(lockPath, text);
  else if (file === 'bun.lock') graph = bunGraph(lockPath, text);
  else if (file === 'deno.lock') {
    const deno = denoGraph(lockPath, text, files);
    return { graph: deno.graph, memberFile: deno.memberFile };
  } else if (file === 'yarn.lock') {
    if (/^__metadata:/m.test(text)) {
      let doc: unknown;
      try {
        assertYamlDepth(text, (reason) => new ManifestParseError(lockPath, reason));
        doc = parseYaml(text, { maxAliasCount: 0 });
      } catch (e) {
        throw new ManifestParseError(lockPath, `invalid YAML: ${e instanceof Error ? e.message : 'unknown'}`);
      }
      if (!isRecord(doc)) throw new ManifestParseError(lockPath, 'not a yarn lockfile');
      graph = yarnBerryGraph(lockPath, doc, files);
    } else {
      graph = yarnV1Graph(lockPath, text, files);
    }
  } else {
    throw new ManifestParseError(lockPath, 'not an npm-family lockfile');
  }
  return { graph };
}
