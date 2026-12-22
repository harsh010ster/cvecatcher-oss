/**
 * PyPI lockfile importers: uv.lock, poetry.lock, pdm.lock and Pipfile.lock as complete declarations.
 *   - direct: what the project declares (uv.lock: the virtual/editable project packages' own dependency lists;
 *     poetry/pdm: the sibling pyproject.toml; Pipfile.lock: the sibling Pipfile). Without that information
 *     every package is transitive.
 *   - scope: PEP 735 dependency groups, Poetry dev/non-main groups, PDM dev groups and Pipfile dev-packages are
 *     'development'; extras (optional-dependencies) are 'optional'; project dependencies are 'runtime'.
 *     Transitive packages take the lockfile's own group flags (poetry `groups`/`category`, pdm `groups`,
 *     Pipfile.lock `default`/`develop`) or, for uv.lock, reachability from the runtime roots.
 *   - uv workspace members (editable sources other than ".") declare on `<member>/pyproject.toml`.
 *   - url / git / path sources are flagged `nonRegistry` (never matched as PyPI registry versions).
 * Names are PEP 503-normalized. Output is sorted and deterministic.
 */
import { declarationsFromGraph, joinRel, dirOf, type DepField, type GraphImporter, type GraphNode, type LockfileDeclaration, type LockGraph, type ManifestFiles, NO_FILES, type RootDep } from '../npm/lockfiles.js';
import { ManifestParseError } from '../npm/manifest.js';
import { cmpStr } from '../npm/upgrade.js';
import { normalizePypiName, parsePep508 } from './pep508.js';
import { parseToml, TomlError, type TomlTable, type TomlValue } from './toml.js';

function basename(p: string): string {
  return p.split(/[\\/]/).pop() ?? p;
}
function str(v: TomlValue | unknown): string | undefined {
  return typeof v === 'string' ? v : undefined;
}
function table(v: TomlValue | unknown): TomlTable | undefined {
  return typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as TomlTable) : undefined;
}
function toml(path: string, content: string): TomlTable {
  try {
    return parseToml(content);
  } catch (e) {
    throw new ManifestParseError(path, e instanceof TomlError ? e.message : 'invalid TOML');
  }
}

const NON_MAIN = (groups: string[]) => groups.length > 0 && !groups.some((g) => ['main', 'default'].includes(g.toLowerCase()));

interface Declared { name: string; field: DepField; constraint: string }

/** Declared dependencies of a pyproject.toml / Pipfile with the section they come from. Strongest section wins. */
export function declaredPythonDeps(path: string, content: string): Declared[] {
  const doc = toml(path, content);
  const out: Declared[] = [];
  const pep508 = (list: TomlValue | undefined, field: DepField) => {
    if (!Array.isArray(list)) return;
    for (const e of list) {
      const r = typeof e === 'string' ? parsePep508(e) : null;
      if (r) out.push({ name: r.name, field, constraint: r.specifier });
    }
  };
  const mapDeps = (deps: TomlTable | undefined, field: DepField) => {
    for (const [name, v] of Object.entries(deps ?? {})) {
      if (name.toLowerCase() === 'python') continue;
      const c = typeof v === 'string' ? v : str(table(v)?.version) ?? '*';
      out.push({ name: normalizePypiName(name), field, constraint: c });
    }
  };
  if (basename(path) === 'Pipfile') {
    mapDeps(table(doc.packages), 'dependencies');
    mapDeps(table(doc['dev-packages']), 'devDependencies');
  } else {
    const project = table(doc.project);
    pep508(project?.dependencies, 'dependencies');
    const extras = table(project?.['optional-dependencies']);
    for (const k of Object.keys(extras ?? {}).sort(cmpStr)) pep508(extras![k], 'optionalDependencies');
    const groups = table(doc['dependency-groups']);
    for (const k of Object.keys(groups ?? {}).sort(cmpStr)) pep508(groups![k], 'devDependencies');
    const tool = table(doc.tool);
    const poetry = table(tool?.poetry);
    mapDeps(table(poetry?.dependencies), 'dependencies');
    mapDeps(table(poetry?.['dev-dependencies']), 'devDependencies');
    const pgroups = table(poetry?.group);
    for (const g of Object.keys(pgroups ?? {}).sort(cmpStr)) mapDeps(table(table(pgroups![g])?.dependencies), g === 'main' ? 'dependencies' : 'devDependencies');
    const pdmDev = table(table(tool?.pdm)?.['dev-dependencies']);
    for (const g of Object.keys(pdmDev ?? {}).sort(cmpStr)) pep508(pdmDev![g], 'devDependencies');
    const uvDev = table(tool?.uv)?.['dev-dependencies'];
    pep508(uvDev, 'devDependencies');
  }
  const rank: Record<DepField, number> = { dependencies: 4, peerDependencies: 3, optionalDependencies: 2, devDependencies: 1 };
  const best = new Map<string, Declared>();
  for (const d of out) {
    const prev = best.get(d.name);
    if (!prev || rank[d.field] > rank[prev.field]) best.set(d.name, d);
  }
  return [...best.values()].sort((a, b) => cmpStr(a.name, b.name));
}

class Graph {
  readonly nodes = new Map<string, GraphNode>();
  private readonly byName = new Map<string, string[]>();
  add(id: string, n: GraphNode) {
    this.nodes.set(id, n);
    this.byName.set(n.name, [...(this.byName.get(n.name) ?? []), id]);
  }
  /** All locked versions of a name (a lockfile may fork one package by marker), optionally narrowed to a version. */
  ids(name: string, version?: string): string[] {
    const all = this.byName.get(normalizePypiName(name)) ?? [];
    const narrowed = version ? all.filter((id) => this.nodes.get(id)!.version === version) : all;
    return narrowed.length ? narrowed : all;
  }
  rootDeps(declared: Declared[]): RootDep[] {
    return declared.flatMap((d) => this.ids(d.name).map((node) => ({ node, field: d.field, constraint: d.constraint })));
  }
}

/** Version from a pinned specifier ("==1.2.3"). */
function pinned(spec: string | undefined): string | undefined {
  const m = /^===?\s*([^,;*\s]+)$/.exec(spec?.trim() ?? '');
  return m?.[1];
}

function uvGraph(lockPath: string, doc: TomlTable): { graph: Graph; importers: GraphImporter[] } {
  const g = new Graph();
  const pkgs = (Array.isArray(doc.package) ? doc.package : []).map(table).filter((t): t is TomlTable => !!t);
  const importers: GraphImporter[] = [];
  const members: { path: string; p: TomlTable }[] = [];
  pkgs.forEach((p, i) => {
    const name = str(p.name);
    const version = str(p.version);
    const src = table(p.source);
    const local = str(src?.virtual) ?? str(src?.editable);
    if (name && local !== undefined) { members.push({ path: local === '.' ? '' : joinRel(local), p }); return; }
    if (!name || !version || src?.path !== undefined || src?.directory !== undefined) return;
    const nonRegistry = !!src && src.registry === undefined;
    g.add(`${normalizePypiName(name)}@${version}#${i}`, { name: normalizePypiName(name), version, children: new Set(), ...(nonRegistry ? { nonRegistry: true } : {}) });
  });
  const depList = (v: TomlValue | undefined) => (Array.isArray(v) ? v.map(table).filter((t): t is TomlTable => !!t) : []);
  const resolve = (d: TomlTable) => (str(d.name) ? g.ids(str(d.name)!, str(d.version)) : []);
  pkgs.forEach((p, i) => {
    const name = str(p.name);
    const id = name && str(p.version) ? `${normalizePypiName(name)}@${str(p.version)}#${i}` : undefined;
    const n = id ? g.nodes.get(id) : undefined;
    if (!n) return;
    const deps = [...depList(p.dependencies), ...Object.values(table(p['optional-dependencies']) ?? {}).flatMap(depList)];
    for (const d of deps) for (const c of resolve(d)) if (c !== id) n.children.add(c);
  });
  for (const m of members.sort((a, b) => cmpStr(a.path, b.path))) {
    const deps: RootDep[] = [];
    const push = (list: TomlTable[], field: DepField) => {
      for (const d of list) for (const node of resolve(d)) deps.push({ node, field, constraint: str(d.specifier) ?? '' });
    };
    // Declared specifiers live in [package.metadata] requires-dist / requires-dev.
    const meta = table(m.p.metadata);
    const spec = new Map<string, string>();
    for (const r of [...depList(meta?.['requires-dist']), ...Object.values(table(meta?.['requires-dev']) ?? {}).flatMap(depList)]) {
      if (str(r.name)) spec.set(normalizePypiName(str(r.name)!), str(r.specifier) ?? '');
    }
    push(depList(m.p.dependencies), 'dependencies');
    for (const list of Object.values(table(m.p['optional-dependencies']) ?? {})) push(depList(list), 'optionalDependencies');
    for (const list of Object.values(table(m.p['dev-dependencies']) ?? {})) push(depList(list), 'devDependencies');
    for (const d of deps) d.constraint = spec.get(g.nodes.get(d.node)!.name) ?? d.constraint;
    importers.push({ path: m.path, deps });
  }
  return { graph: g, importers };
}

/** poetry.lock / pdm.lock: [[package]] with per-package groups/category and dependency maps or PEP 508 lists. */
function poetryPdmGraph(doc: TomlTable): Graph {
  const g = new Graph();
  const pkgs = (Array.isArray(doc.package) ? doc.package : []).map(table).filter((t): t is TomlTable => !!t);
  const ids: (string | undefined)[] = [];
  pkgs.forEach((p, i) => {
    const name = str(p.name);
    const version = str(p.version);
    if (!name || !version) return;
    const src = table(p.source);
    const srcType = str(src?.type);
    if (srcType === 'directory') return; // a local project (path dependency): first-party
    const groups = Array.isArray(p.groups) ? p.groups.filter((x): x is string => typeof x === 'string') : str(p.category) ? [str(p.category)!] : [];
    const id = `${normalizePypiName(name)}@${version}#${i}`;
    ids[i] = id;
    g.add(id, {
      name: normalizePypiName(name), version, children: new Set(),
      ...(groups.length ? { flagScope: NON_MAIN(groups) ? 'development' : p.optional === true ? 'optional' : 'runtime' } : {}),
      // "legacy" is a private package index (a registry); git / url / file sources are not registry versions.
      ...(srcType && srcType !== 'legacy' ? { nonRegistry: true } : {}),
    });
  });
  pkgs.forEach((p, i) => {
    const id = ids[i];
    if (!id) return;
    const n = g.nodes.get(id)!;
    const deps = p.dependencies;
    const names: string[] = [];
    if (table(deps)) names.push(...Object.keys(table(deps)!));
    else if (Array.isArray(deps)) for (const d of deps) { const r = typeof d === 'string' ? parsePep508(d) : null; if (r) names.push(r.name); }
    for (const dep of names) for (const c of g.ids(dep)) if (c !== id) n.children.add(c);
  });
  return g;
}

function pipfileLockGraph(lockPath: string, content: string): Graph {
  let doc: unknown;
  try { doc = JSON.parse(content); } catch { throw new ManifestParseError(lockPath, 'invalid JSON'); }
  const t = table(doc);
  if (!t) throw new ManifestParseError(lockPath, 'not a Pipfile.lock');
  const g = new Graph();
  const sections: [string, 'runtime' | 'development'][] = [['default', 'runtime'], ['develop', 'development']];
  const seen = new Map<string, string>();
  for (const [section, scope] of sections) {
    for (const [name, raw] of Object.entries(table(t[section]) ?? {}).sort(([a], [b]) => cmpStr(a, b))) {
      const e = table(raw);
      const version = pinned(str(e?.version));
      const n = normalizePypiName(name);
      if (!version) continue;
      const key = `${n}@${version}`;
      if (seen.has(key)) continue; // already runtime from "default"
      seen.set(key, key);
      g.add(key, { name: n, version, children: new Set(), flagScope: scope, ...(e?.git !== undefined || e?.file !== undefined || e?.path !== undefined ? { nonRegistry: true } : {}) });
    }
  }
  return g;
}

/** Basenames parsePypiLockfile accepts; PEP 751 also allows `pylock.<name>.toml` (see isPylockFile). */
export const PYPI_LOCKFILE_NAMES: ReadonlySet<string> = new Set(['uv.lock', 'poetry.lock', 'pdm.lock', 'Pipfile.lock', 'pylock.toml']);

/** PEP 751 lock file name: `pylock.toml` or `pylock.<name>.toml` (name without dots). */
export function isPylockFile(path: string): boolean {
  return /^pylock(\.[^./\\]+)?\.toml$/.test(basename(path));
}

/** True for every file name parsePypiLockfile accepts. */
export function isPypiLockfile(path: string): boolean {
  return PYPI_LOCKFILE_NAMES.has(basename(path)) || isPylockFile(path);
}

/** Sibling manifest that declares the project's direct dependencies for a lockfile. */
export function pypiLockfileManifest(lockPath: string): string {
  return joinRel(dirOf(lockPath), basename(lockPath) === 'Pipfile.lock' ? 'Pipfile' : 'pyproject.toml');
}

// ---------------------------------------------------------------- PEP 751 pylock.toml

type MarkerToken = { t: '(' | ')' | 'and' | 'or' } | { t: 'atom'; lhs: string; op: string; rhs: string };

/** Tokenize a PEP 508 marker into parentheses, and/or and comparison atoms. Returns null when it cannot. */
function markerTokens(marker: string): MarkerToken[] | null {
  const out: MarkerToken[] = [];
  const value = String.raw`(?:'[^']*'|"[^"]*"|[A-Za-z_][A-Za-z0-9_.]*)`;
  const atom = new RegExp(String.raw`^(${value})\s*(not\s+in|in|===|==|!=|<=|>=|~=|<|>)\s*(${value})`);
  let s = marker.trim();
  while (s) {
    let m: RegExpExecArray | null;
    if (s[0] === '(' || s[0] === ')') { out.push({ t: s[0] }); s = s.slice(1).trimStart(); continue; }
    if ((m = /^(and|or)\b/.exec(s))) { out.push({ t: m[1] as 'and' | 'or' }); s = s.slice(m[0].length).trimStart(); continue; }
    if ((m = atom.exec(s))) {
      const unq = (x: string) => x.replace(/^['"]|['"]$/g, '');
      out.push({ t: 'atom', lhs: unq(m[1]!), op: m[2]!.replace(/\s+/g, ' '), rhs: unq(m[3]!) });
      s = s.slice(m[0].length).trimStart();
      continue;
    }
    return null;
  }
  return out;
}

/**
 * Evaluate a pylock marker for a set of selected dependency groups and extras. Atoms on other variables
 * (python_version, sys_platform, ...) count as true: the question is only "which selection installs this package".
 */
function markerSelects(tokens: MarkerToken[], groups: ReadonlySet<string>, extras: ReadonlySet<string>): boolean | null {
  let i = 0;
  const atomValue = (a: Extract<MarkerToken, { t: 'atom' }>): boolean => {
    const set = a.rhs === 'dependency_groups' ? groups : a.rhs === 'extras' ? extras : undefined;
    if (!set || (a.op !== 'in' && a.op !== 'not in')) return true;
    const has = set.has(a.rhs === 'extras' ? normalizePypiName(a.lhs) : a.lhs);
    return a.op === 'in' ? has : !has;
  };
  const primary = (): boolean | null => {
    const tok = tokens[i++];
    if (!tok) return null;
    if (tok.t === '(') { const v = or(); if (tokens[i++]?.t !== ')') return null; return v; }
    return tok.t === 'atom' ? atomValue(tok) : null;
  };
  const and = (): boolean | null => {
    let v = primary();
    while (v !== null && tokens[i]?.t === 'and') { i++; const r = primary(); if (r === null) return null; v = v && r; }
    return v;
  };
  const or = (): boolean | null => {
    let v = and();
    while (v !== null && tokens[i]?.t === 'or') { i++; const r = and(); if (r === null) return null; v = v || r; }
    return v;
  };
  const v = or();
  return i === tokens.length ? v : null;
}

const strList = (v: TomlValue | undefined): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);

/**
 * Usage scope of a pylock package from its marker: installed by the default groups without extras -> runtime;
 * only with an extra -> optional; only with a non-default dependency group -> development. Unparseable -> unknown.
 */
export function pylockMarkerScope(marker: string | undefined, defaultGroups: readonly string[], allGroups: readonly string[], allExtras: readonly string[]):
  'runtime' | 'optional' | 'development' | undefined {
  if (!marker || !/dependency_groups|extras/.test(marker)) return 'runtime';
  const tokens = markerTokens(marker);
  if (!tokens) return undefined;
  const defaults = new Set(defaultGroups);
  const extras = new Set(allExtras.map(normalizePypiName));
  if (markerSelects(tokens, defaults, new Set()) === true) return 'runtime';
  if (markerSelects(tokens, defaults, extras) === true) return 'optional';
  if (markerSelects(tokens, new Set([...defaultGroups, ...allGroups]), extras) === true) return 'development';
  return undefined;
}

function pylockGraph(doc: TomlTable): Graph {
  const g = new Graph();
  const pkgs = (Array.isArray(doc.packages) ? doc.packages : []).map(table).filter((t): t is TomlTable => !!t);
  const defaults = strList(doc['default-groups']);
  const groups = strList(doc['dependency-groups']);
  const extras = strList(doc.extras);
  const ids: (string | undefined)[] = [];
  pkgs.forEach((p, i) => {
    const name = str(p.name);
    const version = str(p.version);
    // A local directory is a first-party project; a package without a version (vcs/archive) has nothing to match.
    if (!name || !version || p.directory !== undefined) return;
    const scope = pylockMarkerScope(str(p.marker), defaults.length ? defaults : ['default'], groups, extras);
    const nonRegistry = p.vcs !== undefined || p.archive !== undefined || (p.index === undefined && p.sdist === undefined && p.wheels === undefined);
    const id = `${normalizePypiName(name)}@${version}#${i}`;
    ids[i] = id;
    g.add(id, { name: normalizePypiName(name), version, children: new Set(), ...(scope ? { flagScope: scope } : {}), ...(nonRegistry ? { nonRegistry: true } : {}) });
  });
  pkgs.forEach((p, i) => {
    const id = ids[i];
    if (!id) return;
    const n = g.nodes.get(id)!;
    for (const d of (Array.isArray(p.dependencies) ? p.dependencies : []).map(table)) {
      const dn = str(d?.name);
      if (dn) for (const c of g.ids(dn, str(d?.version))) if (c !== id) n.children.add(c);
    }
  });
  return g;
}

/** Sibling manifests that may declare a pylock.toml's direct dependencies, in preference order (Pipenv writes Pipfile). */
function pylockManifests(lockPath: string): string[] {
  return [joinRel(dirOf(lockPath), 'Pipfile'), joinRel(dirOf(lockPath), 'pyproject.toml')];
}

/**
 * PEP 751 pylock.toml / pylock.<name>.toml: every `[[packages]]` entry with a version, scope from its marker
 * (`'dev' in dependency_groups` -> development, `'x' in extras` -> optional), direct from the sibling Pipfile (Pipenv)
 * or pyproject.toml. vcs / archive sources are flagged nonRegistry; local directories are skipped.
 */
export function parsePylock(lockPath: string, content: string, files: ManifestFiles = NO_FILES): LockfileDeclaration[] {
  const graph = pylockGraph(toml(lockPath, content));
  let declared: Declared[] = [];
  for (const m of pylockManifests(lockPath)) {
    const c = files.read(m);
    if (c === undefined) continue;
    try { declared = declaredPythonDeps(m, c); } catch { declared = []; }
    if (declared.length) break;
  }
  return declarationsFromGraph(lockPath, { nodes: graph.nodes, importers: [{ path: '', deps: graph.rootDeps(declared) }] }, 'pyproject.toml');
}

/**
 * All packages of a PyPI lockfile as declarations (direct from the project, scope from groups, provenance).
 * `files` reads the sibling pyproject.toml / Pipfile; without it every package is transitive.
 */
export function parsePypiLockfile(lockPath: string, content: string, files: ManifestFiles = NO_FILES): LockfileDeclaration[] {
  const g = pypiLockfileGraph(lockPath, content, files);
  return declarationsFromGraph(lockPath, g, 'pyproject.toml');
}

/**
 * The resolved graph of a PyPI lockfile (uv.lock, poetry.lock, pdm.lock, Pipfile.lock, pylock.toml), the same
 * one parsePypiLockfile attributes from. Pipfile.lock records no edges, so its graph has none.
 */
export function pypiLockfileGraph(lockPath: string, content: string, files: ManifestFiles = NO_FILES): LockGraph {
  const file = basename(lockPath);
  const declared = (manifest = pypiLockfileManifest(lockPath)): Declared[] => {
    const c = files.read(manifest);
    if (c === undefined) return [];
    try {
      return declaredPythonDeps(manifest, c);
    } catch {
      return [];
    }
  };
  if (isPylockFile(lockPath)) {
    const graph = pylockGraph(toml(lockPath, content));
    const decl = pylockManifests(lockPath).map((m) => declared(m)).find((d) => d.length) ?? [];
    return { nodes: graph.nodes, importers: [{ path: '', deps: graph.rootDeps(decl) }] };
  }
  if (!PYPI_LOCKFILE_NAMES.has(file)) throw new ManifestParseError(lockPath, 'not a PyPI lockfile');
  let graph: Graph;
  let importers: GraphImporter[] = [];
  if (file === 'uv.lock') {
    const uv = uvGraph(lockPath, toml(lockPath, content));
    graph = uv.graph;
    importers = uv.importers;
    // Older uv.lock without the project entry: fall back to pyproject.toml.
    if (!importers.length) importers = [{ path: '', deps: graph.rootDeps(declared()) }];
  } else if (file === 'Pipfile.lock') {
    graph = pipfileLockGraph(lockPath, content);
    importers = [{ path: '', deps: graph.rootDeps(declared()) }];
  } else {
    graph = poetryPdmGraph(toml(lockPath, content));
    importers = [{ path: '', deps: graph.rootDeps(declared()) }];
  }
  return { nodes: graph.nodes, importers };
}
