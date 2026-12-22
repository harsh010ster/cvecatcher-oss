/**
 * Dependency graphs from lockfiles, for parent-bump remediation: "which DIRECT dependency pulls this
 * transitive package in, and through which packages?".
 *
 * Supported: pnpm-lock.yaml (v6 `packages`, v9 `snapshots`; `importers` for workspaces), package-lock.json /
 * npm-shrinkwrap.json (v2/v3 `packages`), and yarn.lock v1 and berry. yarn.lock v1 does not list its
 * importers: they come from the root package.json and its literal (non-glob) `workspaces` entries. Pure: same text in, same graph out. No YAML dependency: pnpm lockfiles are a
 * small, regular YAML subset (block mappings of scalars), read by `parseYamlBlocks` below.
 */

export interface GraphNode {
  /** Node key (pnpm: `name@version(peers)`; npm: the `node_modules/...` path). */
  key: string;
  name: string;
  version: string;
  /** Keys of the nodes this node depends on (dependencies, optional and resolved peers), sorted. */
  deps: string[];
}

export interface DirectDependency {
  /** Workspace importer path ("." for the root). */
  importer: string;
  name: string;
  version: string;
  /** The range written in the importer's package.json, when the lockfile records it. */
  specifier?: string;
  node: string;
}

export interface DependencyGraph {
  nodes: Map<string, GraphNode>;
  directs: DirectDependency[];
  /**
   * WP-64. 'hoisted': importers share one installed copy per hoisted package (npm, yarn v1, yarn berry with
   * `nodeLinker: node-modules`); 'isolated': each importer gets its own resolution (pnpm, yarn PnP). Absent = isolated.
   */
  layout?: 'hoisted' | 'isolated';
}

export interface ParentChain {
  direct: DirectDependency;
  /** Package names from the direct dependency (exclusive) down to the vulnerable package (inclusive). */
  path: string[];
}

// ---------------------------------------------------------------- tiny YAML subset

type YamlTree = { [key: string]: YamlTree | string };

function unquote(s: string): string {
  const t = s.trim();
  if (t.length >= 2 && ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"')))) {
    return t.startsWith("'") ? t.slice(1, -1).replace(/''/g, "'") : t.slice(1, -1).replace(/\\"/g, '"');
  }
  return t;
}

/** Splits `key: value` honouring a quoted key (`'@scope/x@1.0.0(a@1)': value`). */
function splitKey(line: string): [string, string] | null {
  const t = line.trimStart();
  if (t.startsWith("'") || t.startsWith('"')) {
    const q = t[0]!;
    let i = 1;
    for (; i < t.length; i++) {
      if (t[i] === q) {
        if (q === "'" && t[i + 1] === "'") { i++; continue; }
        break;
      }
    }
    const rest = t.slice(i + 1);
    const m = /^\s*:(.*)$/.exec(rest);
    return m ? [unquote(t.slice(0, i + 1)), m[1]!.trim()] : null;
  }
  const idx = t.search(/:(\s|$)/);
  if (idx < 0) return null;
  return [t.slice(0, idx).trim(), t.slice(idx + 1).trim()];
}

/** Block mappings only; sequences and flow collections are kept as raw strings (pnpm uses them for leaf data). */
export function parseYamlBlocks(text: string): YamlTree {
  const root: YamlTree = {};
  const stack: { indent: number; node: YamlTree }[] = [{ indent: -1, node: root }];
  for (const raw of text.split(/\r?\n/)) {
    if (!raw.trim() || raw.trimStart().startsWith('#') || raw.trimStart().startsWith('- ')) continue;
    const indent = raw.length - raw.trimStart().length;
    const kv = splitKey(raw);
    if (!kv) continue;
    while (stack.length > 1 && stack[stack.length - 1]!.indent >= indent) stack.pop();
    const parent = stack[stack.length - 1]!.node;
    const [k, v] = kv;
    if (v === '') {
      const child: YamlTree = {};
      parent[k] = child;
      stack.push({ indent, node: child });
    } else {
      parent[k] = v === '{}' ? {} : unquote(v);
    }
  }
  return root;
}

const isTree = (v: unknown): v is YamlTree => typeof v === 'object' && v !== null;

// ---------------------------------------------------------------- pnpm

/** `@scope/name@1.2.3(peer@1)` -> name + version (peer suffix dropped). v6 keys start with "/". */
export function splitPnpmKey(key: string): { name: string; version: string } | null {
  const k = key.startsWith('/') ? key.slice(1) : key;
  const paren = k.indexOf('(');
  const base = paren >= 0 ? k.slice(0, paren) : k;
  const at = base.lastIndexOf('@');
  if (at <= 0) return null;
  return { name: base.slice(0, at), version: base.slice(at + 1) };
}

/** The node key a dependency entry `name: value` points at, or null for links/files. */
function pnpmDepKey(name: string, value: string, v6: boolean): string | null {
  if (/^(link|file|workspace):/.test(value)) return null;
  // npm alias (`string-width-cjs: string-width@4.2.3`) or v6 absolute (`/name@1.0.0`).
  if (value.startsWith('/')) return value.slice(1);
  if (/^(@[^/@]+\/)?[^@(/]+@/.test(value) && !/^\d/.test(value)) return value;
  return v6 ? `${name}@${value}` : `${name}@${value}`;
}

const PNPM_DEP_SECTIONS = ['dependencies', 'optionalDependencies', 'devDependencies'] as const;

export function parsePnpmLockGraph(text: string): DependencyGraph {
  const doc = parseYamlBlocks(text);
  const version = typeof doc.lockfileVersion === 'string' ? Number.parseFloat(doc.lockfileVersion) : 9;
  const v6 = version < 9;
  const nodes = new Map<string, GraphNode>();
  const body = (v6 ? doc.packages : doc.snapshots) ?? {};
  if (isTree(body)) {
    for (const [rawKey, entry] of Object.entries(body)) {
      const key = rawKey.startsWith('/') ? rawKey.slice(1) : rawKey;
      const nv = splitPnpmKey(key);
      if (!nv) continue;
      const deps: string[] = [];
      if (isTree(entry)) {
        for (const section of ['dependencies', 'optionalDependencies'] as const) {
          const s = entry[section];
          if (!isTree(s)) continue;
          for (const [dn, dv] of Object.entries(s)) {
            if (typeof dv !== 'string') continue;
            const dk = pnpmDepKey(dn, dv, v6);
            if (dk) deps.push(dk);
          }
        }
      }
      nodes.set(key, { key, ...nv, deps: [...new Set(deps)].sort() });
    }
  }

  const directs: DirectDependency[] = [];
  const importers: [string, YamlTree][] = isTree(doc.importers)
    ? Object.entries(doc.importers).filter((e): e is [string, YamlTree] => isTree(e[1]))
    : [['.', doc]];
  for (const [importer, imp] of importers) {
    for (const section of PNPM_DEP_SECTIONS) {
      const s = imp[section];
      if (!isTree(s)) continue;
      for (const [name, entry] of Object.entries(s)) {
        // v6+/v9: { specifier, version }; v5: plain version string.
        const ver = isTree(entry) ? entry.version : entry;
        const specifier = isTree(entry) && typeof entry.specifier === 'string' ? entry.specifier : undefined;
        if (typeof ver !== 'string') continue;
        const node = pnpmDepKey(name, ver, v6);
        if (!node) continue;
        const nv = splitPnpmKey(node);
        if (!nv) continue;
        directs.push({ importer, name, version: nv.version, node, ...(specifier ? { specifier } : {}) });
      }
    }
  }
  return { nodes, directs: sortDirects(directs), layout: 'isolated' };
}

// ---------------------------------------------------------------- npm package-lock v2/v3

interface NpmLockPackage {
  version?: string;
  name?: string;
  link?: boolean;
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
}

function nameFromPath(p: string): string {
  const i = p.lastIndexOf('node_modules/');
  return i >= 0 ? p.slice(i + 'node_modules/'.length) : p;
}

/** Node's resolution: the nearest `node_modules/<name>` walking up from `from`. */
function resolveNpm(packages: Record<string, NpmLockPackage>, from: string, name: string): string | null {
  let base = from;
  for (;;) {
    const candidate = base ? `${base}/node_modules/${name}` : `node_modules/${name}`;
    if (packages[candidate]) return candidate;
    if (!base) return null;
    const i = base.lastIndexOf('/node_modules/');
    base = i >= 0 ? base.slice(0, i) : '';
  }
}

export function parseNpmLockGraph(text: string): DependencyGraph {
  const doc = JSON.parse(text) as { packages?: Record<string, NpmLockPackage> };
  const packages = doc.packages ?? {};
  const nodes = new Map<string, GraphNode>();
  for (const [path, pkg] of Object.entries(packages)) {
    if (!path.includes('node_modules/') || pkg.link || !pkg.version) continue;
    const deps: string[] = [];
    for (const d of Object.keys({ ...pkg.dependencies, ...pkg.optionalDependencies, ...pkg.peerDependencies })) {
      const r = resolveNpm(packages, path, d);
      if (r) deps.push(r);
    }
    nodes.set(path, { key: path, name: nameFromPath(path), version: pkg.version, deps: [...new Set(deps)].sort() });
  }
  const directs: DirectDependency[] = [];
  for (const [path, pkg] of Object.entries(packages)) {
    if (path.includes('node_modules/')) continue; // "" (root) and workspace folders are importers
    const ranges = { ...pkg.peerDependencies, ...pkg.optionalDependencies, ...pkg.devDependencies, ...pkg.dependencies };
    for (const [name, specifier] of Object.entries(ranges)) {
      const node = resolveNpm(packages, path, name);
      const n = node ? nodes.get(node) : undefined;
      if (!node || !n) continue;
      directs.push({ importer: path || '.', name, version: n.version, specifier, node });
    }
  }
  return { nodes, directs: sortDirects(directs), layout: 'hoisted' };
}

// ---------------------------------------------------------------- queries

function sortDirects(ds: DirectDependency[]): DirectDependency[] {
  const key = (d: DirectDependency) => `${d.importer}\u0000${d.name}\u0000${d.node}`;
  const seen = new Set<string>();
  return ds
    .filter((d) => (seen.has(key(d)) ? false : (seen.add(key(d)), true)))
    .sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
}

export function lockfileKind(path: string): 'pnpm' | 'npm' | 'yarn' | null {
  if (/(^|\/)pnpm-lock\.yaml$/.test(path)) return 'pnpm';
  if (/(^|\/)(package-lock\.json|npm-shrinkwrap\.json)$/.test(path)) return 'npm';
  if (/(^|\/)yarn\.lock$/.test(path)) return 'yarn';
  return null;
}

/** Files next to a lockfile that some formats need (yarn): paths relative to the lockfile's directory. */
export type LockfileSiblings = Readonly<Record<string, string>>;

export function parseLockfileGraph(path: string, text: string, siblings: LockfileSiblings = {}): DependencyGraph | null {
  const kind = lockfileKind(path);
  if (kind === 'pnpm') return parsePnpmLockGraph(text);
  if (kind === 'npm') return parseNpmLockGraph(text);
  if (kind === 'yarn') return isYarnBerry(text) ? parseYarnBerryGraph(text, siblings['.yarnrc.yml']) : parseYarnV1Graph(text, siblings);
  return null;
}

// ---------------------------------------------------------------- yarn

export function isYarnBerry(text: string): boolean {
  return /^__metadata:/m.test(text);
}

/** Name of a descriptor or locator (`@scope/x@npm:^1`, `x@^1`, `x@workspace:.`). */
function descriptorName(d: string): string {
  const at = d.indexOf('@', d.startsWith('@') ? 1 : 0);
  return at < 0 ? d : d.slice(0, at);
}

/** Literal workspace member directories of a root package.json ("packages/*" globs cannot be listed from here). */
export function yarnWorkspaceDirs(rootPackageJson: string | undefined): string[] {
  if (!rootPackageJson) return [];
  let doc: { workspaces?: unknown };
  try {
    doc = JSON.parse(rootPackageJson) as { workspaces?: unknown };
  } catch {
    return [];
  }
  const ws = Array.isArray(doc.workspaces) ? doc.workspaces : isObj(doc.workspaces) && Array.isArray(doc.workspaces.packages) ? doc.workspaces.packages : [];
  return [...new Set(ws.filter((w): w is string => typeof w === 'string' && !/[*?{[!]/.test(w)).map((w) => w.replace(/^\.\//, '').replace(/\/+$/, '')))].sort();
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * yarn.lock v1. Nodes are `name@version`; importers are the root package.json and its literal workspace members
 * (`siblings['package.json']`, `siblings['<member>/package.json']`). Layout: hoisted.
 */
export function parseYarnV1Graph(text: string, siblings: LockfileSiblings): DependencyGraph {
  const byDescriptor = new Map<string, string>();
  const entries: { key: string; name: string; version: string; deps: [string, string][] }[] = [];
  let cur: { descriptors: string[]; version?: string; deps: [string, string][]; inDeps: boolean } | null = null;
  const flush = () => {
    if (!cur?.version || !cur.descriptors.length) return;
    const name = descriptorName(cur.descriptors[0]!);
    const key = `${name}@${cur.version}`;
    for (const d of cur.descriptors) byDescriptor.set(d, key);
    entries.push({ key, name, version: cur.version, deps: cur.deps });
  };
  for (const raw of text.split(/\r?\n/)) {
    if (!raw.trim() || raw.startsWith('#')) continue;
    if (!/^\s/.test(raw)) {
      flush();
      const header = raw.replace(/:\s*$/, '');
      cur = { descriptors: header.split(/,\s*/).map(unquote).filter(Boolean), deps: [], inDeps: false };
      continue;
    }
    if (!cur) continue;
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    if (indent <= 2) {
      cur.inDeps = line === 'dependencies:' || line === 'optionalDependencies:';
      const v = /^version\s+"?([^"\s]+)"?$/.exec(line);
      if (v) cur.version = v[1]!;
      continue;
    }
    if (cur.inDeps) {
      const m = /^("(?:[^"]|\\")+"|\S+)\s+(.+)$/.exec(line);
      if (m) cur.deps.push([unquote(m[1]!), unquote(m[2]!)]);
    }
  }
  flush();
  const nodes = new Map<string, GraphNode>();
  for (const e of entries) {
    const deps = e.deps.flatMap(([n, r]) => { const k = byDescriptor.get(`${n}@${r}`); return k ? [k] : []; });
    const prev = nodes.get(e.key);
    nodes.set(e.key, { key: e.key, name: e.name, version: e.version, deps: [...new Set([...(prev?.deps ?? []), ...deps])].sort() });
  }
  const directs: DirectDependency[] = [];
  const importers = [['.', siblings['package.json']] as const, ...yarnWorkspaceDirs(siblings['package.json']).map((d) => [d, siblings[`${d}/package.json`]] as const)];
  for (const [importer, pkgText] of importers) {
    if (!pkgText) continue;
    let pkg: Record<string, unknown>;
    try {
      pkg = JSON.parse(pkgText) as Record<string, unknown>;
    } catch {
      continue;
    }
    for (const section of ['dependencies', 'devDependencies', 'optionalDependencies']) {
      const s = pkg[section];
      if (!isObj(s)) continue;
      for (const [name, range] of Object.entries(s)) {
        if (typeof range !== 'string') continue;
        const node = byDescriptor.get(`${name}@${range}`);
        const n = node ? nodes.get(node) : undefined;
        if (!node || !n) continue;
        directs.push({ importer, name, version: n.version, specifier: range, node });
      }
    }
  }
  return { nodes, directs: sortDirects(directs), layout: 'hoisted' };
}

/** `npm:^1.2.3` -> `^1.2.3` (the range as written in package.json); other protocols are kept. */
function berryRange(v: string): string {
  return v.startsWith('npm:') && !v.slice(4).includes('@') ? v.slice(4) : v;
}

/**
 * yarn berry (v2+) lockfile: workspaces are entries resolved `name@workspace:<path>` (their dev dependencies are merged
 * into `dependencies`). Layout: hoisted with `nodeLinker: node-modules` in .yarnrc.yml, else isolated (PnP, pnpm).
 */
export function parseYarnBerryGraph(text: string, yarnrc?: string): DependencyGraph {
  const doc = parseYamlBlocks(text);
  const byDescriptor = new Map<string, string>();
  const workspaces: { path: string; deps: Record<string, string> }[] = [];
  const nodes = new Map<string, GraphNode>();
  const pending: { key: string; deps: [string, string][] }[] = [];
  for (const [rawKey, entry] of Object.entries(doc)) {
    if (rawKey === '__metadata' || !isTree(entry)) continue;
    const resolution = typeof entry.resolution === 'string' ? entry.resolution : undefined;
    const version = typeof entry.version === 'string' ? entry.version : undefined;
    if (!resolution || !version) continue;
    const name = descriptorName(resolution);
    const depList: [string, string][] = [];
    for (const section of ['dependencies', 'optionalDependencies'] as const) {
      const s = entry[section];
      if (isTree(s)) for (const [dn, dv] of Object.entries(s)) if (typeof dv === 'string') depList.push([dn, dv]);
    }
    const ws = /@workspace:(.*)$/.exec(resolution);
    if (ws) {
      workspaces.push({ path: ws[1] || '.', deps: Object.fromEntries(depList) });
      continue;
    }
    const key = `${name}@${version}`;
    for (const d of rawKey.split(/,\s*/)) byDescriptor.set(d.trim(), key);
    pending.push({ key, deps: depList });
    if (!nodes.has(key)) nodes.set(key, { key, name, version, deps: [] });
  }
  const resolve = (n: string, v: string) => byDescriptor.get(`${n}@${v}`) ?? byDescriptor.get(`${n}@npm:${v}`);
  for (const p of pending) {
    const node = nodes.get(p.key)!;
    const deps = p.deps.flatMap(([n, v]) => { const k = resolve(n, v); return k ? [k] : []; });
    node.deps = [...new Set([...node.deps, ...deps])].sort();
  }
  const directs: DirectDependency[] = [];
  for (const w of workspaces) {
    for (const [name, v] of Object.entries(w.deps)) {
      const node = resolve(name, v);
      const n = node ? nodes.get(node) : undefined;
      if (!node || !n) continue;
      directs.push({ importer: w.path, name, version: n.version, specifier: berryRange(v), node });
    }
  }
  const linker = yarnrc ? /^\s*nodeLinker:\s*["']?([\w-]+)/m.exec(yarnrc)?.[1] : undefined;
  return { nodes, directs: sortDirects(directs), layout: linker === 'node-modules' ? 'hoisted' : 'isolated' };
}

/** Every locked version of `name` in the graph (sorted, unique). */
export function lockedVersions(graph: DependencyGraph, name: string): string[] {
  const out = new Set<string>();
  for (const n of graph.nodes.values()) if (n.name === name) out.add(n.version);
  return [...out].sort();
}

/**
 * Every chain from a direct dependency to `name@version`, as package-name paths. Bounded (depth, count) so a
 * pathological graph cannot blow up the activity. A direct dependency that IS the package yields no chain.
 */
export function parentChains(
  graph: DependencyGraph,
  name: string,
  version: string,
  opts: { maxDepth?: number; maxChains?: number } = {},
): ParentChain[] {
  const maxDepth = opts.maxDepth ?? 8;
  const maxChains = opts.maxChains ?? 200;
  const isTarget = (k: string) => {
    const n = graph.nodes.get(k);
    return !!n && n.name === name && n.version === version;
  };
  // Memo: can this node reach the target at all? (prunes the DFS to the relevant subgraph)
  const reach = new Map<string, boolean>();
  const canReach = (k: string, depth: number, onPath: Set<string>): boolean => {
    if (isTarget(k)) return true;
    if (depth >= maxDepth) return false;
    const memo = reach.get(k);
    if (memo !== undefined) return memo;
    if (onPath.has(k)) return false;
    onPath.add(k);
    const r = (graph.nodes.get(k)?.deps ?? []).some((d) => canReach(d, depth + 1, onPath));
    onPath.delete(k);
    reach.set(k, r);
    return r;
  };

  const out: ParentChain[] = [];
  const seen = new Set<string>();
  for (const direct of graph.directs) {
    if (direct.name === name) continue;
    const walk = (k: string, path: string[], visiting: Set<string>) => {
      if (out.length >= maxChains || path.length > maxDepth) return;
      for (const d of graph.nodes.get(k)?.deps ?? []) {
        if (visiting.has(d)) continue;
        const n = graph.nodes.get(d);
        if (!n) continue;
        if (isTarget(d)) {
          const p = [...path, n.name];
          const id = `${direct.importer}\u0000${direct.name}\u0000${p.join('>')}`;
          if (!seen.has(id)) { seen.add(id); out.push({ direct, path: p }); }
          continue;
        }
        if (n.name === name) continue; // another version of the package: not this finding
        if (!canReach(d, path.length + 1, new Set())) continue;
        visiting.add(d);
        walk(d, [...path, n.name], visiting);
        visiting.delete(d);
      }
    };
    if (canReach(direct.node, 0, new Set())) walk(direct.node, [], new Set([direct.node]));
  }
  return out;
}
