import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { isRecord } from './http.js';
import { ManifestParseError } from './errors.js';
import { parsePnpmDocuments, resolveCatalogSpecifier } from './pnpm-documents.js';
import { parseNpmLockfile } from './lockfiles.js';
import { cmpStr } from './upgrade.js';

const DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const;

type StrMap = Record<string, string>;

interface LockPackage {
  name?: string;
  version?: string;
  link?: boolean;
  dependencies?: StrMap;
  devDependencies?: StrMap;
  optionalDependencies?: StrMap;
  peerDependencies?: StrMap;
}

interface LockV1Dep {
  version?: string;
  requires?: StrMap;
  dependencies?: Record<string, LockV1Dep>;
}

export { ManifestParseError };

function basename(p: string): string {
  return p.split(/[\\/]/).pop() ?? p;
}

function parseJson(path: string, content: string): Record<string, unknown> {
  let v: unknown;
  try { v = JSON.parse(content); } catch { throw new ManifestParseError(path, 'invalid JSON'); }
  if (!isRecord(v)) throw new ManifestParseError(path, 'expected a JSON object');
  return v;
}

function strMap(v: unknown): StrMap {
  if (!isRecord(v)) return {};
  const out: StrMap = {};
  for (const [k, val] of Object.entries(v)) if (typeof val === 'string') out[k] = val;
  return out;
}

/** Direct dependencies of a package.json-shaped object; earlier fields win (dependencies > dev > optional > peer). */
function directDeps(pkg: Record<string, unknown>): Map<string, string> {
  const out = new Map<string, string>();
  for (const f of DEP_FIELDS) for (const [n, c] of Object.entries(strMap(pkg[f]))) if (!out.has(n)) out.set(n, c);
  return out;
}

/** "node_modules/a/node_modules/@s/b" -> "@s/b"; null for workspace/root paths. */
function nameFromLockKey(key: string): string | null {
  const i = key.lastIndexOf('node_modules/');
  if (i < 0) return null;
  return key.slice(i + 'node_modules/'.length) || null;
}

interface Resolved { name: string; version: string; parentRanges: string[] }

/** All installed packages of a lockfile (v1, v2 or v3) plus the root's declared ranges. */
function readLockfile(path: string, content: string): { root: Map<string, string>; installed: Resolved[]; topLevel: Map<string, string> } {
  const lock = parseJson(path, content);
  const installed: Resolved[] = [];
  const topLevel = new Map<string, string>();
  const packages = lock.packages;
  if (isRecord(packages)) {
    // v2/v3: flat "packages" map keyed by install path.
    const rootPkg = isRecord(packages['']) ? (packages[''] as Record<string, unknown>) : {};
    const entries = Object.entries(packages).filter(([, v]) => isRecord(v)) as [string, LockPackage][];
    const ranges = new Map<string, string[]>(); // install path -> ranges requested by parents
    const resolveChild = (parentKey: string, dep: string): string | null => {
      // Node resolution: walk up from parentKey/node_modules/dep.
      let base = parentKey;
      for (;;) {
        const k = base ? `${base}/node_modules/${dep}` : `node_modules/${dep}`;
        if (isRecord(packages[k])) return k;
        if (!base) return null;
        const i = base.lastIndexOf('/node_modules/');
        base = i < 0 ? '' : base.slice(0, i);
      }
    };
    for (const [key, p] of entries) {
      for (const f of DEP_FIELDS) {
        for (const [dep, range] of Object.entries(strMap(p[f]))) {
          const child = resolveChild(key, dep);
          if (child) ranges.set(child, [...(ranges.get(child) ?? []), range]);
        }
      }
    }
    for (const [key, p] of entries) {
      // Only installs under node_modules are registry packages; "packages/x" entries are local workspace sources.
      const installName = nameFromLockKey(key);
      if (!installName || p.link) continue;
      // `name` is set when the install name is an alias ("foo": "npm:bar@^1").
      const name = typeof p.name === 'string' && p.name ? p.name : installName;
      if (!name || typeof p.version !== 'string') continue;
      installed.push({ name, version: p.version, parentRanges: ranges.get(key) ?? [] });
      if (key === `node_modules/${nameFromLockKey(key)}`) topLevel.set(nameFromLockKey(key)!, p.version);
    }
    return { root: directDeps(rootPkg), installed, topLevel };
  }
  if (isRecord(lock.dependencies)) {
    // v1: nested "dependencies" tree with "requires".
    const walk = (deps: Record<string, LockV1Dep>, depth: number, parents: Map<string, string[]>) => {
      for (const [name, d] of Object.entries(deps)) {
        if (!isRecord(d)) continue;
        if (typeof d.version === 'string' && !d.version.startsWith('file:')) {
          installed.push({ name, version: d.version, parentRanges: parents.get(name) ?? [] });
          if (depth === 0) topLevel.set(name, d.version);
        }
      }
      for (const d of Object.values(deps)) if (isRecord(d) && isRecord(d.dependencies)) walk(d.dependencies as Record<string, LockV1Dep>, depth + 1, parents);
    };
    const parents = new Map<string, string[]>();
    const collect = (deps: Record<string, LockV1Dep>) => {
      for (const d of Object.values(deps)) {
        if (!isRecord(d)) continue;
        for (const [n, r] of Object.entries(strMap(d.requires))) parents.set(n, [...(parents.get(n) ?? []), r]);
        if (isRecord(d.dependencies)) collect(d.dependencies as Record<string, LockV1Dep>);
      }
    };
    collect(lock.dependencies as Record<string, LockV1Dep>);
    walk(lock.dependencies as Record<string, LockV1Dep>, 0, parents);
    return { root: new Map(), installed, topLevel };
  }
  throw new ManifestParseError(path, 'not an npm lockfile (no "packages" or "dependencies")');
}

/**
 * Parse package.json (optionally with package-lock.json / npm-shrinkwrap.json v1-v3), or a lockfile on its own.
 *
 * - Direct dependencies: package.json dependencies, devDependencies, optionalDependencies, peerDependencies,
 *   with the constraint as written and `resolved` from the lockfile's top-level install (node_modules/<name>).
 * - Transitive dependencies (lockfile only): every other installed name@version. Their `constraint` is the
 *   range requested by the dependents when they all agree, otherwise the exact resolved version.
 * - Output is sorted (name, direct first, resolved) and de-duplicated by name@version, so it is deterministic.
 */
export function parseNpmManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
  const file = basename(manifestPath);
  if (file === 'pnpm-lock.yaml') return parsePnpmLock(manifestPath, content);
  // Lockfiles whose importers are inside the lockfile itself: their direct dependencies with constraints.
  if (file === 'deno.lock' || file === 'bun.lock') {
    return parseNpmLockfile(manifestPath, content).filter((d) => d.direct).map(({ nonRegistry: _n, ...d }) => d);
  }
  let declared: Map<string, string>;
  let lock: ReturnType<typeof readLockfile> | null = null;
  if (file === 'package-lock.json' || file === 'npm-shrinkwrap.json') {
    lock = readLockfile(manifestPath, content);
    declared = lock.root;
  } else {
    declared = directDeps(parseJson(manifestPath, content));
    if (lockfile) lock = readLockfile(lockfile.path, lockfile.content);
  }

  const out: ManifestDeclaration[] = [];
  for (const [name, constraint] of declared) {
    const resolved = lock?.topLevel.get(name);
    out.push({ name, constraint, ...(resolved ? { resolved } : {}), direct: true, manifestPath });
  }
  if (lock) {
    const seen = new Set(out.filter((d) => d.resolved).map((d) => `${d.name}@${d.resolved}`));
    for (const p of lock.installed) {
      const k = `${p.name}@${p.version}`;
      if (seen.has(k)) continue;
      // A direct dependency installed at another version deeper in the tree is still a transitive occurrence.
      seen.add(k);
      const distinct = [...new Set(p.parentRanges)];
      const constraint = distinct.length === 1 ? distinct[0]! : p.version;
      out.push({ name: p.name, constraint, resolved: p.version, direct: false, manifestPath });
    }
  }
  return out.sort((a, b) =>
    cmpStr(a.name, b.name) || Number(b.direct) - Number(a.direct) || cmpStr(a.resolved ?? '', b.resolved ?? '') || cmpStr(a.constraint, b.constraint));
}

const PNPM_DEP_FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;

/**
 * pnpm-lock.yaml (lockfile v5.4, v6, v9; multi-document pnpm >= 11): the DIRECT dependencies of every workspace importer, with the resolved
 * version. Workspace links (link:/file:/workspace:) are skipped and peer suffixes ("2.1.9(vite@5.4.21)") stripped.
 * Transitive packages are not listed: cdxgen already reports them from the same lockfile.
 */
export function parsePnpmLock(manifestPath: string, content: string): ManifestDeclaration[] {
  // pnpm >= 11 writes pnpm's own env lockfile as a first YAML document: only the project document has project deps.
  const doc = parsePnpmDocuments(manifestPath, content).project;
  // Lockfiles without workspaces (v5 single project) keep the importer fields at the top level.
  const importers = isRecord(doc.importers) ? Object.values(doc.importers) : [doc];
  const seen = new Map<string, ManifestDeclaration>();
  for (const imp of importers) {
    if (!isRecord(imp)) continue;
    const specifiers = isRecord(imp.specifiers) ? imp.specifiers : {};
    for (const field of PNPM_DEP_FIELDS) {
      const deps = imp[field];
      if (!isRecord(deps)) continue;
      for (const [name, v] of Object.entries(deps)) {
        const raw = typeof v === 'string' ? v : isRecord(v) && typeof v.version === 'string' ? v.version : undefined;
        if (!raw || /^(link|file|workspace|portal):/.test(raw)) continue;
        const resolved = raw.split('(')[0]!.trim();
        if (!resolved) continue;
        const spec = resolveCatalogSpecifier(doc, name, isRecord(v) && typeof v.specifier === 'string' ? v.specifier : typeof specifiers[name] === 'string' ? (specifiers[name] as string) : resolved);
        const k = `${name}@${resolved}`;
        if (!seen.has(k)) seen.set(k, { name, constraint: spec, resolved, direct: true, manifestPath });
      }
    }
  }
  return [...seen.values()].sort((a, b) => cmpStr(a.name, b.name) || cmpStr(a.resolved ?? '', b.resolved ?? ''));
}
