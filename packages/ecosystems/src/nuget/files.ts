/**
 * NuGet manifests read with the checkout's other files (EcosystemAdapter-style `parseManifestWithFiles`), so a
 * readers-only inventory (no cdxgen) sees what restore sees without running it:
 *  - *.csproj / *.fsproj / *.vbproj: evaluated with the Directory.Build.props/.targets and Directory.Packages.props above
 *    them (and their Imports), so central package management, inherited PackageReferences (analyzers in a
 *    Directory.Build.props) and `$(Property)` versions resolve. One declaration per package, attributed to the project.
 *    A committed packages.lock.json next to the project gives the resolved version of each direct reference; its
 *    transitive packages are declared by the lock file itself (attributed to it, like cdxgen and osv-scanner do).
 *  - packages.lock.json: every Direct / Transitive / CentralTransitive entry; `Project` entries are the solution's own
 *    projects and are never packages. Development scope when the sibling project is a test project.
 *  - Directory.Packages.props: PackageVersion as `role: 'constraint'` only; GlobalPackageReference items are declared by
 *    every project they apply to.
 *  - packages.config: as parseNuGetManifest.
 * Versions restore cannot be predicted without the registry (floating `6.*`, ranges, unknown properties, a reference
 * with no version) are coverage gaps naming the project, never silent omissions.
 */
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import type { ManifestFiles } from '../npm/lockfiles.js';
import {
  exactNuGetVersion, isDirectoryPackagesProps, isPackagesConfig, isPackagesLockJson, normalizeNuGetId, parseNuGetManifest, parsePackagesLockJson,
} from './manifest.js';
import { dirOf, isProjectFile, joinRel } from './msbuild.js';
import { evaluateNuGetProject, type NuGetDirectPackage } from './project.js';

export interface NuGetFilesResult {
  declarations: ManifestDeclaration[];
  /** Coverage-gap lines (repo-relative paths, package ids and versions only; never file content). */
  gaps: string[];
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const base = (p: string) => p.slice(p.lastIndexOf('/') + 1);

/** The project a packages.lock.json belongs to: `<dir>/<dir name>.(cs|fs|vb)proj`, or `packages.<name>.lock.json`. */
function lockOwner(lockPath: string, files: ManifestFiles): string | undefined {
  const dir = dirOf(lockPath);
  const named = /^packages\.(.+)\.lock\.json$/i.exec(base(lockPath))?.[1];
  const stem = named ?? (dir ? base(dir) : undefined);
  if (!stem) return undefined;
  for (const ext of ['csproj', 'fsproj', 'vbproj']) {
    const p = joinRel(dir, `${stem}.${ext}`);
    if (p && files.read(p) !== undefined) return p;
  }
  return undefined;
}

/** Same lookup as restore: packages.<project>.lock.json first, then packages.lock.json. */
function projectLock(projectPath: string, files: ManifestFiles): string | undefined {
  const dir = dirOf(projectPath);
  const name = base(projectPath).replace(/\.[^.]+$/, '');
  for (const f of [`packages.${name}.lock.json`, 'packages.lock.json']) {
    const p = joinRel(dir, f);
    if (p && files.read(p) !== undefined) return p;
  }
  return undefined;
}

function lockDeclarations(path: string, content: string, files: ManifestFiles): NuGetFilesResult {
  const decls = parsePackagesLockJson(path, content);
  const gaps: string[] = [];
  // Several resolved versions of one id (different target frameworks): reconcile keeps one version per id and manifest
  // for a plain manifest source, so name it instead of losing one silently (contract-change request in the WP-57 PR).
  const versions = new Map<string, Set<string>>();
  for (const d of decls) versions.set(normalizeNuGetId(d.name), (versions.get(normalizeNuGetId(d.name)) ?? new Set()).add(d.resolved!));
  for (const [id, vs] of [...versions].sort((a, b) => cmp(a[0], b[0]))) {
    if (vs.size > 1) gaps.push(`${path}: ${id} resolves to ${vs.size} versions across target frameworks (${[...vs].sort().join(', ')}); only one of them is inventoried`);
  }
  const owner = lockOwner(path, files);
  if (owner) {
    try {
      const { project } = evaluateNuGetProject({ path: owner, read: (rel) => files.read(rel) });
      if (project.testProject) for (const d of decls) d.scope = 'development';
      else {
        const dev = buildOnlyIds(content, project.packages);
        for (const d of decls) if (dev.has(normalizeNuGetId(d.name))) d.scope = 'development';
      }
    } catch { /* the project's own parse reports it */ }
  }
  return { declarations: decls, gaps };
}

interface LockEntry { type?: unknown; dependencies?: unknown }

/**
 * Ids of a packages.lock.json that only build-time references bring in. A direct reference with
 * PrivateAssets=all (Microsoft.SourceLink.GitHub, analyzers, Nerdbank.GitVersioning) is development, and so is every
 * package reachable only through such references (nuget-flow-launcher: Microsoft.Build.Tasks.Git 10.0.300, via
 * SourceLink, was a production transitive finding). Roots that ship: the project's other direct references, `Project`
 * entries (referenced projects) and any Direct entry the project evaluation does not explain (implicit or inherited
 * references), so an unexplained package stays production. The lock file's dependency edges of every target framework
 * are unioned; ids compare case-insensitively. Empty on any shape this does not understand.
 */
export function buildOnlyIds(lockContent: string, packages: readonly NuGetDirectPackage[]): Set<string> {
  let tfms: Record<string, Record<string, LockEntry>>;
  try {
    const j = JSON.parse(lockContent.replace(/^\uFEFF/, '')) as { dependencies?: unknown };
    if (!j.dependencies || typeof j.dependencies !== 'object') return new Set();
    tfms = j.dependencies as Record<string, Record<string, LockEntry>>;
  } catch {
    return new Set();
  }
  const devDirect = new Set(packages.filter((p) => p.development).map((p) => normalizeNuGetId(p.name)));
  const edges = new Map<string, Set<string>>();
  const prodRoots = new Set<string>();
  const devRoots = new Set<string>();
  for (const entries of Object.values(tfms)) {
    if (!entries || typeof entries !== 'object') continue;
    for (const [rawId, e] of Object.entries(entries)) {
      if (!e || typeof e !== 'object') continue;
      const id = normalizeNuGetId(rawId);
      const out = edges.get(id) ?? new Set<string>();
      if (e.dependencies && typeof e.dependencies === 'object') for (const dep of Object.keys(e.dependencies)) out.add(normalizeNuGetId(dep));
      edges.set(id, out);
      if (e.type === 'Project') prodRoots.add(id);
      else if (e.type === 'Direct') (devDirect.has(id) ? devRoots : prodRoots).add(id);
    }
  }
  const reach = (roots: Iterable<string>) => {
    const seen = new Set<string>();
    const todo = [...roots];
    while (todo.length) {
      const id = todo.pop()!;
      if (seen.has(id)) continue;
      seen.add(id);
      for (const d of edges.get(id) ?? []) todo.push(d);
    }
    return seen;
  };
  const shipped = reach(prodRoots);
  return new Set([...reach(devRoots)].filter((id) => !shipped.has(id)));
}

function versionGap(p: NuGetDirectPackage): string {
  return p.constraint ? `${p.name} "${p.constraint}"` : `${p.name} (no version)`;
}

function projectDeclarations(path: string, content: string, files: ManifestFiles): NuGetFilesResult {
  const read = (rel: string) => (rel === path ? content : files.read(rel));
  const { project, gaps: evalGaps } = evaluateNuGetProject({ path, read });
  const lockPath = projectLock(path, files);
  const locked = new Map<string, ManifestDeclaration>();
  if (lockPath) {
    try {
      for (const l of parsePackagesLockJson(lockPath, files.read(lockPath)!)) {
        const key = normalizeNuGetId(l.name);
        const prev = locked.get(key);
        if (!prev || (l.direct && !prev.direct)) locked.set(key, l);
      }
    } catch { /* the lock file's own parse reports it as a coverage gap */ }
  }
  const declarations: ManifestDeclaration[] = [];
  const unresolved: NuGetDirectPackage[] = [];
  for (const p of project.packages) {
    const lock = locked.get(normalizeNuGetId(p.name));
    const resolved = lock?.resolved ?? p.version ?? exactNuGetVersion(p.constraint);
    const d: ManifestDeclaration = { name: p.name, constraint: p.constraint, direct: true, manifestPath: path };
    if (resolved) d.resolved = resolved;
    else unresolved.push(p);
    if (p.development) d.scope = 'development';
    declarations.push(d);
  }
  // Package-level gaps are restated below (once per project, only for what no lock file resolves); keep the others
  // (malformed XML, Imports that cannot be evaluated).
  const gaps = evalGaps.filter((g) => !/: PackageReference .* has no version|version ".*" uses properties that cannot be evaluated statically$/.test(g));
  if (unresolved.length) {
    gaps.push(`${path}: ${unresolved.length} PackageReference version${unresolved.length === 1 ? '' : 's'} cannot be resolved without restore and no packages.lock.json is committed (${unresolved.map(versionGap).join(', ')}); not checked`);
  }
  return { declarations, gaps };
}

/** Parses one NuGet manifest with access to the checkout's other files (see the module comment). */
export function parseNuGetManifestWithFiles(manifestPath: string, content: string, files: ManifestFiles): NuGetFilesResult {
  if (isPackagesLockJson(manifestPath)) return lockDeclarations(manifestPath, content, files);
  if (isDirectoryPackagesProps(manifestPath)) {
    return { declarations: parseNuGetManifest(manifestPath, content).filter((d) => d.role === 'constraint'), gaps: [] };
  }
  if (isPackagesConfig(manifestPath) || !isProjectFile(manifestPath)) return { declarations: parseNuGetManifest(manifestPath, content), gaps: [] };
  return projectDeclarations(manifestPath, content, files);
}
