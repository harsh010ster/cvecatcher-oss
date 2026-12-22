/**
 * Registry-based transitive resolution for NuGet PackageReference projects, without `dotnet restore` (never
 * execute the target's build). Approximates NuGet's rules per project and target framework:
 *  - direct dependency wins: a project's own PackageReference versions are fixed;
 *  - lowest applicable version: a transitive dependency resolves to the lowest version (listed or not) satisfying its range
 *    (pre-releases only when a bound of the range is a pre-release);
 *  - cousin dependencies: when several parents require a package, the lowest version satisfying ALL ranges wins
 *    (i.e. the highest minimum);
 *  - ProjectReference: packages of referenced projects flow in as dependencies (ranges ">= their version"),
 *    except PrivateAssets=all ones;
 *  - dependency groups: the nearest compatible target framework group of each package.
 * The graph is iterated to a fixpoint and unreachable nodes (left over from superseded versions) are dropped.
 *  - package pruning (.NET 10 SDK, projects targeting .NET 10+): transitive packages the shared framework provides
 *    (Microsoft.NETCore.App, plus Microsoft.AspNetCore.App for web projects) are dropped with their dependencies;
 *  - the implicit NETStandard.Library reference of .NET Standard projects.
 * Not modelled (reported where it matters): NU1605 downgrades, conditional references, floating versions of
 * transitive dependencies, private feeds.
 */
import type { Logger, VersionScheme } from '@cvecatcher/contracts';
import { noopLogger } from '../npm/http.js';
import { cmpVer, nearestGroup, parseFramework } from './framework.js';
import { PRUNE_ASPNETCORE_APP_10, PRUNE_NETCORE_APP_10 } from './prune-data.js';
import { normalizeNuGetId } from './manifest.js';
import type { NuGetCheckout, NuGetDirectPackage, NuGetProject } from './project.js';
import type { NuGetCatalogEntry, NuGetRegistry } from './registry.js';

export interface NuGetResolveDeps {
  registry: Pick<NuGetRegistry, 'entries'>;
  scheme: VersionScheme;
  logger?: Logger;
  /** Safety cap on graph nodes per project/framework. */
  maxNodes?: number;
}

export interface ResolvedNuGetPackage {
  name: string;
  version: string;
  direct: boolean;
  scope: 'runtime' | 'development';
  /** The project (its packages.lock.json would sit next to it). */
  manifestPath: string;
  /** For direct packages: the file to edit to change the version (Directory.Packages.props under CPM). */
  versionSource?: string;
  /** Parent chain from a direct dependency, e.g. ["Swashbuckle.AspNetCore@10.2.3", "Swashbuckle.AspNetCore.Swagger@10.2.3"]. */
  via: string[];
}

interface Req { range: string; parent: string }

const isPre = (v: string) => /^[^+]*-/.test(v);

/** Lower/upper bounds of a NuGet range as written in nuspec dependencies ("1.0", "[1.0, )", "[1.0,2.0)", "[1.0]"). */
function bounds(range: string): { min?: string; minInc: boolean; max?: string; maxInc: boolean } | null {
  const r = range.trim();
  if (!r) return { minInc: true, maxInc: false };
  if (!/^[[(]/.test(r)) return { min: r, minInc: true, maxInc: false };
  const inner = r.slice(1, -1), first = r[0], last = r[r.length - 1];
  const parts = inner.split(',').map((s) => s.trim());
  if (parts.length === 1) return { min: parts[0]!, minInc: true, max: parts[0]!, maxInc: true };
  return { ...(parts[0] ? { min: parts[0] } : {}), minInc: first === '[', ...(parts[1] ? { max: parts[1] } : {}), maxInc: last === ']' };
}

export class NuGetGraphResolver {
  private readonly logger: Logger;
  constructor(private readonly deps: NuGetResolveDeps) {
    this.logger = (deps.logger ?? noopLogger).child({ component: 'ecosystems.nuget.resolve' });
  }

  private satisfies(v: string, range: string): boolean {
    const b = bounds(range);
    if (!b) return false;
    const s = this.deps.scheme;
    try {
      if (b.min) { const c = s.compare(v, b.min); if (c < 0 || (c === 0 && !b.minInc)) return false; }
      if (b.max) { const c = s.compare(v, b.max); if (c > 0 || (c === 0 && !b.maxInc)) return false; }
      return true;
    } catch {
      return false;
    }
  }

  /** Lowest version satisfying all ranges; else the lowest satisfying the highest minimum (conflict). */
  private pick(entries: NuGetCatalogEntry[], reqs: Req[]): { version: string; conflict: boolean } | null {
    const s = this.deps.scheme;
    const allowPre = reqs.some((r) => { const b = bounds(r.range); return !!b && ((!!b.min && isPre(b.min)) || (!!b.max && isPre(b.max))); });
    // Restore resolves against the flat-container version list, which includes UNLISTED versions: verified with a .NET
    // SDK restore (Microsoft.TestPlatform.ObjectModel 17.1.0 -> NuGet.Frameworks 5.11.0, unlisted, not 5.11.3).
    const listed = entries
      .filter((e) => s.isValid(e.version) && (allowPre || !isPre(e.version)))
      .map((e) => e.version)
      .sort((a, b) => s.compare(a, b) || (a < b ? -1 : 1));
    const all = listed.find((v) => reqs.every((r) => this.satisfies(v, r.range)));
    if (all) return { version: all, conflict: false };
    // Conflict (NU1107/NU1608): fall back to the highest minimum, as a newer version usually wins in practice.
    const mins = reqs.map((r) => bounds(r.range)?.min).filter((m): m is string => !!m && s.isValid(m)).sort((a, b) => s.compare(a, b));
    const floor = mins.at(-1);
    const v = listed.find((x) => !floor || s.compare(x, floor) >= 0);
    return v ? { version: v, conflict: true } : null;
  }

  private async entries(id: string, gaps: Set<string>): Promise<NuGetCatalogEntry[] | null> {
    try {
      const e = await this.deps.registry.entries(id);
      if (!e) gaps.add(`NuGet package ${id} was not found on the registry; its dependencies are unknown`);
      return e;
    } catch (err) {
      gaps.add(`NuGet registry lookup failed for ${id}; its dependencies are unknown`);
      this.logger.warn('nuget registry lookup failed', { package: id, error: err instanceof Error ? err.name : 'unknown' });
      return null;
    }
  }

  /**
   * Resolves one project for one target framework. `direct` are the project's own references (fixed versions);
   * `flowed` are packages of referenced projects (ranges >= their version).
   */
  async resolveProject(
    project: Pick<NuGetProject, 'path'> & Partial<Pick<NuGetProject, 'testProject' | 'sdk' | 'frameworkReferences' | 'sdkVersion'>>,
    tfm: string,
    direct: readonly NuGetDirectPackage[],
    flowed: readonly NuGetDirectPackage[],
  ): Promise<{ packages: ResolvedNuGetPackage[]; gaps: string[] }> {
    const gaps = new Set<string>();
    const max = this.deps.maxNodes ?? 5000;
    const fixed = new Map<string, { name: string; version: string; pkg: NuGetDirectPackage }>();
    for (const d of direct) {
      if (!d.version) continue; // unpinned direct (floating/interval/unknown): listed by the caller, not walked
      fixed.set(normalizeNuGetId(d.name), { name: d.name, version: d.version, pkg: d });
    }
    const implicit = implicitReference(tfm);
    if (implicit && !fixed.has(normalizeNuGetId(implicit.name))) {
      fixed.set(normalizeNuGetId(implicit.name), { name: implicit.name, version: implicit.version, pkg: { ...implicit, constraint: implicit.version, versionSource: project.path, declaredIn: project.path, development: false, privateAssetsAll: false } });
    }
    const pruned = pruneSet(project, tfm);
    const isPruned = (id: string, version: string) => {
      const max = pruned?.get(normalizeNuGetId(id));
      if (max === undefined) return false;
      try { return this.deps.scheme.compare(version, max) <= 0; } catch { return false; }
    };
    let chosen = new Map<string, { name: string; version: string }>();
    let result = new Map<string, { name: string; version: string; via: string[]; development: boolean }>();
    for (let round = 0; round < 8; round++) {
      const reqs = new Map<string, { name: string; reqs: Req[] }>();
      const reached = new Map<string, { name: string; version: string; via: string[]; development: boolean }>();
      const queue: { key: string; name: string; version: string; via: string[]; development: boolean }[] = [];
      for (const [key, f] of fixed) queue.push({ key, name: f.name, version: f.version, via: [], development: f.pkg.development });
      for (const p of flowed) {
        const key = normalizeNuGetId(p.name);
        if (fixed.has(key) || !p.version || isPruned(p.name, p.version)) continue;
        const entry = reqs.get(key) ?? { name: p.name, reqs: [] };
        entry.reqs.push({ range: `[${p.version}, )`, parent: '(project reference)' });
        reqs.set(key, entry);
      }
      // Seed flowed packages with their current choice (or their own version in round 0).
      for (const p of flowed) {
        const key = normalizeNuGetId(p.name);
        if (fixed.has(key) || !p.version || isPruned(p.name, p.version) || queue.some((q) => q.key === key)) continue;
        queue.push({ key, name: p.name, version: chosen.get(key)?.version ?? p.version, via: ['(project reference)'], development: !!project.testProject });
      }
      while (queue.length) {
        const n = queue.shift()!;
        const prev = reached.get(n.key);
        if (prev && prev.version === n.version) { if (!n.development) prev.development = false; continue; }
        if (reached.size >= max) { gaps.add(`${project.path} (${tfm}): dependency graph truncated at ${max} packages`); break; }
        reached.set(n.key, { name: n.name, version: n.version, via: n.via, development: n.development });
        const entries = await this.entries(n.name, gaps);
        const entry = entries?.find((e) => this.deps.scheme.isValid(e.version) && this.deps.scheme.compare(e.version, n.version) === 0);
        if (!entry) {
          if (entries) gaps.add(`NuGet package ${n.name}@${n.version} is not on the registry; its dependencies are unknown`);
          continue;
        }
        const gi = nearestGroup(tfm, entry.dependencyGroups);
        const group = gi >= 0 ? entry.dependencyGroups[gi]! : null;
        for (const dep of group?.dependencies ?? []) {
          const key = normalizeNuGetId(dep.id);
          if (fixed.has(key)) continue; // direct dependency wins
          // Provided by the shared framework. Ranges with an upper bound ("[5.0.0]") are not pruned (verified
          // against a .NET 10 SDK restore: xunit.v3's Microsoft.Win32.Registry [5.0.0] stays in the graph).
          const b = bounds(dep.range);
          if (b?.min && !b.max && isPruned(dep.id, b.min)) continue;
          const r = reqs.get(key) ?? { name: dep.id, reqs: [] };
          r.reqs.push({ range: dep.range, parent: `${n.name}@${n.version}` });
          reqs.set(key, r);
          const depEntries = await this.entries(dep.id, gaps);
          if (!depEntries) continue;
          const picked = this.pick(depEntries, r.reqs);
          if (!picked) { gaps.add(`NuGet package ${dep.id}: no version satisfies ${r.reqs.map((x) => x.range).join(' and ')}`); continue; }
          // Later rounds start from the previous round's choice (made with all requirements known).
          const version = chosen.get(key)?.version ?? picked.version;
          queue.push({ key, name: dep.id, version, via: [...n.via, `${n.name}@${n.version}`], development: n.development });
        }
      }
      // Final choice per transitive id from the requirements of nodes still reached.
      const next = new Map<string, { name: string; version: string }>();
      for (const [key, r] of reqs) {
        // Only requirements of parents in the graph AT the version they were reached with count.
        const live = r.reqs.filter((q) => {
          if (q.parent === '(project reference)') return true;
          const at = q.parent.lastIndexOf('@');
          const parent = reached.get(normalizeNuGetId(q.parent.slice(0, at)));
          return !!parent && `${parent.name}@${parent.version}` === q.parent;
        });
        if (!live.length) continue;
        const entries = await this.entries(r.name, gaps);
        const picked = entries ? this.pick(entries, live) : null;
        if (picked) {
          next.set(key, { name: r.name, version: picked.version });
          if (picked.conflict) gaps.add(`${project.path} (${tfm}): ${r.name} has conflicting version ranges (${live.map((q) => q.range).join(', ')}); picked ${picked.version}`);
        }
      }
      result = reached;
      const stable = next.size === chosen.size && [...next].every(([k, v]) => chosen.get(k)?.version === v.version)
        && [...reached].every(([k, v]) => fixed.has(k) || next.get(k)?.version === v.version);
      chosen = next;
      if (stable) break;
    }
    const packages: ResolvedNuGetPackage[] = [];
    for (const [key, n] of result) {
      const f = fixed.get(key);
      packages.push({
        name: n.name, version: n.version, direct: !!f, scope: n.development ? 'development' : 'runtime', manifestPath: project.path,
        ...(f ? { versionSource: f.pkg.versionSource } : {}), via: n.via,
      });
    }
    packages.sort((a, b) => (normalizeNuGetId(a.name) < normalizeNuGetId(b.name) ? -1 : normalizeNuGetId(a.name) > normalizeNuGetId(b.name) ? 1 : 0));
    return { packages, gaps: [...gaps].sort() };
  }

  /**
   * Resolves every project of an evaluated checkout (all target frameworks; projects with a committed
   * packages.lock.json are skipped: the lock file is authoritative and parsed by parseNuGetManifest).
   */
  async resolveCheckout(checkout: NuGetCheckout): Promise<{ packages: ResolvedNuGetPackage[]; gaps: string[] }> {
    const byPath = new Map(checkout.projects.map((p) => [p.path, p]));
    const gaps = new Set(checkout.gaps);
    const out = new Map<string, ResolvedNuGetPackage>();
    for (const p of checkout.projects) {
      if (p.lockfile) continue;
      const flowed = referencedPackages(p, byPath);
      const tfms = p.targetFrameworks.length ? p.targetFrameworks : [''];
      if (!p.targetFrameworks.length) gaps.add(`${p.path}: no TargetFramework found; dependency groups chosen without a framework`);
      for (const tfm of tfms) {
        const r = await this.resolveProject(p, tfm, p.packages, flowed);
        for (const g of r.gaps) gaps.add(g);
        for (const pkg of r.packages) {
          const k = `${pkg.manifestPath}\0${normalizeNuGetId(pkg.name)}\0${pkg.version.toLowerCase()}`;
          const prev = out.get(k);
          if (!prev) out.set(k, pkg);
          else {
            prev.direct ||= pkg.direct;
            if (pkg.scope === 'runtime') prev.scope = 'runtime';
          }
        }
      }
      // Unpinned direct references (floating / intervals) are listed with their range; matching skips them.
      for (const d of p.packages) if (!d.version) gaps.add(`${p.path}: ${d.name} "${d.constraint}" is not pinned; its version is unknown without a restore`);
    }
    const packages = [...out.values()].sort((a, b) => cmpStr(a.manifestPath, b.manifestPath) || cmpStr(normalizeNuGetId(a.name), normalizeNuGetId(b.name)) || cmpStr(a.version, b.version));
    return { packages, gaps: [...gaps].sort() };
  }
}

const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** NETStandard.Library is referenced implicitly by .NET Standard 1.x/2.0 projects. */
function implicitReference(tfm: string): { name: string; version: string } | null {
  const f = parseFramework(tfm);
  if (f.family !== 'netstandard') return null;
  if (cmpVer(f.version, [2, 0]) === 0) return { name: 'NETStandard.Library', version: '2.0.3' };
  if (cmpVer(f.version, [2, 0]) < 0) return { name: 'NETStandard.Library', version: '1.6.1' };
  return null;
}

/**
 * Packages pruned for a project and framework (NuGet.targets: RestoreEnablePackagePruning defaults to true for
 * .NETCoreApp >= 10.0 with SDK analysis level >= 10.0.100). A global.json pinning an older SDK turns it off.
 */
function pruneSet(project: { sdk?: string; frameworkReferences?: string[]; sdkVersion?: string }, tfm: string): ReadonlyMap<string, string> | null {
  const f = parseFramework(tfm);
  if (f.family !== 'netcoreapp' || cmpVer(f.version, [10, 0]) < 0) return null;
  const sdkMajor = project.sdkVersion ? Number.parseInt(project.sdkVersion, 10) : Infinity;
  if (!(sdkMajor >= 10)) return null;
  const web = /^Microsoft\.NET\.Sdk\.Web$/i.test(project.sdk ?? '')
    || (project.frameworkReferences ?? []).some((r) => r.toLowerCase() === 'microsoft.aspnetcore.app');
  if (!web) return PRUNE_NETCORE_APP_10;
  return new Map([...PRUNE_NETCORE_APP_10, ...PRUNE_ASPNETCORE_APP_10]);
}

/** Packages flowing in through ProjectReference (transitively), excluding PrivateAssets=all. */
function referencedPackages(p: NuGetProject, byPath: Map<string, NuGetProject>): NuGetDirectPackage[] {
  const seen = new Set<string>([p.path]);
  const out: NuGetDirectPackage[] = [];
  const stack = [...p.projectReferences];
  while (stack.length) {
    const ref = stack.pop()!;
    if (seen.has(ref)) continue;
    seen.add(ref);
    const rp = byPath.get(ref);
    if (!rp) continue;
    for (const d of rp.packages) if (!d.privateAssetsAll) out.push(d);
    stack.push(...rp.projectReferences);
  }
  return out;
}
