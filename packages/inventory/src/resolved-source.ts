/**
 * The resolved inventory source. Builds without a lockfile (requirements.txt / pyproject without a lock, Maven,
 * Gradle without gradle.lockfile) are resolved by the real resolver in a locked-down sandbox, or estimated from
 * deps.dev, through an injected port (@cvecatcher/resolver-sandbox createTieredResolver; a fake in tests). This module
 * merges those packages into the reader SBOM:
 *
 *  - Locked always wins: a PyPI package the readers found with an exact version (lockfile or `==` pin) is kept.
 *  - A reader version that is only a range / unresolved is replaced by the resolved one.
 *  - Maven/Gradle builds planned here have no lockfile, so their reader versions come from static resolution: a
 *    'resolved' (sandbox) version replaces them; an 'estimated' one never does.
 *  - Packages the readers did not see are added (direct=false unless the resolver says direct).
 *  - Every resolved/estimated package is labelled (`versionSource`, contract-change request: Asset has no such field
 *    yet) and every unit that could not be resolved becomes a named `resolution-failed` gap with the reason.
 *
 * Off by default: the integrator wires ResolvedInventorySource around the repo source behind a per-workspace flag.
 * inventory does not depend on resolver-sandbox: the port is structural (same shape as its DependencyResolutionPort).
 * Never logs file content, package names or paths (counts only).
 */
import { isTestFixturePath } from './test-fixtures.js';
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { assetId, type Asset, type CoverageGap, type Ecosystem, type GitHubClient, type InventorySource, type Sbom, type Target, type TenantContext } from '@cvecatcher/contracts';
import { isDependencyFile } from './dependency-files.js';
import { DEFAULT_SKIP_DIRS, purlFor } from './reconcile.js';

/** How certain a version is (docs/security/resolver-sandbox.md "Labels"). */
export type ResolutionLabel = 'locked' | 'resolved' | 'estimated';

/**
 * An Asset with its version source. TODO(WP-131 contract-change request): move `versionSource` onto Asset in
 * @cvecatcher/contracts; until then it rides along as an extra field (stores that serialise the whole Asset keep it).
 */
export type LabelledAsset = Asset & { versionSource?: ResolutionLabel };

export interface ResolutionUnitLike {
  tool: 'pip' | 'maven' | 'gradle';
  root: string;
  manifest: string;
}

export interface ResolvedPackageLike {
  ecosystem: 'pypi' | 'maven';
  name: string;
  version: string;
  purl: string;
  direct: boolean;
  scope: 'runtime' | 'development';
  configurations?: string[];
  manifestPath: string;
  introducedBy?: string[][];
}

export type ResolutionOutcomeLike =
  | { unit: ResolutionUnitLike; status: 'resolved'; label: 'resolved' | 'estimated'; tool: string; packages: ResolvedPackageLike[]; notes: string[] }
  | { unit: ResolutionUnitLike; status: 'failed'; reason: string; detail: string };

/** Structural port of @cvecatcher/resolver-sandbox DependencyResolutionPort. */
export interface ResolvedDependenciesPort {
  resolveAll(ctx: TenantContext, files: readonly { path: string; content: string }[]): Promise<ResolutionOutcomeLike[]>;
}

export interface ResolvedMergeStats {
  units: number;
  resolvedUnits: number;
  estimatedUnits: number;
  failedUnits: number;
  added: number;
  replaced: number;
  keptLocked: number;
}

const TOOL_NAME: Record<ResolutionUnitLike['tool'], string> = { pip: 'Python (uv / pip)', maven: 'Maven', gradle: 'Gradle' };
const ecoOf = (tool: ResolutionUnitLike['tool']): Ecosystem => (tool === 'pip' ? 'pypi' : 'maven');
const keyName = (eco: Ecosystem | undefined, name: string) => (eco === 'pypi' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name);
const within = (root: string, p: string | undefined) => p !== undefined && (root === '' || p === root || p.startsWith(`${root}/`));
const isExact = (a: Asset) => a.versionStatus === undefined || a.versionStatus === 'exact';

function gapFor(o: Extract<ResolutionOutcomeLike, { status: 'failed' }>): CoverageGap {
  const what = `${TOOL_NAME[o.unit.tool]} build ${o.unit.manifest} has no lockfile and could not be resolved`;
  const detail = o.reason === 'disabled' ? `${what}: ${o.detail}; its transitive dependencies are missing` : `${what} (${o.reason}: ${o.detail}); its transitive dependencies are missing`;
  return { kind: 'resolution-failed', path: o.unit.manifest, ecosystem: ecoOf(o.unit.tool), count: 1, detail };
}

/**
 * Merges resolver outcomes into a reader SBOM (rules in the module comment). Pure and deterministic: components and
 * gaps are sorted, asset ids come from contracts.assetId.
 */
export function mergeResolvedInventory(sbom: Sbom, outcomes: readonly ResolutionOutcomeLike[]): { sbom: Sbom; stats: ResolvedMergeStats } {
  const stats: ResolvedMergeStats = { units: outcomes.length, resolvedUnits: 0, estimatedUnits: 0, failedUnits: 0, added: 0, replaced: 0, keptLocked: 0 };
  let components: LabelledAsset[] = [...sbom.components];
  const gaps: CoverageGap[] = [];

  for (const o of [...outcomes].sort((a, b) => (a.unit.manifest < b.unit.manifest ? -1 : a.unit.manifest > b.unit.manifest ? 1 : 0))) {
    if (o.status === 'failed') {
      stats.failedUnits++;
      gaps.push(gapFor(o));
      continue;
    }
    if (o.label === 'resolved') stats.resolvedUnits++;
    else stats.estimatedUnits++;
    const eco = ecoOf(o.unit.tool);
    // Reader assets of this build, by package name.
    const inUnit = new Map<string, number[]>();
    components.forEach((a, i) => {
      if (a.ecosystem !== eco || !within(o.unit.root, a.location.manifestPath)) return;
      const k = keyName(eco, a.name);
      inUnit.set(k, [...(inUnit.get(k) ?? []), i]);
    });
    const drop = new Set<number>();
    const additions: LabelledAsset[] = [];
    for (const p of o.packages) {
      const purl = purlFor(eco, p.name, p.version) ?? p.purl;
      const existing = inUnit.get(keyName(eco, p.name)) ?? [];
      const locked = existing.filter((i) => isExact(components[i] as Asset) && (eco === 'pypi' || o.label === 'estimated' || (components[i] as LabelledAsset).versionSource === 'locked'));
      if (locked.length) {
        stats.keptLocked++;
        continue;
      }
      const replaced = existing.filter((i) => !drop.has(i));
      for (const i of replaced) drop.add(i);
      if (replaced.length) stats.replaced++;
      else stats.added++;
      const prev = replaced.length ? (components[replaced[0] as number] as Asset) : undefined;
      const manifestPath = prev?.location.manifestPath ?? p.manifestPath;
      const location: Asset['location'] = {
        ...(prev?.location ?? {}),
        targetId: sbom.targetId,
        manifestPath,
        direct: prev?.location.direct || p.direct,
        scope: p.scope === 'development' && prev?.location.scope !== 'runtime' ? 'development' : 'runtime',
      };
      if (p.configurations?.length) location.configuration = p.configurations.join(',');
      if (!location.direct && p.introducedBy?.length) location.introducedBy = p.introducedBy;
      else delete location.introducedBy;
      additions.push({
        id: assetId(sbom.tenantId, sbom.targetId, manifestPath, purl),
        tenantId: sbom.tenantId,
        kind: 'package',
        purl,
        ecosystem: eco,
        name: p.name,
        version: p.version,
        location,
        versionStatus: 'exact',
        versionSource: o.label,
      });
    }
    // The same package can be reported for several modules: keep one asset per id.
    const seen = new Set<string>();
    components = [...components.filter((_, i) => !drop.has(i)), ...additions].filter((a) => !seen.has(a.id) && seen.add(a.id) !== undefined);
    for (const n of o.notes.filter((n) => !n.startsWith('sandbox:')))
      gaps.push({ kind: 'resolution-failed', path: o.unit.manifest, ecosystem: eco, count: 1, detail: `${TOOL_NAME[o.unit.tool]} build ${o.unit.manifest} resolved partially: ${n}` });
  }

  components.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const allGaps = [...(sbom.gaps ?? []), ...gaps].sort((a, b) => (a.detail < b.detail ? -1 : a.detail > b.detail ? 1 : 0));
  const coverageGaps = [...new Set([...(sbom.coverageGaps ?? []), ...gaps.map((g) => g.detail)])].sort();
  return { sbom: { ...sbom, components, ...(allGaps.length ? { gaps: allGaps } : {}), ...(coverageGaps.length ? { coverageGaps } : {}) }, stats };
}

/** Convention-plugin sources Gradle compiles to configure a build (not in the WP-73 dependency-file set). */
export const CONVENTION_PLUGIN_SOURCE = /(^|\/)(buildSrc|build-logic)\/(.+\/)?src\/main\/(kotlin|groovy|java)\/.+\.(kt|kts|groovy|java)$/;

/**
 * Paths the resolver may read: the WP-73 dependency files. Convention-plugin sources are source code ("we read
 * dependency files only"), so they are added only with `conventionPlugins: true`, a separate opt-in (integrator, wave 23).
 */
export const isResolutionInput = (path: string, o: { conventionPlugins?: boolean } = {}): boolean =>
  isDependencyFile(path) || (o.conventionPlugins === true && CONVENTION_PLUGIN_SOURCE.test(path));

export interface ReadInputsOptions {
  maxFileBytes?: number;
  maxTotalBytes?: number;
  maxFiles?: number;
  /** Also read buildSrc / build-logic convention-plugin sources (source code; default off). */
  conventionPlugins?: boolean;
}

/**
 * The resolution inputs under a checkout directory (a dependency-file checkout or a full one), repo-relative paths,
 * sorted. Symlinks are not followed; files over the size cap are skipped (the sandbox refuses oversized units anyway).
 */
export async function readResolutionInputs(dir: string, o: ReadInputsOptions = {}): Promise<{ path: string; content: string }[]> {
  const maxFile = o.maxFileBytes ?? 2 * 1024 * 1024;
  const maxTotal = o.maxTotalBytes ?? 32 * 1024 * 1024;
  const maxFiles = o.maxFiles ?? 10_000;
  const out: { path: string; content: string }[] = [];
  let total = 0;
  const walk = async (d: string): Promise<void> => {
    const entries = await readdir(d, { withFileTypes: true }).catch(() => []);
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (out.length >= maxFiles || total >= maxTotal) return;
      const full = join(d, e.name);
      if (e.isDirectory()) {
        if (!DEFAULT_SKIP_DIRS.has(e.name) && e.name !== 'build') await walk(full);
        continue;
      }
      if (!e.isFile()) continue;
      const rel = relative(dir, full).split(sep).join('/');
      if (!isResolutionInput(rel, o)) continue;
      const st = await stat(full);
      if (st.size > maxFile || total + st.size > maxTotal) continue;
      total += st.size;
      out.push({ path: rel, content: await readFile(full, 'utf8') });
    }
  };
  await walk(dir);
  return out;
}

/** Resolves a checkout's unlocked builds through the port and merges the result into `sbom`. Never throws for the port. */
export async function applyResolvedInventory(ctx: TenantContext, sbom: Sbom, checkoutDir: string, port: ResolvedDependenciesPort, o: { conventionPlugins?: boolean } = {}): Promise<{ sbom: Sbom; stats: ResolvedMergeStats }> {
  const files = await readResolutionInputs(checkoutDir, o);
  let outcomes: ResolutionOutcomeLike[];
  try {
    outcomes = await port.resolveAll(ctx, files);
  } catch {
    ctx.logger.warn('resolved inventory: resolution port failed; inventory unchanged apart from a gap');
    const gap: CoverageGap = { kind: 'resolution-failed', count: 1, detail: 'builds without a lockfile could not be resolved (the resolver is unavailable); their transitive dependencies may be missing' };
    return {
      sbom: { ...sbom, gaps: [...(sbom.gaps ?? []), gap], coverageGaps: [...new Set([...(sbom.coverageGaps ?? []), gap.detail])].sort() },
      stats: { units: 0, resolvedUnits: 0, estimatedUnits: 0, failedUnits: 1, added: 0, replaced: 0, keptLocked: 0 },
    };
  }
  const merged = mergeResolvedInventory(sbom, outcomes);
  ctx.logger.info('resolved inventory merged', { inputFiles: files.length, ...merged.stats });
  return merged;
}

export interface ResolvedInventorySourceDeps {
  /** The reader / cdxgen repo source whose SBOM is completed. */
  inner: InventorySource;
  port: ResolvedDependenciesPort;
  github: GitHubClient;
  /** Per-workspace opt-in (default: off for everyone). */
  enabled?: (ctx: TenantContext, target: Target) => boolean | Promise<boolean>;
  /** Also fetch and send convention-plugin sources (source code). A second, explicit opt-in; default off. */
  conventionPlugins?: boolean;
}

/**
 * Decorator around the repo InventorySource (same key): runs the inner source, then, when enabled for the workspace,
 * fetches the resolution inputs at the SBOM's revision (dependency files only when the client offers checkoutFiles)
 * and merges the resolved packages. An unchanged SBOM (`previous` returned) is returned as is.
 */
export class ResolvedInventorySource implements InventorySource {
  readonly key: InventorySource['key'];
  constructor(private readonly deps: ResolvedInventorySourceDeps) {
    this.key = deps.inner.key;
  }

  supports(target: Target): boolean {
    return this.deps.inner.supports(target);
  }

  async generateSbom(ctx: TenantContext, target: Target, opts?: { previous?: Sbom | null; includeTestFixtures?: boolean }): Promise<Sbom> {
    const sbom = await this.deps.inner.generateSbom(ctx, target, opts);
    if (target.kind !== 'repo' || (opts?.previous && sbom.id === opts.previous.id)) return sbom;
    if (!(await (this.deps.enabled?.(ctx, target) ?? false))) return sbom;
    const ref = sbom.sourceRevision || target.defaultBranch || 'HEAD';
    const gh = this.deps.github;
    // Dependency files only: a client without checkoutFiles would need a full (source) checkout, so it is skipped.
    if (!gh.checkoutFiles) {
      ctx.logger.warn('resolver sandbox skipped: the Git client cannot fetch dependency files only', { target_id: target.id });
      return sbom;
    }
    const pick = { conventionPlugins: this.deps.conventionPlugins === true };
    // Test fixtures are left out before fetching here too (the inner source already skipped and reported them).
    const skipFixtures = opts?.includeTestFixtures !== true;
    const co = await gh.checkoutFiles(ctx, target.ref, ref, (p) => isResolutionInput(p, pick) && !(skipFixtures && isTestFixturePath(p)));
    try {
      return (await applyResolvedInventory(ctx, sbom, co.path, this.deps.port, pick)).sbom;
    } finally {
      await co.cleanup();
    }
  }
}
