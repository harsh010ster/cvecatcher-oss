/**
 * WP-77 fake world: N AFFECTED findings spread over P npm packages (default 1,000 over 50), one advisory per package
 * (affected < 1.1.0), and a registry that counts lookups. A package has no fix until `registry.publish()`.
 */
import type {
  Advisory,
  EcosystemAdapter,
  Finding,
  FindingState,
  FixCandidate,
  ManifestDeclaration,
  PackageVersion,
  Product,
  TenantContext,
} from '@cvecatcher/contracts';
import { findingId } from '@cvecatcher/contracts';
import {
  InMemoryAdvisoryStore,
  InMemoryAuditLog,
  InMemoryFindingRepository,
  SimpleSemverScheme,
  StubReleaseRiskClassifier,
  sampleAsset,
  sampleFinding,
  tenantContext,
} from '@cvecatcher/contracts/fakes';
import type { NotificationEvent } from '@cvecatcher/contracts';
import { createWatchActivities, type PagedWatchingFinder, type WatchActivityDeps } from '../src/index.js';

export const T = 't-acme';
export const NOW = '2026-01-01T00:00:00.000Z';
export const pkgName = (i: number) => `pkg-${String(i).padStart(2, '0')}`;

/** A registry adapter that, like the real ones, resolves minimalSafeUpgrade through `this.listVersions`. */
export class CountingRegistry implements EcosystemAdapter {
  readonly key = 'npm' as const;
  readonly lookups = new Map<string, number>();
  private readonly versions = new Map<string, PackageVersion[]>();
  private readonly scheme = new SimpleSemverScheme('npm');
  constructor(packages: string[]) {
    for (const p of packages) this.versions.set(p, [{ version: '1.0.0' }]);
  }
  publish(pkg: string, version = '1.1.0') {
    this.versions.get(pkg)!.push({ version });
  }
  /** Total lookups (all packages), or for one package. */
  count(pkg?: string): number {
    return pkg ? (this.lookups.get(pkg) ?? 0) : [...this.lookups.values()].reduce((a, b) => a + b, 0);
  }
  parseManifest(): ManifestDeclaration[] {
    return [];
  }
  async listVersions(name: string): Promise<PackageVersion[]> {
    this.lookups.set(name, (this.lookups.get(name) ?? 0) + 1);
    return structuredClone(this.versions.get(name) ?? []);
  }
  async releaseNotes() {
    return '';
  }
  async minimalSafeUpgrade(i: { packageName: string; currentVersion: string; constraint?: string; advisory: Advisory; otherAdvisories: Advisory[]; now: string }): Promise<FixCandidate | null> {
    const ranges = i.advisory.affected.filter((r) => r.packageName === i.packageName);
    const fixed = (await this.listVersions(i.packageName))
      .map((v) => v.version)
      .filter((v) => this.scheme.compare(v, i.currentVersion) > 0 && !ranges.some((r) => this.scheme.isAffected(v, r)))
      .sort((a, b) => this.scheme.compare(a, b));
    if (!fixed.length) return null;
    const target = fixed[0]!;
    return {
      currentVersion: i.currentVersion, targetVersion: target, bump: this.scheme.bumpType(i.currentVersion, target), fixedVersions: fixed,
      remainingAdvisories: [], withinConstraint: true, foundAt: i.now,
    };
  }
}

/** The contracts fake plus keyset paging (like PgFindingRepository), recording page sizes. */
export class PagedFindingRepository extends InMemoryFindingRepository implements PagedWatchingFinder {
  readonly pages: number[] = [];
  async findWatchingPage(ctx: TenantContext, q: { ecosystem: Finding['asset']['ecosystem'] & string; packageName: string; states?: FindingState[] }, opts: { limit?: number; cursor?: string } = {}) {
    const states = q.states ?? ['AFFECTED', 'FIX_AVAILABLE'];
    const all = (await this.findWatching(ctx, q)).filter((f) => states.includes(f.state)).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const start = opts.cursor ? all.findIndex((f) => f.id > opts.cursor!) : 0;
    const limit = opts.limit ?? 100;
    const items = start < 0 ? [] : all.slice(start, start + limit);
    this.pages.push(items.length);
    const more = start >= 0 && start + limit < all.length;
    return { items, cursor: more ? items.at(-1)!.id : null };
  }
}

export interface PackageWatchWorld {
  findings: PagedFindingRepository | InMemoryFindingRepository;
  advisories: InMemoryAdvisoryStore;
  registry: CountingRegistry;
  audit: InMemoryAuditLog;
  notifications: NotificationEvent[];
  entitlements: Set<Product>;
  ctx: TenantContext;
  /** Finding ids per package name. */
  byPackage: Map<string, string[]>;
  deps: WatchActivityDeps;
  watch: ReturnType<typeof createWatchActivities>;
  /** Watch + platform + notify activities for a worker. */
  activities: Record<string, (...args: never[]) => Promise<unknown>>;
  /** Count of every activity call by name. */
  calls: Map<string, number>;
}

export async function packageWatchWorld(opts: { findings?: number; packages?: number; paged?: boolean; products?: Product[]; deps?: Partial<WatchActivityDeps> } = {}): Promise<PackageWatchWorld> {
  const n = opts.findings ?? 1000;
  const p = opts.packages ?? 50;
  const names = Array.from({ length: p }, (_, i) => pkgName(i));
  const findings = opts.paged === false ? new InMemoryFindingRepository() : new PagedFindingRepository();
  const advisories = new InMemoryAdvisoryStore();
  const registry = new CountingRegistry(names);
  const ctx = tenantContext(T);
  await advisories.upsert(names.map((name, i): Advisory => ({
    id: `CVE-2026-${String(1000 + i)}`, aliases: [], sources: ['osv'], summary: `${name} vuln`, published: NOW, modified: NOW, cvss: [], references: [],
    affected: [{ ecosystem: 'npm', packageName: name, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.1.0' }] }] }],
  })));
  const byPackage = new Map<string, string[]>();
  for (let i = 0; i < n; i++) {
    const name = names[i % p]!;
    const targetId = `tgt-${String(i).padStart(4, '0')}`;
    const asset = sampleAsset(name, '1.0.0', 'npm', { location: { targetId, manifestPath: 'package.json', direct: true } });
    const advisoryId = `CVE-2026-${String(1000 + (i % p))}`;
    const id = findingId(T, advisoryId, asset.id, 'payments');
    const f: Finding = { ...sampleFinding(asset), id, advisoryId, aliases: [], targetRef: `acme/${targetId}`, state: 'NEW' };
    await findings.upsert(ctx, f);
    await findings.transition(ctx, id, 'AFFECTED', { updatedAt: NOW });
    byPackage.set(name, [...(byPackage.get(name) ?? []), id].sort());
  }
  const audit = new InMemoryAuditLog();
  const notifications: NotificationEvent[] = [];
  const entitlements = new Set<Product>(opts.products ?? ['detect', 'watch', 'fix']);
  const deps: WatchActivityDeps = {
    findings, advisories, ecosystems: [registry], releaseRisk: new StubReleaseRiskClassifier(), context: async (t) => tenantContext(t), ...opts.deps,
  };
  const watch = createWatchActivities(deps);
  const calls = new Map<string, number>();
  const counted = <A extends unknown[], R>(name: string, fn: (...a: A) => Promise<R>) => async (...a: A): Promise<R> => {
    calls.set(name, (calls.get(name) ?? 0) + 1);
    return fn(...a);
  };
  const activities = {
    watchedPackages: counted('watchedPackages', (t: string) => watch.watchedPackages!(t)),
    checkPackageFixes: counted('checkPackageFixes', (t: string, pkg: { ecosystem: 'npm'; packageName: string }, at: string) => watch.checkPackageFixes!(t, pkg, at)),
    checkFixAvailability: counted('checkFixAvailability', watch.checkFixAvailability),
    classifyReleaseRisk: counted('classifyReleaseRisk', watch.classifyReleaseRisk),
    hasEntitlement: counted('hasEntitlement', async (_t: string, product: Product) => entitlements.has(product)),
    getFinding: counted('getFinding', (t: string, id: string) => findings.get(tenantContext(t), id)),
    upsertFinding: counted('upsertFinding', (t: string, f: Finding) => findings.upsert(tenantContext(t), f)),
    transitionFinding: counted('transitionFinding', (t: string, id: string, to: FindingState, patch?: Partial<Finding>) => findings.transition(tenantContext(t), id, to, patch)),
    audit: counted('audit', async (t: string, action: string, subject: { type: string; id: string }, data: Record<string, unknown>, actor?: { type: 'system' | 'ai' | 'human'; ref: string }) => {
      await audit.append({ tenantId: t, actor: actor ?? { type: 'system', ref: 'test' }, action, subject, data });
    }),
    notifyOwner: counted('notifyOwner', async (_t: string, ev: NotificationEvent) => {
      notifications.push(ev);
      return { sent: true };
    }),
  } as Record<string, (...args: never[]) => Promise<unknown>>;
  return { findings, advisories, registry, audit, notifications, entitlements, ctx, byPackage, deps, watch, activities, calls };
}

export async function statesOf(w: PackageWatchWorld, ids: readonly string[]): Promise<FindingState[]> {
  return Promise.all(ids.map(async (id) => (await w.findings.get(w.ctx, id))!.state));
}
