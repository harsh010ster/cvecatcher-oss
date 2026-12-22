/**
 * WP-75 test helpers: a seeded random world on top of testkit's buildFakeWorld (targets with SBOMs drawn from a pool
 * covering every way the matcher identifies a package: npm/PyPI name normalisation, Maven, Go, Debian binary ->
 * source package, CPE with vendor:product aliases, purl-only advisory entries), InventoryDelta computation, and the
 * OLD (every target / every asset) and NEW (targetsAffectedBy / matchDeltaPage) detect steps over the real detect
 * activities (createDetectActivities, DefaultMatcher).
 */
import { assetId, type Target, type Advisory, type AffectedRange, type Asset, type InventoryDelta, type Sbom } from '@cvecatcher/contracts';
import { InMemoryInventoryDeltaRepository } from '@cvecatcher/contracts/fakes';
import { cpePackageKey, packageKeyString, type AdvisoryStore, type SbomRepository } from '@cvecatcher/contracts';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { buildFakeWorld, type FakeWorld } from '@cvecatcher/testkit';
// The real package -> targets index (this WP's PgSbomRepository). @cvecatcher/inventory is not a dependency of
// detect (package.json is outside WP-75's paths), so the test reaches it by path; production wiring passes it in.
import { INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository } from '../../../packages/inventory/src/store.js';
import { createDetectActivities } from '../src/index.js';
import type { IncrementalDetectActivities } from '../src/workflows/signals.js';
import { advisoryPackageKeys } from '../src/activities/affected.js';
import { depsFromWorld } from './helpers.js';

export const T = 't-acme';

/** mulberry32: small seeded PRNG (tests must be reproducible). */
export function rng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (n: number) => Math.floor(next() * n),
    pick: <X>(xs: readonly X[]): X => xs[Math.floor(next() * xs.length)]!,
    chance: (p: number) => next() < p,
  };
}
export type Rng = ReturnType<typeof rng>;

const D12 = { name: 'debian', version: '12' };

/** A package of the pool: how an asset looks at a version, and how advisories name it. */
interface PoolPackage {
  key: string;
  manifestPath: string;
  versions: string[];
  asset(version: string): Omit<Asset, 'id' | 'tenantId' | 'location'>;
  /** Affected entries naming this package (one is picked per advisory), without ranges. */
  names: Omit<AffectedRange, 'ranges'>[];
  rangeType: 'SEMVER' | 'ECOSYSTEM';
}

export const POOL: PoolPackage[] = [
  {
    key: 'lodash', manifestPath: 'package-lock.json', versions: ['4.17.15', '4.17.20', '4.17.21'], rangeType: 'SEMVER',
    asset: (v) => ({ kind: 'package', ecosystem: 'npm', name: 'lodash', version: v, purl: `pkg:npm/lodash@${v}` }),
    names: [{ ecosystem: 'npm', packageName: 'lodash' }, { purl: 'pkg:npm/lodash' }],
  },
  {
    key: 'express', manifestPath: 'package-lock.json', versions: ['4.17.0', '4.18.2', '4.19.2'], rangeType: 'SEMVER',
    asset: (v) => ({ kind: 'package', ecosystem: 'npm', name: 'express', version: v, purl: `pkg:npm/express@${v}` }),
    names: [{ ecosystem: 'npm', packageName: 'Express' }],
  },
  {
    key: '@acme/util', manifestPath: 'web/package-lock.json', versions: ['1.0.0', '1.1.0', '2.0.0'], rangeType: 'SEMVER',
    asset: (v) => ({ kind: 'package', ecosystem: 'npm', name: '@acme/util', version: v, purl: `pkg:npm/%40acme/util@${v}` }),
    names: [{ ecosystem: 'npm', packageName: '@acme/util' }, { purl: 'pkg:npm/%40acme/util' }],
  },
  {
    key: 'django', manifestPath: 'requirements.txt', versions: ['4.2.0', '4.2.8', '5.0.1'], rangeType: 'ECOSYSTEM',
    asset: (v) => ({ kind: 'package', ecosystem: 'pypi', name: 'Django', version: v, purl: `pkg:pypi/django@${v}` }),
    names: [{ ecosystem: 'pypi', packageName: 'django' }],
  },
  {
    key: 'zope', manifestPath: 'requirements.txt', versions: ['5.0', '6.0', '6.1'], rangeType: 'ECOSYSTEM',
    asset: (v) => ({ kind: 'package', ecosystem: 'pypi', name: 'zope.interface', version: v, purl: `pkg:pypi/zope.interface@${v}` }),
    names: [{ ecosystem: 'pypi', packageName: 'Zope_Interface' }],
  },
  {
    key: 'log4j', manifestPath: 'pom.xml', versions: ['2.14.1', '2.17.1', '2.20.0'], rangeType: 'ECOSYSTEM',
    asset: (v) => ({ kind: 'package', ecosystem: 'maven', name: 'org.apache.logging.log4j:log4j-core', version: v, purl: `pkg:maven/org.apache.logging.log4j/log4j-core@${v}` }),
    names: [{ ecosystem: 'maven', packageName: 'org.apache.logging.log4j:log4j-core' }, { purl: 'pkg:maven/org.apache.logging.log4j/log4j-core' }],
  },
  {
    key: 'gin', manifestPath: 'go.mod', versions: ['v1.9.0', 'v1.9.1', 'v1.10.0'], rangeType: 'SEMVER',
    asset: (v) => ({ kind: 'package', ecosystem: 'go', name: 'github.com/gin-gonic/gin', version: v, purl: `pkg:golang/github.com/gin-gonic/gin@${v}` }),
    names: [{ ecosystem: 'go', packageName: 'github.com/gin-gonic/gin' }],
  },
  {
    key: 'libssl3', manifestPath: 'var/lib/dpkg/status', versions: ['3.0.11-1~deb12u1', '3.0.11-1~deb12u2', '3.0.13-1~deb12u1'], rangeType: 'ECOSYSTEM',
    asset: (v) => ({
      kind: 'package', ecosystem: 'deb', name: 'libssl3', version: v, distro: D12,
      purl: `pkg:deb/debian/libssl3@${encodeURIComponent(v)}?arch=amd64&upstream=openssl&distro=debian-12`,
    }),
    names: [{ ecosystem: 'deb', packageName: 'openssl', distro: D12 }, { ecosystem: 'deb', packageName: 'libssl3', distro: D12 }],
  },
  {
    key: 'libcurl4', manifestPath: 'var/lib/dpkg/status', versions: ['7.88.1-10+deb12u4', '7.88.1-10+deb12u5', '7.88.1-10+deb12u7'], rangeType: 'ECOSYSTEM',
    asset: (v) => ({
      kind: 'package', ecosystem: 'deb', name: 'libcurl4', version: v, distro: D12,
      purl: `pkg:deb/debian/libcurl4@${encodeURIComponent(v)}?arch=amd64&upstream=curl&distro=debian-12`,
    }),
    names: [{ ecosystem: 'deb', packageName: 'curl', distro: D12 }],
  },
  {
    key: 'curl-bin', manifestPath: 'vendor/curl', versions: ['8.4.0', '8.5.0', '8.6.0'], rangeType: 'ECOSYSTEM',
    asset: (v) => ({ kind: 'appliance', name: 'curl', version: v, cpe: `cpe:2.3:a:haxx:curl:${v}:*:*:*:*:*:*:*` }),
    // NVD files library bugs under libcurl: matched through the haxx:curl <-> haxx:libcurl alias.
    names: [{ cpe: 'cpe:2.3:a:haxx:libcurl:*:*:*:*:*:*:*:*' }, { cpe: 'cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*' }],
  },
  {
    key: 'openssl-bin', manifestPath: 'vendor/openssl', versions: ['3.0.11', '3.1.4', '3.2.0'], rangeType: 'ECOSYSTEM',
    asset: (v) => ({ kind: 'appliance', name: 'openssl', version: v, cpe: `cpe:2.3:a:openssl:openssl:${v}:*:*:*:*:*:*:*` }),
    names: [{ cpe: 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*' }],
  },
];

/** Asset of a pool package at a version in a target. */
export function poolAsset(p: PoolPackage, version: string, targetId: string, tenantId = T): Asset {
  const a = p.asset(version);
  return { ...a, id: assetId(tenantId, targetId, p.manifestPath, a.purl ?? a.cpe!), tenantId, location: { targetId, manifestPath: p.manifestPath, direct: true } };
}

/** InventoryDelta between two component lists (compared by manifestPath, ecosystem, name), sorted. */
export function computeDelta(id: string, before: Sbom | null, after: Sbom): InventoryDelta {
  const key = (a: Asset) => `${a.location.manifestPath ?? ''}\u0000${a.ecosystem ?? ''}\u0000${a.name}`;
  const prev = new Map((before?.components ?? []).map((a) => [key(a), a] as const));
  const next = new Map(after.components.map((a) => [key(a), a] as const));
  const added: Asset[] = [], removed: Asset[] = [], changed: InventoryDelta['changed'] = [];
  for (const [k, a] of next) {
    const b = prev.get(k);
    if (!b) added.push(a);
    else if (b.id !== a.id) changed.push({ before: b, after: a });
  }
  for (const [k, b] of prev) if (!next.has(k)) removed.push(b);
  return {
    id, tenantId: after.tenantId, targetId: after.targetId, fromSbomId: before?.id ?? null, toSbomId: after.id,
    fromRevision: before?.sourceRevision ?? null, toRevision: after.sourceRevision, createdAt: after.generatedAt, added, removed, changed,
  };
}

/** A random advisory over the pool (sometimes with two entries, sometimes withdrawn). */
export function randomAdvisory(r: Rng, id: string, modified: string): Advisory {
  const entries: AffectedRange[] = [];
  for (let i = 0, n = r.chance(0.25) ? 2 : 1; i < n; i++) {
    const p = r.pick(POOL);
    const fixedAt = r.int(p.versions.length + 1); // == length: no fix
    const events = fixedAt < p.versions.length ? [{ introduced: '0' }, { fixed: p.versions[fixedAt]! }] : [{ introduced: '0' }];
    entries.push({ ...r.pick(p.names), ranges: [{ type: p.rangeType, events }] });
  }
  return {
    id, aliases: [], sources: ['osv'], summary: id, published: modified, modified, cvss: [{ version: '3.1', score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' }],
    affected: entries, references: [], ...(r.chance(0.05) ? { withdrawn: modified } : {}),
  };
}

/** Random component list for a target: a subset of the pool at random versions. */
export function randomComponents(r: Rng, targetId: string, density = 0.4): Asset[] {
  return POOL.filter(() => r.chance(density)).map((p) => poolAsset(p, r.pick(p.versions), targetId));
}

/** A SBOM change: add, drop or re-version a few packages (always changes something). */
export function mutateComponents(r: Rng, current: readonly Asset[], targetId: string): Asset[] {
  const byKey = new Map(current.map((a) => [POOL.find((p) => p.manifestPath === a.location.manifestPath && p.asset(a.version).name === a.name)!.key, a] as const));
  for (let i = 0, n = 1 + r.int(3); i < n; i++) {
    const p = r.pick(POOL);
    const roll = r.next();
    if (byKey.has(p.key) && roll < 0.3) byKey.delete(p.key);
    else byKey.set(p.key, poolAsset(p, r.pick(p.versions), targetId));
  }
  return [...byKey.values()];
}

export interface IncrementalWorld {
  world: FakeWorld;
  /** The advisory store detect reads. */
  advisories: AdvisoryStore;
  /** The SBOM repository detect reads (PGlite PgSbomRepository, or the contracts fake). */
  sboms: SbomRepository;
  close(): Promise<void>;
  activities: ReturnType<typeof createDetectActivities>;
  deltas: InMemoryInventoryDeltaRepository;
  targetIds: string[];
  /** Registers a target (fake world and, with the Pg index, the targets table). */
  addTarget(target: Target): Promise<void>;
  /** Stores a new SBOM for the target and its delta; returns the delta id. */
  changeSbom(targetId: string, components: Asset[]): Promise<string>;
  /** Upserts advisories (new or modified). */
  publish(advisories: Advisory[]): Promise<void>;
}

export interface IncrementalWorldOptions {
  /** Share of the pool each target uses. Default 0.4. */
  density?: number;
  /** 'pg' (default): PgSbomRepository on PGlite, the real index. 'fake': the contracts InMemorySbomRepository. */
  index?: 'pg' | 'fake';
  /**
   * 'complete' (default): AdvisoryStore.query returns every advisory the matcher could match for the queried package
   * (normalised names, purl-only entries, CPE aliases): FullRecallAdvisoryStore. 'raw': the contracts fake as is
   * (exact package_name, like PgAdvisoryStore's affected_index).
   */
  query?: 'complete' | 'raw';
}

/**
 * AdvisoryStore whose query() has the matcher's recall: an advisory is returned for a package / CPE when one of its
 * affected entries has that index key (advisoryPackageKeys: normalised name, purl, CPE + aliases). The contracts
 * fake and PgAdvisoryStore compare raw package names and ignore purl-only entries (see the PR's out-of-scope findings).
 */
export class FullRecallAdvisoryStore implements AdvisoryStore {
  constructor(private readonly inner: AdvisoryStore) {}
  upsert(a: Parameters<AdvisoryStore['upsert']>[0]) { return this.inner.upsert(a); }
  applyEnrichments(e: Parameters<AdvisoryStore['applyEnrichments']>[0]) { return this.inner.applyEnrichments(e); }
  get(id: string) { return this.inner.get(id); }
  findByAlias(alias: string) { return this.inner.findByAlias(alias); }
  listModifiedSince(since: string, limit: number) { return this.inner.listModifiedSince(since, limit); }
  headCursor() { return this.inner.headCursor(); }
  getCursor(s: Parameters<AdvisoryStore['getCursor']>[0]) { return this.inner.getCursor(s); }
  setCursor(s: Parameters<AdvisoryStore['setCursor']>[0], c: string | null) { return this.inner.setCursor(s, c); }
  async query(q: Parameters<AdvisoryStore['query']>[0]) {
    const key = 'ecosystem' in q ? packageKeyString(q.ecosystem, q.packageName) : cpePackageKey(q.cpeVendor, q.cpeProduct);
    const all = await this.inner.listModifiedSince('', Number.MAX_SAFE_INTEGER);
    return all.filter((a) => advisoryPackageKeys([{ ...a, withdrawn: undefined }]).keys.includes(key)).sort((x, y) => (x.id < y.id ? -1 : x.id > y.id ? 1 : 0));
  }
}

/** buildFakeWorld (its fixture repos stay) plus `targets` synthetic targets with random SBOMs. */
export async function buildIncrementalWorld(r: Rng, targets: number, opts: IncrementalWorldOptions = {}): Promise<IncrementalWorld> {
  const density = opts.density ?? 0.4;
  const world = await buildFakeWorld({ products: ['detect'] });
  const deltas = new InMemoryInventoryDeltaRepository();
  let db: Db | null = null;
  let sboms: SbomRepository = world.inventory.sboms;
  let pgTargets: PgTargetRepository | null = null;
  if ((opts.index ?? 'pg') === 'pg') {
    db = await createPgliteDb();
    await migrate(db, [INVENTORY_MIGRATIONS_DIR]);
    pgTargets = new PgTargetRepository(db);
    const pg = new PgSbomRepository(db);
    for (const t of await world.inventory.targets.list(world.ctx)) await pgTargets.upsert(world.ctx, t);
    for (const s of world.inventory.sbomById.values()) await pg.put(world.ctx, s);
    sboms = pg;
  }
  const advisories = (opts.query ?? 'complete') === 'complete' ? new FullRecallAdvisoryStore(world.advisories.store) : world.advisories.store;
  const activities = createDetectActivities(depsFromWorld(world, { inventoryDeltas: deltas, sboms, advisories }));
  let clock = 0;
  const changeSbom = async (targetId: string, components: Asset[]) => {
    clock++;
    const before = await sboms.latest(world.ctx, targetId);
    const sbom: Sbom = {
      id: `sbom-${targetId}-${clock}`, tenantId: T, targetId, format: 'cyclonedx-1.6', generatedAt: new Date(Date.UTC(2026, 1, 1) + clock * 1000).toISOString(),
      generator: { name: 'wp75-test', version: '0' }, sourceRevision: `rev-${clock}`, components,
    };
    await sboms.put(world.ctx, sbom);
    const delta = computeDelta(`delta-${targetId}-${clock}`, before, sbom);
    await deltas.put(world.ctx, delta);
    return delta.id;
  };
  const addTarget = async (target: Target) => {
    await world.inventory.targets.upsert(world.ctx, target);
    await pgTargets?.upsert(world.ctx, target);
  };
  const targetIds: string[] = [];
  for (let i = 0; i < targets; i++) {
    const id = `tgt-r${String(i).padStart(4, '0')}`;
    targetIds.push(id);
    await addTarget({ id, tenantId: T, kind: 'repo', ref: `acme/r${i}`, internetFacing: false, environment: 'prod' });
    await changeSbom(id, randomComponents(r, id, density));
  }
  return {
    world, sboms, advisories, addTarget, close: async () => { await db?.close(); }, activities, deltas, targetIds: [...world.repos.map((x) => x.target.id), ...targetIds].sort(), changeSbom,
    publish: async (advisories) => { await world.advisories.store.upsert(advisories); },
  };
}

/** Every candidate key ("advisory \0 asset") of a paged match, and how many pages it took. */
export async function drain(fetchPage: (after: string | null) => Promise<{ candidates: { advisoryId: string; asset: { id: string } }[]; next: string | null }>): Promise<string[]> {
  const out: string[] = [];
  let after: string | null = null;
  do {
    const p = await fetchPage(after);
    for (const c of p.candidates) out.push(`${c.advisoryId}\u0000${c.asset.id}`);
    after = p.next;
  } while (after !== null);
  return out;
}

/** Counters of one detect path. */
export interface PathStats {
  /** Target matches run (one per target per step). */
  targetMatches: number;
  /** Candidates produced (each is an owner lookup + score + lifecycle signal in the workflow). */
  candidates: number;
}

/** OLD step 1: the whole target against every advisory. */
export async function oldTargetChanged(iw: IncrementalWorld, targetId: string, found: Set<string>, stats: PathStats) {
  stats.targetMatches++;
  for (const k of await drain((after) => iw.activities.matchTargetPage(T, targetId, 'all', { after, size: 50 }))) { found.add(k); stats.candidates++; }
}
/** NEW step 1: only the delta's assets against every advisory. */
export async function newTargetChanged(iw: IncrementalWorld | { activities: IncrementalDetectActivities }, targetId: string, deltaIds: string[], found: Set<string>, stats: PathStats) {
  stats.targetMatches++;
  for (const k of await drain((after) => iw.activities.matchDeltaPage(T, targetId, deltaIds, { after, size: 50 }))) { found.add(k); stats.candidates++; }
}
/** OLD step 2: every target against the advisory page. */
export async function oldAdvisories(iw: IncrementalWorld, advisoryIds: string[], found: Set<string>, stats: PathStats) {
  for (const t of iw.targetIds) {
    stats.targetMatches++;
    for (const k of await drain((after) => iw.activities.matchTargetPage(T, t, advisoryIds, { after, size: 50 }))) { found.add(k); stats.candidates++; }
  }
}
/** NEW step 2: only targetsAffectedBy(advisories) against the advisory page. */
export async function newAdvisories(iw: IncrementalWorld, advisoryIds: string[], found: Set<string>, stats: PathStats) {
  for (const t of await iw.activities.targetsAffectedBy(T, advisoryIds)) {
    stats.targetMatches++;
    for (const k of await drain((after) => iw.activities.matchTargetPage(T, t, advisoryIds, { after, size: 50 }))) { found.add(k); stats.candidates++; }
  }
}
