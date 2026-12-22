/**
 * WP-75 activities: advisoryPackageKeys, targetsAffectedBy (package -> targets index) and matchDeltaPage (delta-only
 * matching), on testkit's fake world and the contracts fakes.
 */
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange, InventoryDelta, SbomRepository } from '@cvecatcher/contracts';
import { InMemoryInventoryDeltaRepository } from '@cvecatcher/contracts/fakes';
import { buildFakeWorld } from '@cvecatcher/testkit';
import { advisoryPackageKeys, deltaAssetIds } from '../src/activities/affected.js';
import { createDetectActivities } from '../src/index.js';
import { depsFromWorld } from './helpers.js';
import { drain } from './incremental-world.js';

const T = 't-acme';
const adv = (id: string, affected: Omit<AffectedRange, 'ranges'>[], over: Partial<Advisory> = {}): Advisory => ({
  id, aliases: [], sources: ['osv'], summary: id, published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', cvss: [],
  affected: affected.map((a) => ({ ...a, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] })), references: [], ...over,
});

describe('advisoryPackageKeys', () => {
  it('keys ecosystem names (normalised), OS source packages, purls and CPEs with their aliases; sorted', () => {
    const k = advisoryPackageKeys([
      adv('A', [{ ecosystem: 'pypi', packageName: 'Zope_Interface' }, { ecosystem: 'npm', packageName: 'Express' }]),
      adv('B', [{ ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' } }]),
      adv('C', [{ purl: 'pkg:maven/org.apache.logging.log4j/log4j-core' }, { purl: 'pkg:npm/%40acme/util' }]),
      adv('D', [{ cpe: 'cpe:2.3:a:haxx:libcurl:*:*:*:*:*:*:*:*' }]),
    ]);
    expect(k.unindexed).toEqual([]);
    expect(k.keys).toEqual([
      'cpe:haxx:curl', 'cpe:haxx:libcurl', 'deb:openssl', 'maven:org.apache.logging.log4j:log4j-core', 'npm:@acme/util', 'npm:express', 'pypi:zope-interface',
    ]);
  });

  it('reports what the index cannot answer: wildcard CPE vendor/product, SwiftPM names, purls without an ecosystem', () => {
    expect(advisoryPackageKeys([adv('A', [{ cpe: 'cpe:2.3:a:*:log4j:*:*:*:*:*:*:*:*' }])]).unindexed).toEqual(['cpe-wildcard']);
    expect(advisoryPackageKeys([adv('A', [{ ecosystem: 'swift', packageName: 'github.com/apple/swift-nio' }])]).unindexed).toEqual(['swift-name']);
    expect(advisoryPackageKeys([adv('A', [{ purl: 'pkg:github/acme/x' }])]).unindexed).toEqual(['purl']);
  });

  it('ignores withdrawn advisories and unparseable CPE patterns (the matcher cannot match them either)', () => {
    expect(advisoryPackageKeys([adv('A', [{ ecosystem: 'npm', packageName: 'x' }], { withdrawn: '2026-01-02T00:00:00Z' })])).toEqual({ keys: [], unindexed: [] });
    expect(advisoryPackageKeys([adv('A', [{ cpe: 'not-a-cpe' }])])).toEqual({ keys: [], unindexed: [] });
  });

  it('is deterministic: same keys for any input order', () => {
    const a = [adv('A', [{ ecosystem: 'npm', packageName: 'b' }]), adv('B', [{ ecosystem: 'npm', packageName: 'a' }])];
    expect(advisoryPackageKeys(a)).toEqual(advisoryPackageKeys([...a].reverse()));
  });
});

describe('targetsAffectedBy', () => {
  it('returns only the targets whose latest SBOM uses an advisory package (fake world fixture repos)', async () => {
    const world = await buildFakeWorld({ products: ['detect'] });
    const a = createDetectActivities(depsFromWorld(world));
    const lodash = (await world.advisories.store.query({ ecosystem: 'npm', packageName: 'lodash' })).map((x) => x.id);
    expect(lodash.length).toBeGreaterThan(0);
    const affected = await a.targetsAffectedBy(T, lodash);
    const users = world.repos.filter((r) => r.components.some((c) => c.purl?.startsWith('pkg:npm/lodash@'))).map((r) => r.target.id).sort();
    expect(affected).toEqual(users);
    expect(affected.length).toBeLessThan(world.repos.length);
    expect(await a.targetsAffectedBy(T, ['CVE-NOT-THERE'])).toEqual([]);
  });

  it('falls back to every target when the index cannot answer or the repository has no targetsUsing', async () => {
    const world = await buildFakeWorld({ products: ['detect'] });
    const all = world.repos.map((r) => r.target.id).sort();
    await world.advisories.store.upsert([adv('CVE-WILD', [{ cpe: 'cpe:2.3:a:*:widget:*:*:*:*:*:*:*:*' }])]);
    const a = createDetectActivities(depsFromWorld(world));
    expect(await a.targetsAffectedBy(T, ['CVE-WILD'])).toEqual(all);
    const sboms = world.inventory.sboms;
    const noIndex: SbomRepository = { put: (c, s) => sboms.put(c, s), latest: (c, t) => sboms.latest(c, t), get: (c, i) => sboms.get(c, i), prune: (c, k) => sboms.prune(c, k) };
    const b = createDetectActivities(depsFromWorld(world, { sboms: noIndex }));
    const lodash = (await world.advisories.store.query({ ecosystem: 'npm', packageName: 'lodash' })).map((x) => x.id);
    expect(await b.targetsAffectedBy(T, lodash)).toEqual(all);
  });
});

describe('matchDeltaPage', () => {
  async function setup() {
    const world = await buildFakeWorld({ products: ['detect'] });
    const deltas = new InMemoryInventoryDeltaRepository();
    const a = createDetectActivities(depsFromWorld(world, { inventoryDeltas: deltas, audit: world.platform.audit }));
    const gapEvents = async () => (await world.platform.audit.list(T)).filter((e) => e.action === 'detect.coverage_gaps').length;
    // The target with the most candidates, and a delta that "added" exactly one of its matched assets.
    let best = { targetId: '', keys: [] as string[] };
    for (const r of world.repos) {
      const keys = await drain((after) => a.matchTargetPage(T, r.target.id, 'all', { after, size: 100 }));
      if (keys.length > best.keys.length) best = { targetId: r.target.id, keys };
    }
    const sbom = (await world.inventory.sboms.latest(world.ctx, best.targetId))!;
    const assetIdOf = best.keys[0]!.split('\u0000')[1]!;
    const added = sbom.components.find((c) => c.id === assetIdOf)!;
    const delta: InventoryDelta = {
      id: 'delta-1', tenantId: T, targetId: best.targetId, fromSbomId: null, toSbomId: sbom.id, fromRevision: null, toRevision: sbom.sourceRevision,
      createdAt: sbom.generatedAt, added: [added], removed: [], changed: [],
    };
    await deltas.put(world.ctx, delta);
    return { world, a, deltas, best, delta, added, gapEvents };
  }

  it('matches only the delta assets, with the same candidates the full match has for them', async () => {
    const { a, best, delta, added, gapEvents } = await setup();
    const g0 = await gapEvents();
    await a.matchTargetPage(T, best.targetId, 'all', { after: null, size: 100 });
    const perFullMatch = (await gapEvents()) - g0;
    const page = await a.matchDeltaPage(T, best.targetId, [delta.id], { after: null, size: 100 });
    expect(page.scope).toBe('delta');
    expect(page.candidates.every((c) => c.asset.id === added.id)).toBe(true);
    expect(page.candidates.map((c) => `${c.advisoryId}\u0000${c.asset.id}`)).toEqual(best.keys.filter((k) => k.endsWith(`\u0000${added.id}`)));
    expect(page.total).toBeLessThan(best.keys.length);
    // coverage gaps of the new SBOM are recorded like a full match does (first page only)
    expect((await gapEvents()) - g0).toBe(2 * perFullMatch);
    await a.matchDeltaPage(T, best.targetId, [delta.id], { after: 'zzz', size: 100 });
    expect((await gapEvents()) - g0).toBe(2 * perFullMatch);
  });

  it('pages with the same keyset cursor as matchTargetPage', async () => {
    const { a, best, delta, world, deltas } = await setup();
    const sbom = (await world.inventory.sboms.latest(world.ctx, best.targetId))!;
    await deltas.put(world.ctx, { ...delta, id: 'delta-all', added: sbom.components });
    const paged = await drain((after) => a.matchDeltaPage(T, best.targetId, ['delta-all'], { after, size: 1 }));
    expect(paged).toEqual(best.keys);
  });

  it('uses added + changed[].after, never removed or changed[].before', () => {
    const asset = (id: string) => ({ id }) as InventoryDelta['added'][number];
    const d = { added: [asset('a')], removed: [asset('r')], changed: [{ before: asset('b0'), after: asset('b1') }] } as InventoryDelta;
    expect(deltaAssetIds([d, { ...d, added: [asset('a'), asset('c')] }])).toEqual(['a', 'b1', 'c']);
  });

  it('falls back to the whole target when a delta is missing, belongs to another target, or there is no delta repository', async () => {
    const { a, best, delta, world } = await setup();
    for (const ids of [['delta-missing'], [delta.id, 'delta-missing'], []]) {
      const p = await drain((after) => a.matchDeltaPage(T, best.targetId, ids, { after, size: 100 }));
      expect(p).toEqual(best.keys);
    }
    const other = world.repos.find((r) => r.target.id !== best.targetId)!.target.id;
    expect((await a.matchDeltaPage(T, other, [delta.id], { after: null, size: 100 })).scope).toBe('full');
    const noRepo = createDetectActivities(depsFromWorld(world));
    const p = await noRepo.matchDeltaPage(T, best.targetId, [delta.id], { after: null, size: 500 });
    expect(p.scope).toBe('full');
    expect(p.candidates.map((c) => `${c.advisoryId}\u0000${c.asset.id}`)).toEqual(best.keys);
  });

  it('returns nothing for a target without an SBOM', async () => {
    const { a, deltas, world } = await setup();
    await world.inventory.targets.upsert(world.ctx, { id: 'tgt-empty', tenantId: T, kind: 'repo', ref: 'acme/empty', internetFacing: false, environment: 'dev' });
    await deltas.put(world.ctx, { id: 'd-empty', tenantId: T, targetId: 'tgt-empty', fromSbomId: null, toSbomId: 'x', fromRevision: null, toRevision: 'r', createdAt: '2026-01-01T00:00:00Z', added: [], removed: [], changed: [] });
    expect(await a.matchDeltaPage(T, 'tgt-empty', ['d-empty'], { after: null, size: 10 })).toEqual({ candidates: [], next: null, total: 0, scope: 'delta' });
  });
});
