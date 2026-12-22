/**
 * WP-75 benchmark (fakes, hermetic): 1,000 targets and one 200-advisory page, OLD step 2 (every target) vs NEW
 * (targetsAffectedBy -> only the targets that use an advisory's package), plus one push that changes one package of a
 * target, OLD step 1 (whole target) vs NEW (delta only). Prints the numbers and asserts the drop and the same result.
 *
 * World: 100,000 npm packages; each target uses 30 "popular" ones (from the 300 most used) and 30 from the long tail.
 * Advisories: 198 name long-tail packages (most advisories concern packages few repositories use), 2 popular ones
 * (each popular package is used by ~10% of targets, so every popular-package advisory adds ~100 targets).
 */
import { describe, expect, it } from 'vitest';
import { assetId, type Advisory, type Asset } from '@cvecatcher/contracts';
import { InMemoryInventoryDeltaRepository, InMemorySbomRepository } from '@cvecatcher/contracts/fakes';
import { buildFakeWorld } from '@cvecatcher/testkit';
import { createDetectActivities } from '../src/index.js';
import { computeDelta, drain, rng, T } from './incremental-world.js';
import { depsFromWorld } from './helpers.js';

const TARGETS = 1_000;
const PAGE = 200;
const UNIVERSE = 100_000;
const POPULAR = 300;

const pkg = (i: number) => `pkg-${String(i).padStart(5, '0')}`;
const asset = (targetId: string, name: string, version: string): Asset => {
  const purl = `pkg:npm/${name}@${version}`;
  return { id: assetId(T, targetId, 'package-lock.json', purl), tenantId: T, kind: 'package', ecosystem: 'npm', name, version, purl, location: { targetId, manifestPath: 'package-lock.json', direct: true } };
};

describe('WP-75 benchmark: 1,000 targets, a 200-advisory page', () => {
  it('matches only the affected targets and only the delta, with the same candidates', async () => {
    const r = rng(75);
    const world = await buildFakeWorld({ products: ['detect'], repos: [] });
    const sboms = new InMemorySbomRepository();
    const deltas = new InMemoryInventoryDeltaRepository();
    const activities = createDetectActivities(depsFromWorld(world, { sboms, inventoryDeltas: deltas }));

    const targetIds: string[] = [];
    for (let t = 0; t < TARGETS; t++) {
      const id = `tgt-${String(t).padStart(4, '0')}`;
      targetIds.push(id);
      await world.inventory.targets.upsert(world.ctx, { id, tenantId: T, kind: 'repo', ref: `acme/${id}`, internetFacing: false, environment: 'prod' });
      const names = new Set<string>();
      while (names.size < 30) names.add(pkg(r.int(POPULAR)));
      while (names.size < 60) names.add(pkg(POPULAR + r.int(UNIVERSE - POPULAR)));
      const components = [...names].sort().map((n) => asset(id, n, `1.${r.int(5)}.0`));
      await sboms.put(world.ctx, { id: `sbom-${id}`, tenantId: T, targetId: id, format: 'cyclonedx-1.6', generatedAt: '2026-02-01T00:00:00.000Z', generator: { name: 'bench', version: '0' }, sourceRevision: 'r1', components });
    }
    const advisories: Advisory[] = Array.from({ length: PAGE }, (_, i) => ({
      id: `CVE-2099-${String(i).padStart(5, '0')}`, aliases: [], sources: ['osv'], summary: 'bench', published: '2026-03-01T00:00:00Z', modified: '2026-03-01T00:00:00Z', cvss: [],
      affected: [{ ecosystem: 'npm', packageName: i % 100 === 0 ? pkg(r.int(POPULAR)) : pkg(POPULAR + r.int(UNIVERSE - POPULAR)), ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.3.0' }] }] }],
      references: [],
    }));
    await world.advisories.store.upsert(advisories);
    const ids = advisories.map((a) => a.id).sort();

    // ---- advisories changed: step 2
    const run = async (targets: string[]) => {
      const t0 = performance.now();
      const found: string[] = [];
      for (const t of targets) found.push(...await drain((after) => activities.matchTargetPage(T, t, ids, { after, size: 100 })));
      return { found: found.sort(), ms: performance.now() - t0 };
    };
    const old = await run(targetIds);
    const t0 = performance.now();
    const affected = await activities.targetsAffectedBy(T, ids);
    const lookupMs = performance.now() - t0;
    const neu = await run(affected);
    expect(neu.found).toEqual(old.found);
    expect(affected.length).toBeLessThan(TARGETS / 2);

    // ---- code changed: step 1, one package of one target re-versioned
    const target = targetIds[123]!;
    const before = (await sboms.latest(world.ctx, target))!;
    const changedName = before.components[40]!.name;
    const after = { ...before, id: `${before.id}-2`, generatedAt: '2026-02-02T00:00:00.000Z', sourceRevision: 'r2', components: before.components.map((c) => (c.name === changedName ? asset(target, c.name, '1.0.0') : c)) };
    await sboms.put(world.ctx, after);
    const delta = computeDelta('delta-bench', before, after);
    await deltas.put(world.ctx, delta);
    const fullStep1 = await drain((a) => activities.matchTargetPage(T, target, 'all', { after: a, size: 100 }));
    const deltaStep1 = await drain((a) => activities.matchDeltaPage(T, target, [delta.id], { after: a, size: 100 }));
    for (const k of deltaStep1) expect(fullStep1).toContain(k);

    const tailOnly = await activities.targetsAffectedBy(T, advisories.filter((_, i) => i % 100 !== 0).map((a) => a.id));
    const pairsOld = TARGETS * 60 * PAGE;
    const pairsNew = affected.length * 60 * PAGE;
    console.log([
      `[wp75 bench] advisory page of ${PAGE} over ${TARGETS} targets (60 packages each, ${UNIVERSE} package universe):`,
      `  target matches   old ${TARGETS}  ->  new ${affected.length}  (${(100 * (1 - affected.length / TARGETS)).toFixed(1)}% fewer; the 198 long-tail advisories alone: ${tailOnly.length})`,
      `  asset x advisory old ${pairsOld}  ->  new ${pairsNew}`,
      `  candidates       old ${old.found.length}  ->  new ${neu.found.length} (identical)`,
      `  wall time        old ${old.ms.toFixed(0)} ms  ->  new ${(lookupMs + neu.ms).toFixed(0)} ms (index lookup ${lookupMs.toFixed(0)} ms, fake index)`,
      `[wp75 bench] push changing 1 of ${after.components.length} packages: assets matched old ${after.components.length} -> new ${delta.added.length + delta.changed.length}; candidates old ${fullStep1.length} -> new ${deltaStep1.length}`,
    ].join('\n'));
  }, 300_000);
});
