/**
 * WP-75 correctness proof: the OLD detect path (step 1: changed target, all assets; step 2: every target) and the NEW
 * one (step 1: only the delta's added/changed assets; step 2: only targetsAffectedBy) run over the same random world
 * (seeded SBOM changes, advisory arrivals, modifications and withdrawals) and must find the same set of
 * (advisory, asset) candidates, i.e. the same findings. Both paths use the real detect activities (DefaultMatcher)
 * and the real package -> targets index (PgSbomRepository on PGlite).
 */
import { describe, expect, it } from 'vitest';
import type { Asset } from '@cvecatcher/contracts';
import { advisoryQueries } from '../src/index.js';
import {
  buildIncrementalWorld, mutateComponents, newAdvisories, newTargetChanged, oldAdvisories, oldTargetChanged, POOL, poolAsset, randomAdvisory, rng,
  type IncrementalWorld, type IncrementalWorldOptions, type PathStats,
} from './incremental-world.js';

const SEEDS = [1, 7, 42, 2026, 31337];

interface Outcome {
  iw: IncrementalWorld;
  oldFound: Set<string>;
  newFound: Set<string>;
  oldStats: PathStats;
  newStats: PathStats;
  /** Every asset any SBOM held, by id. */
  assets: Map<string, Asset>;
  sbomChanges: number;
  arrivals: number;
}

async function runScenario(seed: number, opts: IncrementalWorldOptions = {}): Promise<Outcome> {
  const r = rng(seed);
  const iw = await buildIncrementalWorld(r, 25, opts);
  const o: Outcome = {
    iw, oldFound: new Set(), newFound: new Set(), oldStats: { targetMatches: 0, candidates: 0 }, newStats: { targetMatches: 0, candidates: 0 },
    assets: new Map(), sbomChanges: 0, arrivals: 0,
  };
  const remember = async (t: string) => { for (const a of (await iw.sboms.latest(iw.world.ctx, t))?.components ?? []) o.assets.set(a.id, a); };

  // A brand-new daemon matches every target in full (the same on both paths).
  for (const t of iw.targetIds) {
    await remember(t);
    await oldTargetChanged(iw, t, o.oldFound, o.oldStats);
    await oldTargetChanged(iw, t, o.newFound, o.newStats);
  }

  const published: string[] = [];
  let advSeq = 0;
  for (let step = 0; step < 60; step++) {
    if (r.chance(0.5)) {
      // code changed: new SBOMs for a few targets, each with its delta (a target changed twice: both deltas)
      const changed = new Map<string, string[]>();
      for (let i = 0, n = 1 + r.int(3); i < n; i++) {
        const t = r.pick(iw.targetIds.filter((x) => x.startsWith('tgt-r')));
        const latest = await iw.sboms.latest(iw.world.ctx, t);
        const deltaId = await iw.changeSbom(t, mutateComponents(r, latest?.components ?? [], t));
        changed.set(t, [...(changed.get(t) ?? []), deltaId]);
        await remember(t);
        o.sbomChanges++;
      }
      for (const [t, deltaIds] of [...changed].sort()) {
        await oldTargetChanged(iw, t, o.oldFound, o.oldStats);
        await newTargetChanged(iw, t, deltaIds, o.newFound, o.newStats);
      }
    } else {
      // advisories changed: new ones and modifications of earlier ones (ranges, packages, withdrawal)
      const page = [];
      for (let i = 0, n = 1 + r.int(4); i < n; i++) {
        const id = published.length && r.chance(0.3) ? r.pick(published) : `CVE-2099-${String(++advSeq).padStart(5, '0')}`;
        if (!published.includes(id)) published.push(id);
        page.push(randomAdvisory(r, id, new Date(Date.UTC(2026, 2, 1) + step * 60_000 + i).toISOString()));
      }
      await iw.publish(page);
      const ids = [...new Set(page.map((a) => a.id))].sort();
      await oldAdvisories(iw, ids, o.oldFound, o.oldStats);
      await newAdvisories(iw, ids, o.newFound, o.newStats);
      o.arrivals++;
    }
  }
  return o;
}

const sorted = (s: Set<string>) => [...s].sort();

describe('delta-only + affected-only matching finds exactly what full matching finds', () => {
  for (const seed of SEEDS) {
    it(`seed ${seed}: same findings after a random sequence of SBOM changes and advisory arrivals`, async () => {
      const o = await runScenario(seed);
      try {
        expect(o.sbomChanges).toBeGreaterThan(0);
        expect(o.arrivals).toBeGreaterThan(0);
        expect(o.oldFound.size).toBeGreaterThan(20); // the random world really produces findings
        expect(sorted(o.newFound)).toEqual(sorted(o.oldFound));
        // ... with less work
        expect(o.newStats.targetMatches).toBeLessThan(o.oldStats.targetMatches);
        expect(o.newStats.candidates).toBeLessThan(o.oldStats.candidates);
        console.log(`[wp75 equivalence] seed ${seed}: ${o.oldFound.size} findings on both paths; target matches old ${o.oldStats.targetMatches} -> new ${o.newStats.targetMatches}, candidates old ${o.oldStats.candidates} -> new ${o.newStats.candidates}`);
      } finally {
        await o.iw.close();
      }
    }, 120_000);
  }

  it('with an AdvisoryStore.query of lower recall (raw names, like PgAdvisoryStore), every difference is that recall gap', async () => {
    // The old full re-match finds some (advisory, asset) pairs only because ANOTHER component's query returned the
    // advisory. Delta matching queries only for the changed components, so it cannot find those "by accident".
    const o = await runScenario(42, { query: 'raw' });
    try {
      for (const k of o.newFound) expect(o.oldFound.has(k)).toBe(true);
      const onlyOld = sorted(o.oldFound).filter((k) => !o.newFound.has(k));
      for (const k of onlyOld) {
        const [advisoryId, assetIdOf] = k.split('\u0000') as [string, string];
        const asset = o.assets.get(assetIdOf)!;
        const reachable = new Set<string>();
        for (const q of advisoryQueries(asset)) for (const a of await o.iw.advisories.query(q)) reachable.add(a.id);
        expect(reachable.has(advisoryId), `${advisoryId} reachable from its own asset's queries`).toBe(false);
      }
      console.log(`[wp75 equivalence] raw store, seed 42: ${onlyOld.length} of ${o.oldFound.size} old-path findings exist only through another component's query`);
    } finally {
      await o.iw.close();
    }
  }, 120_000);

  it('the random pool matches by every identification route (name, purl, OS source package, CPE + alias)', async () => {
    const r = rng(99);
    const iw = await buildIncrementalWorld(r, 30, { density: 0.9, index: 'fake' });
    const advisories = Array.from({ length: 80 }, (_, i) => randomAdvisory(r, `CVE-2098-${i}`, '2026-03-01T00:00:00.000Z'));
    await iw.publish(advisories);
    const by = new Set<string>();
    for (const t of iw.targetIds) {
      let after: string | null = null;
      do {
        const p = await iw.activities.matchTargetPage('t-acme', t, advisories.map((a) => a.id), { after, size: 200 });
        for (const c of p.candidates) by.add(`${c.matchedBy}:${c.asset.ecosystem ?? 'cpe'}`);
        after = p.next;
      } while (after !== null);
    }
    expect([...by]).toEqual(expect.arrayContaining(['name+ecosystem:npm', 'name+ecosystem:pypi', 'name+ecosystem:maven', 'name+ecosystem:deb', 'purl:npm', 'cpe:cpe']));
    await iw.close();
  }, 60_000);

  it('contract-change request: the contracts fake index (sbomPackageKeys) misses OS source packages, the Pg index does not', async () => {
    const fake = await buildIncrementalWorld(rng(5), 0, { index: 'fake' });
    const pg = await buildIncrementalWorld(rng(5), 0, { index: 'pg' });
    const libssl = POOL.find((p) => p.key === 'libssl3')!;
    for (const iw of [fake, pg]) {
      await iw.addTarget({ id: 'tgt-img', tenantId: 't-acme', kind: 'image', ref: 'img', internetFacing: false, environment: 'prod' });
      await iw.changeSbom('tgt-img', [poolAsset(libssl, libssl.versions[0]!, 'tgt-img')]);
    }
    // Debian advisories name the source package (openssl); the image has the binary package libssl3.
    expect(await fake.sboms.targetsUsing!(fake.world.ctx, ['deb:openssl'])).toEqual([]);
    expect(await pg.sboms.targetsUsing!(pg.world.ctx, ['deb:openssl'])).toEqual(['tgt-img']);
    await fake.close();
    await pg.close();
  });
});
