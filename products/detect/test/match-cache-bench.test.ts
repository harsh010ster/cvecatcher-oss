/**
 * WP-83 measurement + equivalence on the synthetic multi-tenant world (test/match-cache-world.ts).
 *
 * Three detect sweeps over every tenant (full paged match + scoring), advisories in PgAdvisoryStore on PGlite:
 *   1. no cache (today's path);
 *   2. cache cold (PgMatchCacheStore, empty): the first tenant fills it, the others mostly hit;
 *   3. cache warm (same advisory snapshot): every identity hits.
 * Asserted: byte-identical candidates and priorities per tenant in all three, the query / matcher-call drop (counted
 * with the WP-78 Meter), and that an advisory write invalidates the cache (fresh results, equal to the uncached path).
 * Printed: wall times and counts (README.md records the full-size run). No absolute timing assertions (LESSONS 7).
 *
 * Size: CI runs a small world. The brief's world (50 tenants sharing 80% of 5000 package@versions):
 *   MATCH_CACHE_BENCH=full pnpm --filter @cvecatcher/detect exec vitest run test/match-cache-bench.test.ts
 * (not in turbo.json `env`, so a turbo/CI run always uses the small world.)
 */
import { afterAll, describe, expect, it } from 'vitest';
import { PgMatchCacheStore } from '../src/index.js';
import { buildWorld, sweep, type SweepResult, type World } from './match-cache-world.js';

const FULL = process.env.MATCH_CACHE_BENCH === 'full';
const SIZE = FULL ? { tenants: 50, packageVersions: 5000 } : { tenants: 6, packageVersions: 600 };

let world: World | undefined;
afterAll(async () => { await world?.db.close(); });

const fmt = (label: string, r: SweepResult) =>
  `  ${label.padEnd(12)} match ${r.matchMs.toFixed(0).padStart(7)} ms (queries ${String(r.candidateQueries).padStart(7)} = ${r.candidateQueryMs.toFixed(0).padStart(6)} ms, `
  + `matcher calls ${String(r.matcherCalls).padStart(3)} = ${r.matcherMs.toFixed(0).padStart(5)} ms)  score ${r.scoreMs.toFixed(0).padStart(6)} ms  `
  + `detect ${(r.matchMs + r.scoreMs).toFixed(0).padStart(7)} ms`;

describe(`WP-83 match cache: ${SIZE.tenants} tenants sharing 80% of ${SIZE.packageVersions} package@versions`, () => {
  it('gives byte-identical findings with and without the cache, with far fewer candidate queries', async () => {
    const t0 = performance.now();
    world = await buildWorld(SIZE);
    const w = world;
    const buildMs = performance.now() - t0;
    const cache = new PgMatchCacheStore(w.db);

    const off = await sweep(w);
    const cold = await sweep(w, { cache });
    const warm = await sweep(w, { cache });

    expect(off.candidates, 'the world has findings').toBeGreaterThan(w.tenants.length);
    for (const t of w.tenants) {
      expect(cold.outputs.get(t), `cold ${t}`).toBe(off.outputs.get(t));
      expect(warm.outputs.get(t), `warm ${t}`).toBe(off.outputs.get(t));
    }
    // Uncached: one query per distinct (ecosystem, name) / CPE product per tenant and one matcher call per tenant.
    expect(off.matcherCalls).toBe(w.tenants.length);
    // Cold: only identities no earlier tenant had are computed; warm: nothing is.
    expect(cold.candidateQueries).toBeLessThan(off.candidateQueries / 2);
    expect(warm.candidateQueries).toBe(0);
    expect(warm.matcherCalls).toBe(0);

    // An advisory write moves the snapshot: every entry is a miss again and the new advisory is found.
    const head = await w.advisories.headCursor();
    const sample = JSON.parse(off.outputs.get(w.tenants[0]!)!) as { candidates: { asset: { ecosystem?: string; name: string; version: string } }[] };
    const victim = sample.candidates.find((c) => c.asset.ecosystem === 'npm')!.asset;
    await w.advisories.upsert([{
      id: 'CVE-2099-999999', aliases: [], sources: ['osv'], summary: 'wp83 new', published: '2026-11-02T00:00:00Z', modified: '2026-11-02T00:00:00Z',
      cvss: [], references: [], affected: [{ ecosystem: 'npm', packageName: victim.name, ranges: [], versions: [victim.version] }],
    }]);
    const newHead = (await w.advisories.headCursor()) ?? '';
    expect(newHead).not.toBe(head);
    // Every entry was computed at the old snapshot: all stale (a periodic prune keeps the table to one snapshot).
    const stale = await cache.pruneStale(newHead);
    expect(stale).toBeGreaterThanOrEqual(w.distinct);
    const after = await sweep(w, { cache });
    const afterOff = await sweep(w);
    for (const t of w.tenants) expect(after.outputs.get(t), `after write ${t}`).toBe(afterOff.outputs.get(t));
    expect(after.outputs.get(w.tenants[0]!)).toContain('CVE-2099-999999');
    expect(after.candidateQueries).toBeGreaterThan(0);
    expect(await cache.pruneStale(newHead), 'the sweep after the write only wrote entries of the new snapshot').toBe(0);

    const gain = (x: SweepResult) => (100 * (1 - (x.matchMs + x.scoreMs) / (off.matchMs + off.scoreMs))).toFixed(1);
    console.log([
      `[wp83 bench] ${w.tenants.length} tenants, ${w.assets} assets, ${w.distinct} distinct package@versions, ${w.advisoryCount} advisories, ${off.candidates} candidates (world built in ${buildMs.toFixed(0)} ms)`,
      fmt('no cache', off),
      `${fmt('cache cold', cold)}  (${gain(cold)}% less detect time)`,
      `${fmt('cache warm', warm)}  (${gain(warm)}% less detect time)`,
      `${fmt('after write', after)}  (every entry stale: a cold sweep again)`,
      `${fmt('no cache #2', afterOff)}  (uncached again, JIT warm: ${gain(afterOff)}% vs the first)`,
    ].join('\n'));
  }, 1_800_000);
});
