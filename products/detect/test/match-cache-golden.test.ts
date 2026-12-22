/**
 * WP-83 on the golden corpus: each case's SBOM (as the worker's inventory produces it) and advisories (as the worker's
 * store holds them, here in PgAdvisoryStore on PGlite) are held by TENANTS tenants (same SBOM, own tenant id and
 * target), and detect runs over all of them without a cache, then with a shared PgMatchCacheStore (the first tenant
 * fills it, the others hit), then warm.
 *
 * Asserted per case: candidates and priorities byte-identical (canonicalJson) with and without the cache for every
 * tenant, and equal to the Postgres-backed worker run's candidates for the worker's own tenant. Printed: wall time,
 * candidate queries and matcher calls (WP-78 Meter) per mode; README.md records the numbers.
 */
import { afterAll, describe, expect, it } from 'vitest';
import { canonicalJson, type MatchCandidate, type Sbom, type TenantContext, type TenantId } from '@cvecatcher/contracts';
import { InMemorySbomRepository, InMemoryTargetRepository, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate } from '@cvecatcher/platform-core';
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore } from '../../../packages/advisory-plane/src/index.js';
import { detectMigrationsDir, PgMatchCacheStore } from '../src/index.js';
import { goldenCases, prepareCase, removeCase, type PreparedCase } from '../../../apps/cli/test/determinism-golden.js';
import { runWorkerCase } from '../../../apps/worker/test/golden-parity-harness.js';
import { sweep, type SweepResult, type World } from './match-cache-world.js';

const TENANTS = 3;
const cases = await goldenCases();
const prepared: PreparedCase[] = [];
afterAll(async () => { await Promise.all(prepared.map(removeCase)); });

const line = (label: string, r: SweepResult) =>
  `  ${label.padEnd(10)} detect ${(r.matchMs + r.scoreMs).toFixed(0).padStart(6)} ms (match ${r.matchMs.toFixed(0).padStart(6)} ms, score ${r.scoreMs.toFixed(0).padStart(5)} ms)  `
  + `candidate queries ${String(r.candidateQueries).padStart(5)}  matcher calls ${r.matcherCalls}`;

describe('WP-83 match cache on the golden corpus', () => {
  it('has cases', () => expect(cases.length).toBeGreaterThan(0));

  for (const name of cases) {
    it(`${name}: byte-identical candidates and priorities with and without the cache, ${TENANTS} tenants`, async () => {
      const c = await prepareCase(name);
      prepared.push(c);
      const worker = await runWorkerCase(c);
      const db = await createPgliteDb();
      try {
        await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR, detectMigrationsDir]);
        const advisories = new PgAdvisoryStore(db);
        await advisories.upsert([...worker.advisories]);
        const targets = new InMemoryTargetRepository();
        const sboms = new InMemorySbomRepository();
        const ctxs = new Map<TenantId, TenantContext>();
        const tenants: TenantId[] = [];
        for (let i = 0; i < TENANTS; i++) {
          // Tenant 0 is the worker's own tenant and target; the others hold the same SBOM under their own ids.
          const tenantId = i === 0 ? worker.target.tenantId : `${worker.target.tenantId}-copy-${i}`;
          const ctx: TenantContext = { tenantId, region: 'eu', logger: new RecordingLogger() };
          tenants.push(tenantId);
          ctxs.set(tenantId, ctx);
          await targets.upsert(ctx, { ...worker.target, id: `tgt-${tenantId}`, tenantId });
          const sbom: Sbom = {
            ...worker.sourceSbom, id: `${worker.sourceSbom.id}-${i}`, tenantId, targetId: `tgt-${tenantId}`,
            components: worker.sourceSbom.components.map((a) => ({ ...a, tenantId, location: { ...a.location, targetId: `tgt-${tenantId}` } })),
          };
          await sboms.put(ctx, sbom);
        }
        const assets = worker.sourceSbom.components.length * TENANTS;
        const world: World = { db, advisories, tenants, targets, sboms, ctxs, distinct: worker.sourceSbom.components.length, assets, advisoryCount: worker.advisories.length };

        // The first sweep also pays JIT and PGlite warm-up: run it twice and report the faster one.
        const off1 = await sweep(world);
        const off2 = await sweep(world);
        const off = off2.matchMs + off2.scoreMs < off1.matchMs + off1.scoreMs ? off2 : off1;
        for (const t of tenants) expect(off2.outputs.get(t)).toBe(off1.outputs.get(t));
        const cache = new PgMatchCacheStore(db);
        const cold = await sweep(world, { cache });
        const warm = await sweep(world, { cache });
        for (const t of tenants) {
          expect(cold.outputs.get(t), `cold ${t}`).toBe(off.outputs.get(t));
          expect(warm.outputs.get(t), `warm ${t}`).toBe(off.outputs.get(t));
        }
        const own = (JSON.parse(off.outputs.get(tenants[0]!)!) as { candidates: MatchCandidate[] }).candidates;
        // Same targetId rewrite as above, so the comparison is about the match itself.
        const pg = worker.candidates.map((x) => ({ ...x, asset: { ...x.asset, location: { ...x.asset.location, targetId: `tgt-${tenants[0]}` } } }));
        expect(canonicalJson(own), 'tenant 0 equals the worker run').toBe(canonicalJson(pg));
        expect(own.length, 'the case has candidates').toBeGreaterThan(0);
        expect(warm.candidateQueries).toBe(0);

        console.log([
          `[wp83 golden] ${name}: ${worker.sourceSbom.components.length} components x ${TENANTS} tenants, ${worker.advisories.length} advisories, ${own.length} candidates per tenant`,
          line('no cache', off), line('cold', cold), line('warm', warm),
        ].join('\n'));
      } finally {
        await db.close();
      }
    }, 600_000);
  }
});
