/**
 * WP-82 storage measurement. In CI: a small synthetic tenant on PGlite, asserting ratios only (no absolute timings).
 *
 * Full scale (the numbers in README.md), by hand against a scratch PostgreSQL the bench may create databases on:
 *   STORE_BENCH_PG_URL='postgres://postgres@/postgres?host=/tmp&port=55432' STORE_BENCH_SCALE=full \
 *     pnpm --filter @cvecatcher/inventory exec vitest run test/store-bench.test.ts
 * Both variables are manual knobs and deliberately not passed through turbo: CI always runs the small PGlite case.
 */
import { describe, expect, it } from 'vitest';
import { createPgDb, createPgliteDb, type Db } from '@cvecatcher/platform-core';
import { formatResults, measureLayout, type BenchLayout, type BenchScale, type LayoutResult } from './store-bench.js';

const FULL: BenchScale = { targets: 200, components: 2000, versions: 10, bumpsPerVersion: 5, seed: 82 };
const SMALL: BenchScale = { targets: 6, components: 300, versions: 10, bumpsPerVersion: 3, seed: 82 };
const pgUrl = process.env.STORE_BENCH_PG_URL;
const scale = process.env.STORE_BENCH_SCALE === 'full' ? FULL : SMALL;

const LAYOUTS: BenchLayout[] = [
  { name: 'before: every version full, pglz', snapshotEvery: 1, compression: 'pglz' },
  { name: 'every version full, lz4', snapshotEvery: 1, compression: 'lz4' },
  { name: 'after: latest + reverse deltas (K=10), lz4', snapshotEvery: 10, compression: 'lz4' },
];

async function freshDb(name: string): Promise<Db> {
  if (!pgUrl) return createPgliteDb();
  const admin = await createPgDb(pgUrl);
  try {
    await admin.admin((sql) => sql.query(`DROP DATABASE IF EXISTS ${name}`));
    await admin.admin((sql) => sql.query(`CREATE DATABASE ${name}`));
  } finally {
    await admin.close();
  }
  const u = new URL(pgUrl);
  u.pathname = `/${name}`;
  return createPgDb(u.toString());
}

describe('SBOM history storage measurement', () => {
  it('stores the synthetic history smaller with reverse deltas and keeps latest() / targetsUsing() on one row', async () => {
    const results: LayoutResult[] = [];
    for (const [i, layout] of LAYOUTS.entries()) {
      // PGlite has no lz4: the lz4 layout is skipped there (the migration leaves the default in place).
      if (!pgUrl && layout.compression === 'lz4' && layout.snapshotEvery === 1) continue;
      const db = await freshDb(`wp82_bench_${i}`);
      try {
        results.push(await measureLayout(db, scale, pgUrl ? layout : { ...layout, compression: layout.compression === 'lz4' ? undefined : layout.compression }));
      } finally {
        await db.close();
      }
    }
    // Shown in the test output; README.md carries the full-scale run.
    console.log(`scale ${JSON.stringify(scale)} on ${pgUrl ? 'PostgreSQL' : 'PGlite'}\n${formatResults(results)}\n${results.map((r) => `${r.layout}: ${r.compression}`).join('\n')}`);

    const before = results[0]!, after = results.at(-1)!;
    const versions = scale.targets * scale.versions;
    expect(before.fullRows).toBe(versions);
    expect(after.rows).toBe(versions);
    // One full row per target per K versions (the latest, plus the snapshot closing a chain of K - 1 deltas).
    expect(after.fullRows).toBe(scale.targets * Math.ceil(scale.versions / 10));
    expect(after.toastBytes + after.heapBytes).toBeLessThan((before.toastBytes + before.heapBytes) / 2);
  }, 3_600_000);
});
