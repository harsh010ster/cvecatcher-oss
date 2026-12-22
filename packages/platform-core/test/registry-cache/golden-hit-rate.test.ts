/**
 * Measurement: replay the fix lookups of a golden case twice through the shared cache.
 * Case: apps/cli/test/golden/hono (246 findings, npm). One registry lookup per finding, the way per-finding
 * fix-watches ask today; registry documents are recorded (synthetic bodies with ETags, RecordedHttpClient format).
 * Run 1 fetches each distinct package once; run 2 (another worker, same Postgres) makes zero network requests;
 * run 3 (after the TTL) only revalidates (304, no bodies).
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Db } from '../../src/runtime/db.js';
import { PersistentRegistryCache, PgRegistryCacheStore } from '../../src/registry-cache/index.js';
import { freshDb } from '../tenancy/db-fixture.js';
import { MutableClock, RecordedRegistry, type Recording } from './helpers.js';

const EXPECTED = fileURLToPath(new URL('../../../../apps/cli/test/golden/hono/expected.json', import.meta.url));

function lookupUrl(ecosystem: string, name: string): string {
  if (ecosystem === 'npm') return `https://registry.npmjs.org/${name.replace('/', '%2f')}`;
  throw new Error(`no lookup for ${ecosystem}`);
}

/** One fix lookup per finding row: "path | ecosystem | name@version | advisory | ...". */
function fixLookups(): string[] {
  const rows = (JSON.parse(readFileSync(EXPECTED, 'utf8')) as { rows: string[] }).rows;
  return rows.map((row) => {
    const [, ecosystem, pkg] = row.split(' | ');
    return lookupUrl(ecosystem!, pkg!.slice(0, pkg!.lastIndexOf('@')));
  });
}

let db: Db;
beforeAll(async () => { db = await freshDb(); });
afterAll(async () => { await db.close(); });

describe('golden case "hono": fix lookups through the shared cache', () => {
  it('second run makes zero network requests', async () => {
    const lookups = fixLookups();
    const distinct = [...new Set(lookups)].sort();
    const recordings: Record<string, Recording> = Object.fromEntries(
      distinct.map((u, i) => [`GET ${u}`, { body: { url: u, releases: [`1.0.${i}`] }, headers: { 'content-type': 'application/json', etag: `"v1-${i}"` } }]),
    );
    const registry = new RecordedRegistry(recordings);
    const clock = new MutableClock();
    const runOnce = async () => {
      const cache = new PersistentRegistryCache(registry, { store: new PgRegistryCacheStore(db), clock });
      const before = registry.count;
      for (const url of lookups) expect((await cache.request({ method: 'GET', url })).status).toBe(200);
      return { network: registry.count - before, ...cache.stats() };
    };

    const run1 = await runOnce();
    clock.advance(30 * 60);
    const run2 = await runOnce();
    clock.advance(3600);
    const run3 = await runOnce();

    const report = {
      findings: lookups.length,
      distinctPackages: distinct.length,
      run1: { network: run1.network, hitRate: round(run1.hitRate) },
      run2: { network: run2.network, hitRate: round(run2.hitRate) },
      run3AfterTtl: { network: run3.network, revalidated304: run3.revalidated, hitRate: round(run3.hitRate) },
    };
    console.log(`[WP-78 measurement] ${JSON.stringify(report)}`);

    expect(lookups).toHaveLength(246);
    expect(run1.network).toBe(distinct.length);
    expect(run2.network).toBe(0);
    expect(run2.hitRate).toBe(1);
    expect(run3.network).toBe(distinct.length);
    expect(run3.revalidated).toBe(distinct.length);
    expect(registry.seen.slice(-distinct.length).every((s) => s.headers['if-none-match'])).toBe(true);
  });
});

const round = (n: number) => Math.round(n * 1000) / 1000;
