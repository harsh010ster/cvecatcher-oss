/**
 * WP-82 storage measurement: a synthetic tenant (targets x components x versions, a few changes per version) stored
 * in three layouts, with table / TOAST / index sizes and read latencies. Used by store-bench.test.ts (small scale on
 * PGlite in CI) and for the numbers in README.md (full scale against a real PostgreSQL, see store-bench.test.ts).
 */
import { assetId, sha256Hex } from '@cvecatcher/contracts';
import type { Asset, Sbom, TenantContext } from '@cvecatcher/contracts';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import { migrate, type Db } from '@cvecatcher/platform-core';
import { performance } from 'node:perf_hooks';
import { INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository, indexPackageKeys } from '../src/store.js';

export interface BenchScale {
  targets: number;
  components: number;
  versions: number;
  /** Version bumps per new version (plus one added and one removed component). */
  bumpsPerVersion: number;
  seed: number;
}

export interface LayoutResult {
  layout: string;
  compression: string;
  heapBytes: number;
  toastBytes: number;
  indexBytes: number;
  totalBytes: number;
  /** pg_total_relation_size right after loading (plain VACUUM, dead space not returned to the OS). */
  loadedBytes: number;
  rows: number;
  fullRows: number;
  deltaRows: number;
  putMs: number;
  /** Median latencies in milliseconds. */
  latestMs: number;
  getLatestMs: number;
  getOldestMs: number;
  targetsUsingMs: number;
}

export interface BenchLayout {
  name: string;
  snapshotEvery: number;
  /** Force this TOAST compression on the big columns before loading ('pglz' = the pre-WP-82 default). */
  compression?: 'pglz' | 'lz4';
}

export const BENCH_TENANT = 't-bench';

/** Deterministic PRNG (mulberry32). */
export function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ECOS = ['npm', 'maven', 'pypi', 'go'] as const;

function makeAsset(tenantId: string, targetId: string, n: number, version: string): Asset {
  const ecosystem = ECOS[n % ECOS.length]!;
  const name = ecosystem === 'maven' ? `org.example.group${n % 97}:artifact-${n}` : ecosystem === 'go' ? `github.com/example/mod${n}` : `package-${n}`;
  const purlType = ecosystem === 'go' ? 'golang' : ecosystem;
  const purl = `pkg:${purlType}/${name.replace(':', '/')}@${version}`;
  const manifestPath = ecosystem === 'npm' ? 'package-lock.json' : ecosystem === 'maven' ? 'pom.xml' : ecosystem === 'pypi' ? 'requirements.txt' : 'go.mod';
  return {
    id: assetId(tenantId, targetId, manifestPath, purl), tenantId, kind: 'package', purl, ecosystem, name, version,
    location: { targetId, manifestPath, direct: n % 7 === 0 },
  };
}

/** The versions of one target: version 0 has `components` components, each next one a few changes. */
export function syntheticHistory(scale: BenchScale, tenantId: string, targetId: string, t: number): Sbom[] {
  const rnd = prng(scale.seed * 1_000_003 + t);
  let next = scale.components;
  let comps = Array.from({ length: scale.components }, (_, i) => makeAsset(tenantId, targetId, i, `1.${i % 13}.${i % 5}`));
  const out: Sbom[] = [];
  for (let v = 0; v < scale.versions; v++) {
    if (v > 0) {
      comps = [...comps];
      for (let b = 0; b < scale.bumpsPerVersion; b++) {
        const i = Math.floor(rnd() * comps.length);
        const old = comps[i]!;
        const n = Number(old.name.replace(/\D+/g, ' ').trim().split(' ').at(-1));
        comps[i] = makeAsset(tenantId, targetId, n, `${old.version}.${v}`);
      }
      comps.splice(Math.floor(rnd() * comps.length), 1);
      comps.splice(Math.floor(rnd() * comps.length), 0, makeAsset(tenantId, targetId, next++, '0.1.0'));
    }
    const generatedAt = new Date(Date.UTC(2026, 0, 1) + v * 86_400_000 + t * 1000).toISOString();
    out.push({
      id: sha256Hex(`${tenantId}/${targetId}/${v}`), tenantId, targetId, format: 'cyclonedx-1.6', generatedAt,
      generator: { name: 'bench', version: '1' }, sourceRevision: `rev-${v}`, components: comps,
    });
  }
  return out;
}

const median = (xs: number[]): number => {
  const s = [...xs].sort((a, b) => a - b);
  return s.length ? s[Math.floor(s.length / 2)]! : 0;
};

async function timeIt(n: number, fn: (i: number) => Promise<unknown>): Promise<number> {
  const ms: number[] = [];
  for (let i = 0; i < n; i++) {
    const t0 = performance.now();
    await fn(i);
    ms.push(performance.now() - t0);
  }
  return median(ms);
}

/** Loads the synthetic tenant into `db` (fresh, migrated here) in one layout and measures it. */
export async function measureLayout(db: Db, scale: BenchScale, layout: BenchLayout, samples = 15): Promise<LayoutResult> {
  await migrate(db, [INVENTORY_MIGRATIONS_DIR]);
  if (layout.compression) {
    const method = layout.compression;
    await db.admin(async (sql) => {
      for (const [table, col] of [['sboms', 'components'], ['sboms', 'components_delta'], ['sboms', 'package_keys'], ['inventory_deltas', 'added'], ['inventory_deltas', 'removed'], ['inventory_deltas', 'changed']] as const) {
        await sql.query(`ALTER TABLE ${table} ALTER COLUMN ${col} SET COMPRESSION ${method}`);
      }
    });
  }
  const ctx: TenantContext = tenantContext(BENCH_TENANT);
  const targets = new PgTargetRepository(db);
  const repo = new PgSbomRepository(db, { snapshotEvery: layout.snapshotEvery });
  const histories: Sbom[][] = [];
  for (let t = 0; t < scale.targets; t++) {
    const targetId = `tgt-${String(t).padStart(4, '0')}`;
    await targets.upsert(ctx, { id: targetId, tenantId: BENCH_TENANT, kind: 'repo', ref: `acme/${targetId}`, internetFacing: false, environment: 'prod' });
    histories.push(syntheticHistory(scale, BENCH_TENANT, targetId, t));
  }
  // Like production: one inventory round over every target per version, (auto)vacuum in between.
  let putMs = 0;
  for (let v = 0; v < scale.versions; v++) {
    const t0 = performance.now();
    for (const history of histories) await repo.put(ctx, history[v]!);
    putMs += performance.now() - t0;
    await db.admin((sql) => sql.query(`VACUUM sboms`));
  }
  const size = await db.admin(async (sql) => {
    // Plain VACUUM (between rounds, as autovacuum) makes the space of replaced full copies reusable by the next round
    // but does not shrink the files. Measured both ways: as loaded, and compacted (VACUUM FULL: live data only).
    await sql.query(`VACUUM ANALYZE sboms`);
    const { rows: loaded } = await sql.query<{ total: string }>(`SELECT pg_total_relation_size('sboms')::text AS total`);
    await sql.query(`VACUUM FULL sboms`);
    const { rows } = await sql.query<{ heap: string; toast: string; idx: string; total: string }>(
      `SELECT pg_relation_size(c.oid)::text AS heap,
              COALESCE(pg_total_relation_size(NULLIF(c.reltoastrelid, 0)), 0)::text AS toast,
              pg_indexes_size(c.oid)::text AS idx,
              pg_total_relation_size(c.oid)::text AS total
       FROM pg_class c WHERE c.relname = 'sboms' AND c.relkind = 'r'`,
    );
    const { rows: shape } = await sql.query<{ rows: number; full: number; delta: number }>(
      `SELECT count(*)::int AS rows, count(components)::int AS full, count(components_delta)::int AS delta FROM sboms`,
    );
    const { rows: comp } = await sql.query<{ method: string | null; n: number }>(
      `SELECT pg_column_compression(COALESCE(components, components_delta)) AS method, count(*)::int AS n FROM sboms GROUP BY 1 ORDER BY 1`,
    ).catch(() => ({ rows: [] as { method: string | null; n: number }[] }));
    return { ...rows[0]!, ...shape[0]!, loaded: Number(loaded[0]!.total), compression: comp.map((c) => `${c.method ?? 'inline'}:${c.n}`).join(' ') };
  });
  const rnd = prng(scale.seed);
  const pick = () => histories[Math.floor(rnd() * histories.length)]!;
  const latestMs = await timeIt(samples, () => repo.latest(ctx, pick()[0]!.targetId));
  const getLatestMs = await timeIt(samples, () => repo.get(ctx, pick().at(-1)!.id));
  const getOldestMs = await timeIt(samples, () => repo.get(ctx, pick()[0]!.id));
  const targetsUsingMs = await timeIt(samples, () => repo.targetsUsing(ctx, indexPackageKeys(pick().at(-1)!.components.slice(0, 3))));
  return {
    layout: layout.name, compression: size.compression,
    heapBytes: Number(size.heap), toastBytes: Number(size.toast), indexBytes: Number(size.idx), totalBytes: Number(size.total), loadedBytes: size.loaded,
    rows: size.rows, fullRows: size.full, deltaRows: size.delta,
    putMs, latestMs, getLatestMs, getOldestMs, targetsUsingMs,
  };
}

const mb = (n: number): string => (n / 1024 / 1024).toFixed(1);

export function formatResults(results: LayoutResult[]): string {
  const head = '| layout | heap MB | TOAST MB | index MB | total MB | as loaded MB | full / delta rows | load s | latest() ms | get(latest) ms | get(oldest) ms | targetsUsing() ms |';
  const sep = '| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |';
  const rows = results.map((r) =>
    `| ${r.layout} | ${mb(r.heapBytes)} | ${mb(r.toastBytes)} | ${mb(r.indexBytes)} | ${mb(r.totalBytes)} | ${mb(r.loadedBytes)} | ${r.fullRows} / ${r.deltaRows} | ${(r.putMs / 1000).toFixed(1)} | ${r.latestMs.toFixed(1)} | ${r.getLatestMs.toFixed(1)} | ${r.getOldestMs.toFixed(1)} | ${r.targetsUsingMs.toFixed(1)} |`);
  return [head, sep, ...rows].join('\n');
}
