/**
 * WP-128 measure: a synthetic repository shaped like the owner's (acme/cvecatcher: 901 dependency files, almost
 * all test fixtures, ~45,000 packages) scanned through the worker's own composition (composeWorker: reader-first
 * CdxgenRepoSource with stage budgets, the inventory activity with progress, settings and heartbeats, PGlite) over a
 * dependency-file checkout (checkoutFiles, as the GitHub App client does). Fakes: the Git host (in memory) and the
 * clock. It completes, stays under the worker's memory limit (deploy/prod/docker-compose.yml: 2560 MB container, 1536 MB
 * heap), and the fixture exclusion cuts the work. No absolute timing budget: only ratios (lessons 7 and 11).
 * Numbers are printed (`WP-128 bench`) for the PR.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { sha256Hex, type GitHubClient, type RepoFileEntry, type Target, type TenantContext } from '@cvecatcher/contracts';
import type { InventoryActivities } from '@cvecatcher/contracts/temporal';
import { FakeGitHubClient, fixedClock } from '@cvecatcher/contracts/fakes';
import {
  PgRepoScanSettingsStore, PgScanProgressStore, PgTargetRepository, SCAN_STATE_DDL, fixtureSkipGap, type ScanProgressRecord,
} from '@cvecatcher/inventory';
import { createPgliteDb, JsonLogger, migrate, PgTenantRepository, ScriptedCommandRunner, type Db } from '@cvecatcher/platform-core';
import { bootstrapTenant, composeWorker, migrationDirs } from '../src/compose.js';
import { config, TENANT } from './helpers.js';

const FIXTURE_CASES = 880;
const PACKAGES_PER_FIXTURE = 50;
const REAL_LOCKFILES = 21;
const PACKAGES_PER_REAL = 50;
const SCALE = Number(process.env['FUZZ_BUDGET_SCALE'] ?? 1) || 1;
const WORKER_HEAP_LIMIT_MB = 1536;
const WORKER_CONTAINER_LIMIT_MB = 2560;

/** npm lockfile v3 with `n` direct packages named `<prefix>-<i>`. */
function lockfile(prefix: string, n: number): string {
  const packages: Record<string, unknown> = { '': { name: prefix, version: '1.0.0', dependencies: Object.fromEntries(Array.from({ length: n }, (_, i) => [`${prefix}-${i}`, `^1.${i}.0`])) } };
  for (let i = 0; i < n; i++) packages[`node_modules/${prefix}-${i}`] = { version: `1.${i}.0`, resolved: `https://registry.npmjs.org/${prefix}-${i}/-/${prefix}-${i}-1.${i}.0.tgz`, integrity: 'sha512-AAAA' };
  return JSON.stringify({ name: prefix, version: '1.0.0', lockfileVersion: 3, requires: true, packages });
}
const manifest = (prefix: string, n: number) => JSON.stringify({ name: prefix, version: '1.0.0', dependencies: Object.fromEntries(Array.from({ length: n }, (_, i) => [`${prefix}-${i}`, `^1.${i}.0`])) });

/** The repository: 880 fixture lockfiles under apps/cli/test/golden (like the owner's), 21 real ones, some source. */
function syntheticRepo(): Record<string, string> {
  const files: Record<string, string> = {};
  for (let c = 0; c < FIXTURE_CASES; c++) files[`apps/cli/test/golden/case-${c}/package-lock.json`] = lockfile(`fx${c}`, PACKAGES_PER_FIXTURE);
  for (let r = 0; r < REAL_LOCKFILES; r++) {
    const dir = r === 0 ? '' : `packages/p${r}/`;
    files[`${dir}package.json`] = manifest(`real${r}`, PACKAGES_PER_REAL);
    files[`${dir}package-lock.json`] = lockfile(`real${r}`, PACKAGES_PER_REAL);
  }
  for (let s = 0; s < 50; s++) files[`src/module-${s}.ts`] = `export const x${s} = ${s};`;
  return files;
}

/** The Git host: a dependency-file checkout of an in-memory tree (what GitHubAppClient.checkoutFiles writes). */
class InMemoryRepoHost implements GitHubClient {
  private readonly fake = new FakeGitHubClient();
  readFile = this.fake.readFile.bind(this.fake);
  listRepoTeams = this.fake.listRepoTeams.bind(this.fake);
  mergePullRequest = this.fake.mergePullRequest.bind(this.fake);
  fetched = 0;
  constructor(private readonly files: Record<string, string>) {}
  async checkout(): Promise<never> { throw new Error('the hosted path never checks out source code'); }
  async checkoutFiles(_c: TenantContext, _repo: string, _ref: string, match: (p: string) => boolean) {
    const dir = await mkdtemp(join(tmpdir(), 'vc-wp128-bench-'));
    const accepted = Object.keys(this.files).sort().filter(match);
    this.fetched = accepted.length;
    const out: RepoFileEntry[] = [];
    for (const p of accepted) {
      await mkdir(dirname(join(dir, p)), { recursive: true });
      await writeFile(join(dir, p), this.files[p]!);
      out.push({ path: p, blobSha: sha256Hex(this.files[p]!).slice(0, 40) });
    }
    return { path: dir, commit: 'a'.repeat(40), files: out, cleanup: () => rm(dir, { recursive: true, force: true }) };
  }
}

/** Peak RSS and heap while `fn` runs (sampled every 20 ms), in MB above the baseline. */
async function measured<T>(fn: () => Promise<T>): Promise<{ result: T; ms: number; peakRssMb: number; peakHeapMb: number; rssGrowthMb: number }> {
  const base = process.memoryUsage();
  let peakRss = base.rss;
  let peakHeap = base.heapUsed;
  const sample = () => { const m = process.memoryUsage(); peakRss = Math.max(peakRss, m.rss); peakHeap = Math.max(peakHeap, m.heapUsed); };
  const timer = setInterval(sample, 20);
  const t0 = performance.now();
  try {
    const result = await fn();
    sample();
    const mb = (b: number) => Math.round(b / 1024 / 1024);
    return { result, ms: Math.round(performance.now() - t0), peakRssMb: mb(peakRss), peakHeapMb: mb(peakHeap), rssGrowthMb: mb(peakRss - base.rss) };
  } finally {
    clearInterval(timer);
  }
}

describe('WP-128 bench: 900 dependency files / 45,000 packages through the worker', () => {
  let db: Db;
  let migrationsDir: string;
  beforeAll(async () => {
    db = await createPgliteDb();
    await migrate(db, migrationDirs());
    // The WP-128 tables, applied by hand.
    migrationsDir = await mkdtemp(join(tmpdir(), 'vc-wp128-mig-'));
    await writeFile(join(migrationsDir, 'inventory_1000_scan_state.sql'), SCAN_STATE_DDL);
    await migrate(db, [migrationsDir]);
  });
  afterAll(async () => {
    await db.close();
    await rm(migrationsDir, { recursive: true, force: true });
  });

  it('completes, stays under the worker memory limit, and the fixture exclusion cuts the work', async () => {
    const files = syntheticRepo();
    const host = new InMemoryRepoHost(files);
    const cfg = config();
    const clock = fixedClock('2026-12-02T10:00:00.000Z');
    const logger = new JsonLogger({ app: 'wp128-bench' }, undefined, () => {});
    const comp = composeWorker({ config: cfg, extra: {}, db, logger, runner: new ScriptedCommandRunner({}), clock, github: host });
    await bootstrapTenant(new PgTenantRepository(db), cfg, clock);
    const ctx = await comp.deps.context(TENANT);
    const targets = new PgTargetRepository(db);
    const inventory = comp.activities.inventory as InventoryActivities;
    const progress = new PgScanProgressStore(db);
    const settings = new PgRepoScanSettingsStore(db, clock);

    const scan = async (id: string, includeTestFixtures: boolean) => {
      const target: Target = { id, tenantId: TENANT, kind: 'repo', ref: `acme/${id}`, defaultBranch: 'main', internetFacing: false, environment: 'prod' };
      await targets.upsert(ctx, target);
      await settings.set(ctx, id, { includeTestFixtures });
      const run = await measured(() => inventory.generateAndStoreSbom(TENANT, id));
      const sbom = await inventory.latestSbom(TENANT, id);
      return { ...run, fetched: host.fetched, packages: sbom?.components.length ?? 0, sbom, progress: (await progress.list(ctx, [id]))[0] };
    };

    const dependencyFiles = Object.keys(files).filter((p) => p.endsWith('.json')).length;
    expect(dependencyFiles).toBe(FIXTURE_CASES + 2 * REAL_LOCKFILES);
    // Fixtures included first (the slow case), so the default run cannot profit from a warm-up the other did not get.
    const all = await scan('tgt-all', true);
    const def = await scan('tgt-default', false);

    // eslint-disable-next-line no-console
    console.log('WP-128 bench', JSON.stringify({
      dependencyFiles,
      includeFixtures: { fetched: all.fetched, packages: all.packages, ms: all.ms, peakRssMb: all.peakRssMb, peakHeapMb: all.peakHeapMb, rssGrowthMb: all.rssGrowthMb },
      default: { fetched: def.fetched, packages: def.packages, ms: def.ms, peakRssMb: def.peakRssMb, peakHeapMb: def.peakHeapMb, rssGrowthMb: def.rssGrowthMb },
      timeRatio: Number((all.ms / Math.max(1, def.ms)).toFixed(1)),
    }));

    // Completes with every package (fixtures included) ...
    expect(all.result.changed).toBe(true);
    expect(all.packages).toBe(FIXTURE_CASES * PACKAGES_PER_FIXTURE + REAL_LOCKFILES * PACKAGES_PER_REAL);
    expect(all.packages).toBeGreaterThanOrEqual(45_000);
    // ... in less memory than the worker has (the whole test process, PGlite included, is measured).
    expect(all.peakHeapMb).toBeLessThan(WORKER_HEAP_LIMIT_MB);
    expect(all.peakRssMb).toBeLessThan(WORKER_CONTAINER_LIMIT_MB);

    // The default skips the 880 fixture lockfiles: only the real files are fetched and read.
    expect(def.fetched).toBe(2 * REAL_LOCKFILES);
    expect(def.packages).toBe(REAL_LOCKFILES * PACKAGES_PER_REAL);
    expect(def.sbom?.coverageGaps).toContain(fixtureSkipGap(FIXTURE_CASES));
    expect(def.sbom?.gaps?.find((g) => g.detail === fixtureSkipGap(FIXTURE_CASES))).toMatchObject({ kind: 'not-inventoried', count: FIXTURE_CASES });
    // Ratios only: the work is cut by an order of magnitude in packages, and clearly in time.
    expect(all.packages / def.packages).toBeGreaterThan(40);
    expect(all.ms / def.ms).toBeGreaterThan(3 / Math.min(SCALE, 3));

    // The tracker sees real numbers: matching N packages (detect marks done after its scan check).
    expect(all.progress).toMatchObject<Partial<ScanProgressRecord>>({ stage: 'matching', packages: all.packages });
    expect(def.progress).toMatchObject<Partial<ScanProgressRecord>>({ stage: 'matching', packages: def.packages, skippedFixtures: FIXTURE_CASES });
  }, 600_000 * SCALE);
});
