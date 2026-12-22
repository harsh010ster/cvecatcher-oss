/**
 * WP-141 reproduction of the live bug: the owner added acme/cvecatcher through the GitHub App on the hosted
 * (staging) server and the scan stopped at "Fetching dependency files" with "The scan stopped before it finished".
 *
 * Root cause: the hosted worker built its GitHubAppClient with SecretStoreInstallationLocator, which reads the tenant
 * secret `github.installation_id`. The hosted API's connect flow stores the installation as a git connection and
 * writes no such secret (the API itself uses ConnectionInstallationLocator). So every hosted GitHub App scan threw
 * GitHubNotInstalledError while fetching, three attempts, then the workflow's catch-all sentence. Repository size was
 * not the cause: with test fixtures excluded before fetching, this repository has fewer than 50 dependency files.
 * WP-128's bench used an in-memory Git host and never reached the App client, which is why it did not show.
 *
 * Here the real composition (composeWorker, hosted) talks to a fake GitHub REST API through the real GitHubAppClient,
 * for a tree shaped like the repository: hundreds of golden fixture lockfiles under apps/cli/test/golden, fixtures
 * under test/fixtures, real manifests (some under test/ directories, which stay scanned) and a lockfile over the
 * per-file size cap. Before: no installation, the cause github_access_lost. After: it scans, and no fixture blob is
 * ever requested (excluded before fetching).
 */
import { generateKeyPairSync } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { HttpClient, Target, TenantContext } from '@cvecatcher/contracts';
import type { InventoryActivities } from '@cvecatcher/contracts/temporal';
import { fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { limitsFromEnv } from '@cvecatcher/limits';
import { PgScanProgressStore, PgTargetRepository, scanFailureCause } from '@cvecatcher/inventory';
import {
  createPgliteDb, DEFAULT_MAX_FILE_BYTES, GitHubNotInstalledError, gitBlobSha1, migrate, PgGitConnectionStore, PgTenantRepository, ScriptedCommandRunner, type Db,
} from '@cvecatcher/platform-core';
import { bootstrapTenant, composeWorker, migrationDirs } from '../src/compose.js';
import type { WorkerExtraEnv } from '../src/extra-env.js';
import { config, TENANT } from './helpers.js';

const PEM = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const REPO = 'acme/cvecatcher';
const COMMIT = 'c'.repeat(40);
const API = 'https://api.github.com';
const clock = fixedClock('2026-12-03T10:00:00.000Z');

const manifest = (name: string, deps: string[]) => JSON.stringify({ name, version: '1.0.0', dependencies: Object.fromEntries(deps.map((d) => [d, '^1.0.0'])) });

/** path -> content (null: only in the tree, with `size`, never served). */
function repositoryLikeThisOne(): Map<string, { content: string | null; size: number }> {
  const files = new Map<string, { content: string | null; size: number }>();
  const add = (p: string, content: string) => files.set(p, { content, size: Buffer.byteLength(content) });
  // Golden fixtures: full copies of other projects' lockfiles (never fetched by default).
  for (let i = 0; i < 400; i++) files.set(`apps/cli/test/golden/case-${i}/repo/package-lock.json`, { content: null, size: 200_000 });
  for (let i = 0; i < 400; i++) files.set(`apps/cli/test/golden/case-${i}/repo/package.json`, { content: null, size: 2_000 });
  for (let i = 0; i < 60; i++) files.set(`packages/inventory/test/fixtures/f${i}/requirements.txt`, { content: null, size: 300 });
  // Real manifests, two of them under test/ directories (kept: real projects keep requirements there).
  add('package.json', manifest('cvecatcher', ['left-pad']));
  add('package-lock.json', JSON.stringify({
    name: 'cvecatcher', version: '1.0.0', lockfileVersion: 3, requires: true,
    packages: { '': { name: 'cvecatcher', version: '1.0.0', dependencies: { 'left-pad': '^1.3.0' } }, 'node_modules/left-pad': { version: '1.3.0', resolved: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz', integrity: 'sha512-AAAA' } },
  }));
  for (let i = 0; i < 30; i++) add(`packages/p${i}/package.json`, manifest(`p${i}`, [`dep-${i}`]));
  add('packages/matching/test/property/reference/composer.json', JSON.stringify({ require: { 'monolog/monolog': '2.0.0' } }));
  add('packages/matching/test/property/reference/record/go/go.mod', 'module example.com/x\n\ngo 1.22\n');
  // A real (non-fixture) lockfile over the per-file size cap: skipped and reported, never downloaded.
  files.set('tools/bench/pnpm-lock.yaml', { content: null, size: DEFAULT_MAX_FILE_BYTES + 1 });
  // Source code (never fetched).
  for (let i = 0; i < 100; i++) add(`apps/api/src/m${i}.ts`, `export const m${i} = ${i};\n`);
  return files;
}

/** The GitHub REST API for one installation (42) and one repository. Records every request. */
class FakeGitHub implements HttpClient {
  readonly calls: string[] = [];
  readonly tokenBodies: unknown[] = [];
  constructor(private readonly files: Map<string, { content: string | null; size: number }>) {}
  private sha(p: string): string {
    const f = this.files.get(p)!;
    return f.content !== null ? gitBlobSha1(Buffer.from(f.content)) : gitBlobSha1(Buffer.from(`placeholder:${p}`));
  }
  async request(req: Parameters<HttpClient['request']>[0]) {
    const u = new URL(req.url);
    this.calls.push(`${req.method} ${u.pathname}`);
    const json = (status: number, body: unknown) => ({ status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) });
    if (req.method === 'POST' && u.pathname === '/app/installations/42/access_tokens') {
      this.tokenBodies.push(JSON.parse(String(req.body)));
      return json(201, { token: 'ghs_' + 'x'.repeat(36), expires_at: '2026-12-03T11:00:00Z' });
    }
    if (u.pathname === `/repos/${REPO}/commits/main`) return { status: 200, headers: {}, body: new TextEncoder().encode(COMMIT) };
    if (u.pathname === `/repos/${REPO}/git/trees/${COMMIT}`) {
      return json(200, { sha: COMMIT, truncated: false, tree: [...this.files].map(([path, f]) => ({ path, mode: '100644', type: 'blob', sha: this.sha(path), size: f.size })) });
    }
    const blob = /^\/repos\/[^/]+\/[^/]+\/git\/blobs\/([0-9a-f]{40})$/.exec(u.pathname);
    if (blob) {
      const hit = [...this.files].find(([p, f]) => f.content !== null && this.sha(p) === blob[1]);
      if (!hit) return json(404, { message: 'Not Found (a blob the test never serves)' });
      return json(200, { encoding: 'base64', content: Buffer.from(hit[1].content!).toString('base64') });
    }
    return json(404, { message: `unexpected ${req.method} ${u.pathname}` });
  }
}

let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, migrationDirs());
});
afterAll(async () => { await db.close(); });

async function scan(o: { hosted: boolean; targetId: string }) {
  const files = repositoryLikeThisOne();
  const github = new FakeGitHub(files);
  const extra: WorkerExtraEnv = {
    githubApp: { appId: '6013722', privateKeyPem: PEM },
    ...(o.hosted ? { hosted: { appBaseUrl: 'https://app.example.com', limits: limitsFromEnv({}), gitOAuth: {} } } : {}),
  };
  const cfg = config();
  const comp = composeWorker({ config: cfg, extra, db, logger: new RecordingLogger(), clock, http: github, runner: new ScriptedCommandRunner({}) });
  await bootstrapTenant(new PgTenantRepository(db), cfg, clock);
  const ctx: TenantContext = await comp.deps.context(TENANT);
  // What the hosted API's connect flow stores for a GitHub App installation: a git connection, no secret.
  if ((await new PgGitConnectionStore(db).list(ctx)).length === 0) {
    await new PgGitConnectionStore(db).create(ctx, { provider: 'github', auth: 'app', account: '42', secretRef: 'git.github.app', createdBy: 'u1' }, clock.now().toISOString());
  }
  const target: Target = { id: o.targetId, tenantId: TENANT, kind: 'repo', ref: REPO, defaultBranch: 'main', internetFacing: false, environment: 'prod', provider: 'github' };
  await new PgTargetRepository(db).upsert(ctx, target);
  const inventory = comp.activities.inventory as InventoryActivities;
  const result = await inventory.generateAndStoreSbom(TENANT, o.targetId).then((r) => ({ ok: r }), (e: unknown) => ({ error: e }));
  const progress = (await new PgScanProgressStore(db).list(ctx, [o.targetId]))[0];
  const sbom = await inventory.latestSbom(TENANT, o.targetId);
  return { github, result, progress, sbom, files };
}

describe('hosted GitHub App scan of a repository like acme/cvecatcher', () => {
  it('before the fix: only the secret-store locator, so the installation is not found while fetching (github_access_lost)', async () => {
    const r = await scan({ hosted: false, targetId: 'repo-00000000b001' });
    expect('error' in r.result && r.result.error).toBeInstanceOf(GitHubNotInstalledError);
    expect(r.github.calls).toEqual([]); // stopped before any GitHub call: "Fetching dependency files"
    expect(r.progress?.stage).toBe('failed');
    expect(scanFailureCause(r.progress?.reason)).toBe('github_access_lost');
  });

  it('after the fix: the hosted worker finds the installation in the git connections and the scan completes', async () => {
    const r = await scan({ hosted: true, targetId: 'repo-00000000b002' });
    expect('ok' in r.result ? r.result.ok.changed : r.result).toBe(true);
    // Read-only installation token.
    expect(r.github.tokenBodies[0]).toEqual({ permissions: { contents: 'read', metadata: 'read', members: 'read' } });
    // Test fixtures are excluded BEFORE fetching: one tree listing, one blob per real dependency file, nothing else.
    const blobs = r.github.calls.filter((c) => c.includes('/git/blobs/'));
    expect(blobs).toHaveLength(34);
    expect(r.github.calls.filter((c) => c.includes('/git/trees/'))).toHaveLength(1);
    expect(r.github.calls.some((c) => c.includes('/contents/'))).toBe(false);
    // The tracker: real numbers, the 860 skipped fixture files, then matching.
    expect(r.progress).toMatchObject({ stage: 'matching', skippedFixtures: 860 });
    // The oversized (non-fixture) lockfile is named as a gap, never silently dropped.
    expect(r.sbom?.coverageGaps?.some((g) => g.startsWith('tools/bench/pnpm-lock.yaml: dependency file not read because it is larger than the size cap'))).toBe(true);
    expect(r.sbom?.components.map((c) => c.name)).toContain('left-pad');
  });
});
