/**
 * Claims audit (PR #140, "What wording could NOT fix" 1): GET /v1/data/access-log was served, but the hosted worker
 * never wrapped its Git clients with AccessLoggingGitHostClient, so the log stayed empty and "reads outside the policy
 * are refused and logged as denied" was not active.
 *
 * Here the real hosted composition (composeWorker) scans a fixture repository through the real GitHubAppClient and a
 * fake GitHub REST API, then resolves CODEOWNERS, then something tries to read source code. The workspace's
 * repo_access_log must hold exactly the dependency files and CODEOWNERS as `read`, and the source read as `denied`
 * (never fetched). The same for a repository big enough for the blob-less partial clone (more than 50 files).
 * One PGlite for the file (lesson 14).
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { CommandRunner, FeatureFlagKey, FeatureFlags, HttpClient, Target, TenantContext, TenantId } from '@cvecatcher/contracts';
import type { InventoryActivities } from '@cvecatcher/contracts/temporal';
import { fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { limitsFromEnv } from '@cvecatcher/limits';
import { PgTargetRepository } from '@cvecatcher/inventory';
import {
  createPgliteDb, gitBlobSha1, migrate, PgAccessLog, PgGitConnectionStore, PgTenantRepository, ScriptedCommandRunner, type AccessLogEntry, type Db,
} from '@cvecatcher/platform-core';
import { bootstrapTenant, composeWorker, migrationDirs } from '../src/compose.js';
import type { WorkerExtraEnv } from '../src/extra-env.js';
import { config, TENANT } from './helpers.js';
import { pruneAccessLog } from '../src/hosts/access-log.js';

const PEM = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const COMMIT = 'c'.repeat(40);
const clock = fixedClock('2026-12-04T10:00:00.000Z');
const SOURCE = 'export const secret = "source code must never be fetched";\n';

const manifest = (name: string, deps: string[]) => JSON.stringify({ name, version: '1.0.0', dependencies: Object.fromEntries(deps.map((d) => [d, '^1.0.0'])) });
const lockfile = JSON.stringify({
  name: 'app', version: '1.0.0', lockfileVersion: 3, requires: true,
  packages: { '': { name: 'app', version: '1.0.0', dependencies: { 'left-pad': '^1.3.0' } }, 'node_modules/left-pad': { version: '1.3.0', resolved: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz', integrity: 'sha512-AAAA' } },
});

/** A repository: dependency files, CODEOWNERS, source code and docs. `extraPackages` makes it partial-clone sized. */
function fixtureRepo(extraPackages: number): Map<string, string> {
  const files = new Map<string, string>([
    ['package.json', manifest('app', ['left-pad'])],
    ['package-lock.json', lockfile],
    ['.github/CODEOWNERS', '* @acme/platform\n'],
    ['src/index.ts', SOURCE],
    ['README.md', '# app\n'],
  ]);
  for (let i = 0; i < extraPackages; i++) files.set(`packages/p${i}/package.json`, manifest(`p${i}`, [`dep-${i}`]));
  return files;
}
const DEPENDENCY_FILES = (extra: number) => ['package-lock.json', 'package.json', ...Array.from({ length: extra }, (_, i) => `packages/p${i}/package.json`)].sort();

/** The GitHub REST API for installation 42 and one repository: tree, blobs and the contents API. Records every request. */
class FakeGitHub implements HttpClient {
  readonly calls: string[] = [];
  constructor(private readonly repo: string, private readonly files: Map<string, string>) {}
  sha(p: string): string { return gitBlobSha1(Buffer.from(this.files.get(p)!)); }
  async request(req: Parameters<HttpClient['request']>[0]) {
    const u = new URL(req.url);
    this.calls.push(`${req.method} ${u.pathname}`);
    const json = (status: number, body: unknown) => ({ status, headers: {}, body: new TextEncoder().encode(JSON.stringify(body)) });
    if (req.method === 'POST' && u.pathname === '/app/installations/42/access_tokens') return json(201, { token: 'ghs_' + 'x'.repeat(36), expires_at: '2026-12-04T11:00:00Z' });
    if (u.pathname === `/repos/${this.repo}/commits/main`) return { status: 200, headers: {}, body: new TextEncoder().encode(COMMIT) };
    if (u.pathname === `/repos/${this.repo}/git/trees/${COMMIT}`) {
      return json(200, { sha: COMMIT, truncated: false, tree: [...this.files].map(([path, c]) => ({ path, mode: '100644', type: 'blob', sha: this.sha(path), size: Buffer.byteLength(c) })) });
    }
    const blob = /^\/repos\/[^/]+\/[^/]+\/git\/blobs\/([0-9a-f]{40})$/.exec(u.pathname);
    if (blob) {
      const hit = [...this.files.keys()].find((p) => this.sha(p) === blob[1]);
      return hit ? json(200, { encoding: 'base64', content: Buffer.from(this.files.get(hit)!).toString('base64') }) : json(404, { message: 'Not Found' });
    }
    const contents = new RegExp(`^/repos/${this.repo}/contents/(.+)$`).exec(u.pathname);
    if (contents) {
      const path = decodeURIComponent(contents[1]!);
      const c = this.files.get(path);
      return c === undefined ? json(404, { message: 'Not Found' }) : json(200, { type: 'file', encoding: 'base64', content: Buffer.from(c).toString('base64'), sha: this.sha(path) });
    }
    return json(404, { message: `unexpected ${req.method} ${u.pathname}` });
  }
}

/** git for the blob-less partial clone: scripted steps; `checkout` writes the requested paths into GIT_WORK_TREE. */
function partialCloneRunner(repo: string, gh: FakeGitHub, files: Map<string, string>): CommandRunner & { calls: string[] } {
  const lsTree = [...files.keys()].map((p) => `100644 blob ${gh.sha(p)}\t${p}\0`).join('');
  const scripted = new ScriptedCommandRunner({
    'git init -q': {},
    [`git remote add origin https://github.com/${repo}.git`]: {},
    [`git fetch -q --filter=blob:none --depth 1 --no-tags origin ${COMMIT}`]: {},
    [`git ls-tree -r -z --full-tree ${COMMIT}`]: { stdout: lsTree },
    'git -c fetch.negotiationAlgorithm=noop fetch *': {},
    [`git checkout -q ${COMMIT} -- *`]: {},
  });
  return {
    calls: scripted.calls,
    async run(cmd) {
      const r = await scripted.run(cmd);
      if (cmd.args[0] === 'init') await mkdir(join(cmd.env!.GIT_DIR!, 'objects'), { recursive: true });
      if (cmd.args[0] === 'checkout') {
        for (const p of cmd.args.slice(cmd.args.indexOf('--') + 1)) {
          await mkdir(join(cmd.env!.GIT_WORK_TREE!, p, '..'), { recursive: true });
          await writeFile(join(cmd.env!.GIT_WORK_TREE!, p), files.get(p) ?? '');
        }
      }
      return r;
    },
  };
}

/** Feature flags with the source-analysis opt-in set per test. */
class Flags implements FeatureFlags {
  sourceAnalysis = false;
  async isEnabled(flag: FeatureFlagKey): Promise<boolean> { return flag === 'source-analysis' ? this.sourceAnalysis : false; }
  async snapshot(): Promise<Record<FeatureFlagKey, boolean>> { return {} as Record<FeatureFlagKey, boolean>; }
  async setGlobal(): Promise<void> {}
  async setForTenant(): Promise<void> {}
}

let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, migrationDirs());
});
afterAll(async () => { await db.close(); });

let seq = 0;
async function hostedScan(o: { extraPackages: number; sourceAnalysis?: boolean }) {
  const repo = `acme/app-${++seq}`;
  const files = fixtureRepo(o.extraPackages);
  const gh = new FakeGitHub(repo, files);
  const runner = partialCloneRunner(repo, gh, files);
  const flags = new Flags();
  flags.sourceAnalysis = o.sourceAnalysis ?? false;
  const extra: WorkerExtraEnv = {
    githubApp: { appId: '6013722', privateKeyPem: PEM },
    hosted: { appBaseUrl: 'https://app.example.com', limits: limitsFromEnv({}), gitOAuth: {} },
  };
  const cfg = config();
  const comp = composeWorker({ config: cfg, extra, db, logger: new RecordingLogger(), clock, http: gh, runner, hosted: { flags } });
  await bootstrapTenant(new PgTenantRepository(db), cfg, clock);
  const ctx: TenantContext = await comp.deps.context(TENANT);
  if ((await new PgGitConnectionStore(db).list(ctx)).length === 0) {
    await new PgGitConnectionStore(db).create(ctx, { provider: 'github', auth: 'app', account: '42', secretRef: 'git.github.app', createdBy: 'u1' }, clock.now().toISOString());
  }
  const targetId = `repo-0000000a1${String(seq).padStart(3, '0')}`;
  const target: Target = { id: targetId, tenantId: TENANT, kind: 'repo', ref: repo, defaultBranch: 'main', internetFacing: false, environment: 'prod', provider: 'github' };
  await new PgTargetRepository(db).upsert(ctx, target);
  const inventory = comp.activities.inventory as InventoryActivities;
  const result = await inventory.generateAndStoreSbom(TENANT, targetId);
  const sbom = await inventory.latestSbom(TENANT, targetId);
  // Ownership: CODEOWNERS through the worker's ownership source.
  const owner = await comp.registries.ownershipSources.get('codeowners').resolve(ctx, sbom!.components[0]!, target);
  // Something asks for source code through the products' Git client (watch/detect read through deps.git).
  const source = await comp.deps.git!.forTarget(target).readFile(ctx, repo, 'src/index.ts', 'main');
  const log = (await new PgAccessLog(db).list(TENANT as TenantId, { limit: 1000 })).items.filter((e) => e.repo === repo);
  return { repo, gh, runner, result, owner, source, log };
}

const paths = (log: AccessLogEntry[], outcome: AccessLogEntry['outcome'], purpose?: AccessLogEntry['purpose']) =>
  log.filter((e) => e.outcome === outcome && (!purpose || e.purpose === purpose)).map((e) => e.path).sort();

describe('hosted worker: access log of repository reads (claims audit #140)', () => {
  it('API fetch: logs exactly the dependency files and CODEOWNERS as read; a source read is refused and logged as denied', async () => {
    const r = await hostedScan({ extraPackages: 0 });
    expect(r.result.changed).toBe(true);
    expect(r.owner?.resolvedBy).toBe('codeowners');
    expect(r.source).toBeNull();

    expect(paths(r.log, 'read', 'inventory')).toEqual(DEPENDENCY_FILES(0));
    expect(paths(r.log, 'read', 'ownership')).toEqual(['.github/CODEOWNERS']);
    expect(paths(r.log, 'read')).toEqual([...DEPENDENCY_FILES(0), '.github/CODEOWNERS'].sort());
    expect(r.log.filter((e) => e.outcome === 'denied')).toEqual([
      expect.objectContaining({ path: 'src/index.ts', purpose: 'inventory', fileClass: 'other', provider: 'github' }),
    ]);
    expect(r.log.filter((e) => e.outcome === 'missing')).toEqual([]);
    // Every read row names the commit or ref it was read at.
    expect(r.log.filter((e) => e.purpose === 'inventory' && e.outcome === 'read').every((e) => e.commit === COMMIT)).toBe(true);
    // The denied file was never requested from GitHub, nor any other non-dependency file.
    expect(r.gh.calls.filter((c) => c.includes('/contents/src/') || c.includes(`/blobs/${r.gh.sha('src/index.ts')}`) || c.includes(`/blobs/${r.gh.sha('README.md')}`))).toEqual([]);
    expect(r.runner.calls).toEqual([]); // API path: no partial clone
  });

  it('partial clone (more than 50 dependency files): every file git checks out is logged; source still denied', async () => {
    const r = await hostedScan({ extraPackages: 60 });
    expect(r.result.changed).toBe(true);
    expect(r.runner.calls.some((c) => c.startsWith('git fetch -q --filter=blob:none'))).toBe(true);
    expect(r.gh.calls.some((c) => c.includes('/git/blobs/'))).toBe(false); // not the API path
    const checkedOut = r.runner.calls.filter((c) => c.startsWith('git checkout ')).flatMap((c) => c.slice(c.indexOf(' -- ') + 4).split(' ')).sort();
    expect(checkedOut).toEqual(DEPENDENCY_FILES(60));
    expect(paths(r.log, 'read', 'inventory')).toEqual(DEPENDENCY_FILES(60));
    expect(paths(r.log, 'read')).toEqual([...DEPENDENCY_FILES(60), '.github/CODEOWNERS'].sort());
    expect(paths(r.log, 'denied')).toEqual(['src/index.ts']);
  });

  it('a workspace that opted into source analysis: the source read is allowed but still logged', async () => {
    const r = await hostedScan({ extraPackages: 0, sourceAnalysis: true });
    expect(r.source).toBe(SOURCE);
    expect(paths(r.log, 'denied')).toEqual([]);
    expect(r.log.filter((e) => e.path === 'src/index.ts')).toEqual([expect.objectContaining({ outcome: 'read', fileClass: 'other', purpose: 'inventory' })]);
  });

  it('keeps one year: older rows are pruned per workspace, newer rows stay', async () => {
    const log = new PgAccessLog(db);
    const row = (at: string, path: string): AccessLogEntry => ({ at, provider: 'github', repo: 'acme/retention', path, commit: COMMIT, purpose: 'inventory', fileClass: 'dependency', outcome: 'read' });
    await log.record(TENANT as TenantId, [row('2025-11-01T00:00:00.000Z', 'old/package.json'), row('2026-06-01T00:00:00.000Z', 'new/package.json')]);
    expect(await pruneAccessLog(log, [TENANT as TenantId], clock.now())).toBeGreaterThanOrEqual(1);
    const left = (await log.list(TENANT as TenantId, { limit: 1000 })).items.filter((e) => e.repo === 'acme/retention').map((e) => e.path);
    expect(left).toEqual(['new/package.json']);
  });
});
