/**
 * A GitLab target end to end through the worker composed in hosted mode (PGlite, fake GitLab host, scripted
 * Renovate): inventory -> findings -> Fix PR -> merge, plus coverage gaps for unreachable hosts and the plan gate.
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  DEFAULT_RETENTION, findingId, type CommandRunner, type CommitStatus, type Finding, type GitHostClient, type GitHubClient, type RemediationRef, type Target, type TenantContext,
} from '@cvecatcher/contracts';
import { ADV_LODASH, FakeMailer, fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { limitsFromEnv } from '@cvecatcher/limits';
import { PgTargetRepository } from '@cvecatcher/inventory';
import { createPgliteDb, DefaultGitHostRegistry, migrate, PgGitConnectionStore, RecordedHttpClient, type Db } from '@cvecatcher/platform-core';
import { bootstrapTenant, composeWorker, migrationDirs, type Composition } from '../src/compose.js';
import type { WorkerExtraEnv } from '../src/extra-env.js';
import { HostRoutingInventorySource } from '../src/hosts/inventory.js';
import { config } from './helpers.js';

const clock = fixedClock('2026-11-30T10:00:00.000Z');
const NOW = clock.now().toISOString();
const W = 'w-gitlab';
const TOKEN = 'glpat-not-a-real-token';

const PACKAGE_JSON = JSON.stringify({ name: 'app', version: '1.0.0', dependencies: { lodash: '^4.17.20' } });
const PACKAGE_LOCK = JSON.stringify({
  name: 'app', version: '1.0.0', lockfileVersion: 3, requires: true,
  packages: { '': { name: 'app', version: '1.0.0', dependencies: { lodash: '^4.17.20' } }, 'node_modules/lodash': { version: '4.17.20', resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz' } },
});

/** A GitLab host: files at one commit, CODEOWNERS, teams, merge requests and commit status. */
class FakeGitLab implements GitHostClient {
  readonly key = 'gitlab' as const;
  readonly files: Record<string, string> = { 'package.json': PACKAGE_JSON, 'package-lock.json': PACKAGE_LOCK, CODEOWNERS: '* @grp/backend\n', 'src/index.js': 'secret source' };
  readonly merged: { repo: string; n: number }[] = [];
  readonly statusAsked: string[] = [];
  status: CommitStatus = { state: 'success', checks: [{ name: 'test', state: 'success' }] };
  readonly fetched: string[] = [];
  constructor(private readonly root: string) {}
  async readFile(_ctx: TenantContext, repo: string, path: string) {
    if (repo !== 'grp/app') return null;
    return this.files[path] ?? null;
  }
  async checkout(): Promise<never> { throw new Error('full checkout not expected'); }
  async checkoutFiles(_ctx: TenantContext, repo: string, _ref: string, match: (p: string) => boolean) {
    const dir = await mkdtemp(join(this.root, 'co-'));
    const files = [];
    for (const [path, content] of Object.entries(this.files).sort()) {
      if (!match(path)) continue;
      this.fetched.push(`${repo}:${path}`);
      await mkdir(dirname(join(dir, path)), { recursive: true });
      await writeFile(join(dir, path), content);
      files.push({ path, sha: `sha-${path}`, blobSha: `sha-${path}`, size: content.length });
    }
    return { path: dir, commit: 'c0ffee', files, cleanup: () => rm(dir, { recursive: true, force: true }) };
  }
  async listRepos() { return []; }
  async listRepoTeams() { return [{ slug: 'backend', permission: 'admin' as const }]; }
  async mergePullRequest(_ctx: TenantContext, repo: string, n: number) { this.merged.push({ repo, n }); }
  async getPullRequest(_ctx: TenantContext, _repo: string, n: number) { return { number: n, body: '', headRef: 'x', merged: this.merged.some((m) => m.n === n) }; }
  async commitStatus(_ctx: TenantContext, repo: string, ref: string) { this.statusAsked.push(`${repo}@${ref}`); return this.status; }
}

/** The worker's GitHubClient: GitHub is not used by these targets, so every call fails loudly. */
const noGitHub: GitHubClient = {
  readFile: async () => { throw new Error('github used for a gitlab target'); },
  listRepoTeams: async () => { throw new Error('github used for a gitlab target'); },
  mergePullRequest: async () => { throw new Error('github used for a gitlab target'); },
  checkout: async () => { throw new Error('github used for a gitlab target'); },
};

/** Renovate stand-in: records each run's env, answers like Renovate 45 creating MR !7. */
class RenovateRecorder implements CommandRunner {
  readonly runs: { args: string[]; env: Record<string, string> }[] = [];
  async run(cmd: Parameters<CommandRunner['run']>[0]) {
    this.runs.push({ args: cmd.args, env: { ...(cmd.env ?? {}) } });
    if (cmd.bin === 'renovate' && cmd.args[0] === '--version') return { exitCode: 0, stdout: '45.3.2\n', stderr: '' };
    if (cmd.bin === 'renovate') {
      const lines = [
        { level: 30, msg: 'Repository started', repository: 'grp/app' },
        { level: 30, msg: 'PR created', repository: 'grp/app', pr: 7, branch: 'cvecatcher/lodash-4.x' },
        { level: 30, msg: 'Repository finished', repository: 'grp/app', result: 'done' },
      ];
      return { exitCode: 0, stdout: lines.map((l) => JSON.stringify(l)).join('\n'), stderr: '' };
    }
    throw new Error(`unexpected command ${cmd.bin} ${cmd.args.join(' ')}`);
  }
}

let db: Db;
let root: string;
let comp: Composition;
let gitlab: FakeGitLab;
let runner: RenovateRecorder;
let mailer: FakeMailer;
let ctx: TenantContext;
const target: Target = { id: 'tgt-gl', tenantId: W, kind: 'repo', ref: 'grp/app', defaultBranch: 'main', internetFacing: true, environment: 'prod', provider: 'gitlab' };

const limits = limitsFromEnv({});

beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, migrationDirs());
  root = await mkdtemp(join(tmpdir(), 'vc-wp99-'));
  gitlab = new FakeGitLab(root);
  runner = new RenovateRecorder();
  mailer = new FakeMailer();
  limits.autoFix = false;
  const extra: WorkerExtraEnv = { hosted: { appBaseUrl: 'https://app.example.com', limits, gitOAuth: {} } };
  const cfg = config();
  comp = composeWorker({
    config: cfg, extra, db, logger: new RecordingLogger(), clock, http: new RecordedHttpClient({}), runner, github: noGitHub,
    hosted: { registry: new DefaultGitHostRegistry([gitlab]), mailer, flags: { isEnabled: async () => true } },
  });
  await bootstrapTenant(comp.deps.tenants, cfg, clock);
  await comp.deps.tenants.upsert({ id: W, name: 'GitLab shop', region: 'eu', entitlements: [], aiProvider: 'disabled', aiTokenBudget: 0, retention: DEFAULT_RETENTION, createdAt: NOW });
  ctx = await comp.deps.context(W);
  await new PgTargetRepository(db).upsert(ctx, target);
  await new PgGitConnectionStore(db).create(ctx, { provider: 'gitlab', auth: 'token', account: 'grp', secretRef: 'git.gitlab.grp', createdBy: 'u1' }, NOW);
  await comp.deps.secrets.put(W, 'git.gitlab.grp', JSON.stringify({ token: TOKEN }));
  await comp.deps.advisories.upsert([ADV_LODASH]);
});

afterAll(async () => {
  await db.close();
  await rm(root, { recursive: true, force: true });
});

let finding: Finding;

describe('a GitLab target end to end (hosted worker)', () => {
  let pr: RemediationRef;

  it('inventories through the GitLab client: dependency files only, never source', async () => {
    expect(comp.registries.inventorySources.get('cdxgen-repo')).toBeInstanceOf(HostRoutingInventorySource);
    const r = await comp.activities.inventory.generateAndStoreSbom(W, target.id);
    expect(r.changed).toBe(true);
    const sbom = await comp.activities.inventory.latestSbom(W, target.id);
    expect(sbom?.components.map((c) => `${c.name}@${c.version}`)).toContain('lodash@4.17.20');
    expect(gitlab.fetched).toEqual(['grp/app:package-lock.json', 'grp/app:package.json']);
  });

  it('matches, routes ownership through GitLab CODEOWNERS and scores', async () => {
    const candidates = await comp.activities.detect.matchTarget(W, target.id, 'all');
    const c = candidates.find((x) => x.advisoryId === ADV_LODASH.id);
    expect(c).toBeDefined();
    const owner = await comp.activities.detect.resolveOwner(W, c!.asset, target.id);
    expect(owner.resolvedBy).toBe('codeowners');
    expect(owner.matchedRule).toContain('@grp/backend');
    const priority = await comp.activities.detect.scoreCandidate(W, c!);
    const fix = { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch' as const, fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: NOW };
    finding = {
      id: findingId(W, c!.advisoryId, c!.asset.id, owner.teamId), tenantId: W, advisoryId: c!.advisoryId, aliases: ADV_LODASH.aliases, asset: c!.asset,
      targetRef: target.ref, owner, state: 'FIX_AVAILABLE', priority, fix, createdAt: NOW, updatedAt: NOW,
    };
    await comp.deps.findings.upsert(ctx, finding);
  });

  it('opens the fix as a GitLab merge request with Renovate on the gitlab platform and the connection token', async () => {
    const outcome = await comp.activities.fix!.proposeRemediation(W, finding.id, finding.fix!);
    expect(outcome.kind).toBe('pr');
    pr = outcome as RemediationRef;
    expect(pr).toMatchObject({ provider: 'gitlab', id: '7', url: 'https://gitlab.com/grp/app/-/merge_requests/7', branch: 'cvecatcher/lodash-4.x', remediator: 'renovate', aiAuthored: false });
    const run = runner.runs.find((r) => r.args[0] === 'grp/app')!;
    const cfg = JSON.parse(run.env.RENOVATE_CONFIG!) as Record<string, unknown>;
    expect(cfg.platform).toBe('gitlab');
    expect(cfg.endpoint).toBe('https://gitlab.com/api/v4/');
    expect(run.env.RENOVATE_TOKEN).toBe(TOKEN);
    expect(run.env.RENOVATE_CONFIG).not.toContain(TOKEN);
    await comp.deps.findings.transition(ctx, finding.id, 'PR_OPEN', { remediation: pr });
  });

  it('the autoFix limit switches automatic merges off', async () => {
    const d = await comp.activities.fix!.evaluateAutoMerge(W, finding.fix!, pr, { status: 'success' });
    expect(d.merge).toBe(false);
    expect(d.reasons.join(' ')).toContain('automatic fixes are switched off for this workspace');
  });

  it('with auto-fix on, a missing CI signal is read from the host commit status', async () => {
    limits.autoFix = true;
    const d = await comp.activities.fix!.evaluateAutoMerge(W, finding.fix!, pr, { status: 'timeout', summary: 'no CI result' });
    expect(gitlab.statusAsked).toEqual(['grp/app@cvecatcher/lodash-4.x']);
    expect(d.reasons.join(' ')).not.toContain('switched off');
    expect(d.reasons.join(' ')).not.toMatch(/timeout|no CI/i);
  });

  it('merges the merge request through the GitLab client (idempotent)', async () => {
    await comp.activities.fix!.mergeRemediation(W, pr);
    await comp.activities.fix!.mergeRemediation(W, pr);
    expect(gitlab.merged).toEqual([{ repo: 'grp/app', n: 7 }]);
  });
});

describe('hosts the workspace cannot reach are coverage gaps', () => {
  it('a Bitbucket target without a client keeps the previous components and records a gap, twice the same', async () => {
    const bb: Target = { ...target, id: 'tgt-bb', ref: 'ws/repo', provider: 'bitbucket' };
    await new PgTargetRepository(db).upsert(ctx, bb);
    const first = await comp.activities.inventory.generateAndStoreSbom(W, bb.id);
    const sbom = await comp.activities.inventory.latestSbom(W, bb.id);
    expect(sbom?.components).toEqual([]);
    expect(sbom?.gaps?.map((g) => g.kind)).toEqual(['not-inventoried']);
    expect(sbom?.coverageGaps?.[0]).toContain('No Git host client is configured for bitbucket');
    expect(first.changed).toBe(true);
    const again = await comp.activities.inventory.generateAndStoreSbom(W, bb.id);
    expect(again).toMatchObject({ sbomId: first.sbomId, changed: false });
  });

  it('ownership falls through to the default team instead of failing', async () => {
    const bb: Target = { ...target, id: 'tgt-bb2', ref: 'ws/other', provider: 'bitbucket' };
    await new PgTargetRepository(db).upsert(ctx, bb);
    const owner = await comp.activities.detect.resolveOwner(W, { ...finding.asset, location: { ...finding.asset.location, targetId: bb.id } }, bb.id);
    expect(owner.resolvedBy).toBe('default');
  });
});
