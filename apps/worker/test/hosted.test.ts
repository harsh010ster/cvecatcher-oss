/**
 * Hosted mode of the worker: plan-aware schedules, reconcile idempotency, over-limit targets, weekly digest and
 * email alerts (fake mailer), worker plan and determinism of the hosted workflows.
 */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEFAULT_RETENTION, findingId, type Finding, type Target, type TenantContext, type TenantId } from '@cvecatcher/contracts';
import { ADV_LODASH, FakeMailer, fixedClock, RecordingLogger, sampleAsset } from '@cvecatcher/contracts/fakes';
import { TASK_QUEUES } from '@cvecatcher/contracts/temporal';
import { PgEmailConsentStore } from '@cvecatcher/accounts';
import { renderEmail } from '@cvecatcher/notify';
import { limitsFromEnv } from '@cvecatcher/limits';
import { PgTargetRepository } from '@cvecatcher/inventory';
import { createPgliteDb, DefaultGitHostRegistry, migrate, RecordedHttpClient, ScriptedCommandRunner, type Db } from '@cvecatcher/platform-core';
import { bootstrapTenant, composeWorker, migrationDirs, type Composition } from '../src/compose.js';
import type { WorkerExtraEnv } from '../src/extra-env.js';
import { parseHostedWorkerEnv } from '../src/extra-env.js';
import { digestCron, digestPeriod, hostedTenantSchedules, rescanCron } from '../src/hosted/schedules.js';
import { hostedWorkflowsPath } from '../src/workers.js';
import { config, fakeModules, FakeScheduleGateway, TENANT } from './helpers.js';

const clock = fixedClock('2026-12-02T09:00:00.000Z'); // a Wednesday
const NOW = clock.now().toISOString();

describe('schedule definitions (pure)', () => {
  it('the rescan interval decides the period; the minute stays the same for one workspace', () => {
    const daily = rescanCron('w1', 24 * 60);
    const hourly = rescanCron('w1', 60);
    expect(daily).toMatch(/^\d{1,2} \d{1,2} \* \* \*$/);
    expect(rescanCron('w1', 7 * 24 * 60)).toMatch(/^\d{1,2} \d{1,2} \* \* [0-6]$/); // weekly
    expect(hourly).toMatch(/^\d{1,2} \* \* \* \*$/);
    expect(daily.split(' ')[0]).toBe(hourly.split(' ')[0]);
  });

  it('never schedules more often than the limits allow; stagger is deterministic per tenant', () => {
    expect(rescanCron('w1', 30)).toMatch(/^\d{1,2} \* \* \* \*$/); // clamped to hourly
    expect(rescanCron('w1', 120)).toMatch(/^\d{1,2} [01]-23\/2 \* \* \*$/);
    expect(rescanCron('w1', 300)).toMatch(/^\d{1,2} [0-5]-23\/6 \* \* \*$/); // 5h -> every 6h
    expect(rescanCron('w1', 15 * 60)).toMatch(/^\d{1,2} \d{1,2} \* \* \*$/); // 15h -> daily
    expect(rescanCron('w1', 1440)).toBe(rescanCron('w1', 1440));
    const minutes = new Set(['a', 'b', 'c', 'd', 'e', 'f'].map((t) => rescanCron(t, 60)));
    expect(minutes.size).toBeGreaterThan(1);
  });

  it('digest on Mondays 06:00-08:59 UTC, for the previous full week', () => {
    expect(digestCron('w1')).toMatch(/^\d{1,2} [678] \* \* 1$/);
    expect(digestPeriod(new Date('2026-12-02T09:00:00Z'))).toEqual({ start: '2026-11-23T00:00:00.000Z', end: '2026-11-30T00:00:00.000Z' });
    expect(digestPeriod(new Date('2026-11-30T06:30:00Z'))).toEqual({ start: '2026-11-23T00:00:00.000Z', end: '2026-11-30T00:00:00.000Z' });
  });

  it('per-workspace schedules', () => {
    const defs = hostedTenantSchedules({ tenantId: 'w1', rescanIntervalMinutes: 1440, digest: true });
    expect(defs.map((d) => [d.scheduleId, d.workflowType, d.taskQueue])).toEqual([
      ['vc-detect-w1', 'detectKeepaliveWorkflow', TASK_QUEUES.detect],
      ['vc-digest-w1', 'weeklyDigestWorkflow', 'vc-hosted'],
      ['vc-rescan-w1', 'plannedRescanWorkflow', 'vc-hosted'],
    ]);
    expect(hostedTenantSchedules({ tenantId: 'w1', rescanIntervalMinutes: 1440, digest: false }).map((d) => d.scheduleId)).not.toContain('vc-digest-w1');
  });
});

describe('hosted env', () => {
  it('is off without VC_HOSTED and needs VC_APP_BASE_URL with it; values are never in the error', () => {
    expect(parseHostedWorkerEnv({})).toBeUndefined();
    expect(() => parseHostedWorkerEnv({ VC_HOSTED: '1' })).toThrow(/VC_APP_BASE_URL/);
    const h = parseHostedWorkerEnv({
      VC_HOSTED: '1', VC_APP_BASE_URL: 'https://app.example.com',
      VC_GIT_GITLAB_TOKEN_URL: 'https://gitlab.com/oauth/token', VC_GIT_GITLAB_CLIENT_ID: 'id', VC_GIT_GITLAB_CLIENT_SECRET: 's3cret',
      VC_GIT_BITBUCKET_CLIENT_ID: 'only-half',
    })!;
    expect(h.appBaseUrl).toBe('https://app.example.com');
    expect(Object.keys(h.gitOAuth)).toEqual(['gitlab']);
    expect(h.email).toBeUndefined();
  });
});

let db: Db;
let comp: Composition;
let mailer: FakeMailer;
let gateway: FakeScheduleGateway;
let W: TenantId;
let ownerId: string;
let ctx: TenantContext;

const limits = limitsFromEnv({});

beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, migrationDirs());
  mailer = new FakeMailer();
  gateway = new FakeScheduleGateway();
  const extra: WorkerExtraEnv = { hosted: { appBaseUrl: 'https://app.example.com', limits, gitOAuth: {} } };
  const cfg = config();
  comp = composeWorker({
    config: cfg, extra, db, logger: new RecordingLogger(), clock, modules: fakeModules(),
    http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}),
    hosted: { mailer, registry: new DefaultGitHostRegistry([]), flags: { isEnabled: async () => true } },
  });
  comp.bindScheduleGateway(gateway);
  await bootstrapTenant(comp.deps.tenants, cfg, clock);
  const accounts = comp.hosted!.accounts;
  const { user } = await accounts.signIn({ provider: 'github', subject: '1001', email: 'dev@example.com', emailVerified: true, displayName: 'Dev' }, NOW);
  ownerId = user.id;
  ({ tenantId: W } = await accounts.createWorkspace({ name: 'Shop', ownerId, region: 'eu' }, NOW));
  // A workspace pinned to another region is another worker's.
  await comp.deps.tenants.upsert({ id: 'w-us', name: 'US', region: 'us', entitlements: [], aiProvider: 'disabled', aiTokenBudget: 0, retention: DEFAULT_RETENTION, createdAt: NOW });
  ctx = await comp.deps.context(W);
  await comp.deps.teams.upsert(ctx, { id: 'backend', tenantId: W, name: 'Backend', channels: {}, notifyThreshold: 'high' });
  await comp.deps.teams.setDefaultTeamId(ctx, 'backend');
});

afterAll(async () => {
  await db.close();
});

describe('hosted composition', () => {
  it('runs the vc-hosted queue with the hosted workflows and schedules the hourly maintenance', () => {
    const spec = comp.workers.find((w) => w.taskQueue === 'vc-hosted');
    expect(spec?.workflowsPath).toBe(hostedWorkflowsPath);
    expect(Object.keys(spec!.activities).sort()).toEqual([
      // The erasure sweep (due deletions, disconnected-source retention) and the source lifecycle.
      'erasureRunDue', 'erasureSweepSources',
      'hostedPruneTelemetry', 'hostedReconcileSchedules', 'hostedRescanTargets', 'hostedWeeklyDigest',
      'sourceDisconnected', 'sourceReconnected',
    ]);
    expect(comp.schedules.map((s) => s.scheduleId)).toContain('vc-hosted-maintenance');
    expect(comp.schedules.map((s) => s.scheduleId)).toContain('vc-erasure-sweep');
    expect(comp.products).toEqual(['detect', 'watch', 'fix']);
    expect(comp.productOfActivity('hostedWeeklyDigest')).toBe('platform');
  });

  it('hosted workflows obey the determinism import rule', () => {
    const src = readFileSync(hostedWorkflowsPath, 'utf8');
    const specs = [...src.matchAll(/(?:from|import)\s*'([^']+)'/g)].map((m) => m[1]!);
    const ok = (s: string) => s === '@temporalio/workflow' || s.startsWith('@cvecatcher/contracts') || s === './constants.js';
    for (const s of specs) expect(ok(s) || s === '../erasure/workflows.js', s).toBe(true);
    // The erasure workflow re-exported into the bundle follows the same rule.
    const erasure = readFileSync(hostedWorkflowsPath.replace('hosted/workflows.ts', 'erasure/workflows.ts'), 'utf8');
    for (const s of [...erasure.matchAll(/(?:from|import)\s*'([^']+)'/g)].map((m) => m[1]!)) expect(ok(s), s).toBe(true);
    const constants = readFileSync(hostedWorkflowsPath.replace('workflows.ts', 'constants.ts'), 'utf8');
    expect([...constants.matchAll(/from\s*'([^']+)'/g)].map((m) => m[1])).toEqual(['@cvecatcher/contracts']);
  });

  it('self-hosted composition is unchanged: no hosted queue, services or schedules', () => {
    const plain = composeWorker({ config: config(), extra: {}, db, logger: new RecordingLogger(), clock, modules: fakeModules(), http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}) });
    expect(plain.hosted).toBeUndefined();
    expect(plain.deps.checkEmail?.fixAvailable).toBeUndefined();
    expect(plain.workers.map((w) => w.taskQueue)).not.toContain('vc-hosted');
    expect(plain.schedules.map((s) => s.scheduleId)).not.toContain('vc-hosted-maintenance');
    expect(plain.registries.inventorySources.get('cdxgen-repo').constructor.name).toBe('CdxgenRepoSource');
    expect(plain.registries.remediators.get('renovate').constructor.name).toBe('RenovateRemediator');
  });
});

describe('workspace schedules follow the limits', () => {
  it('creates rescan, digest and detect schedules per workspace of this region, then is idempotent', async () => {
    const first = await comp.activities.hosted!.hostedReconcileSchedules();
    expect(first).toEqual({ tenants: 1, created: 3, updated: 0, unchanged: 0, failed: 0 });
    expect([...gateway.stored.keys()].sort()).toEqual([`vc-detect-${W}`, `vc-digest-${W}`, `vc-rescan-${W}`]);
    expect(gateway.stored.get(`vc-rescan-${W}`)!.def.cronExpressions[0]).toBe(rescanCron(W, 24 * 60));
    const second = await comp.activities.hosted!.hostedReconcileSchedules();
    expect(second).toEqual({ tenants: 1, created: 0, updated: 0, unchanged: 3, failed: 0 });
  });

  it('a changed rescan interval updates only the rescan schedule', async () => {
    limits.rescanIntervalMinutes = 60;
    const r = await comp.activities.hosted!.hostedReconcileSchedules();
    expect(r).toEqual({ tenants: 1, created: 0, updated: 1, unchanged: 2, failed: 0 });
    expect(gateway.stored.get(`vc-rescan-${W}`)!.def.cronExpressions[0]).toBe(rescanCron(W, 60));
  });

  it('a scheduled rescan covers every active repository of the workspace', async () => {
    const targets = new PgTargetRepository(db);
    for (const n of [1, 2, 3]) {
      const t: Target = { id: `t${n}`, tenantId: W, kind: 'repo', ref: `acme/r${n}`, defaultBranch: 'main', internetFacing: false, environment: 'prod', provider: 'gitlab' };
      await targets.upsert(ctx, t);
    }
    expect(await comp.activities.hosted!.hostedRescanTargets(W)).toEqual({ targetIds: ['t1', 't2', 't3'] });
  });
});

describe('email', () => {
  const asset = sampleAsset('lodash', '4.17.20', 'npm', { tenantId: '' as TenantId });
  const finding = (over: Partial<Finding> = {}): Finding => {
    const a = { ...asset, tenantId: W, location: { ...asset.location, targetId: 't1' } };
    return {
      id: findingId(W, ADV_LODASH.id, a.id, 'backend'), tenantId: W, advisoryId: ADV_LODASH.id, aliases: ADV_LODASH.aliases, asset: a, targetRef: 'acme/r1',
      owner: { teamId: 'backend', resolvedBy: 'default', matchedRule: 'default' }, state: 'AFFECTED',
      priority: { score: 80, tier: 'high', factors: { cvss: 7.2, kev: true, internetFacing: true, environment: 'prod', direct: true, malicious: false } },
      createdAt: '2026-11-25T10:00:00.000Z', updatedAt: '2026-11-25T10:00:00.000Z', ...over,
    };
  };

  it('nobody gets an alert before opting in to e-mail (digest skip: packages/notify notifier tests)', async () => {
    const f = finding({ id: 'f-not-opted-in' });
    await comp.activities.notify.notifyOwner(W, { kind: 'affected', finding: f, actions: [], aiDerived: false, mentionOnCall: false });
    expect(mailer.sent.filter((m) => m.template === 'finding-alert')).toEqual([]);
    await new PgEmailConsentStore(db).optIn(ownerId, '2026-11-25T00:00:00.000Z'); // the rest of this block: the owner opted in
  });

  it('urgent (exploited) findings go to the owning team right away (workspace members), with links into the app', async () => {
    const f = finding();
    const r = await comp.activities.notify.notifyOwner(W, { kind: 'affected', finding: f, actions: [], aiDerived: false, mentionOnCall: false });
    expect(r.sent).toBe(true);
    const alert = mailer.sent.filter((m) => m.template === 'finding-alert');
    expect(alert).toHaveLength(1);
    expect(alert[0]!.to).toEqual({ userId: ownerId });
    expect(String(alert[0]!.data['url'])).toBe(`https://app.example.com/findings/${encodeURIComponent(f.id)}?workspace=${W}`);
  });

  it('fix released: the alerted finding reaching FIX_AVAILABLE (Watch) sends fix-released', async () => {
    const f = finding({ state: 'FIX_AVAILABLE', fix: { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-26T00:00:00.000Z' } });
    await comp.activities.notify.notifyOwner(W, { kind: 'state_changed', finding: f, actions: [], aiDerived: false, mentionOnCall: false });
    expect(mailer.sent.filter((m) => m.template === 'fix-released').map((m) => m.to)).toEqual([{ userId: ownerId }]);
  });

  it('fixes now available after a check, one mail per repository, check and member, renderable', async () => {
    const send = comp.deps.checkEmail?.fixAvailable;
    expect(send).toBeTypeOf('function');
    const fix = { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch' as const, fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-12-02T00:00:00.000Z' };
    const f = finding({ state: 'FIX_AVAILABLE', fix });
    const input = { targetId: 't1', checkId: 'chk-1', checkedAt: NOW, kind: 'daily-match' as const, findings: [f] };
    await send!.call(comp.deps.checkEmail, ctx, input);
    await send!.call(comp.deps.checkEmail, ctx, input); // a retried check
    const mails = mailer.sent.filter((m) => m.template === 'fix-available');
    expect(mails).toHaveLength(1);
    expect(mails[0]).toMatchObject({ to: { userId: ownerId }, idempotencyKey: `fix-available:${W}:t1:chk-1:${ownerId}` });
    expect(mails[0]!.data).toEqual({
      repo: 'acme/r1', url: 'https://app.example.com/repos/t1',
      findings: [{ advisoryId: ADV_LODASH.id, packageName: 'lodash', currentVersion: '4.17.20', fixVersion: '4.17.21' }],
    });
    const r = renderEmail('fix-available', mails[0]!.data, { productName: 'cvecatcher', sender: { companyName: 'Cvecatcher Ltd' }, unsubscribeUrl: 'https://app.example.com/u' });
    expect(r.subject).toBe('Fixes now available in acme/r1: 1 vulnerability');
  });

  it('weekly digest per team, idempotent per week', async () => {
    await comp.deps.findings.upsert(ctx, finding({ state: 'FIX_AVAILABLE', fix: { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-26T00:00:00.000Z' } }));
    const first = await comp.activities.hosted!.hostedWeeklyDigest(W, '2026-11-30T07:12:00.000Z');
    expect(first).toEqual({ teams: 1, sent: 1 });
    await comp.activities.hosted!.hostedWeeklyDigest(W, '2026-11-30T07:40:00.000Z'); // a retried / re-run digest
    const digests = mailer.sent.filter((m) => m.template === 'weekly-digest');
    expect(digests).toHaveLength(1);
    expect(digests[0]!.idempotencyKey).toBe(`weekly-digest:${W}:backend:2026-11-23T00:00:00.000Z:${ownerId}`);
    const d = digests[0]!.data['digest'] as { counts: { open: number; newThisWeek: number }; fixesReleased: unknown[]; coverage: { targetsNow: number } };
    expect(d.counts).toMatchObject({ open: 1, newThisWeek: 1 });
    expect(d.fixesReleased).toHaveLength(1);
    // 2026-12-07: the digest said "Scanning 0 targets" because the worker passed no coverage.
    const repos = (await comp.deps.targets.list(ctx)).filter((t: { tenantId: string }) => t.tenantId === W);
    expect(repos.length).toBeGreaterThan(0);
    expect(d.coverage.targetsNow).toBe(repos.length);
  });
});
