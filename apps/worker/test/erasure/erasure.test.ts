import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { GitHostClient, TenantId } from '@cvecatcher/contracts';
import { FakeMailer, RecordingLogger, fixedClock, tenantContext } from '@cvecatcher/contracts/fakes';
import { isDependencyFile } from '@cvecatcher/inventory';
import type { Db } from '@cvecatcher/platform-core';
import {
  AccessLoggingGitHostClient, DataRightsService, Ed25519ReceiptSigner, ErasureEngine, PgAccessLog, PgDeletionLedger, PgDisconnectedSources,
  PgErasureRequestStore, PgReceiptStore, SubjectHasher,
} from '@cvecatcher/platform-core';
import { fullDb } from '../../../../packages/platform-core/test/erasure/world.js';
import { AT, rowsForTenant, seedWorkspace } from '../../../../packages/platform-core/test/erasure/seed.js';
import {
  MailerErasureNotifier, TemporalWorkflowEraser, createErasureActivities, erasureSweepSchedule, scheduleBelongsTo, workflowBelongsTo,
  type TemporalErasureApi,
} from '../../src/erasure/index.js';
import { scheduleDefinitions } from '../../src/schedules.js';
import { hostedTenantSchedules } from '../../src/hosted/schedules.js';

const A = 't-alpha' as TenantId;
const DAY = 86_400_000;
const at = (d: number) => new Date(new Date(AT).getTime() + d * DAY).toISOString();

class FakeTemporal implements TemporalErasureApi {
  schedules = new Set<string>();
  workflows: { workflowId: string; runId: string; running: boolean }[] = [];
  log: string[] = [];
  async *listScheduleIds() { yield* [...this.schedules]; }
  async deleteSchedule(id: string) { this.schedules.delete(id); this.log.push(`delete-schedule:${id}`); }
  async *listWorkflows(query: string) {
    for (const w of [...this.workflows]) if (!query || w.running) yield w;
  }
  async terminate(workflowId: string, runId: string) {
    const w = this.workflows.find((x) => x.workflowId === workflowId && x.runId === runId)!;
    w.running = false;
    this.log.push(`terminate:${workflowId}`);
  }
  async deleteExecution(workflowId: string, runId: string) {
    this.workflows = this.workflows.filter((x) => !(x.workflowId === workflowId && x.runId === runId));
    this.log.push(`delete:${workflowId}`);
  }
}

describe('workspace id matching', () => {
  it('matches every per-workspace schedule the worker creates, and nothing of another workspace', () => {
    const defs = [
      ...scheduleDefinitions({ tenantId: A, feeds: ['osv'], watch: true }),
      ...hostedTenantSchedules({ tenantId: A, rescanIntervalMinutes: 60, digest: true }),
    ];
    for (const d of defs) {
      const tenantScoped = d.scheduleId.includes(A);
      expect(scheduleBelongsTo(d.scheduleId, A), d.scheduleId).toBe(tenantScoped);
      expect(scheduleBelongsTo(d.scheduleId, 't-alpha2'), d.scheduleId).toBe(false);
      if (tenantScoped) expect(workflowBelongsTo(d.workflowId, A), d.workflowId).toBe(true);
    }
    expect(scheduleBelongsTo(erasureSweepSchedule().scheduleId, A)).toBe(false);
  });

  it('matches workflow ids with schedule time suffixes, not longer tenant ids', () => {
    expect(workflowBelongsTo(`detect-keepalive:${A}-2026-11-30T10:40:00Z`, A)).toBe(true);
    expect(workflowBelongsTo(`inventory:${A}:scheduled-2026-11-30T02:30:00Z`, A)).toBe(true);
    expect(workflowBelongsTo(`lifecycle:${A}:f1`, A)).toBe(true);
    expect(workflowBelongsTo(`lifecycle:${A}-2:f1`, A)).toBe(false);
    expect(workflowBelongsTo(`lifecycle:t-alphabet:f1`, A)).toBe(false);
    expect(workflowBelongsTo('advisory-sync:osv', A)).toBe(false);
  });
});

describe('TemporalWorkflowEraser', () => {
  it('deletes schedules and terminates running workflows, then deletes histories, only for the workspace', async () => {
    const t = new FakeTemporal();
    t.schedules = new Set([`vc-detect-${A}`, `vc-rescan-${A}`, 'vc-detect-t-beta', 'vc-advisory-sync-osv']);
    t.workflows = [
      { workflowId: `detect:${A}`, runId: 'r1', running: true },
      { workflowId: `lifecycle:${A}:f1`, runId: 'r2', running: false },
      { workflowId: 'detect:t-beta', runId: 'r3', running: true },
    ];
    const e = new TemporalWorkflowEraser(t);
    expect(await e.stop(A)).toEqual({ schedules: 2, terminated: 1 });
    expect(await e.purge(A)).toEqual({ histories: 2 });
    expect([...t.schedules].sort()).toEqual(['vc-advisory-sync-osv', 'vc-detect-t-beta']);
    expect(t.workflows.map((w) => w.workflowId)).toEqual(['detect:t-beta']);
    expect(t.log.indexOf(`terminate:detect:${A}`)).toBeLessThan(t.log.indexOf(`delete:detect:${A}`));
  });
});

describe('erasure activities', () => {
  let db: Db;
  let clock: ReturnType<typeof fixedClock>;
  let mailer: FakeMailer;
  let temporal: FakeTemporal;
  let acts: ReturnType<typeof createErasureActivities>;
  let svc: DataRightsService;
  let deactivated: string[];

  beforeEach(async () => {
    db = await fullDb();
    await seedWorkspace(db, { tenantId: A, userId: 'u-ada', email: 'ada@example.com' });
    clock = fixedClock(AT);
    mailer = new FakeMailer();
    temporal = new FakeTemporal();
    temporal.schedules.add(`vc-detect-${A}`);
    temporal.workflows.push({ workflowId: `detect:${A}`, runId: 'r1', running: true });
    deactivated = [];
    const notifier = new MailerErasureNotifier({ mailer, apiBaseUrl: 'https://api.cvecatcher.example/', appBaseUrl: 'https://app.cvecatcher.example', owners: async () => ['u-ada'] });
    const engine = new ErasureEngine({ db, logger: new RecordingLogger(), clock, workflows: new TemporalWorkflowEraser(temporal) });
    svc = new DataRightsService({
      db, engine, requests: new PgErasureRequestStore(db), receipts: new PgReceiptStore(db), signer: new Ed25519ReceiptSigner(Ed25519ReceiptSigner.generatePem().privateKeyPem),
      ledger: new PgDeletionLedger(db), hasher: new SubjectHasher('worker-test-pepper-0123456789'), logger: new RecordingLogger(), clock, notifier,
    });
    acts = createErasureActivities({
      deletions: svc, sources: new PgDisconnectedSources(db), notifier, logger: new RecordingLogger(), clock,
      targets: { deactivate: async (_c, id) => { deactivated.push(id); await db.admin((sql) => sql.query(`UPDATE targets SET active = false WHERE id = $1`, [id])); } },
    });
    // the seeded pending disconnect (delete_after = AT) would interfere: resolve it
    await db.admin((sql) => sql.query(`UPDATE disconnected_sources SET status = 'deleted'`));
  });
  afterEach(async () => { await db.close(); });

  it('runs due deletions through Temporal and emails the receipt link', async () => {
    await svc.requestWorkspaceDeletion({ tenantId: A, requestedBy: 'pr_1', notifyUserId: 'u-ada' });
    expect(await acts.erasureRunDue()).toEqual({ completed: 0, failed: 0, skipped: 0 });
    clock.set(at(7));
    expect(await acts.erasureRunDue()).toEqual({ completed: 1, failed: 0, skipped: 0 });
    expect(temporal.schedules.size).toBe(0);
    expect(temporal.workflows).toEqual([]);
    expect(Object.keys(await rowsForTenant(db, A)).sort()).toEqual(['audit_log']);
    const done = mailer.sent.find((m) => (m.template as string) === 'deletion-completed')!;
    expect(String(done.data['receiptUrl'])).toMatch(/^https:\/\/api\.cvecatcher\.example\/v1\/data\/receipts\/rcpt_[0-9a-f]{24}\?token=/);
    expect(mailer.sent.map((m) => m.template as string)).toEqual(['deletion-scheduled', 'deletion-completed']);
  });

  it('uninstall: stops refreshing at once, warns 7 days before, deletes after 30 days', async () => {
    const target = `${A}-target-1`;
    const r = await acts.sourceDisconnected({ tenantId: A, connectionId: 'gc_conn00001', provider: 'github', account: '42', targetIds: [target] });
    expect(deactivated).toEqual([target]);
    expect(r.deleteAfter).toBe(at(30));

    clock.set(at(20));
    expect(await acts.erasureSweepSources()).toEqual({ warned: 0, deleted: 0, failed: 0 });
    clock.set(at(23));
    expect(await acts.erasureSweepSources()).toEqual({ warned: 1, deleted: 0, failed: 0 });
    const warn = mailer.sent.find((m) => (m.template as string) === 'source-data-expiring')!;
    expect(warn.to).toEqual({ userId: 'u-ada' });
    expect(warn.data).toMatchObject({ deleteAfter: at(30), repos: 1, provider: 'github' });
    expect(JSON.stringify(warn.data)).not.toContain('acme/api');
    expect(await acts.erasureSweepSources()).toEqual({ warned: 0, deleted: 0, failed: 0 }); // warned once

    clock.set(at(30));
    expect(await acts.erasureSweepSources()).toEqual({ warned: 0, deleted: 1, failed: 0 });
    const left = await rowsForTenant(db, A);
    expect(left['targets']).toBeUndefined();
    expect(left['findings']).toBeUndefined();
    expect(left['tenants']).toBe(1); // the workspace itself stays
  });

  it('reconnecting within the period keeps the data', async () => {
    const target = `${A}-target-1`;
    await acts.sourceDisconnected({ tenantId: A, connectionId: 'gc_conn00001', provider: 'github', account: '42', targetIds: [target] });
    clock.set(at(10));
    expect(await acts.sourceReconnected({ tenantId: A, provider: 'github', account: '42' })).toEqual({ targetIds: [target] });
    clock.set(at(40));
    expect(await acts.erasureSweepSources()).toEqual({ warned: 0, deleted: 0, failed: 0 });
    expect((await rowsForTenant(db, A))['targets']).toBe(1);
  });

  it('access log with the real dependency-file predicate records only dependency-file reads for inventory', async () => {
    const reads: string[] = [];
    const inner: GitHostClient = {
      key: 'github',
      async readFile(_c, _r, p) { reads.push(p); return 'x'; },
      async checkout() { throw new Error('not used'); },
      async checkoutFiles(_c, _r, _ref, match) {
        const files = ['package.json', 'pnpm-lock.yaml', 'go.sum', 'requirements.txt', 'src/main.ts', 'README.md', '.env', 'config/secrets.yml'].filter(match).map((path) => ({ path }));
        reads.push(...files.map((f) => f.path));
        return { path: '/tmp/x', commit: 'c0ffee', files, async cleanup() {} };
      },
      async listRepos() { return []; },
      async listRepoTeams() { return []; },
    };
    const log = new PgAccessLog(db);
    const c = new AccessLoggingGitHostClient(inner, { log, purpose: 'inventory', isDependencyFile, now: () => AT });
    await c.checkoutFiles!(tenantContext(A), 'acme/api', 'main', () => true);
    expect(await c.readFile(tenantContext(A), 'acme/api', '.env')).toBeNull();
    expect(reads.sort()).toEqual(['go.sum', 'package.json', 'pnpm-lock.yaml', 'requirements.txt']);
    const page = await log.list(A, { limit: 100 });
    const readRows = page.items.filter((i) => i.outcome === 'read' && i.purpose === 'inventory');
    expect(readRows.length).toBeGreaterThanOrEqual(4);
    expect(readRows.every((i) => i.fileClass === 'dependency')).toBe(true);
    expect(page.items.find((i) => i.path === '.env')?.outcome).toBe('denied');
  });
});
