/**
 * The "scan done" e-mail. Wording (both, singular and plural), the trigger rules (first scan after
 * adding yes, "Try again" yes, scheduled re-scan no, failed no, not opted in no, at most once per run), and the Pg
 * request store.
 */
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { TenantContext } from '@cvecatcher/contracts';
import { fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { InMemoryEmailConsent, NOTIFY_MIGRATIONS, renderEmail, requiresEmailConsent, scanDoneHeadline, SUPPRESSED_NO_CONSENT, unsubscribeCategoryOf } from '../../src/email/index.js';
import {
  DEFAULT_SCAN_DONE_TIMING, displayRepo, InMemoryScanDoneRequestStore, PgScanDoneRequestStore, scanDoneDecision, ScanDoneEmailService, type ScanEnd,
} from '../../src/scan-done/index.js';
import { mailerWorld, USER_EMAIL } from '../email/helpers.js';

const T0 = '2026-12-04T10:00:00.000Z';
const at = (s: number) => new Date(Date.parse(T0) + s * 1000).toISOString();
const TID = 'ten_1';
const REPO = 'repo-0000000000a1';

describe('wording', () => {
  it('problems: plural and singular, with how many have a fix', () => {
    expect(scanDoneHeadline('acme/web', 3, 2, 120)).toBe('Scan of acme/web done: 3 problems, 2 with a fix');
    expect(scanDoneHeadline('acme/web', 1, 0, 120)).toBe('Scan of acme/web done: 1 problem, 0 with a fix');
    expect(scanDoneHeadline('acme/web', 1, 1, 120)).toBe('Scan of acme/web done: 1 problem, 1 with a fix');
  });

  it('nothing found: no known vulnerabilities in P packages (1 package singular)', () => {
    expect(scanDoneHeadline('acme/web', 0, 0, 87)).toBe('Scan of acme/web done: no known vulnerabilities in 87 packages');
    expect(scanDoneHeadline('acme/web', 0, 0, 1)).toBe('Scan of acme/web done: no known vulnerabilities in 1 package');
  });

  const ctx = { productName: 'cvecatcher', sender: { companyName: 'Cvecatcher Ltd' }, unsubscribeUrl: 'https://app.cvecatcher.example/email/unsubscribe?token=t' };
  const url = 'https://app.cvecatcher.example/repos/repo-0000000000a1';

  it('renders subject = first line, one more line, one "Open the report" button, in the Vault look with the opt-out link', () => {
    const r = renderEmail('scan-done', { repo: 'acme/web', problems: 1, withFix: 1, packages: 12, url }, ctx);
    expect(r.subject).toBe('Scan of acme/web done: 1 problem, 1 with a fix');
    expect(r.text.split('\n').find((l) => l.trim() !== '')).toBe(r.subject);
    expect(r.text).toContain(`Open the report: ${url}`);
    expect(r.html).toContain(`<h1 style="margin:0 0 14px;font-size:24px`);
    expect(r.html).toContain('>Open the report</a>');
    expect(r.html.match(/>Open the report<\/a>/g)).toHaveLength(1);
    expect(r.html).toContain(`href="${url}"`);
    expect(r.html).toContain('#e3c36f'); // the launch e-mails' button colour
    expect(r.html).toContain(ctx.unsubscribeUrl);
    expect(r.account).toBe(false);

    const none = renderEmail('scan-done', { repo: 'acme/web', problems: 0, withFix: 0, packages: 87, url }, ctx);
    expect(none.subject).toBe('Scan of acme/web done: no known vulnerabilities in 87 packages');
    expect(none.text).toContain('We keep checking it every day');
  });

  it('is optional e-mail: needs the opt-in, one-click opt-out in the `product` category', () => {
    expect(requiresEmailConsent('scan-done')).toBe(true);
    expect(unsubscribeCategoryOf('scan-done')).toBe('product');
    expect(() => renderEmail('scan-done', { repo: 'acme/web', problems: 0, withFix: 0, packages: 1, url }, { ...ctx, unsubscribeUrl: undefined as unknown as string }))
      .toThrow(/unsubscribeUrl/);
    expect(() => renderEmail('scan-done', { repo: 'acme/web', problems: -1, withFix: 0, packages: 1, url }, ctx)).toThrow(/problems/);
  });

  it('repository names: links added by URL drop the github.com host', () => {
    expect(displayRepo('github.com/acme/web')).toBe('acme/web');
    expect(displayRepo('acme/web')).toBe('acme/web');
    expect(displayRepo('git.example.com/team/app')).toBe('git.example.com/team/app');
  });
});

describe('scanDoneDecision (pure)', () => {
  const req = { requestedAt: T0 };
  const done = (s: number): ScanEnd => ({ stage: 'done', updatedAt: at(s), packages: 5 });
  it('a done record after the request sends once it settled; an older one (the last run) does not count', () => {
    expect(scanDoneDecision(req, done(120), new Date(at(130)))).toBe('wait');
    expect(scanDoneDecision(req, done(120), new Date(at(200)))).toBe('send');
    expect(scanDoneDecision(req, done(-3600), new Date(at(200)))).toBe('wait');
    expect(scanDoneDecision(req, null, new Date(at(200)))).toBe('wait');
  });
  it('a failure closes the request without mail once it is final; a retried attempt that then succeeds still sends', () => {
    const failed: ScanEnd = { stage: 'failed', updatedAt: at(60) };
    expect(scanDoneDecision(req, failed, new Date(at(120)))).toBe('wait');
    expect(scanDoneDecision(req, failed, new Date(at(60 + DEFAULT_SCAN_DONE_TIMING.failedSettleMinutes * 60)))).toBe('drop-failed');
    expect(scanDoneDecision(req, done(300), new Date(at(400)))).toBe('send');
  });
  it('gives up after the wait limit', () => {
    expect(scanDoneDecision(req, { stage: 'reading', updatedAt: at(10) }, new Date(at(DEFAULT_SCAN_DONE_TIMING.maxWaitHours * 3600 + 1)))).toBe('drop-expired');
  });
});

function world(opts: { optedIn?: string[]; report?: { repo: string; problems: number; withFix: number } | null } = {}) {
  const clock = fixedClock(T0);
  const consent = new InMemoryEmailConsent(opts.optedIn ?? ['u-dana']);
  const mw = mailerWorld({ clock, consent });
  const requests = new InMemoryScanDoneRequestStore();
  const ends = new Map<string, ScanEnd>();
  const report = opts.report === undefined ? { repo: 'github.com/acme/web', problems: 2, withFix: 1 } : opts.report;
  const svc = new ScanDoneEmailService({
    requests, mailer: mw.mailer, consent, appUrl: 'https://app.cvecatcher.example/', clock, logger: new RecordingLogger(),
    contextFor: (tenantId) => ({ tenantId, region: 'eu', logger: new RecordingLogger() }) as TenantContext,
    scanEnd: async (_ctx, targetId) => ends.get(targetId) ?? null,
    report: async () => report,
  });
  const finish = (targetId: string, stage: 'done' | 'failed', s: number, packages = 40) =>
    ends.set(targetId, { stage, updatedAt: at(s), ...(stage === 'done' ? { packages } : {}) });
  return { clock, svc, requests, finish, sent: mw.transport.sent };
}

describe('ScanDoneEmailService', () => {
  it('first scan after adding: one mail to the person who added it, at their account address, with the report link', async () => {
    const w = world();
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-dana', reason: 'added', requestedAt: T0 });
    expect((await w.svc.sweep()).sent).toBe(0); // still scanning
    w.finish(REPO, 'done', 90);
    w.clock.set(at(300));
    expect(await w.svc.sweep()).toEqual({ checked: 1, sent: 1, dropped: 0, failed: 0 });
    expect(w.sent).toHaveLength(1);
    expect(w.sent[0]!.to).toBe(USER_EMAIL);
    expect(w.sent[0]!.subject).toBe('Scan of acme/web done: 2 problems, 1 with a fix');
    expect(w.sent[0]!.text).toContain('https://app.cvecatcher.example/repos/repo-0000000000a1');
    expect(w.sent[0]!.headers['List-Unsubscribe-Post']).toBe('List-Unsubscribe=One-Click');
    // Sent once: the request is gone; later sweeps and re-scans send nothing.
    w.finish(REPO, 'done', 4000);
    w.clock.set(at(5000));
    await w.svc.sweep();
    expect(w.sent).toHaveLength(1);
    expect(w.requests.rows.size).toBe(0);
  });

  it('nothing found still sends, with the number of packages', async () => {
    const w = world({ report: { repo: 'acme/web', problems: 0, withFix: 0 } });
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-dana', reason: 'added', requestedAt: T0 });
    w.finish(REPO, 'done', 90, 87);
    w.clock.set(at(300));
    await w.svc.sweep();
    expect(w.sent.map((m) => m.subject)).toEqual(['Scan of acme/web done: no known vulnerabilities in 87 packages']);
  });

  it('"Try again": the person who pressed it gets the mail for that run', async () => {
    const w = world({ optedIn: ['u-dana', 'u-eli'] });
    // Dana added it; that scan failed (no mail). Eli pressed Try again; the retry finished.
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-dana', reason: 'added', requestedAt: T0 });
    w.finish(REPO, 'failed', 60);
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-eli', reason: 'retry', requestedAt: at(120) });
    w.finish(REPO, 'done', 240);
    w.clock.set(at(400));
    await w.svc.sweep();
    expect(w.sent.map((m) => m.to)).toEqual(['eli@customer.example']);
  });

  it('a scheduled re-scan (no request) never sends', async () => {
    const w = world();
    w.finish(REPO, 'done', 90);
    w.clock.set(at(300));
    expect(await w.svc.sweep()).toEqual({ checked: 0, sent: 0, dropped: 0, failed: 0 });
    expect(w.sent).toEqual([]);
  });

  it('a failed scan sends nothing and closes the request', async () => {
    const w = world();
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-dana', reason: 'retry', requestedAt: T0 });
    w.finish(REPO, 'failed', 60);
    w.clock.set(at(60 + 31 * 60));
    expect(await w.svc.sweep()).toMatchObject({ sent: 0, dropped: 1 });
    // A later scheduled scan of the repository does not send it either.
    w.finish(REPO, 'done', 10_000);
    w.clock.set(at(10_200));
    await w.svc.sweep();
    expect(w.sent).toEqual([]);
  });

  it('not opted in: nothing is sent (and the Mailer would refuse it too)', async () => {
    const w = world({ optedIn: [] });
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-dana', reason: 'added', requestedAt: T0 });
    w.finish(REPO, 'done', 90);
    w.clock.set(at(300));
    expect(await w.svc.sweep()).toMatchObject({ sent: 0, dropped: 1 });
    expect(w.sent).toEqual([]);
    const gate = mailerWorld({ consent: new InMemoryEmailConsent([]) });
    expect(await gate.mailer.send({ to: { userId: 'u-dana' }, template: 'scan-done', data: { repo: 'acme/web', problems: 0, withFix: 0, packages: 1, url: 'https://app.cvecatcher.example/repos/x' }, idempotencyKey: 'k' }))
      .toEqual({ messageId: SUPPRESSED_NO_CONSENT });
  });

  it('at most one mail per scan run: the idempotency key is per target + run, even if the request is recorded twice', async () => {
    const w = world();
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-dana', reason: 'added', requestedAt: T0 });
    w.finish(REPO, 'done', 90);
    w.clock.set(at(300));
    await w.svc.sweep();
    // The same run seen again through a duplicate request (e.g. a double click recorded after the scan finished).
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-dana', reason: 'retry', requestedAt: at(60) });
    await w.svc.sweep();
    expect(w.sent).toHaveLength(1);
  });

  it('a repository removed before its scan finished: no mail', async () => {
    const w = world({ report: null });
    await w.svc.requested({ tenantId: TID, targetId: REPO, userId: 'u-dana', reason: 'added', requestedAt: T0 });
    w.finish(REPO, 'done', 90);
    w.clock.set(at(300));
    expect(await w.svc.sweep()).toMatchObject({ sent: 0, dropped: 1 });
  });
});

describe('PgScanDoneRequestStore', () => {
  // One database per file, closed in afterAll (lesson 14).
  let db: Db;
  beforeAll(async () => {
    db = await createPgliteDb();
    const applied = await migrate(db, [fileURLToPath(new URL('../../../platform-core/migrations', import.meta.url)), NOTIFY_MIGRATIONS]);
    expect(applied).toContain('notify_0002_scan_done_requests.sql');
  });
  afterAll(async () => { await db.close(); });

  it('records (newer request replaces), lists oldest first, take claims exactly once', async () => {
    const s = new PgScanDoneRequestStore(db);
    await s.record({ tenantId: 't1', targetId: 'repo-a', userId: 'u1', reason: 'added', requestedAt: T0 });
    await s.record({ tenantId: 't1', targetId: 'repo-b', userId: 'u1', reason: 'added', requestedAt: at(-60) });
    await s.record({ tenantId: 't1', targetId: 'repo-a', userId: 'u2', reason: 'retry', requestedAt: at(30) });
    expect(await s.pending(10)).toEqual([
      { tenantId: 't1', targetId: 'repo-b', userId: 'u1', reason: 'added', requestedAt: at(-60) },
      { tenantId: 't1', targetId: 'repo-a', userId: 'u2', reason: 'retry', requestedAt: at(30) },
    ]);
    expect(await s.take({ tenantId: 't1', targetId: 'repo-a', requestedAt: T0 })).toBe(false); // replaced
    expect(await s.take({ tenantId: 't1', targetId: 'repo-a', requestedAt: at(30) })).toBe(true);
    expect(await s.take({ tenantId: 't1', targetId: 'repo-a', requestedAt: at(30) })).toBe(false);
    expect((await s.pending(10)).map((r) => r.targetId)).toEqual(['repo-b']);
    await expect(s.record({ tenantId: 't1', targetId: 'repo-c', userId: 'u1', reason: 'nightly' as 'added', requestedAt: T0 })).rejects.toThrow();
  });
});
