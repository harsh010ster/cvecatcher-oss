/** The worker's fix-available sender: recipients, consent, rows, idempotency, errors. */
import { describe, expect, it } from 'vitest';
import type { EmailMessage, Finding, Mailer } from '@cvecatcher/contracts';
import { FakeMailer, InMemoryTargetRepository, RecordingLogger, sampleFinding, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { EmailProviderError, EmailRejectedError } from '@cvecatcher/notify';
import { fixAvailableItems, fixAvailableSender } from '../src/fix-available.js';

const FIX = { currentVersion: '1.0.0', targetVersion: '1.0.1', bump: 'patch' as const, fixedVersions: ['1.0.1'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-12-01T00:00:00.000Z' };
const base = sampleFinding();
const f = (id: string, teamId: string, over: Partial<Finding> = {}): Finding => ({ ...base, id, owner: { ...base.owner, teamId }, fix: FIX, state: 'FIX_AVAILABLE', ...over });
const members: Record<string, string[]> = { payments: ['u-2', 'u-1'], web: ['u-1', 'u-3'] };

async function setup(opts: { optedIn?: string[]; mailer?: Mailer } = {}) {
  const logger = new RecordingLogger();
  const ctx = { ...tenantContext(T), logger };
  const targets = new InMemoryTargetRepository();
  await targets.upsert(ctx, sampleTarget());
  const mailer = (opts.mailer ?? new FakeMailer()) as FakeMailer;
  const send = fixAvailableSender({
    mailer, targets, appBaseUrl: 'https://app.example.com/',
    members: { memberUserIds: async (_c, teamId) => members[teamId] ?? [] },
    ...(opts.optedIn ? { consent: { hasOptedIn: async (u: string) => opts.optedIn!.includes(u) } } : {}),
  });
  return { ctx, mailer, send, logger };
}
const input = (findings: Finding[]) => ({ targetId: 'tgt-payments', checkId: 'chk-9', checkedAt: '2026-12-04T06:00:00.000Z', kind: 'scan' as const, findings });

describe('fixAvailableSender', () => {
  it('mails each member of the owning teams once (deduplicated), with the repository name and its link', async () => {
    const w = await setup();
    await w.send(w.ctx, input([f('f-1', 'payments'), f('f-2', 'web', { advisoryId: 'CVE-2026-9999' })]));
    expect(w.mailer.sent.map((m) => m.to)).toEqual([{ userId: 'u-1' }, { userId: 'u-2' }, { userId: 'u-3' }]);
    const m = w.mailer.sent[0]!;
    expect(m.template).toBe('fix-available');
    expect(m.idempotencyKey).toBe(`fix-available:${T}:tgt-payments:chk-9:u-1`);
    expect(m.data['repo']).toBe('acme/payments');
    expect(m.data['url']).toBe('https://app.example.com/repos/tgt-payments');
    expect((m.data['findings'] as unknown[]).length).toBe(2);
  });

  it('skips people who did not opt in', async () => {
    const w = await setup({ optedIn: ['u-2'] });
    await w.send(w.ctx, input([f('f-1', 'payments')]));
    expect(w.mailer.sent.map((m) => m.to)).toEqual([{ userId: 'u-2' }]);
  });

  it('rows: one per advisory and package version, only with a fix, sorted', () => {
    const rows = fixAvailableItems([
      f('f-1', 'payments', { asset: { ...base.asset, name: 'zlib' } }),
      f('f-2', 'web', { asset: { ...base.asset, name: 'zlib' } }), // same advisory and package, another team
      f('f-3', 'web', { asset: { ...base.asset, name: 'axios' } }),
      { ...f('f-4', 'web'), fix: undefined } as Finding,
    ]);
    expect(rows.map((r) => r.packageName)).toEqual(['axios', 'zlib']);
    expect(rows).toHaveLength(2);
  });

  it('nothing to list: no mail', async () => {
    const w = await setup();
    await w.send(w.ctx, input([{ ...f('f-1', 'payments'), fix: undefined } as Finding]));
    expect(w.mailer.sent).toEqual([]);
  });

  it('a permanent failure for one person is logged by error name and the others still get theirs; a retryable one is re-thrown after', async () => {
    const sent: EmailMessage[] = [];
    const flaky: Mailer = {
      key: 'fake',
      send: async (m) => {
        if ((m.to as { userId: string }).userId === 'u-1') throw new EmailRejectedError('fake', 422, 'inactive');
        if ((m.to as { userId: string }).userId === 'u-3') throw new EmailProviderError('fake', 503, 'unavailable');
        sent.push(m);
        return { messageId: 'm' };
      },
    } as Mailer;
    const w = await setup({ mailer: flaky });
    await expect(w.send(w.ctx, input([f('f-1', 'payments'), f('f-2', 'web')]))).rejects.toThrow();
    expect(sent.map((m) => m.to)).toEqual([{ userId: 'u-2' }]);
    expect(w.logger.lines.some((l) => l.msg === 'fix-available e-mail to a member failed permanently')).toBe(true);
    expect(JSON.stringify(w.logger.lines)).not.toMatch(/acme\/payments|@/);
  });
});
