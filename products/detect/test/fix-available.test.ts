/**
 * "fixes now available" after automatic checks. recordCheck stores which open findings have a fix
 * (`state.fixable`) and hands the findings that gained one since the previous check to `checkEmail.fixAvailable`:
 * baseline first (no flood after deploy), only findings open before, never suppressed / not-affected ones, never failing
 * the check.
 */
import { describe, expect, it } from 'vitest';
import { findingId, type Finding, type Sbom } from '@cvecatcher/contracts';
import { ADV_LODASH, RecordingLogger, sampleAsset, sampleFinding, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { checkEmail } from '../../../packages/notify/src/email/digest.js';
import { createCheckActivities, fixableIds, newlyFixable, type DailyCheckEmail, type FixAvailableInput } from '../src/activities/checks.js';
import type { CheckedFinding, RecordCheckInput } from '../src/workflows/checks.js';
import { InMemoryCheckHistory } from './check-world.js';

const TARGET = 'tgt-shop';
const FIX = { currentVersion: '1.0.0', targetVersion: '1.0.1', bump: 'patch' as const, fixedVersions: ['1.0.1'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-12-01T00:00:00.000Z' };

function make(key: string, over: Partial<Finding> = {}): Finding {
  const asset = sampleAsset(`pkg-${key}`, '1.0.0', 'npm', { location: { targetId: TARGET, manifestPath: 'package-lock.json', direct: true } });
  const adv = { ...ADV_LODASH, id: `CVE-2026-${key}` };
  const base = sampleFinding(asset, adv);
  const { fix: _f, ...noFix } = base;
  return { ...noFix, id: findingId(T, adv.id, asset.id, 'payments'), state: 'AFFECTED', ...over };
}
const withFix = (f: Finding): Finding => ({ ...f, fix: FIX, state: 'FIX_AVAILABLE' });
const m = (f: Finding): CheckedFinding => ({ findingId: f.id, exploited: false });

function world(opts: { send?: boolean; failSend?: boolean; missing?: Set<string> } = {}) {
  const logger = new RecordingLogger();
  const ctx = { ...tenantContext(T), logger };
  const history = new InMemoryCheckHistory();
  const findings = new Map<string, Finding>();
  const sent: FixAvailableInput[] = [];
  const email: DailyCheckEmail = {
    decide: checkEmail,
    alert: async () => {},
    findingWait: { tries: 1, delayMs: 0 },
    ...(opts.send === false ? {} : {
      fixAvailable: async (_c: unknown, input: FixAvailableInput) => {
        if (opts.failSend) throw new TypeError('mailer down for lodash@1.0.0 to someone@example.com');
        sent.push(input);
      },
    }),
  };
  const acts = createCheckActivities({
    contextFor: async () => ctx,
    checkHistory: history,
    checkEmail: email,
    findings: { get: async (_c, id) => (opts.missing?.has(id) ? null : findings.get(id) ?? null) },
    sboms: { latest: async () => ({ sourceRevision: 'rev-abc' }) as Sbom },
    fullMatch: async () => [],
  });
  let n = 0;
  const put = (...fs: Finding[]) => { for (const f of fs) findings.set(f.id, f); };
  const run = async (kind: RecordCheckInput['kind'], matched: Finding[]) => {
    n++;
    const checkedAt = new Date(Date.UTC(2026, 11, n, 6, 10)).toISOString();
    return acts.recordCheck(T, { targetId: TARGET, checkId: `c${n}`, checkedAt, kind, scope: 'full', matched: matched.map(m) });
  };
  return { history, sent, put, run, logger, last: () => history.all().at(-1)! };
}

describe('recordCheck: fixes now available', () => {
  const a = make('0001');
  const b = make('0002');
  const c = make('0003');

  it('stores which open findings have a fix (sorted)', async () => {
    const w = world();
    w.put(a, withFix(b));
    await w.run('scan', [a, b]);
    expect(w.last().state?.fixable).toEqual([b.id]);
  });

  it('baseline: a previous check without `fixable` (older rows, first check after deploy) sends nothing', async () => {
    const w = world();
    // An old row: state without fixable.
    await w.history.record(tenantContext(T), {
      tenantId: T, targetId: TARGET, checkId: 'c-old', checkedAt: '2026-11-30T06:10:00.000Z', kind: 'daily-match',
      counts: { open: 2, exploited: 0 }, newFindingIds: [], fixedFindingIds: [], escalatedFindingIds: [], state: { open: [a.id, b.id].sort(), exploited: [], epss: {} },
    });
    w.put(withFix(a), withFix(b));
    await w.run('daily-match', [a, b]);
    expect(w.sent).toEqual([]);
    expect(w.last().state?.fixable).toEqual([a.id, b.id].sort());
    // From then on, it compares.
    w.put(withFix(a), withFix(b), withFix(c));
    await w.run('daily-match', [a, b, c]);
    expect(w.sent).toEqual([]);
  });

  it('a finding that gains a fix is sent once, for daily matches and scans alike; with the check id', async () => {
    const w = world();
    w.put(a, b);
    await w.run('scan', [a, b]);
    w.put(withFix(a), b);
    await w.run('daily-match', [a, b]);
    expect(w.sent).toHaveLength(1);
    expect(w.sent[0]).toMatchObject({ targetId: TARGET, checkId: 'c2', kind: 'daily-match' });
    expect(w.sent[0]!.findings.map((f) => f.id)).toEqual([a.id]);
    // Still fixed next time: not sent again.
    await w.run('daily-match', [a, b]);
    expect(w.sent).toHaveLength(1);
    // b gains a fix in a scheduled rescan.
    w.put(withFix(a), withFix(b));
    await w.run('scan', [a, b]);
    expect(w.sent).toHaveLength(2);
    expect(w.sent[1]).toMatchObject({ checkId: 'c4', kind: 'scan' });
    expect(w.sent[1]!.findings.map((f) => f.id)).toEqual([b.id]);
  });

  it('a new finding that already has a fix does not count; neither does the first check of a target', async () => {
    const w = world();
    w.put(withFix(a));
    await w.run('scan', [a]);
    expect(w.sent).toEqual([]);
    w.put(withFix(a), withFix(b));
    await w.run('daily-match', [a, b]);
    expect(w.sent).toEqual([]);
  });

  it('suppressed findings and those decided not affected or fixed are left out', async () => {
    const w = world();
    w.put(a, b, c);
    await w.run('scan', [a, b, c]);
    const snooze = { kind: 'snooze', until: '2027-01-01T00:00:00.000Z', reason: 'r', by: 'u', at: '2026-11-01T00:00:00.000Z' };
    w.put({ ...withFix(a), suppression: snooze } as Finding, { ...withFix(b), state: 'NOT_AFFECTED' }, { ...withFix(c), state: 'FIXED' });
    await w.run('daily-match', [a, b, c]);
    expect(w.sent).toEqual([]);
    // They count as fixable, so un-suppressing later does not mail an old fix.
    expect(w.last().state?.fixable).toEqual([a.id, b.id, c.id].sort());
  });

  it('nothing when the list is empty (no sender call)', async () => {
    const w = world();
    w.put(a, b);
    await w.run('scan', [a, b]);
    await w.run('daily-match', [a, b]);
    expect(w.sent).toEqual([]);
  });

  it('a sender error never fails the check and logs only the error name', async () => {
    const w = world({ failSend: true });
    w.put(a);
    await w.run('scan', [a]);
    w.put(withFix(a));
    const r = await w.run('daily-match', [a]);
    expect(r.checkId).toBe('c2');
    expect(w.history.all()).toHaveLength(2);
    const warn = w.logger.lines.find((e) => e.msg === 'fix-available e-mail failed');
    expect(warn?.fields).toMatchObject({ error: 'TypeError' });
    expect(JSON.stringify(w.logger.lines)).not.toMatch(/lodash|example\.com|pkg-0001/);
  });

  it('without the sender no fixable state is stored', async () => {
    const w = world({ send: false });
    w.put(withFix(a));
    await w.run('scan', [a]);
    expect(w.last().state && 'fixable' in w.last().state!).toBe(false);
  });

  it('a finding not readable yet keeps its previous status (never looks like a fix that just arrived)', async () => {
    const missing = new Set<string>();
    const w = world({ missing });
    w.put(withFix(a), b);
    missing.add(a.id);
    await w.run('scan', [a, b]);
    // Unknown and never seen: counted as fixable.
    expect(w.last().state?.fixable).toEqual([a.id]);
    missing.clear();
    await w.run('daily-match', [a, b]);
    expect(w.sent).toEqual([]);
  });
});

describe('pure helpers', () => {
  const a = make('0001');
  const b = make('0002');
  it('fixableIds: a missing id open before without a fix stays not fixable', () => {
    const prev = { open: [a.id, b.id], exploited: [], epss: {}, fixable: [] };
    const cur = { open: [a.id, b.id], exploited: [], epss: {} };
    expect(fixableIds(cur, [b], prev)).toEqual([]);
    expect(fixableIds(cur, [withFix(b)], prev)).toEqual([b.id]);
  });
  it('newlyFixable: nothing without both baselines', () => {
    const cur = { open: [a.id], exploited: [], epss: {}, fixable: [a.id] };
    expect(newlyFixable(null, cur, [withFix(a)])).toEqual([]);
    expect(newlyFixable({ open: [a.id], exploited: [], epss: {} }, cur, [withFix(a)])).toEqual([]);
    expect(newlyFixable({ open: [a.id], exploited: [], epss: {}, fixable: [] }, cur, [withFix(a)]).map((f) => f.id)).toEqual([a.id]);
  });
});
