/**
 * WP-115 dynamic urgency, new vs known vs fixed, trend and streak: the same fixtures and expected numbers as
 * apps/api/test/reports.test.ts ("dynamic urgency (pure)"), so the browser and the api rank identically.
 */
import { describe, expect, it } from 'vitest';
import type { Finding } from '@cvecatcher/contracts';
import { ADV_LODASH, sampleAsset, sampleFinding } from '@cvecatcher/contracts/fakes';
import { DEFAULT_DUE_DAYS, dueRuleText, dueText, isFixedSinceLastScan, noveltyOf, overdueStreak, rankByUrgency, scanIndex, urgencyOf, weeklyTrend, type DuePolicy, type ExploitationNow } from '../src/client/urgency.js';
import { auditCsv, auditFileName, auditRef } from '../src/client/views/audit.js';
import { planStore, upgradeKey } from '../src/client/components/plan.js';
import { stepStates } from '../src/client/components/scanTracker.js';
import { findingTimeline } from '../src/client/components/timeline.js';

const DAY = 86_400_000;
const NOW = '2026-11-28T12:00:00.000Z';
const nowMs = Date.parse(NOW);
const ago = (ms: number) => new Date(nowMs - ms).toISOString();

function shop(key: string, over: Partial<Finding> & { tier?: Finding['priority']['tier']; score?: number; kev?: boolean; epss?: number } = {}): Finding {
  const { tier, score, kev, epss, ...rest } = over;
  const asset = sampleAsset(`pkg-${key}`, '1.0.0', 'npm', { location: { targetId: 'tgt-shop', manifestPath: 'package-lock.json', direct: true } });
  const base = sampleFinding(asset, { ...ADV_LODASH, id: `CVE-2026-${key}` });
  return {
    ...base,
    id: `f-${key}`,
    advisoryId: `CVE-2026-${key}`,
    targetRef: 'acme/shop',
    priority: { score: score ?? 50, tier: tier ?? 'medium', factors: { ...base.priority.factors, kev: kev ?? false, ...(epss !== undefined ? { epss } : {}) } },
    ...rest,
  };
}

const F = {
  kevToday: shop('0001', { tier: 'high', score: 60, epss: 0.01, createdAt: ago(3 * DAY) }),
  overdueCritical: shop('0002', { tier: 'critical', score: 90, createdAt: ago(10 * DAY) }),
  epssJump: shop('0003', { tier: 'medium', score: 40, epss: 0.02, createdAt: ago(1 * DAY) }),
  oldLow: shop('0004', { tier: 'low', score: 10, createdAt: ago(400 * DAY) }),
  fixedSince: shop('0005', { tier: 'high', score: 60, state: 'FIXED', createdAt: ago(20 * DAY), fixedAt: ago(1 * DAY), updatedAt: ago(1 * DAY) }),
  brandNew: shop('0006', { tier: 'medium', score: 40, createdAt: ago(2 * 3_600_000) }),
};
const EXPLOITATION: Record<string, ExploitationNow> = {
  'CVE-2026-0001': { kev: true, kevSince: ago(1 * DAY) },
  'CVE-2026-0003': { kev: false, epss: 0.9 },
};

describe('dynamic urgency (same fixtures as the api)', () => {
  const open = [F.kevToday, F.overdueCritical, F.epssJump, F.oldLow, F.brandNew];
  const order = (m?: Map<string, ExploitationNow>) => rankByUrgency(open, nowMs, m).map((r) => r.finding.advisoryId);

  it('ranks by stored factors, then re-ranks with KEV today and an EPSS jump', () => {
    expect(order()).toEqual(['CVE-2026-0002', 'CVE-2026-0001', 'CVE-2026-0003', 'CVE-2026-0006', 'CVE-2026-0004']);
    expect(order(new Map(Object.entries(EXPLOITATION)))).toEqual(['CVE-2026-0001', 'CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0006', 'CVE-2026-0004']);
  });

  it('computes due dates, overdue days and the score like the api', () => {
    const kev = urgencyOf(F.kevToday, nowMs, EXPLOITATION['CVE-2026-0001']);
    expect(kev).toMatchObject({ exploited: true, dueAt: new Date(nowMs + DAY).toISOString(), overdueDays: 0, daysLeft: 1, score: 171 });
    const crit = urgencyOf(F.overdueCritical, nowMs);
    expect(crit).toMatchObject({ overdueDays: 3, score: 119 });
    expect(dueText(crit)).toBe('Overdue by 3 days');
    expect(dueText(kev)).toBe('Due in 1 day');
    expect(dueText(urgencyOf(F.oldLow, nowMs))).toBeNull();
    expect(urgencyOf(F.oldLow, nowMs, undefined, { ...DEFAULT_DUE_DAYS, low: 365 }).overdueDays).toBe(35);
    expect(urgencyOf(F.brandNew, nowMs + 95 * DAY).overdueDays).toBe(6);
  });

  it('marks new since the last scan, known since first seen, and fixed since the last scan', () => {
    const scans = scanIndex([{ ref: 'acme/shop', lastScanAt: ago(3_600_000), previousScanAt: ago(2 * DAY) }]);
    expect(noveltyOf(F.brandNew, scans)).toEqual({ kind: 'new' });
    expect(noveltyOf(F.epssJump, scans)).toEqual({ kind: 'new' });
    expect(noveltyOf(F.kevToday, scans)).toEqual({ kind: 'known', since: F.kevToday.createdAt });
    // One scan only (no previous): nothing is "new", everything is known since first seen.
    expect(noveltyOf(F.brandNew, scanIndex([{ ref: 'acme/shop', lastScanAt: ago(0), previousScanAt: null }]))).toEqual({ kind: 'known', since: F.brandNew.createdAt });
    expect(isFixedSinceLastScan(F.fixedSince, scans)).toBe(true);
    expect(isFixedSinceLastScan(F.kevToday, scans)).toBe(false);
  });

  it('builds the 12-week trend and the overdue streak like the api', () => {
    const weeks = weeklyTrend(Object.values(F), nowMs, 12);
    expect(weeks.at(-1)).toEqual({ weekStart: '2026-11-23T00:00:00.000Z', opened: 3, fixed: 1 });
    expect(overdueStreak(Object.values(F), nowMs, 12)).toBe(0);
    const inTime = shop('0009', { tier: 'critical', score: 90, state: 'FIXED', createdAt: ago(20 * DAY), fixedAt: ago(16 * DAY), updatedAt: ago(16 * DAY) });
    expect(overdueStreak([inTime], nowMs, 12)).toBe(4);
  });
});

describe('timeline, audit file, plans, tracker (pure)', () => {
  it('orders the timeline oldest first: first seen, exploited, fix, PR, due / overdue, fixed', () => {
    const f = { ...F.overdueCritical, fix: { currentVersion: '1.0.0', targetVersion: '1.0.1', bump: 'patch' as const, fixedVersions: ['1.0.1'], remainingAdvisories: [], withinConstraint: true, foundAt: ago(5 * DAY) }, remediation: { kind: 'pr' as const, provider: 'github' as const, id: '7', url: 'https://github.com/acme/shop/pull/7', aiAuthored: false, remediator: 'renovate' as const } };
    const t = findingTimeline({ finding: f, nowMs, entitled: new Set(['detect', 'watch', 'fix']) });
    // Fix found 5 days ago, due 3 days ago: the fix comes first.
    expect(t.map((e) => e.kind)).toEqual(['seen', 'fix', 'pr', 'overdue']);
    expect(t[3]!.text).toBe('Overdue by 3 days (7 days for critical priority; set in Settings).');
    expect(t[2]!.href).toBe('https://github.com/acme/shop/pull/7');
    // Every workspace sees the fix and the PR.
    expect(findingTimeline({ finding: f, nowMs, entitled: new Set(['detect']) }).map((e) => e.kind)).toEqual(['seen', 'fix', 'pr', 'overdue']);
    expect(t[2]!.text).toContain('PR opened');
    const fixed = findingTimeline({ finding: F.fixedSince, nowMs, entitled: new Set(['detect']) });
    expect(fixed.map((e) => e.kind)).toEqual(['seen', 'fixed']);
    const kev = findingTimeline({ finding: F.kevToday, nowMs, entitled: new Set(['detect']), exploitation: EXPLOITATION['CVE-2026-0001']! });
    expect(kev.map((e) => e.kind)).toEqual(['seen', 'exploited', 'due']);
    expect(kev[1]!.text).toBe('Added to the CISA list of exploited vulnerabilities.');
    expect(kev[2]!.text).toMatch(/^Due .+ \(2 days for exploited problems; set in Settings\)\.$/);
  });

  it('the due date follows the workspace policy and says which rule it came from', () => {
    const due = (policy?: DuePolicy) => findingTimeline({ finding: F.brandNew, nowMs, entitled: new Set(['detect']), ...(policy ? { policy } : {}) }).find((e) => e.kind === 'due');
    expect(due()!.text).toBe('Due 26 Feb 2027 (90 days for medium priority; set in Settings).');
    expect(due({ ...DEFAULT_DUE_DAYS, medium: 1 })!.text).toBe('Due 29 Nov 2026 (1 day for medium priority; set in Settings).');
    expect(due({ ...DEFAULT_DUE_DAYS, medium: null })).toBeUndefined();
    expect(dueRuleText(F.oldLow, { exploited: false })).toBeNull();
    expect(dueRuleText(F.oldLow, { exploited: false }, { ...DEFAULT_DUE_DAYS, low: 365 })).toBe('365 days for low priority');
    expect(dueRuleText(F.oldLow, { exploited: true }, { ...DEFAULT_DUE_DAYS, exploited: 5 })).toBe('5 days for exploited problems');
  });

  it('writes CSV with formula injection neutralised, and stable names and references', () => {
    const row = { findingId: 'f,1', advisoryId: '=cmd', aliases: 'a "b"', repository: '-x', package: '@p', version: '1', ecosystem: null, manifestPath: null, priority: 'low', score: 1, exploited: false, epss: null, state: 'NEW', suppression: null, fixVersion: null, firstSeenAt: '', fixedAt: null, updatedAt: '', team: 't', dueAt: null, overdueDays: 0 };
    const csv = auditCsv([row]);
    expect(csv.split('\r\n')[0]).toBe('findingId,advisoryId,aliases,repository,package,version,ecosystem,manifestPath,priority,score,exploited,epss,state,suppression,fixVersion,firstSeenAt,fixedAt,updatedAt,team,dueAt,overdueDays');
    expect(csv.split('\r\n')[1]!.startsWith(`"f,1",'=cmd,"a ""b""",'-x,'@p,1,`)).toBe(true);
    const x = { scope: { kind: 'repo' as const, targetId: 't1', ref: 'acme/shop web' }, generatedAt: NOW };
    expect(auditFileName(x, 'csv')).toBe('cvecatcher-audit-acme-shop-web-2026-11-28.csv');
    expect(auditRef(x, 't-acme')).toMatch(/^VC-[0-9A-F]{6}$/);
    expect(auditRef(x, 't-acme')).toBe(auditRef(x, 't-acme'));
  });

  it('keeps planned upgrades per workspace and survives broken storage', () => {
    const data = new Map<string, string>();
    const storage = { getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v) } as Storage;
    const a = planStore('t-a', storage);
    a.set(upgradeKey({ ecosystem: 'npm', packageName: 'lodash', to: '4.17.21' }), true);
    expect(planStore('t-a', storage).has('npm|lodash|4.17.21')).toBe(true);
    expect(planStore('t-b', storage).has('npm|lodash|4.17.21')).toBe(false);
    const broken = { getItem: () => { throw new Error('denied'); }, setItem: () => { throw new Error('quota'); } } as unknown as Storage;
    const b = planStore('t-a', broken);
    b.set('x', true);
    expect(b.has('x')).toBe(true);
    expect(planStore('t-a', undefined).count()).toBe(0);
  });

  it('maps scan stages onto the four stations', () => {
    expect(stepStates('queued')).toEqual(['now', 'todo', 'todo', 'todo']);
    expect(stepStates('matching')).toEqual(['done', 'done', 'now', 'todo']);
    expect(stepStates('done')).toEqual(['done', 'done', 'done', 'done']);
    expect(stepStates('unknown')).toEqual(['done', 'now', 'todo', 'todo']);
  });
});
