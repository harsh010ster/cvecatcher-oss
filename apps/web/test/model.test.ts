import type { FindingItem } from '../src/api/types.js';
import { daysUntil, formatDate, reportVerdict, suppressionText, upgradeGroups } from '../src/client/model.js';
import { describe, expect, it } from 'vitest';
import type { Finding, Product } from '@cvecatcher/contracts';
import { demoDataset } from '../src/api/mock.js';
import { aiAssistedParts, safeHttpUrl, sortFindings, vexStatusOf } from '../src/client/model.js';

const { findings } = demoDataset();
const base = findings[0]!;

describe('view model', () => {
  it('sorts KEV first, then tier, score, advisory and id; byte-identical for any input order', () => {
    const a = sortFindings(findings).map((f) => f.id);
    const b = sortFindings([...findings].reverse()).map((f) => f.id);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    const sorted = sortFindings(findings);
    expect(sorted.slice(0, 2).every((f) => f.priority.factors.kev)).toBe(true);
    expect(sorted[sorted.length - 1]!.priority.tier).toBe('low');
  });

  it('derives the VEX status from the lifecycle state', () => {
    const at = (state: Finding['state'], over: Partial<Finding> = {}) => vexStatusOf({ ...base, state, ...over });
    expect(at('NEW')).toEqual({ status: 'under_investigation' });
    expect(at('NEEDS_HUMAN')).toEqual({ status: 'under_investigation' });
    expect(at('AFFECTED')).toEqual({ status: 'affected' });
    expect(at('PR_OPEN')).toEqual({ status: 'affected' });
    expect(at('FIXED')).toEqual({ status: 'fixed' });
    expect(at('NOT_AFFECTED')).toEqual({ status: 'not_affected' });
    expect(at('NOT_AFFECTED', { verdict: { verdict: 'not_affected', justification: 'component_not_present', confidence: 1, evidence: [], source: 'human', analyzer: 'slack-button', inputHash: 'x' } })).toEqual({
      status: 'not_affected',
      justification: 'component_not_present',
    });
  });

  it('lists every AI-derived part', () => {
    const withAll: Finding = {
      ...base,
      verdict: { ...base.verdict!, source: 'ai' },
      fix: { currentVersion: '1', targetVersion: '2', bump: 'major', fixedVersions: ['2'], remainingAdvisories: [], withinConstraint: false, risk: { breaking: true, areas: [], confidence: 0.5, source: 'ai' }, foundAt: 'x' },
      remediation: { kind: 'pr', provider: 'github', id: '1', url: 'https://x', aiAuthored: true, remediator: 'ai-patch' },
    };
    expect(aiAssistedParts(withAll)).toEqual(['verdict', 'upgrade risk', 'code change']);
    expect(aiAssistedParts({ ...base, verdict: { ...base.verdict!, source: 'deterministic' } })).toEqual([]);
  });

  it('only allows http(s) links', () => {
    expect(safeHttpUrl('https://github.com/a/b/pull/1')).toBe('https://github.com/a/b/pull/1');
    expect(safeHttpUrl('javascript:alert(1)')).toBeUndefined();
    expect(safeHttpUrl('data:text/html,x')).toBeUndefined();
    expect(safeHttpUrl('not a url')).toBeUndefined();
    expect(safeHttpUrl(undefined)).toBeUndefined();
  });
});


describe('report model', () => {
  const items = (): FindingItem[] => demoDataset().findings.map((f) => ({ ...f, suppression: null }));

  it('groups actionable findings by the upgrade that fixes them, easiest first', () => {
    const groups = upgradeGroups(items());
    expect(groups.map((g) => `${g.packageName}@${g.to} ${g.bump} ${g.withinConstraint ? 'lock' : 'manifest'} ${g.findings.length}`)).toEqual([
      'lodash@4.17.21 patch lock 2',
      'minimist@1.2.6 patch lock 1',
      'org.apache.logging.log4j:log4j-core@2.17.1 minor manifest 2',
    ]);
    const log4j = groups[2]!;
    expect(log4j).toMatchObject({ kev: true, topTier: 'critical', from: ['2.14.0', '2.14.1'], repos: ['acme/legacy-reports', 'acme/orders'] });
    expect(groups[0]!.prUrl).toBe('https://github.com/acme/web/pull/118');
    // Suppressed and closed findings are not work to do.
    const snoozed = items().map((f) => (f.asset.name === 'lodash' ? { ...f, suppression: { kind: 'snooze' as const, until: '2099-01-01T00:00:00Z', reason: 'r', at: 'x' } } : f));
    expect(upgradeGroups(snoozed).map((g) => g.packageName)).toEqual(['minimist', 'org.apache.logging.log4j:log4j-core']);
  });

  it('states the verdict first: exploited > critical > open > clear', () => {
    expect(reportVerdict(items())).toMatchObject({ level: 'act-now', headline: 'Act now: 2 vulnerabilities are being exploited in the wild.' });
    const noKev = items().map((f) => ({ ...f, priority: { ...f.priority, factors: { ...f.priority.factors, kev: false } } }));
    expect(reportVerdict(noKev).level).toBe('this-week');
    const minor = noKev.filter((f) => f.priority.tier !== 'critical');
    expect(reportVerdict(minor)).toMatchObject({ level: 'plan', headline: 'No emergencies: 3 open findings to plan in.' });
    expect(reportVerdict([])).toMatchObject({ level: 'clear' });
    const allSnoozed = minor.map((f) => ({ ...f, suppression: { kind: 'accepted-risk' as const, until: '2099-01-01T00:00:00Z', reason: 'r', at: 'x' } }));
    expect(reportVerdict(allSnoozed).detail).toContain('3 findings are snoozed or accepted and not counted.');
  });

  it('formats dates in UTC and counts days left', () => {
    expect(formatDate('2027-03-03T23:59:59.000Z')).toBe('3 Mar 2027');
    expect(formatDate(null)).toBe('—');
    expect(formatDate('nonsense')).toBe('—');
    expect(daysUntil('2026-01-15T00:00:00Z', Date.parse('2026-01-01T00:00:00Z'))).toBe(14);
    expect(daysUntil('2025-01-15T00:00:00Z', Date.parse('2026-01-01T00:00:00Z'))).toBe(0);
    expect(suppressionText({ kind: 'not-affected', justification: 'component_not_present', reason: 'r', at: 'x' })).toBe('Not affected: Component not present');
    expect(suppressionText({ kind: 'snooze', until: '2027-03-03T00:00:00Z', reason: 'r', at: 'x' })).toBe('Snoozed until 3 Mar 2027');
  });
});
