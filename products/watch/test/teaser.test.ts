import { describe, expect, it } from 'vitest';
import type { Advisory, Finding, FindingState, PriorityTier } from '@cvecatcher/contracts';
import { countFixable } from '../src/index.js';

function finding(id: string, state: FindingState, tier: PriorityTier, extra: Partial<Finding> = {}): Finding {
  return {
    id, tenantId: 't1', advisoryId: `ADV-${id}`, aliases: [], targetRef: 'acme/x', state,
    asset: { id: `a-${id}`, tenantId: 't1', kind: 'package', ecosystem: 'npm', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', location: { targetId: 'tgt', direct: true } },
    owner: { teamId: 'checkout', resolvedBy: 'codeowners', matchedRule: '*' },
    priority: { score: 50, tier, factors: { kev: false, internetFacing: false, environment: 'prod', direct: true, malicious: false } },
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z', ...extra,
  } as Finding;
}

const fix = { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch' as const, fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: 'x' };

describe('countFixable (upsell teaser)', () => {
  it('counts open findings with a fix, by tier, and nothing else', () => {
    const r = countFixable([
      finding('1', 'FIX_AVAILABLE', 'high', { fix }),
      finding('2', 'AFFECTED', 'critical'),
      finding('3', 'AFFECTED', 'low', { fix }),
      finding('4', 'FIXED', 'high', { fix }),
      finding('5', 'NOT_AFFECTED', 'high'),
      finding('6', 'PR_OPEN', 'high', { fix }),
      finding('1', 'FIX_AVAILABLE', 'high', { fix }), // duplicate id
    ]);
    expect(r).toEqual({ open: 3, fixable: 2, byTier: { critical: 0, high: 1, medium: 0, low: 1 } });
    // counts only: no versions leak into the result
    expect(JSON.stringify(r)).not.toContain('4.17');
  });

  it('uses advisory fixed events for tenants without Watch (finding.fix is never set there)', () => {
    const withFix = { id: 'ADV-2', affected: [{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }] } as unknown as Advisory;
    const noFix = { id: 'ADV-3', affected: [{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] } as unknown as Advisory;
    const otherPkg = { id: 'ADV-4', affected: [{ ecosystem: 'npm', packageName: 'underscore', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.0' }] }] }] } as unknown as Advisory;
    const findings = [finding('2', 'AFFECTED', 'critical'), finding('3', 'AFFECTED', 'medium'), finding('4', 'AFFECTED', 'medium')];
    const map = new Map([withFix, noFix, otherPkg].map((a) => [a.id, a]));
    expect(countFixable(findings, { advisories: map })).toEqual({ open: 3, fixable: 1, byTier: { critical: 1, high: 0, medium: 0, low: 0 } });
    expect(countFixable(findings, { advisories: (id) => map.get(id) })).toEqual(countFixable(findings, { advisories: map }));
    expect(countFixable(findings)).toEqual({ open: 3, fixable: 0, byTier: { critical: 0, high: 0, medium: 0, low: 0 } });
  });

  it('is deterministic and order-independent', () => {
    const fs = [finding('1', 'FIX_AVAILABLE', 'high', { fix }), finding('2', 'AFFECTED', 'low', { fix }), finding('3', 'AFFECTED', 'medium')];
    expect(JSON.stringify(countFixable(fs))).toBe(JSON.stringify(countFixable([...fs].reverse())));
    expect(countFixable([])).toEqual({ open: 0, fixable: 0, byTier: { critical: 0, high: 0, medium: 0, low: 0 } });
  });
});
