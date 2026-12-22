import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { autoMergePolicyConformance } from '@cvecatcher/contracts/conformance';
import type { AutoMergeInput } from '@cvecatcher/contracts';
import { sampleFix } from '@cvecatcher/contracts/fakes';
import {
  AutoMergePolicyError,
  DEFAULT_AUTO_MERGE_POLICY,
  defaultAutoMergePolicy,
  loadAutoMergePolicy,
  PASS_REASON,
} from '../../src/policy/index.js';

autoMergePolicyConformance('defaultAutoMergePolicy', defaultAutoMergePolicy);

const repoPolicy = readFileSync(new URL('../../../../policy/auto-merge.yaml', import.meta.url), 'utf8');

autoMergePolicyConformance('defaultAutoMergePolicy with policy/auto-merge.yaml', (i) =>
  defaultAutoMergePolicy({ ...i, policy: loadAutoMergePolicy(repoPolicy) }),
);

function input(over: Partial<AutoMergeInput> = {}): AutoMergeInput {
  return {
    fix: sampleFix(),
    remediation: { kind: 'pr', provider: 'github', id: '1', url: 'u', aiAuthored: false, remediator: 'renovate' },
    ci: { status: 'success' },
    policy: { ...DEFAULT_AUTO_MERGE_POLICY, allowedBumps: [...DEFAULT_AUTO_MERGE_POLICY.allowedBumps] },
    ...over,
  };
}

describe('defaultAutoMergePolicy (table)', () => {
  const cases: [string, Partial<AutoMergeInput>, boolean, string?][] = [
    ['clean patch', {}, true, PASS_REASON],
    ['clean minor', { fix: sampleFix({ bump: 'minor' }) }, true],
    ['major blocked', { fix: sampleFix({ bump: 'major' }) }, false, 'major bump not allowed by policy'],
    ['major allowed by policy', { fix: sampleFix({ bump: 'major' }), policy: { ...DEFAULT_AUTO_MERGE_POLICY, allowedBumps: ['patch', 'minor', 'major'] } }, true],
    ['ci failure', { ci: { status: 'failure' } }, false, 'ci failure'],
    ['ai-authored', { remediation: { kind: 'pr', provider: 'github', id: '1', url: 'u', aiAuthored: true, remediator: 'renovate' } }, false, 'ai-authored change requires human review'],
    ['ai-patch remediator even if flag is false', { remediation: { kind: 'pr', provider: 'github', id: '1', url: 'u', aiAuthored: false, remediator: 'ai-patch' } }, false, 'ai-authored change requires human review'],
    ['ticket, not PR', { remediation: { kind: 'ticket', provider: 'jira', id: 'X-1', url: 'u', aiAuthored: false, remediator: 'it-ticket' } }, false],
    ['no risk assessment', { fix: sampleFix({ risk: undefined }) }, false, 'no release-risk assessment'],
    ['risk source none counts as no assessment', { fix: sampleFix({ risk: { breaking: false, areas: [], confidence: 1, source: 'none' } }) }, false, 'no release-risk assessment'],
    ['no assessment allowed when not required', { fix: sampleFix({ risk: undefined }), policy: { ...DEFAULT_AUTO_MERGE_POLICY, requireRiskAssessment: false } }, true],
    ['breaking even when not required', { fix: sampleFix({ risk: { breaking: true, areas: ['api'], confidence: 1, source: 'deterministic' } }), policy: { ...DEFAULT_AUTO_MERGE_POLICY, requireRiskAssessment: false } }, false],
    ['confidence exactly at threshold', { fix: sampleFix({ risk: { breaking: false, areas: [], confidence: 0.8, source: 'ai' } }) }, true],
    ['NaN confidence', { fix: sampleFix({ risk: { breaking: false, areas: [], confidence: Number.NaN, source: 'ai' } }) }, false],
    ['remaining advisories', { fix: sampleFix({ remainingAdvisories: ['CVE-B', 'CVE-A'] }) }, false, 'target version still has known advisories: CVE-A, CVE-B'],
  ];
  for (const [name, over, merge, reason] of cases) {
    it(name, () => {
      const d = defaultAutoMergePolicy(input(over));
      expect(d.merge).toBe(merge);
      expect(d.reasons.length).toBeGreaterThan(0);
      if (reason) expect(d.reasons).toContain(reason);
    });
  }

  it('never merges AI-authored changes even if the config is tampered with at runtime', () => {
    const policy = { ...DEFAULT_AUTO_MERGE_POLICY, allowAiAuthored: true } as unknown as AutoMergeInput['policy'];
    const d = defaultAutoMergePolicy(input({ policy, remediation: { kind: 'pr', provider: 'github', id: '1', url: 'u', aiAuthored: true, remediator: 'ai-patch' } }));
    expect(d.merge).toBe(false);
  });

  it('lists every failing reason in a stable order', () => {
    const d = defaultAutoMergePolicy(
      input({ ci: { status: 'timeout' }, fix: sampleFix({ bump: 'major', risk: undefined }), remediation: { kind: 'pr', provider: 'github', id: '1', url: 'u', aiAuthored: true, remediator: 'renovate' } }),
    );
    expect(d.reasons).toEqual(['ai-authored change requires human review', 'ci timeout', 'major bump not allowed by policy', 'no release-risk assessment']);
  });
});

describe('loadAutoMergePolicy', () => {
  it('policy/auto-merge.yaml equals the built-in defaults', () => {
    expect(loadAutoMergePolicy(repoPolicy)).toEqual(DEFAULT_AUTO_MERGE_POLICY);
  });

  it('empty document yields defaults', () => {
    expect(loadAutoMergePolicy('')).toEqual(DEFAULT_AUTO_MERGE_POLICY);
    expect(loadAutoMergePolicy('# nothing\n')).toEqual(DEFAULT_AUTO_MERGE_POLICY);
  });

  it('overrides and canonicalises fields', () => {
    expect(loadAutoMergePolicy('allowedBumps: [minor, patch, patch]\nminRiskConfidence: 0.9\nrequireRiskAssessment: false\n')).toEqual({
      allowedBumps: ['patch', 'minor'],
      minRiskConfidence: 0.9,
      requireRiskAssessment: false,
      allowAiAuthored: false,
    });
  });

  it('does not share the defaults array', () => {
    const p = loadAutoMergePolicy('');
    p.allowedBumps.push('major');
    expect(DEFAULT_AUTO_MERGE_POLICY.allowedBumps).toEqual(['patch', 'minor']);
  });

  const bad: [string, string, RegExp][] = [
    ['allowAiAuthored true', 'allowAiAuthored: true', /allowAiAuthored must be false/],
    ['unknown key (typo)', 'allowedBump: [major]', /unknown key/],
    ['bad bump', 'allowedBumps: [huge]', /allowedBumps/],
    ['confidence out of range', 'minRiskConfidence: 1.5', /minRiskConfidence/],
    ['confidence as string', 'minRiskConfidence: "0.8"', /minRiskConfidence/],
    ['requireRiskAssessment as string', 'requireRiskAssessment: "no"', /requireRiskAssessment/],
    ['non-mapping', '- patch', /mapping/],
    ['unsupported version', 'version: 2', /version/],
    ['duplicate keys', 'minRiskConfidence: 0.8\nminRiskConfidence: 0.1', /invalid auto-merge policy/],
    ['invalid yaml', 'allowedBumps: [patch', /invalid auto-merge policy/],
  ];
  for (const [name, text, re] of bad) {
    it(`rejects ${name}`, () => {
      expect(() => loadAutoMergePolicy(text)).toThrow(AutoMergePolicyError);
      expect(() => loadAutoMergePolicy(text)).toThrow(re);
    });
  }
});
