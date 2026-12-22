import { describe, expect, it } from 'vitest';
import { ADV_LODASH, ADV_LOG4J, sampleAsset, sampleFinding, sampleFix } from '@cvecatcher/contracts/fakes';
import { canonicalJson } from '@cvecatcher/contracts';
import { assessCraReport, CraInputError, type CraReportInput } from '../src/index.js';

const log4jAsset = sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven');
const kevFinding = sampleFinding(log4jAsset, ADV_LOG4J, {
  state: 'FIX_AVAILABLE',
  priority: { score: 98, tier: 'critical', factors: { cvss: 10, kev: true, internetFacing: true, environment: 'prod', direct: true, malicious: false } },
  fix: sampleFix({ currentVersion: '2.14.1', targetVersion: '2.17.1', bump: 'minor', foundAt: '2026-10-01T00:00:00.000Z' }),
});

function input(over: Partial<CraReportInput> = {}): CraReportInput {
  return {
    finding: kevFinding,
    advisory: ADV_LOG4J,
    manufacturer: { name: 'Acme GmbH', mainEstablishment: 'DE', contactPoint: 'psirt@acme.example' },
    product: { name: 'Acme Payments Gateway', version: '3.2.0' },
    awareAt: '2026-10-01T08:30:00Z',
    memberStates: ['FR', 'DE', 'DE'],
    ...over,
  };
}

describe('CRA Article 14 report drafts', () => {
  it('computes the 24h / 72h deadlines from awareAt and leaves the final report open without a measure', () => {
    const r = assessCraReport(input());
    expect(r.required).toBe(true);
    if (!r.required) return;
    const d = r.draft;
    expect(d.earlyWarning.dueAt).toBe('2026-10-02T08:30:00.000Z');
    expect(d.notification.dueAt).toBe('2026-10-04T08:30:00.000Z');
    expect(d.finalReport.dueAt).toBeNull();
    expect(d.earlyWarning.memberStates).toEqual(['DE', 'FR']);
    expect(d.submission.coordinatorCsirtMemberState).toBe('DE');
    expect(d.exploitationSignals[0]).toContain('CISA KEV');
    expect(d.finalReport.severity.knownRansomwareUse).toBe(true);
    expect(d.notification.userMitigations.join(' ')).toContain('2.17.1');
    expect(d.aiDerived).toBe(false);
  });

  it('sets the final report deadline 14 days after the corrective measure', () => {
    const r = assessCraReport(input({ correctiveMeasure: { availableAt: '2026-10-03T12:00:00Z', description: 'Gateway 3.2.1 ships log4j-core 2.17.1' } }));
    if (!r.required) throw new Error('expected required');
    expect(r.draft.finalReport.dueAt).toBe('2026-10-17T12:00:00.000Z');
    expect(r.draft.finalReport.securityUpdate).toBe('Gateway 3.2.1 ships log4j-core 2.17.1');
  });

  it('renders deterministic markdown for each stage', () => {
    const a = assessCraReport(input());
    const b = assessCraReport(input({ memberStates: ['DE', 'FR'] }));
    if (!a.required || !b.required) throw new Error('expected required');
    expect(canonicalJson(a)).toBe(canonicalJson(b));
    expect(a.draft.markdown.earlyWarning).toContain('Early warning (24 hours)');
    expect(a.draft.markdown.notification).toContain('Art. 14(2)(b)');
    expect(a.draft.markdown.finalReport).toContain('Information to impacted users');
    expect(a.draft.markdown.full).toMatchSnapshot();
  });

  it('labels AI-derived analysis', () => {
    const f = { ...kevFinding, verdict: { verdict: 'affected' as const, confidence: 0.8, evidence: [], source: 'ai' as const, analyzer: 'ai-reachability', inputHash: 'h' } };
    const r = assessCraReport(input({ finding: f }));
    if (!r.required) throw new Error('expected required');
    expect(r.draft.aiDerived).toBe(true);
    expect(r.draft.markdown.full).toContain('AI-assisted analysis');
  });

  it('is not required without an actively-exploited signal, or when not affected', () => {
    const plain = sampleFinding(undefined, ADV_LODASH, { state: 'AFFECTED' });
    expect(assessCraReport(input({ finding: plain, advisory: ADV_LODASH })).required).toBe(false);
    expect(assessCraReport(input({ finding: plain, advisory: ADV_LODASH, exploitationEvidence: 'PSIRT observed exploitation' })).required).toBe(true);
    expect(assessCraReport(input({ finding: { ...kevFinding, state: 'NOT_AFFECTED' } })).required).toBe(false);
  });

  it('validates input', () => {
    expect(() => assessCraReport(input({ advisory: ADV_LODASH }))).toThrow(CraInputError);
    expect(() => assessCraReport(input({ awareAt: 'yesterday' }))).toThrow(CraInputError);
    expect(() => assessCraReport(input({ memberStates: ['Germany'] }))).toThrow(CraInputError);
  });
});
