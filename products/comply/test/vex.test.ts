import { describe, expect, it } from 'vitest';
import { vexBuilderConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LOG4J, sampleAsset, sampleFinding, sampleFix } from '@cvecatcher/contracts/fakes';
import type { Finding, Verdict } from '@cvecatcher/contracts';
import {
  AI_ASSISTED_LABEL, exportCycloneDxVex, JUSTIFICATION_MAP, OpenVexBuilder, serializeCycloneDx, serializeOpenVex, vexStatusFor,
} from '../src/index.js';

vexBuilderConformance('OpenVexBuilder', () => new OpenVexBuilder());

const meta = { author: 'Acme PSIRT', timestamp: '2026-02-01T00:00:00Z', docId: 'https://vex.acme.example/doc-1' };

function verdict(over: Partial<Verdict> = {}): Verdict {
  return {
    verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', confidence: 1, source: 'deterministic', analyzer: 'govulncheck', inputHash: 'h',
    evidence: [{ kind: 'symbol_absent', detail: 'template() is never imported' }, { kind: 'call_path', file: 'src/a.ts', line: 3, detail: 'no path' }],
    ...over,
  };
}

const notAffected = sampleFinding(undefined, undefined, { state: 'NOT_AFFECTED', verdict: verdict() });
const aiNotAffected = sampleFinding(sampleAsset('lodash', '4.17.19'), undefined, {
  state: 'NOT_AFFECTED',
  verdict: verdict({ source: 'ai', analyzer: 'ai-reachability', modelId: 'model-x', confidence: 0.9 }),
});
const affected = sampleFinding(sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven'), ADV_LOG4J, { state: 'FIX_AVAILABLE', fix: sampleFix({ currentVersion: '2.14.1', targetVersion: '2.17.1', bump: 'minor' }) });
const fixed = sampleFinding(sampleAsset('lodash', '4.17.18'), undefined, { state: 'FIXED', updatedAt: '2026-01-05T00:00:00.000Z' });
const triage = sampleFinding(sampleAsset('lodash', '4.17.17'), undefined, { state: 'NEEDS_HUMAN' });
const all: Finding[] = [notAffected, aiNotAffected, affected, fixed, triage];

describe('OpenVexBuilder', () => {
  const b = new OpenVexBuilder();

  it('maps every finding state to an OpenVEX status', () => {
    expect(all.map(vexStatusFor)).toEqual(['not_affected', 'not_affected', 'affected', 'fixed', 'under_investigation']);
    expect(vexStatusFor(sampleFinding(undefined, undefined, { state: 'AUTO_MERGED' }))).toBe('affected');
  });

  it('produces byte-identical output for any input order', () => {
    const a = serializeOpenVex(b.build(all, meta));
    const r = serializeOpenVex(b.build([...all].reverse(), meta));
    expect(a).toBe(r);
    expect(a).toMatchSnapshot();
  });

  it('builds impact_statement from sorted evidence and labels AI verdicts', () => {
    const doc = b.build([notAffected, aiNotAffected], meta);
    const det = doc.statements.find((s) => s.products[0]!['@id'].endsWith('4.17.20'))!;
    expect(det.impact_statement).toBe('Evidence: call_path src/a.ts:3: no path; symbol_absent: template() is never imported. Deterministic analysis (analyzer govulncheck).');
    expect(det.impact_statement).not.toContain(AI_ASSISTED_LABEL);
    const ai = doc.statements.find((s) => s.products[0]!['@id'].endsWith('4.17.19'))!;
    expect(ai.impact_statement).toContain('AI-assisted analysis (analyzer ai-reachability, model model-x, confidence 0.9)');
  });

  it('never leaks actorRef of human verdicts', () => {
    const h = sampleFinding(undefined, undefined, { state: 'NOT_AFFECTED', verdict: verdict({ source: 'human', actorRef: 'pref-123', analyzer: 'slack-button' }) });
    const json = serializeOpenVex(b.build([h], meta));
    expect(json).not.toContain('pref-123');
    expect(json).toContain('human reviewer');
  });

  it('adds action_statement for affected and an impact_statement fallback for not_affected', () => {
    const doc = b.build([affected, sampleFinding(undefined, undefined, { state: 'NOT_AFFECTED' })], meta);
    const aff = doc.statements.find((s) => s.status === 'affected')!;
    expect(aff.action_statement).toContain('to 2.17.1');
    expect(aff.vulnerability).toEqual({ name: 'CVE-2021-44228', aliases: ['GHSA-jfh8-c2jp-5v3q'] });
    const na = doc.statements.find((s) => s.status === 'not_affected')!;
    expect(na.justification).toBeUndefined();
    expect(na.impact_statement).toBeTruthy();
  });

  it('de-duplicates identical statements (same advisory+product, several teams)', () => {
    const other = { ...notAffected, id: notAffected.id.replace('payments', 'platform'), owner: { ...notAffected.owner, teamId: 'platform' } };
    expect(b.build([notAffected, other], meta).statements).toHaveLength(1);
  });

  it('uses CPE or an opaque URN when an asset has no purl', () => {
    const cpeAsset = sampleAsset('x', '1', 'npm', { purl: undefined, cpe: 'cpe:2.3:a:acme:x:1:*:*:*:*:*:*:*' });
    const urnAsset = sampleAsset('y', '1', 'npm', { purl: undefined });
    const doc = b.build([sampleFinding(cpeAsset), sampleFinding(urnAsset)], meta);
    expect(doc.statements.map((s) => s.products[0]!['@id']).sort()).toEqual(['cpe:2.3:a:acme:x:1:*:*:*:*:*:*:*', `urn:cvecatcher:asset:${urnAsset.id}`]);
  });
});

describe('CycloneDX VEX exporter', () => {
  const cdxMeta = { timestamp: '2026-02-01T00:00:00Z', docId: 'doc-1' };

  it('is deterministic and order independent', () => {
    const a = serializeCycloneDx(exportCycloneDxVex(all, cdxMeta));
    expect(a).toBe(serializeCycloneDx(exportCycloneDxVex([...all].reverse(), cdxMeta)));
    expect(a).toMatchSnapshot();
  });

  it('emits CycloneDX 1.6 analysis states, justifications and responses', () => {
    const bom = exportCycloneDxVex(all, cdxMeta);
    expect(bom.bomFormat).toBe('CycloneDX');
    expect(bom.specVersion).toBe('1.6');
    expect(bom.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    const byId = (suffix: string) => bom.vulnerabilities!.find((v) => v.affects[0]!.ref.endsWith(suffix))!;
    expect(byId('4.17.20').analysis).toMatchObject({ state: 'not_affected', justification: 'code_not_reachable' });
    expect(byId('2.14.1').analysis).toMatchObject({ state: 'exploitable', response: ['update'] });
    expect(byId('4.17.18').analysis.state).toBe('resolved');
    expect(byId('4.17.17').analysis.state).toBe('in_triage');
    expect(byId('4.17.19').properties).toContainEqual({ name: 'cvecatcher:aiDerived', value: AI_ASSISTED_LABEL });
    expect(byId('4.17.20').properties!.some((p) => p.name === 'cvecatcher:aiDerived')).toBe(false);
    // every affects ref resolves to a component
    const refs = new Set(bom.components!.map((c) => c['bom-ref']));
    for (const v of bom.vulnerabilities!) for (const a of v.affects) expect(refs.has(a.ref)).toBe(true);
  });

  it('maps every OpenVEX justification', () => {
    expect(Object.keys(JUSTIFICATION_MAP).sort()).toEqual([
      'component_not_present', 'inline_mitigations_already_exist', 'vulnerable_code_cannot_be_controlled_by_adversary',
      'vulnerable_code_not_in_execute_path', 'vulnerable_code_not_present',
    ]);
  });
});
