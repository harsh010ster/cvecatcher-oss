import { describe, expect, it } from 'vitest';
import { canTransition, sha256Hex, canonicalJson, FactoryRegistry, TRANSITIONS } from '../src/index.js';
import { FakeMatcher, FakeScorer, sampleAsset, sampleSbom, ADV_LODASH, ADV_LOG4J } from '../src/fakes/index.js';
import { createHash } from 'node:crypto';

describe('sha256Hex', () => {
  it('matches node crypto', () => {
    for (const s of ['', 'abc', 'x'.repeat(1000), 'ünïcødé 🚀']) expect(sha256Hex(s)).toBe(createHash('sha256').update(s, 'utf8').digest('hex'));
  });
});

describe('canonicalJson', () => {
  it('sorts keys and drops undefined', () => expect(canonicalJson({ b: 1, a: { d: undefined, c: [2, 1] } })).toBe('{"a":{"c":[2,1]},"b":1}'));
});

describe('state machine', () => {
  it('every target state is a known state', () => {
    const states = Object.keys(TRANSITIONS);
    for (const tos of Object.values(TRANSITIONS)) for (const t of tos) expect(states).toContain(t);
  });
  it('happy path is allowed', () => {
    const path = ['NEW', 'AFFECTED', 'FIX_AVAILABLE', 'PR_OPEN', 'AUTO_MERGED', 'FIXED'] as const;
    for (let i = 1; i < path.length; i++) expect(canTransition(path[i - 1]!, path[i]!)).toBe(true);
  });
  it('cannot skip triage', () => expect(canTransition('NEW', 'FIX_AVAILABLE')).toBe(false));
});

describe('FactoryRegistry', () => {
  it('registers, resolves, rejects duplicates and unknown keys', () => {
    const r = new FactoryRegistry<'a' | 'b', { key: 'a' | 'b' }>('test').register({ key: 'a' });
    expect(r.get('a').key).toBe('a');
    expect(() => r.get('b')).toThrow(/No implementation/);
    expect(() => r.register({ key: 'a' })).toThrow(/duplicate/);
  });
});

describe('fake matcher + scorer (reference behaviour)', () => {
  it('matches the vulnerable lodash and not the fixed one', () => {
    const m = new FakeMatcher();
    const hits = m.match(sampleSbom([sampleAsset('lodash', '4.17.20'), sampleAsset('lodash', '4.17.21', 'npm', { location: { targetId: 'tgt-payments', manifestPath: 'other/package.json', direct: true } })]), [ADV_LODASH]);
    expect(hits.map((h) => h.asset.version)).toEqual(['4.17.20']);
  });
  it('KEV outranks non-KEV', () => {
    const s = new FakeScorer();
    const base = { internetFacing: true, environment: 'prod' as const, direct: true, malicious: false };
    expect(s.score({ ...base, cvss: 10, kev: true, epss: ADV_LOG4J.epss!.score }).tier).toBe('critical');
    expect(s.score({ ...base, cvss: 7.2, kev: false }).score).toBeLessThan(s.score({ ...base, cvss: 7.2, kev: true }).score);
  });
});
