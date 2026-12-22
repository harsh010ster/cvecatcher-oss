/**
 * WP-123 "same look everywhere" (design section 5): the action-card model exists twice, here (browser bundle) and in
 * packages/notify/src/email/digest.ts (e-mails and the free public report, which cannot import this app). This test
 * fails as soon as the two copies differ, in source or in output.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import * as notify from '../../../packages/notify/src/email/digest.js';
import * as web from '../src/client/report/actions.js';

const BEGIN = '// ------------------------------------------------------------ BEGIN shared action-card model';
const END = '// ------------------------------------------------------------ END shared action-card model';
const block = (path: URL) => {
  const s = readFileSync(path, 'utf8');
  return s.slice(s.indexOf(BEGIN), s.indexOf(END));
};

const INPUT: web.CardFinding[] = [
  { id: 'a', advisoryId: 'CVE-1', aliases: [], packageName: 'lodash', version: '4.17.15', ecosystem: 'npm', targetRef: 'acme/shop', manifestPath: 'svc/package.json', line: 3, direct: true, devOnly: false, tier: 'high', score: 70, exploited: true, fix: { targetVersion: '4.17.21', bump: 'patch', withinConstraint: true } },
  { id: 'b', advisoryId: 'CVE-2', aliases: [], packageName: 'body-parser', version: '1.19.0', ecosystem: 'npm', targetRef: 'acme/shop', manifestPath: 'package-lock.json', direct: false, introducedBy: [['express@4.17.1']], devOnly: false, tier: 'medium', score: 40, exploited: false, fix: { targetVersion: '1.20.1', bump: 'minor', withinConstraint: false, parent: { name: 'express', currentVersion: '4.17.1', targetVersion: '4.18.2', bump: 'minor' } } },
  { id: 'c', advisoryId: 'CVE-3', aliases: [], packageName: 'g:a', version: '1', ecosystem: 'maven', targetRef: 'acme/orders', manifestPath: 'pom.xml', direct: false, devOnly: false, tier: 'critical', score: 90, exploited: false, fix: { targetVersion: '2', bump: 'major', withinConstraint: false } },
  { id: 'd', advisoryId: 'CVE-4', aliases: [], packageName: 'tar', version: '6', ecosystem: 'npm', targetRef: 'acme/shop', direct: true, devOnly: true, tier: 'low', score: 5, exploited: false },
];

describe('action-card model parity (web and notify)', () => {
  it('has the same source in both places', () => {
    const a = block(new URL('../src/client/report/actions.ts', import.meta.url));
    const b = block(new URL('../../../packages/notify/src/email/digest.ts', import.meta.url));
    expect(a.length).toBeGreaterThan(1000);
    expect(b).toBe(a);
  });

  it('gives identical cards, order and text for the same findings', () => {
    const w = web.buildActionCards(INPUT);
    const n = notify.buildActionCards(INPUT);
    expect(n).toEqual(w);
    expect(n.map((c) => notify.cardTextLines(c, true))).toEqual(w.map((c) => web.cardTextLines(c, true)));
    expect(w.map((c) => c.kind)).toEqual(['direct', 'override', 'parent', 'no-fix']);
  });
});
