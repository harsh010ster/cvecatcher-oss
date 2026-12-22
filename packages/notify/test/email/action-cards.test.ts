/**
 * The action card in e-mail (design section 5: alert = top card, weekly summary = top 3 cards, same wording as
 * the app) and daily-check e-mail rules. Every variant is snapshotted (HTML and text).
 */
import { describe, expect, it } from 'vitest';
import type { Finding, FixRecipe } from '@cvecatcher/contracts';
import { sampleFinding } from '@cvecatcher/contracts/fakes';
import { buildActionCards, buildDigest, cardFindingOf, cardTextLines, checkEmail, findingAlertData, renderEmail, type RenderContext } from '../../src/email/index.js';
import { finding, LINK, PERIOD, sampleDigest } from './fixtures.js';

const ctx: RenderContext = {
  productName: 'cvecatcher',
  sender: { companyName: 'Cvecatcher Ltd', postalAddress: '1 Example Street, 10115 Berlin, Germany' },
  unsubscribeUrl: 'https://app.cvecatcher.example/email/unsubscribe?token=TOKEN',
};
const fix = (target: string, over: Partial<NonNullable<Finding['fix']>> = {}): NonNullable<Finding['fix']> => ({
  currentVersion: '0', targetVersion: target, bump: 'patch', fixedVersions: [target], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-25T00:00:00Z', ...over,
});
function at(f: Finding, loc: Partial<Finding['asset']['location']>, eco: Finding['asset']['ecosystem'] = 'npm'): Finding {
  return { ...f, asset: { ...f.asset, ecosystem: eco, location: { ...f.asset.location, ...loc } } };
}

const base = sampleFinding();
const VARIANTS: Record<string, Finding> = {
  // Direct, with the WP-122 recipe (line, working directory).
  direct: at(
    finding('f-d', { advisoryId: 'CVE-2021-23337', name: 'lodash', version: '4.17.15', tier: 'high', score: 80, kev: true, targetRef: 'acme/shop',
      fix: fix('4.17.21', { recipe: { kind: 'direct', file: 'services/payments/package.json', line: 23, commands: ['npm install lodash@4.17.21'], workingDir: 'services/payments', changes: ['services/payments/package.json', 'services/payments/package-lock.json'], withinRange: true } satisfies FixRecipe }) }),
    { manifestPath: 'services/payments/package.json', line: 23, direct: true },
  ),
  // Indirect, fixed by upgrading the direct dependency (no recipe: derived here).
  parent: at(
    finding('f-p', { advisoryId: 'CVE-2024-45590', name: 'body-parser', version: '1.19.0', tier: 'high', score: 70, targetRef: 'acme/shop',
      fix: fix('1.20.3', { parent: { name: 'express', currentVersion: '4.17.1', targetVersion: '4.21.0', bump: 'minor' } }) }),
    { manifestPath: 'web/package-lock.json', direct: false, introducedBy: [['express@4.17.1']] },
  ),
  // Indirect, no parent upgrade known: pin it (Maven dependencyManagement).
  override: at(
    finding('f-o', { advisoryId: 'CVE-2022-42889', name: 'org.apache.commons:commons-text', version: '1.9', tier: 'critical', score: 92, targetRef: 'acme/orders', fix: fix('1.10.0', { bump: 'minor', withinConstraint: false }) }),
    { manifestPath: 'pom.xml', direct: false, introducedBy: [['org.example:reporting@2.1.0']] },
    'maven',
  ),
  // No fix released.
  'no-fix': at(finding('f-n', { advisoryId: 'GHSA-jjjj-kkkk-llll', name: 'tar', version: '6.1.0', tier: 'medium', score: 40, targetRef: 'acme/payments' }), { manifestPath: 'package.json', direct: true, line: 12 }),
};

describe('finding alert: the top card', () => {
  for (const [name, f] of Object.entries(VARIANTS)) {
    it(`${name}: matches the snapshots, one call to action, same text as the app's card`, async () => {
      const data = findingAlertData(f, { name: 'Payments' }, `${LINK}/findings/${f.id}`);
      const r = renderEmail('finding-alert', data as unknown as Record<string, unknown>, ctx);
      await expect(`Subject: ${r.subject}\n\n${r.text}`).toMatchFileSnapshot(`__snapshots__/finding-alert-card-${name}.txt`);
      await expect(r.html).toMatchFileSnapshot(`__snapshots__/finding-alert-card-${name}.html`);
      expect(r.html.match(/border-radius:10px;background-color:#e3c36f;/g) ?? []).toHaveLength(1);
      for (const line of cardTextLines(data.card!, true)) expect(r.text).toContain(line);
      expect(r.html).not.toMatch(/<img|<script|<style/i);
    });
  }

  it('builds each recipe kind', () => {
    const kinds = Object.values(VARIANTS).map((f) => buildActionCards([cardFindingOf(f)])[0]!);
    expect(kinds.map((c) => c.kind)).toEqual(['direct', 'parent', 'override', 'no-fix']);
    expect(kinds[0]).toMatchObject({ where: { text: 'services/payments/package.json, line 23' }, runIn: 'in services/payments', label: 'Fix now' });
    expect(kinds[1]).toMatchObject({ title: 'Upgrade express 4.17.1 → 4.21.0', detail: 'which brings body-parser 1.20.3', via: 'Brought in by express 4.17.1' });
    expect(kinds[2]!.snippet).toMatchObject({ file: 'pom.xml', language: 'xml' });
    expect(kinds[2]!.snippet!.text).toContain('<artifactId>commons-text</artifactId>');
    expect(kinds[3]).toMatchObject({ commands: [], urgency: 'no-fix' });
  });

  it('keeps old callers working: an alert without a card renders as before', () => {
    const data = findingAlertData(VARIANTS['direct']!, { name: 'Payments' }, `${LINK}/findings/f-d`);
    delete (data as { card?: unknown }).card;
    const r = renderEmail('finding-alert', data as unknown as Record<string, unknown>, ctx);
    expect(r.text).not.toContain('WHAT TO DO');
  });

  it('rejects a malformed card', () => {
    const data = { ...findingAlertData(base, { name: 'Payments' }, `${LINK}/findings/x`), card: { title: 1 } };
    expect(() => renderEmail('finding-alert', data as unknown as Record<string, unknown>, ctx)).toThrow(/field "card"/);
  });
});

describe('weekly summary', () => {
  it('shows the top 3 cards and how many more', async () => {
    const d = sampleDigest();
    expect(d.cards).toHaveLength(3);
    expect(d.moreCards).toBe(1);
    expect(d.cards[0]!.exploited).toBe(1);
    const r = renderEmail('weekly-digest', { teamName: 'Payments', workspaceName: 'Acme', digest: d, url: `${LINK}/reports` }, ctx);
    expect(r.text).toContain('DO THESE FIRST\n\nFix now · fixes 1 vulnerability (1 exploited) · acme/billing');
    expect(r.text).toContain('And 1 more action in the app.');
    expect(r.text).not.toContain('Quiet week');
  });

  it('says "quiet week, 0 new" when nothing new came in (snapshot)', async () => {
    const d = buildDigest({
      period: PERIOD,
      findings: [finding('f-old', { advisoryId: 'GHSA-xxxx-yyyy-zzzz', name: 'qs', version: '6.5.2', tier: 'low', score: 10, createdAt: '2026-10-01T00:00:00.000Z', fix: fix('6.5.3') })],
      suppressions: {},
      fixes: [],
    });
    expect(d.quietWeek).toBe(true);
    const r = renderEmail('weekly-digest', { teamName: 'Payments', workspaceName: 'Acme', digest: d, url: `${LINK}/reports` }, ctx);
    expect(r.text).toContain('Quiet week: 0 new.');
    await expect(`Subject: ${r.subject}\n\n${r.text}`).toMatchFileSnapshot('__snapshots__/weekly-digest-quiet.txt');
    await expect(r.html).toMatchFileSnapshot('__snapshots__/weekly-digest-quiet.html');
    const empty = buildDigest({ period: PERIOD, findings: [], suppressions: {}, fixes: [] });
    const e = renderEmail('weekly-digest', { teamName: 'Payments', workspaceName: 'Acme', digest: empty, url: `${LINK}/reports` }, ctx);
    expect(e.text).toContain('Quiet week: 0 new. Nothing needs you this week.');
    await expect(`Subject: ${e.subject}\n\n${e.text}`).toMatchFileSnapshot('__snapshots__/weekly-digest-empty.txt');
    await expect(e.html).toMatchFileSnapshot('__snapshots__/weekly-digest-empty.html');
  });
});

describe('daily checks: which e-mail', () => {
  const crit = finding('c', { tier: 'critical', score: 90, fix: fix('2.0.0') });
  const critNoFix = finding('cn', { tier: 'critical', score: 90 });
  const low = finding('l', { tier: 'low', score: 10, fix: fix('2.0.0') });
  const kev = finding('k', { tier: 'medium', kev: true });
  it('sends nothing when nothing is new (fixes alone wait for the weekly summary)', () => {
    expect(checkEmail({ newFindings: [], nowExploited: [], fixed: 0 })).toEqual({ send: 'none' });
    expect(checkEmail({ newFindings: [], nowExploited: [], fixed: 3 })).toEqual({ send: 'none' });
  });
  it('alerts within the hour for now-exploited or critical-with-a-fix, exploited first', () => {
    expect(checkEmail({ newFindings: [crit, low], nowExploited: [kev], fixed: 0 })).toEqual({ send: 'alert', findings: [kev, crit] });
  });
  it('leaves everything else for the weekly summary', () => {
    expect(checkEmail({ newFindings: [low, critNoFix], nowExploited: [], fixed: 0 })).toEqual({ send: 'digest' });
  });
});
