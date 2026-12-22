/** The HTML report and the "what to do" plan. Everything shown comes from the scanned repository, so nothing may become markup. */
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { FixCandidate, FixRecipe } from '@cvecatcher/contracts';
import { planActions } from '../src/actions.js';
import { checkoutName } from '../src/checkout-name.js';
import { renderHtml } from '../src/report-html.js';
import type { ScanFinding, ScanResult } from '../src/scan.js';

interface F { id: string; name: string; version: string; score: number; manifest?: string; to?: string; parent?: { name: string; to: string }; recipe?: Partial<FixRecipe>; summary?: string; malicious?: boolean }
const finding = (o: F): ScanFinding => ({
  advisoryId: o.id, aliases: [], summary: o.summary ?? `${o.name} is vulnerable`, malicious: !!o.malicious, kev: false,
  priority: { score: o.score, tier: o.score >= 80 ? 'critical' : o.score >= 60 ? 'high' : 'medium', factors: { devOnly: false } } as unknown as ScanFinding['priority'],
  asset: { name: o.name, version: o.version, ecosystem: 'npm', manifestPath: o.manifest ?? 'package-lock.json', direct: !o.parent },
  owner: { teamId: 't', resolvedBy: 'default' } as unknown as ScanFinding['owner'],
  fix: o.to ? {
    currentVersion: o.version, targetVersion: o.to, bump: 'patch', fixedVersions: [o.to], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-28T00:00:00.000Z',
    ...(o.parent ? { parent: { name: o.parent.name, currentVersion: '1.0.0', targetVersion: o.parent.to, bump: 'minor' } } : {}),
    ...(o.recipe ? { recipe: { kind: 'direct', file: 'package.json', commands: [], workingDir: '', changes: [], withinRange: true, ...o.recipe } } : {}),
  } as unknown as FixCandidate : null,
  fixStatus: o.to ? 'released' : 'not-released',
});
const result = (findings: ScanFinding[], over: Partial<ScanResult> = {}): ScanResult => ({
  target: 'acme/shop', sourceRevision: '0123456789abcdef', generatedAt: '2026-11-28T12:34:56.000Z', components: 3, componentsByEcosystem: { npm: 3 }, unknownByPurlType: {},
  coverageGaps: [], coverage: { checked: 3, total: 3, byEcosystem: [] }, gaps: [], findings, timingsMs: { total: 1 }, advisoryData: [], ...over,
});
const pin = (name: string, version: string) => ({ kind: 'override' as const, commands: ['npm install'], snippet: { file: 'package.json', language: 'json' as const, text: JSON.stringify({ overrides: { [name]: version } }) } });

describe('planActions', () => {
  it('one upgrade per package, to the highest version any of its problems needs (by version order, not text)', () => {
    const { actions } = planActions([
      finding({ id: 'A', name: 'send', version: '0.1.0', score: 50, to: '0.2.0', parent: { name: 'express', to: '4.9.0' }, recipe: { kind: 'parent', commands: ['npm install express@4.9.0'] } }),
      finding({ id: 'B', name: 'qs', version: '6.0.0', score: 40, to: '6.1.0', parent: { name: 'express', to: '4.21.2' }, recipe: { kind: 'parent', commands: ['npm install express@4.21.2'] } }),
    ]);
    expect(actions).toHaveLength(1);
    expect(actions[0]).toMatchObject({ kind: 'upgrade', title: 'Upgrade express 1.0.0 to 4.21.2', commands: [{ workingDir: '', command: 'npm install express@4.21.2' }] });
    expect(actions[0]!.rows).toHaveLength(2);
  });

  it('pins of one manifest become one snippet; packages that need several pins are named, never dropped', () => {
    const { actions } = planActions([
      finding({ id: 'A', name: 'a', version: '1.0.0', score: 50, to: '1.0.1', recipe: pin('a', '1.0.1') }),
      finding({ id: 'B', name: 'b', version: '2.0.0', score: 50, to: '2.0.1', recipe: pin('b', '2.0.1') }),
      finding({ id: 'C', name: 'c', version: '1.0.0', score: 50, to: '1.5.0', recipe: pin('c', '1.5.0') }),
      finding({ id: 'C', name: 'c', version: '2.0.0', score: 50, to: '2.5.0', recipe: pin('c', '2.5.0') }),
    ]);
    expect(actions).toHaveLength(1);
    expect(JSON.parse(actions[0]!.snippet!.text)).toEqual({ overrides: { a: '1.0.1', b: '2.0.1' } });
    expect(actions[0]!.notInSnippet).toEqual(['c 1.0.0 to 1.5.0', 'c 2.0.0 to 2.5.0']);
  });

  it('a package named __proto__ stays plain data in the snippet', () => {
    const { actions } = planActions([finding({ id: 'A', name: '__proto__', version: '1.0.0', score: 50, to: '1.0.1', recipe: { ...pin('x', '1'), snippet: { file: 'package.json', language: 'json', text: '{"overrides":{"__proto__":{"polluted":"1"}}}' } } })]);
    expect(actions[0]!.snippet!.text).toContain('"__proto__"');
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('a copied-in file gets no install command; every problem is in the plan or listed without a fix; most urgent first', () => {
    const findings = [
      finding({ id: 'A', name: 'left', version: '1.0.0', score: 40, to: '1.0.1' }),
      finding({ id: 'B', name: 'jquery', version: '1.10.2', score: 90, manifest: 'vendor/jquery.min.js', to: '3.5.0', recipe: { commands: ['npm install jquery@3.5.0'] } }),
      finding({ id: 'C', name: 'gone', version: '1.0.0', score: 70 }),
    ];
    const plan = planActions(findings);
    expect(plan.actions.map((a) => a.title)).toEqual(['Replace the copied file of jquery 1.10.2 with 3.5.0', 'Upgrade left 1.0.0 to 1.0.1']);
    expect(plan.actions[0]).toMatchObject({ kind: 'replace', commands: [], files: ['vendor/jquery.min.js'] });
    expect(plan.withoutFix.map((r) => r.name)).toEqual(['gone']);
    expect(planActions([...findings].reverse())).toEqual(plan);
  });
});

describe('renderHtml', () => {
  it('escapes everything that comes from the repository and the advisories', () => {
    const evil = '"><img src=x onerror=alert(1)><script>alert(2)</script>';
    const html = renderHtml(result([
      finding({ id: evil, name: evil, version: evil, score: 90, manifest: evil, summary: evil, to: evil, recipe: { file: evil, workingDir: evil, commands: [evil], snippet: { file: evil, language: 'text', text: evil } } }),
      finding({ id: 'B', name: evil, version: '1', score: 50, summary: evil, malicious: true }),
    ], { target: evil, coverageGaps: [evil], sourceRevision: evil }), { note: evil });
    expect(html).not.toContain('<img');
    expect(html.match(/<script/g)).toHaveLength(1);
    expect(html).toContain('&lt;img src=x');
  });

  it('allows only its own script, and loads nothing', () => {
    const html = renderHtml(result([finding({ id: 'A', name: 'a', version: '1.0.0', score: 50 })]));
    const script = /<script>([\s\S]*)<\/script>/.exec(html)![1]!;
    expect(html).toContain(`default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-${createHash('sha256').update(script).digest('base64')}'`);
    expect(html).not.toMatch(/ src=|<link|url\(|@import/);
  });

  it('a clean scan says what it means, and still shows what was not checked', () => {
    const html = renderHtml(result([], { coverageGaps: ['2 files were not read'], coverage: { checked: 1, total: 3, byEcosystem: [] } }));
    expect(html).toContain('No known problems in the packages that could be checked.');
    expect(html).toContain('2 files were not read');
    expect(html).toContain('No known problems does not mean safe.');
    expect(html).not.toContain('<h2>What to do</h2>');
  });

  it('does not depend on the order of the findings', () => {
    const f = [finding({ id: 'A', name: 'a', version: '1.0.0', score: 50, to: '1.1.0' }), finding({ id: 'B', name: 'b', version: '1.0.0', score: 50 })];
    expect(renderHtml(result([...f].reverse()))).toBe(renderHtml(result(f)));
  });
});

describe('checkoutName', () => {
  it.each([
    ['https://github.com/acme/shop.git', 'acme/shop'],
    ['git@gitlab.example:group/sub/shop.git', 'sub/shop'],
    ['https://user:s3cret@git.example/acme/shop', 'acme/shop'],
    ['https://s3cret@git.example/shop.git', undefined],
  ])('%s', async (url, name) => {
    const dir = await mkdtemp(join(tmpdir(), 'vc-name-'));
    try {
      await mkdir(join(dir, '.git'));
      await writeFile(join(dir, '.git', 'config'), `[core]\n\tbare = false\n[remote "origin"]\n\turl = ${url}\n\tfetch = x\n`);
      expect(await checkoutName(dir)).toBe(name);
    } finally { await rm(dir, { recursive: true, force: true }); }
  });
});
