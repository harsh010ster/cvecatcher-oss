/**
 * WP-123 pure models: action cards (every recipe kind, derived recipes per ecosystem, grouping, order, missing data),
 * the change strip, URL filters (round trip, chip counts) and the check timeline (same fixture as apps/api).
 */
import { describe, expect, it } from 'vitest';
import type { Finding, FixRecipe } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding } from '@cvecatcher/contracts/fakes';
import type { FindingItem } from '../src/api/types.js';
import { buildActionCards, cardFindingOf, cardTextLines, compareCards, managerOf, recipeOf, type CardFinding } from '../src/client/report/actions.js';
import { changeSet, mergeChangeSets, statusOf } from '../src/client/report/changes.js';
import { buildCheckTimeline, checkStamp, collapseQuiet, nextCheckAt, snapshotAt } from '../src/client/report/checks.js';
import { applyReportFilters, chipCounts, DEFAULT_FILTERS, filterRow, filtersToQuery, parseFilters, type ReportFilters } from '../src/client/report/filters.js';
import { advisoryLink, sourceLink } from '../src/client/report/links.js';

const DAY = 86_400_000;
const NOW = Date.parse('2026-11-28T12:00:00.000Z');
const ago = (ms: number) => new Date(NOW - ms).toISOString();

function card(over: Partial<CardFinding> = {}): CardFinding {
  return {
    id: over.id ?? 'f-1', advisoryId: 'CVE-2021-23337', aliases: ['GHSA-35jh-r3h4-6jhm'], packageName: 'lodash', version: '4.17.15', ecosystem: 'npm', targetRef: 'acme/shop',
    manifestPath: 'services/payments/package.json', line: 23, direct: true, devOnly: false, tier: 'high', score: 70, exploited: false,
    fix: { targetVersion: '4.17.21', bump: 'patch', withinConstraint: true },
    ...over,
  };
}

describe('action cards', () => {
  it('groups five advisories fixed by one upgrade into one card, exploited count in the headline', () => {
    const cards = buildActionCards([
      card({ id: 'a', advisoryId: 'CVE-2021-23337', exploited: true }),
      card({ id: 'b', advisoryId: 'CVE-2020-28500' }),
      card({ id: 'c', advisoryId: 'GHSA-p6mc-m468-83gw', tier: 'critical' }),
    ]);
    expect(cards).toHaveLength(1);
    const c = cards[0]!;
    expect(c).toMatchObject({
      kind: 'direct', urgency: 'fix-now', label: 'Fix now', headline: 'fixes 3 vulnerabilities (1 exploited)', title: 'Upgrade lodash 4.17.15 → 4.17.21',
      detail: 'patch, within your version range', where: { file: 'services/payments/package.json', line: 23, text: 'services/payments/package.json, line 23', declaration: 'lodash' },
      commands: ['npm install lodash@4.17.21'], workingDir: 'services/payments', runIn: 'in services/payments',
      then: 'Then commit package.json and package-lock.json. We re-check on your next push.',
    });
    // Exploited first in "why", then by priority.
    expect(c.why.map((w) => w.advisoryId)).toEqual(['CVE-2021-23337', 'GHSA-p6mc-m468-83gw', 'CVE-2020-28500']);
    expect(cardTextLines(c)).toEqual([
      'Fix now · fixes 3 vulnerabilities (1 exploited)',
      'Upgrade lodash 4.17.15 → 4.17.21 (patch, within your version range)',
      '  Where: services/payments/package.json, line 23 (lodash)',
      '  Run:   npm install lodash@4.17.21   (in services/payments)',
      '  Then commit package.json and package-lock.json. We re-check on your next push.',
      '  Why: CVE-2021-23337 (exploited, KEV), GHSA-p6mc-m468-83gw, CVE-2020-28500',
    ]);
  });

  it('uses the WP-122 recipe as is when present (contracts v0.11)', () => {
    const recipe: FixRecipe = { kind: 'direct', file: 'web/package.json', line: 7, commands: ['pnpm add lodash@4.17.21'], workingDir: 'web', changes: ['web/package.json', 'web/pnpm-lock.yaml'], withinRange: false };
    const c = buildActionCards([card({ fix: { targetVersion: '4.17.21', bump: 'minor', withinConstraint: false, recipe } })])[0]!;
    expect(c).toMatchObject({ commands: ['pnpm add lodash@4.17.21'], where: { text: 'web/package.json, line 7' }, detail: 'minor, outside your version range: edit the manifest', then: 'Then commit package.json and pnpm-lock.yaml. We re-check on your next push.' });
  });

  it('parent variant: upgrade the direct dependency that brings a fixed version', () => {
    const c = buildActionCards([card({ packageName: 'body-parser', version: '1.19.0', direct: false, line: undefined as never, manifestPath: 'package-lock.json', introducedBy: [['express@4.17.1', 'x@1'], ['other@1']], fix: { targetVersion: '1.20.1', bump: 'minor', withinConstraint: false, parent: { name: 'express', currentVersion: '4.17.1', targetVersion: '4.18.2', bump: 'minor' } } })])[0]!;
    expect(c).toMatchObject({ kind: 'parent', title: 'Upgrade express 4.17.1 → 4.18.2', detail: 'which brings body-parser 1.20.1', via: 'Brought in by express 4.17.1 → x 1 (and 1 other path)', commands: ['npm install express@4.18.2'], where: { file: 'package.json', declaration: 'express' } });
  });

  it('override variant per ecosystem: the copy-ready snippet or command', () => {
    const over = (eco: string, manifest: string, name = 'pkg') => buildActionCards([card({ ecosystem: eco, manifestPath: manifest, packageName: name, direct: false, fix: { targetVersion: '2.0.0', bump: 'major', withinConstraint: false } })])[0]!;
    expect(over('npm', 'package-lock.json').snippet).toEqual({ file: 'package.json', language: 'json', text: '"overrides": {\n  "pkg": "2.0.0"\n}' });
    expect(over('npm', 'app/pnpm-lock.yaml').snippet!.text).toContain('"pnpm": {\n  "overrides"');
    expect(over('npm', 'yarn.lock').snippet!.text).toContain('"resolutions"');
    expect(over('maven', 'pom.xml', 'g:a').snippet!.text).toContain('<groupId>g</groupId>');
    expect(over('maven', 'build.gradle', 'g:a').snippet!.text).toContain('constraints {');
    expect(over('pypi', 'requirements.txt').snippet).toMatchObject({ file: 'constraints.txt', text: 'pkg==2.0.0' });
    expect(over('go', 'go.mod', 'golang.org/x/net').commands).toEqual(['go get golang.org/x/net@v2.0.0', 'go mod tidy']);
    expect(over('cargo', 'Cargo.lock').commands).toEqual(['cargo update -p pkg --precise 2.0.0']);
    expect(over('npm', 'package-lock.json')).toMatchObject({ kind: 'override', title: 'Pin pkg to 2.0.0' });
  });

  it('derives one exact command per package manager for a direct upgrade', () => {
    const cmd = (eco: string, manifest: string, within = true, name = 'pkg') => recipeOf(card({ ecosystem: eco, manifestPath: manifest, packageName: name, fix: { targetVersion: '1.2.3', bump: 'patch', withinConstraint: within } }))!.commands;
    expect(cmd('npm', 'package.json')).toEqual(['npm install pkg@1.2.3']);
    expect(cmd('npm', 'pnpm-lock.yaml')).toEqual(['pnpm add pkg@1.2.3']);
    expect(cmd('npm', 'yarn.lock')).toEqual(['yarn add pkg@1.2.3']);
    expect(cmd('pypi', 'requirements.txt')).toEqual(['pip install "pkg==1.2.3"']);
    expect(cmd('pypi', 'poetry.lock')).toEqual(['poetry add "pkg==1.2.3"']);
    expect(cmd('pypi', 'uv.lock', false)).toEqual(['uv add "pkg==1.2.3"']);
    expect(cmd('maven', 'pom.xml', true, 'g:a')).toEqual(['mvn versions:use-dep-version -Dincludes=g:a -DdepVersion=1.2.3']);
    expect(cmd('go', 'go.mod', true, 'github.com/a/b')).toEqual(['go get github.com/a/b@v1.2.3', 'go mod tidy']);
    expect(cmd('cargo', 'Cargo.lock')).toEqual(['cargo update -p pkg --precise 1.2.3']);
    expect(cmd('rubygems', 'Gemfile.lock')).toEqual(['bundle update pkg --conservative']);
    expect(cmd('composer', 'composer.lock', false)).toEqual(['composer require "pkg:1.2.3"']);
    // Pinned to the smallest fixed version, never the newest the range allows.
    expect(cmd('pypi', 'uv.lock')).toEqual(['uv lock --upgrade-package "pkg==1.2.3"']);
    expect(cmd('composer', 'composer.lock')).toEqual(['composer update pkg --with pkg:1.2.3']);
    expect(cmd('nuget', 'packages.lock.json')).toEqual(['dotnet add package pkg --version 1.2.3']);
    expect(cmd('hex', 'mix.lock')).toEqual([]);
    expect(managerOf('pypi', 'Pipfile.lock')).toBe('pipenv');
    // Within the range a cargo update only touches the lockfile.
    expect(recipeOf(card({ ecosystem: 'cargo', manifestPath: 'Cargo.lock' }))!.changes).toEqual(['Cargo.lock']);
  });

  it('one card for the same package in a manifest and its lockfile: the lockfile picks the manager, the title the declared version', () => {
    const cards = buildActionCards([
      card({ id: 'm', packageName: 'next', version: '14.1.4', manifestPath: 'examples/app/package.json', line: undefined as never }),
      card({ id: 'l', packageName: 'next', version: '14.0.4', manifestPath: 'examples/app/yarn.lock', line: undefined as never }),
    ]);
    expect(cards).toHaveLength(1);
    expect(cards[0]).toMatchObject({ title: 'Upgrade next 14.1.4 → 4.17.21', commands: ['yarn add next@4.17.21'], runIn: 'in examples/app', fixes: 2 });
  });

  it('no-fix card: says so, keeps the advisory, shows the workaround when there is one', () => {
    const [c] = buildActionCards([card({ fix: undefined as never, exploited: true, workaround: 'Disable the merge feature.' })]);
    expect(c).toMatchObject({ kind: 'no-fix', urgency: 'no-fix', label: 'No fix yet', title: 'No fix released for lodash 4.17.15', commands: [], workaround: 'Disable the merge feature.' });
    expect(c!.headline).toBe('1 vulnerability (1 exploited), no fix released yet');
  });

  it('renders gracefully with missing data: no manifest, no line, no ecosystem', () => {
    const [c] = buildActionCards([card({ manifestPath: undefined as never, line: undefined as never, ecosystem: undefined as never })]);
    expect(c!.where).toBeNull();
    expect(c!.commands).toEqual([]);
    expect(c!.runIn).toBe('in the repository root');
    const [d] = buildActionCards([card({ line: undefined as never, manifestPath: 'package-lock.json' })]);
    expect(d!.where).toMatchObject({ file: 'package.json', text: 'package.json' });
  });

  it('orders by urgency (exploited first), then effort (patch before minor before major), and is input-order independent', () => {
    const input = [
      card({ id: 'major', packageName: 'a', tier: 'critical', score: 95, fix: { targetVersion: '9.0.0', bump: 'major', withinConstraint: false } }),
      card({ id: 'patch', packageName: 'b', tier: 'high', score: 60 }),
      card({ id: 'kev', packageName: 'c', tier: 'medium', score: 40, exploited: true, fix: { targetVersion: '2.0.0', bump: 'minor', withinConstraint: true } }),
      card({ id: 'low', packageName: 'd', tier: 'low', score: 5 }),
      card({ id: 'nofix', packageName: 'e', tier: 'critical', score: 99, fix: undefined as never }),
    ];
    const order = buildActionCards(input).map((c) => c.packageName);
    expect(order).toEqual(['c', 'b', 'a', 'd', 'e']);
    expect(buildActionCards([...input].reverse()).map((c) => c.packageName)).toEqual(order);
    const cards = buildActionCards(input);
    expect([...cards].sort(compareCards)).toEqual(cards);
  });

  it('builds card input from a contracts Finding (line, introducedBy, dev scope, KEV today)', () => {
    const f = sampleFinding(sampleAsset('vite', '5.0.0', 'npm', { location: { targetId: 't', manifestPath: 'package.json', direct: true, line: 12, scope: 'development' } }));
    const c = cardFindingOf(f, true);
    expect(c).toMatchObject({ line: 12, devOnly: true, exploited: true, packageName: 'vite' });
  });
});

// ---------------------------------------------------------------- change strip

function item(id: string, over: Partial<FindingItem> & { kev?: boolean; epss?: number } = {}): FindingItem {
  const { kev, epss, ...rest } = over;
  const base = sampleFinding(sampleAsset(`pkg-${id}`, '1.0.0'), undefined, { id, advisoryId: `CVE-2026-${id}` });
  return {
    ...base,
    priority: { ...base.priority, tier: 'high', score: 60, factors: { ...base.priority.factors, kev: kev ?? false, ...(epss !== undefined ? { epss } : {}) } },
    createdAt: ago(10 * DAY), updatedAt: ago(10 * DAY), state: 'AFFECTED', suppression: null,
    ...rest,
  } as FindingItem;
}

describe('change strip model', () => {
  const since = ago(DAY);
  const findings = [
    item('new', { createdAt: ago(2 * 3_600_000) }),
    item('fixed', { state: 'FIXED', fixedAt: ago(3_600_000), updatedAt: ago(3_600_000) }),
    item('oldfixed', { state: 'FIXED', fixedAt: ago(5 * DAY), updatedAt: ago(5 * DAY) }),
    item('kev'),
    item('epss', { epss: 0.02 }),
    item('open'),
    item('back', { fixedAt: ago(20 * DAY), createdAt: ago(30 * DAY), updatedAt: ago(5 * DAY) }),
    item('snoozed', { suppression: { kind: 'snooze', until: ago(-5 * DAY), reason: 'r', at: ago(DAY) } }),
  ];
  const exploitation = new Map([['CVE-2026-kev', { kev: true, kevSince: ago(3_600_000) }], ['CVE-2026-epss', { kev: false, epss: 0.4 }]]);

  it('splits new, fixed since, got more urgent (KEV, EPSS +0.1) and still open, first seen kept, back again marked', () => {
    const c = changeSet({ findings, lastCheckAt: ago(3_600_000), previousCheckAt: since, nowMs: NOW, exploitation });
    expect(c.newRows.map((r) => r.finding.id)).toEqual(['new']);
    expect(c.fixedRows.map((r) => r.finding.id)).toEqual(['fixed']);
    expect(c.urgentRows.map((r) => [r.finding.id, r.escalation])).toEqual([['kev', 'kev'], ['epss', 'epss']]);
    expect(c.stillOpen.map((r) => r.finding.id).sort()).toEqual(['back', 'open']);
    const back = c.stillOpen.find((r) => r.finding.id === 'back')!;
    expect(back.backAgain).toEqual({ fixedAt: ago(20 * DAY) });
    expect(back.firstSeenAt).toBe(ago(30 * DAY));
    expect(back.ageDays).toBe(30);
    expect(c.verdict).toBe('Since 27 Nov 2026: 1 new, 1 fixed, 2 got more urgent. 5 findings are open.');
  });

  it('says nothing new calmly, and handles a first check and no check', () => {
    expect(changeSet({ findings: [item('open')], lastCheckAt: ago(1), previousCheckAt: ago(DAY), nowMs: NOW }).verdict).toBe('Nothing new since 27 Nov 2026. 1 finding is open.');
    expect(changeSet({ findings: [item('open')], lastCheckAt: ago(1), previousCheckAt: null, nowMs: NOW }).verdict).toBe('First check on 28 Nov 2026. 1 finding is open.');
    expect(changeSet({ findings: [], lastCheckAt: null, previousCheckAt: null, nowMs: NOW }).verdict).toMatch(/^Not checked yet/);
  });

  it('statuses for the status filter', () => {
    expect(findings.map((f) => statusOf(f, since))).toEqual(['new', 'fixed', 'fixed', 'open', 'open', 'open', 'open', 'snoozed']);
    expect(statusOf(item('a', { suppression: { kind: 'accepted-risk', reason: '', at: '' } }), since)).toBe('accepted');
    expect(statusOf(item('n', { state: 'NOT_AFFECTED' }), since)).toBe('accepted');
  });

  it('merges repositories for the workspace rollup', () => {
    const a = changeSet({ findings: [item('new', { createdAt: ago(3_600_000) })], lastCheckAt: ago(1), previousCheckAt: ago(DAY), nowMs: NOW });
    const b = changeSet({ findings: [item('open')], lastCheckAt: ago(2), previousCheckAt: ago(2 * DAY), nowMs: NOW });
    expect(mergeChangeSets([a, b]).verdict).toBe('Since the previous checks: 1 new. 2 findings are open.');
  });
});

// ---------------------------------------------------------------- filters

describe('URL filters', () => {
  it('round-trips every filter through the URL, defaults left out, in a fixed order', () => {
    const f: ReportFilters = { repo: 'repo-1', urgency: 'fix-now', status: 'new', fix: 'yes', dep: 'indirect', scope: 'all', eco: 'npm', team: 'payments', q: 'lodash' };
    const q = filtersToQuery(f);
    expect(q).toBe('?repo=repo-1&urgency=fix-now&status=new&fix=yes&dep=indirect&scope=all&eco=npm&team=payments&q=lodash');
    expect(parseFilters(q)).toEqual(f);
    expect(filtersToQuery({ ...DEFAULT_FILTERS })).toBe('');
    expect(parseFilters('')).toEqual(DEFAULT_FILTERS);
    expect(filtersToQuery(parseFilters('?q=a%20b&check=x'), { check: 'x' })).toBe('?q=a+b&check=x');
  });

  it('ignores malformed values instead of breaking the page', () => {
    expect(parseFilters('?urgency=asap&status=gone&fix=maybe&scope=prod&eco=<script>&q=' + 'x'.repeat(500))).toEqual({ ...DEFAULT_FILTERS, q: 'x'.repeat(100) });
  });

  it('applies filters and counts each chip with the other filters kept (zero counts stay)', () => {
    const rows = [
      filterRow(item('a'), card({ id: 'a', exploited: true }), 'open', 'r1'),
      filterRow(item('b'), card({ id: 'b', direct: false, packageName: 'qs' }), 'new', 'r1'),
      filterRow(item('c'), card({ id: 'c', devOnly: true, ecosystem: 'pypi' }), 'open', 'r2'),
      filterRow(item('d'), card({ id: 'd', fix: undefined as never }), 'fixed', 'r2'),
    ];
    const f = { ...DEFAULT_FILTERS };
    expect(applyReportFilters(rows, f).map((r) => r.finding.id)).toEqual(['a', 'b']);
    expect(applyReportFilters(rows, { ...f, q: 'QS' }).map((r) => r.finding.id)).toEqual(['b']);
    expect(applyReportFilters(rows, { ...f, q: 'cve-2021' }).map((r) => r.finding.id)).toEqual(['a', 'b']);
    expect(applyReportFilters(rows, { ...f, scope: 'dev' }).map((r) => r.finding.id)).toEqual(['c']);
    expect(applyReportFilters(rows, { ...f, status: 'all', repo: 'r2' }).map((r) => r.finding.id)).toEqual(['d']);
    expect(chipCounts(rows, f, 'urgency', ['fix-now', 'this-week', 'plan', 'no-fix'])).toEqual([
      { value: 'fix-now', count: 1 }, { value: 'this-week', count: 1 }, { value: 'plan', count: 0 }, { value: 'no-fix', count: 0 },
    ]);
    expect(chipCounts(rows, f, 'status', ['open', 'fixed', 'all']).map((x) => x.count)).toEqual([2, 1, 3]);
  });
});

// ---------------------------------------------------------------- checks

describe('check timeline', () => {
  const CHECKS = [4 * DAY, 3 * DAY, 2 * DAY, 3_600_000].map((ms, i) => ({ checkId: `scan-${i + 1}`, checkedAt: ago(ms) }));
  const F = [
    item('old', { createdAt: ago(10 * DAY), kev: true }),
    item('fixed', { createdAt: ago(10 * DAY), state: 'FIXED', fixedAt: ago(3.2 * DAY), updatedAt: ago(3.2 * DAY) }),
    item('newLast', { createdAt: ago(6 * 3_600_000) }),
    item('newDay2', { createdAt: ago(3.5 * DAY) }),
  ];
  it('matches the API reconstruction (same fixture as apps/api test/timeline.test.ts)', () => {
    const t = buildCheckTimeline(F, CHECKS);
    expect(t.map((e) => [e.checkId, e.newCount, e.fixedCount, e.counts.open, e.quiet, e.first])).toEqual([
      ['scan-4', 1, 0, 3, false, false],
      ['scan-3', 0, 0, 2, true, false],
      ['scan-2', 1, 1, 2, false, false],
      ['scan-1', 0, 0, 2, false, true],
    ]);
    expect(snapshotAt(F, ago(2 * DAY)).map((f) => f.id).sort()).toEqual(['newDay2', 'old']);
  });

  it('collapses runs of quiet checks and stamps the last check', () => {
    const quiet = (i: number) => ({ checkId: `q${i}`, checkedAt: ago(i * DAY), revision: null, first: false, counts: { open: 1, exploited: 0 }, newCount: 0, fixedCount: 0, newFindingIds: [], fixedFindingIds: [], quiet: true });
    const busy = { ...quiet(0), checkId: 'b', quiet: false, newCount: 2 };
    const items = collapseQuiet([quiet(1), busy, quiet(2), quiet(3), quiet(4), quiet(5), quiet(6), quiet(7)]);
    expect(items.map((x) => (x.kind === 'quiet' ? `quiet×${x.entries.length}` : x.entry.checkId))).toEqual(['q1', 'b', 'quiet×6']);
    expect(checkStamp({ ...quiet(0), checkedAt: '2026-11-28T06:10:00.000Z' }, NOW)).toBe('Checked today 06:10 UTC, nothing new');
    expect(checkStamp({ ...busy, checkedAt: '2026-11-27T06:10:00.000Z', fixedCount: 1 }, NOW)).toBe('Checked yesterday 06:10 UTC: 2 new, 1 fixed');
    expect(nextCheckAt('2026-11-26T06:10:00.000Z', NOW)).toBe('2026-11-29T06:10:00.000Z');
  });
});

describe('links', () => {
  it('links a GitHub file and line at the scanned revision, nothing for other hosts (until WP-122 sourceLink)', () => {
    const gh = { provider: 'github' as const, host: null, ref: 'acme/shop', defaultBranch: 'main' };
    expect(sourceLink(gh, 'services/payments/package.json', 23, 'abc123')).toBe('https://github.com/acme/shop/blob/abc123/services/payments/package.json#L23');
    expect(sourceLink(gh, 'package.json')).toBe('https://github.com/acme/shop/blob/main/package.json');
    expect(sourceLink(gh, '../etc/passwd')).toBeNull();
    expect(sourceLink({ ...gh, provider: 'gitlab' }, 'package.json')).toBeNull();
    expect(advisoryLink('GHSA-35jh-r3h4-6jhm')).toBe('https://github.com/advisories/GHSA-35jh-r3h4-6jhm');
    expect(advisoryLink('CVE-2021-23337')).toBe('https://nvd.nist.gov/vuln/detail/CVE-2021-23337');
  });
});

// Keep the Finding type import used (fixtures above build FindingItem from it).
export type _F = Finding;
