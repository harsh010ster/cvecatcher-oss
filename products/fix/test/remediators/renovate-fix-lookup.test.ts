/**
 * Every proposed fix version is actually safe (apps/cli/src/fixes.ts, the "CLI fix lookup" contract).
 *
 * This test lives here because WP-53 owns `products/fix/test/remediators/renovate*` but no apps/cli test path; it
 * imports the CLI module by relative path (integrator: move it to apps/cli/test/fixes.test.ts).
 * Acceptance shapes from test scans of open-source repositories: woocommerce (uuid, a withdrawn duplicate advisory "fixed in 14.0.0") and
 * metabase (next@15.5.9, an advisory bound "13.0" that npm's strict scheme rejects).
 */
import { describe, expect, it } from 'vitest';
import type { Advisory, Asset, AffectedRange, MatchCandidate, PackageVersion } from '@cvecatcher/contracts';
import { FakeEcosystemAdapter, sampleAsset, SimpleSemverScheme, T } from '@cvecatcher/contracts/fakes';
import {
  advisoryForUpgrade,
  declaredConstraintLookup,
  isWithdrawn,
  lookupFixes,
  normaliseRange,
} from '../../../../apps/cli/src/fixes.js';

/** npm-like strictness: only x.y.z is a version, so compare/isAffected throw on a bound like "13.0" (as NpmVersionScheme does). */
class StrictScheme extends SimpleSemverScheme {
  override isValid(v: string) { return /^\d+\.\d+\.\d+$/.test(v); }
}

const NOW = '2026-11-28T00:00:00Z';
const range = (packageName: string, events: AffectedRange['ranges'][number]['events'], ecosystem: AffectedRange['ecosystem'] = 'npm'): AffectedRange =>
  ({ ecosystem, packageName, ranges: [{ type: 'ECOSYSTEM', events }] });
const adv = (id: string, affected: AffectedRange[], over: Partial<Advisory> = {}): Advisory =>
  ({ id, aliases: [], sources: ['osv'], summary: id, published: NOW, modified: NOW, cvss: [], affected, references: [], ...over });
const vs = (...v: string[]): PackageVersion[] => v.map((version) => ({ version }));
const match = (asset: Asset, advisoryId: string): MatchCandidate => ({ tenantId: T, advisoryId, asset, matchedBy: 'name+ecosystem', affectedIndex: 0 });

describe('woocommerce: withdrawn advisories never steer the target', () => {
  const MAIN = adv('GHSA-w5hq-g745-h8pq', [range('uuid', [{ introduced: '0' }, { fixed: '11.1.1' }])]);
  // Withdrawn 2026-05-05 as a duplicate of GHSA-w5hq; its range is wider ("fixed 14.0.0").
  const WITHDRAWN = adv('GHSA-qmq6-f8pr-cx5x', [range('uuid', [{ introduced: '0' }, { fixed: '14.0.0' }])], { withdrawn: '2026-05-05T16:10:14Z' });
  const adapter = new FakeEcosystemAdapter('npm', { uuid: vs('8.3.2', '9.0.1', '10.0.0', '11.1.1', '12.0.1', '13.0.1', '14.0.0') }, new StrictScheme());
  const advisories = new Map([MAIN, WITHDRAWN].map((a) => [a.id, a]));

  it('uuid 8.3.2 and 9.0.1 -> 11.1.1 with no remaining advisories (was 14.0.0)', async () => {
    const assets = [sampleAsset('uuid', '8.3.2', 'npm', { location: { targetId: 't', manifestPath: 'docs/_docu-tools/pnpm-lock.yaml', direct: false } }), sampleAsset('uuid', '9.0.1')];
    const fixes = await lookupFixes({ matches: assets.map((a) => match(a, MAIN.id)), advisories, adapters: { npm: adapter }, now: NOW, log: () => {} });
    expect(fixes.map((f) => [f?.currentVersion, f?.targetVersion, f?.remainingAdvisories])).toEqual([['8.3.2', '11.1.1', []], ['9.0.1', '11.1.1', []]]);
  });

  it('a withdrawn advisory gets no fix of its own', async () => {
    const fixes = await lookupFixes({ matches: [match(sampleAsset('uuid', '9.0.1'), WITHDRAWN.id)], advisories, adapters: { npm: adapter }, now: NOW, log: () => {} });
    expect(fixes).toEqual([null]);
    expect(isWithdrawn(WITHDRAWN)).toBe(true);
    expect(isWithdrawn(MAIN)).toBe(false);
    expect(isWithdrawn({ withdrawn: '' })).toBe(false);
  });

  it('webpack-dev-middleware 7.4.6 is not "still affected" by a withdrawn sibling', async () => {
    const main = adv('GHSA-g84c-rxfj-3j2c', [range('webpack-dev-middleware', [{ introduced: '7.0.0' }, { fixed: '7.4.6' }])]);
    const gone = adv('GHSA-withdrawn-wdm', [range('webpack-dev-middleware', [{ introduced: '0' }, { fixed: '8.0.0' }])], { withdrawn: '2026-01-01T00:00:00Z' });
    const a = new FakeEcosystemAdapter('npm', { 'webpack-dev-middleware': vs('7.4.5', '7.4.6', '8.0.0') }, new StrictScheme());
    const [fix] = await lookupFixes({
      matches: [match(sampleAsset('webpack-dev-middleware', '7.4.5'), main.id)],
      advisories: new Map([main, gone].map((x) => [x.id, x])),
      adapters: { npm: a },
      now: NOW,
      log: () => {},
    });
    expect(fix).toMatchObject({ targetVersion: '7.4.6', bump: 'patch', remainingAdvisories: [] });
  });
});

describe('metabase: an unparseable bound no longer fails the lookup', () => {
  // GHSA-3h52-269p-cp9r as stored before WP-33's import normalisation: introduced "13.0".
  const ODD = adv('GHSA-3h52-269p-cp9r', [range('next', [{ introduced: '13.0' }, { fixed: '14.2.30' }])]);
  const MAIN = adv('GHSA-2464-fhr4-w9xw', [range('next', [{ introduced: '15.0.0' }, { fixed: '15.5.10' }])]);
  const adapter = new FakeEcosystemAdapter('npm', { next: vs('14.2.30', '15.5.9', '15.5.10', '16.0.0') }, new StrictScheme());
  const advisories = new Map([ODD, MAIN].map((a) => [a.id, a]));
  const next = sampleAsset('next', '15.5.9', 'npm', { location: { targetId: 't', manifestPath: 'bin/embedding-sdk/templates/bun.lock', direct: true } });

  it('the raw advisory throws in the strict scheme (the dogfood failure)', async () => {
    await expect(adapter.minimalSafeUpgrade({ packageName: 'next', currentVersion: '15.5.9', advisory: MAIN, otherAdvisories: [ODD], now: NOW })).rejects.toThrow(/invalid version: 13\.0/);
  });

  it('next@15.5.9 gets a fix', async () => {
    const logs: string[] = [];
    const fixes = await lookupFixes({ matches: [match(next, MAIN.id)], advisories, adapters: { npm: adapter }, now: NOW, log: (m) => logs.push(m) });
    expect(logs).toEqual([]);
    expect(fixes[0]).toMatchObject({ targetVersion: '15.5.10', remainingAdvisories: [] });
  });

  it('normalises bounds conservatively', () => {
    const s = new StrictScheme();
    const r = (events: AffectedRange['ranges'][number]['events']) => normaliseRange(s, { type: 'ECOSYSTEM', events }).events;
    expect(r([{ introduced: '13.0' }, { fixed: '14.2' }])).toEqual([{ introduced: '13.0.0' }, { fixed: '14.2.0' }]);
    // Lossy (a component dropped): the closer becomes last_affected of the lower value; a lossy limit is lifted.
    expect(r([{ introduced: '0' }, { fixed: '1.0.25.1' }])).toEqual([{ introduced: '0' }, { last_affected: '1.0.25' }]);
    expect(r([{ introduced_exclusive: '2.0.0.4' }, { limit: '3.0.0.1' }])).toEqual([{ introduced: '2.0.0' }, { limit: '*' }]);
    // Unparseable: the range opens to the widest reading.
    expect(r([{ introduced: 'abc' }, { fixed: 'deadbeef' }])).toEqual([{ introduced: '0' }]);
    const git = { type: 'GIT' as const, events: [{ introduced: 'deadbeef' }] };
    expect(normaliseRange(s, git)).toBe(git);
  });

  it('keeps only the asset ecosystem\'s ranges for the package', () => {
    const shared = adv('GHSA-both', [range('next', [{ introduced: '0' }, { fixed: '1.0' }], 'pypi'), range('next', [{ introduced: '0' }, { fixed: '15.5.10' }]), range('react', [{ introduced: '0' }])]);
    const out = advisoryForUpgrade(shared, 'npm', 'next', new StrictScheme());
    expect(out.affected).toEqual([range('next', [{ introduced: '0' }, { fixed: '15.5.10' }])]);
    expect(shared.affected).toHaveLength(3); // not mutated
  });

  it('a PyPI advisory for a package with the same name is not an npm "other advisory"', async () => {
    const py = adv('PYSEC-next', [range('next', [{ introduced: '0' }], 'pypi')]);
    const [fix] = await lookupFixes({ matches: [match(next, MAIN.id)], advisories: new Map([MAIN, py].map((a) => [a.id, a])), adapters: { npm: adapter }, now: NOW, log: () => {} });
    expect(fix).toMatchObject({ targetVersion: '15.5.10', remainingAdvisories: [] });
  });
});

describe('declared constraint is passed to minimalSafeUpgrade', () => {
  const MAIN = adv('GHSA-x', [range('left-pad', [{ introduced: '0' }, { fixed: '1.3.1' }]), range('left-pad', [{ introduced: '2.0.0' }, { fixed: '2.0.2' }])]);
  const adapter = new FakeEcosystemAdapter('npm', { 'left-pad': vs('1.3.0', '1.3.1', '2.0.2') }, new StrictScheme());
  const lock = (direct: boolean) => sampleAsset('left-pad', '1.3.0', 'npm', { location: { targetId: 't', manifestPath: 'web/pnpm-lock.yaml', direct } });

  it('reads the constraint from the manifest beside the lockfile, for direct dependencies only', () => {
    const lookup = declaredConstraintLookup([
      { name: 'left-pad', constraint: '^1.3.0', direct: true, manifestPath: 'web/package.json' },
      { name: 'other', constraint: '^2.0.0', direct: true, manifestPath: 'web/package.json' },
      { name: 'left-pad', constraint: '^2.0.0', direct: true, manifestPath: 'api/package.json' },
    ]);
    expect(lookup(lock(true))).toBe('^1.3.0');
    expect(lookup(lock(false))).toBeUndefined();
    expect(lookup(sampleAsset('left-pad', '2.0.0', 'npm', { location: { targetId: 't', manifestPath: 'api/package.json', direct: true } }))).toBe('^2.0.0');
    // Two different constraints for one package in one directory: no guess.
    expect(declaredConstraintLookup([
      { name: 'left-pad', constraint: '^1.3.0', direct: true, manifestPath: 'web/package.json' },
      { name: 'left-pad', constraint: '~1.3.0', direct: true, manifestPath: 'web/deno.json' },
    ])(lock(true))).toBeUndefined();
  });

  it('withinConstraint reflects the declared range, and the memo distinguishes constraints', async () => {
    const asset = lock(true);
    const run = (constraintFor?: (a: Asset) => string | undefined) =>
      lookupFixes({ matches: [match(asset, MAIN.id)], advisories: new Map([[MAIN.id, MAIN]]), adapters: { npm: adapter }, now: NOW, log: () => {}, ...(constraintFor ? { constraintFor } : {}) });
    expect((await run())[0]).toMatchObject({ targetVersion: '1.3.1', withinConstraint: true });
    expect((await run(() => '^1.3.0'))[0]).toMatchObject({ targetVersion: '1.3.1', withinConstraint: true });
    expect((await run(() => '^2.0.0'))[0]).toMatchObject({ targetVersion: '2.0.2', withinConstraint: true });
    expect((await run(() => '~1.2.0'))[0]).toMatchObject({ targetVersion: '1.3.1', withinConstraint: false });
  });
});
