import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Advisory, PackageVersion } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LODASH, FakeEcosystemAdapter, RecordingLogger, SimpleSemverScheme } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { NpmAdapter, RegistryError, npmPackagePath } from '../../src/npm/index.js';

const fx = (f: string) => readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8');
const json = (f: string) => JSON.parse(fx(f)) as object;

const REG = 'https://registry.npmjs.org';
const GH = 'https://api.github.com';
const scheme = new SimpleSemverScheme('npm');

function lodashHttp(extra: Record<string, { status?: number; body: string | object }> = {}) {
  return new RecordedHttpClient({
    [`GET ${REG}/lodash`]: { body: json('lodash.packument.json') },
    [`GET ${GH}/repos/lodash/lodash/releases?per_page=100&page=1`]: { body: json('lodash.releases.json') },
    ...extra,
  });
}

ecosystemAdapterConformance('npm', () => new NpmAdapter(lodashHttp(), scheme), {
  packageName: 'lodash', vulnerable: '4.17.20', expectedFix: '4.17.21', advisory: ADV_LODASH,
});

describe('NpmAdapter.listVersions', () => {
  it('reads versions, publish times and deprecation from the packument, sorted', async () => {
    const a = new NpmAdapter(lodashHttp(), scheme);
    const v = await a.listVersions('lodash');
    expect(v.map((x) => x.version)).toEqual(['4.17.16', '4.17.19', '4.17.20', '4.17.21', '5.0.0-alpha.1']);
    expect(v[0]).toEqual({ version: '4.17.16', publishedAt: '2020-02-17T15:25:41.000Z', deprecated: true });
    expect(v[3]).toEqual({ version: '4.17.21', publishedAt: '2021-02-20T15:42:16.891Z' });
  });

  it('encodes scoped names as @scope%2Fname', async () => {
    expect(npmPackagePath('@acme/widgets')).toBe('@acme%2Fwidgets');
    const http = new RecordedHttpClient({ [`GET ${REG}/@acme%2Fwidgets`]: { body: json('scoped.packument.json') } });
    const v = await new NpmAdapter(http, scheme).listVersions('@acme/widgets');
    expect(v.map((x) => x.version)).toEqual(['1.0.0', '1.1.0']);
    expect(http.requests).toEqual([`GET ${REG}/@acme%2Fwidgets`]);
  });

  it('returns [] for an unknown package and throws RegistryError on server errors', async () => {
    const http = new RecordedHttpClient({
      [`GET ${REG}/nope`]: { status: 404, body: { error: 'Not found' } },
      [`GET ${REG}/broken`]: { status: 503, body: 'unavailable' },
    });
    const a = new NpmAdapter(http, scheme);
    expect(await a.listVersions('nope')).toEqual([]);
    await expect(a.listVersions('broken')).rejects.toBeInstanceOf(RegistryError);
  });

  it('honours a custom registry URL and headers', async () => {
    const http = new RecordedHttpClient({ [`GET https://npm.internal/lodash`]: { body: json('lodash.packument.json') } });
    const a = new NpmAdapter(http, scheme, { registryUrl: 'https://npm.internal/', registryHeaders: { authorization: 'Bearer x' } });
    expect((await a.listVersions('lodash')).length).toBe(5);
  });
});

describe('NpmAdapter.minimalSafeUpgrade', () => {
  const NOW = '2026-01-01T00:00:00Z';
  const adv = (id: string, events: Advisory['affected'][number]['ranges'][number]['events'], pkg = 'lodash'): Advisory => ({
    ...ADV_LODASH, id, affected: [{ ecosystem: 'npm', packageName: pkg, ranges: [{ type: 'SEMVER', events }] }],
  });

  it('returns null when no fixed version exists', async () => {
    const a = new NpmAdapter(lodashHttp(), scheme);
    const fix = await a.minimalSafeUpgrade({ packageName: 'lodash', currentVersion: '4.17.20', advisory: adv('A', [{ introduced: '0' }]), otherAdvisories: [], now: NOW });
    expect(fix).toBeNull();
  });

  it('fills remainingAdvisories, bump and withinConstraint', async () => {
    const a = new NpmAdapter(lodashHttp(), scheme);
    const fix = await a.minimalSafeUpgrade({
      packageName: 'lodash', currentVersion: '4.17.16', constraint: '~4.17.0', advisory: adv('A', [{ introduced: '0' }, { fixed: '4.17.20' }]),
      otherAdvisories: [adv('B', [{ introduced: '4.17.20' }, { fixed: '4.17.21' }]), adv('OTHER-PKG', [{ introduced: '0' }], 'underscore')], now: NOW,
    });
    expect(fix).toEqual({
      currentVersion: '4.17.16', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.20', '4.17.21'],
      remainingAdvisories: [], withinConstraint: true, foundAt: NOW,
    });
  });

  // Parity: the real adapter must behave exactly like FakeEcosystemAdapter for the same version list.
  const versions: PackageVersion[] = ['1.0.0', '1.0.1', '1.1.0', '1.2.0', '2.0.0', '2.0.1', '3.0.0'].map((version) => ({ version }));
  const packument = { name: 'pkg', versions: Object.fromEntries(versions.map((v) => [v.version, {}])), time: {} };
  const scenarios: { name: string; current: string; constraint?: string; advisory: Advisory; others: Advisory[] }[] = [
    { name: 'simple fix', current: '1.0.0', advisory: adv('A', [{ introduced: '0' }, { fixed: '1.0.1' }], 'pkg'), others: [] },
    { name: 'prefer inside constraint', current: '1.0.0', constraint: '^1.0.0', advisory: adv('A', [{ introduced: '0' }, { fixed: '1.1.0' }], 'pkg'), others: [adv('B', [{ introduced: '1.1.0' }, { fixed: '1.2.0' }], 'pkg')] },
    { name: 'leave constraint when needed', current: '1.0.0', constraint: '~1.0.0', advisory: adv('A', [{ introduced: '0' }, { fixed: '2.0.0' }], 'pkg'), others: [] },
    { name: 'no clean version anywhere', current: '1.0.0', advisory: adv('A', [{ introduced: '0' }, { fixed: '1.1.0' }], 'pkg'), others: [adv('B', [{ introduced: '0' }], 'pkg')] },
    { name: 'clean only outside constraint', current: '1.0.0', constraint: '^1.0.0', advisory: adv('A', [{ introduced: '0' }, { fixed: '1.0.1' }], 'pkg'), others: [adv('B', [{ introduced: '0' }, { fixed: '2.0.1' }], 'pkg')] },
    { name: 'last_affected', current: '1.0.0', advisory: adv('A', [{ introduced: '0' }, { last_affected: '1.2.0' }], 'pkg'), others: [] },
    { name: 'already newest', current: '3.0.0', advisory: adv('A', [{ introduced: '0' }, { fixed: '1.0.1' }], 'pkg'), others: [] },
  ];
  for (const s of scenarios) {
    it(`matches FakeEcosystemAdapter: ${s.name}`, async () => {
      const real = new NpmAdapter(new RecordedHttpClient({ [`GET ${REG}/pkg`]: { body: packument } }), scheme);
      const fake = new FakeEcosystemAdapter('npm', { pkg: versions }, scheme);
      const input = { packageName: 'pkg', currentVersion: s.current, ...(s.constraint ? { constraint: s.constraint } : {}), advisory: s.advisory, otherAdvisories: s.others, now: NOW };
      expect(await real.minimalSafeUpgrade(input)).toEqual(await fake.minimalSafeUpgrade(input));
    });
  }
});

describe('NpmAdapter.releaseNotes', () => {
  it('concatenates GitHub releases in (from, to], oldest first, skipping drafts', async () => {
    const a = new NpmAdapter(lodashHttp(), scheme);
    const notes = await a.releaseNotes('lodash', '4.17.19', '4.17.21');
    expect(notes).toBe(
      '## 4.17.20 (Security patch)\n\nFixed prototype pollution in `zipObjectDeep`.\n\n' +
      '## 4.17.21\n\nFixed command injection in `template`.\nFixed ReDoS in `toNumber`.\n',
    );
    expect(notes).not.toContain('secret draft');
  });

  it('uses the per-version repository and filters monorepo tags to this package', async () => {
    const http = new RecordedHttpClient({
      [`GET ${REG}/@acme%2Fwidgets`]: { body: json('scoped.packument.json') },
      [`GET ${GH}/repos/acme/monorepo/releases?per_page=100&page=1`]: { body: json('monorepo.releases.json') },
    });
    const notes = await new NpmAdapter(http, scheme).releaseNotes('@acme/widgets', '1.0.0', '1.1.0');
    expect(notes).toBe('## @acme/widgets@1.1.0\n\nWidgets: new button.\n');
  });

  it('returns "" when the repository is unknown, the API fails, or versions are reversed', async () => {
    const noRepo = new RecordedHttpClient({ [`GET ${REG}/pkg`]: { body: { name: 'pkg', versions: { '1.0.0': {} } } } });
    expect(await new NpmAdapter(noRepo, scheme).releaseNotes('pkg', '0.9.0', '1.0.0')).toBe('');
    const logger = new RecordingLogger();
    const limited = lodashHttp({ [`GET ${GH}/repos/lodash/lodash/releases?per_page=100&page=1`]: { status: 403, body: { message: 'rate limited' } } });
    expect(await new NpmAdapter(limited, scheme, { logger, github: { token: 'ghp_secret' } }).releaseNotes('lodash', '4.17.19', '4.17.21')).toBe('');
    expect(logger.lines.some((l) => l.level === 'warn')).toBe(true);
    expect(JSON.stringify(logger.lines)).not.toContain('ghp_secret');
    expect(await new NpmAdapter(lodashHttp(), scheme).releaseNotes('lodash', '4.17.21', '4.17.19')).toBe('');
    const missing = new RecordedHttpClient({ [`GET ${REG}/gone`]: { status: 404, body: {} } });
    expect(await new NpmAdapter(missing, scheme).releaseNotes('gone', '1.0.0', '2.0.0')).toBe('');
  });

  it('caps release notes at 20 KB', async () => {
    const big = Array.from({ length: 30 }, (_, k) => ({ tag_name: `v1.0.${k + 1}`, draft: false, body: 'é'.repeat(2000) }));
    const http = new RecordedHttpClient({
      [`GET ${REG}/pkg`]: { body: { name: 'pkg', versions: { '1.0.30': {} }, repository: 'github:o/r' } },
      [`GET ${GH}/repos/o/r/releases?per_page=100&page=1`]: { body: big },
    });
    const notes = await new NpmAdapter(http, scheme).releaseNotes('pkg', '1.0.0', '1.0.30');
    expect(new TextEncoder().encode(notes).length).toBeLessThanOrEqual(20 * 1024);
    expect(notes.startsWith('## v1.0.1\n')).toBe(true);
    expect(notes).toContain('[release notes truncated]');
  });

  it('pages through releases until it passes `from`', async () => {
    const page1 = Array.from({ length: 100 }, (_, k) => ({ tag_name: `v2.0.${200 - k}`, draft: false, body: `n${200 - k}` }));
    const page2 = [{ tag_name: 'v2.0.100', draft: false, body: 'n100' }, { tag_name: 'v2.0.99', draft: false, body: 'n99' }];
    const http = new RecordedHttpClient({
      [`GET ${REG}/pkg`]: { body: { name: 'pkg', versions: {}, repository: { url: 'https://github.com/o/r' } } },
      [`GET ${GH}/repos/o/r/releases?per_page=100&page=1`]: { body: page1 },
      [`GET ${GH}/repos/o/r/releases?per_page=100&page=2`]: { body: page2 },
    });
    const notes = await new NpmAdapter(http, scheme).releaseNotes('pkg', '2.0.99', '2.0.101');
    expect(notes).toBe('## v2.0.100\n\nn100\n\n## v2.0.101\n\nn101\n');
    expect(http.requests).toHaveLength(3);
  });
});
