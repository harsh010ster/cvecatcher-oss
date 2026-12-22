import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Advisory, PackageVersion } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_REQUESTS, FakeEcosystemAdapter, RecordingLogger, SimpleSemverScheme } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { RegistryError } from '../../src/npm/index.js';
import { PypiAdapter } from '../../src/pypi/index.js';

const fx = (f: string) => JSON.parse(readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8')) as object;
const PYPI = 'https://pypi.org/pypi';
const GH = 'https://api.github.com';
const scheme = new SimpleSemverScheme('pypi');
const NOW = '2026-01-01T00:00:00Z';

function http(extra: Record<string, { status?: number; body: string | object }> = {}) {
  return new RecordedHttpClient({
    [`GET ${PYPI}/requests/json`]: { body: fx('requests.json') },
    [`GET ${GH}/repos/psf/requests/releases?per_page=100&page=1`]: { body: fx('requests.releases.json') },
    ...extra,
  });
}

ecosystemAdapterConformance('pypi', () => new PypiAdapter(http(), scheme), {
  packageName: 'requests', vulnerable: '2.30.0', expectedFix: '2.31.0', advisory: ADV_REQUESTS,
});

describe('PypiAdapter.listVersions', () => {
  it('reads releases, earliest upload time and PEP 592 yanked flags, sorted', async () => {
    const v = await new PypiAdapter(http(), scheme).listVersions('requests');
    expect(v).toEqual([
      { version: '0.0.1' },
      { version: '2.29.0', publishedAt: '2023-04-26T15:00:00.000000Z' },
      { version: '2.30.0', publishedAt: '2023-05-03T15:00:00.000000Z' },
      { version: '2.31.0', publishedAt: '2023-05-22T15:12:42.000000Z' },
      { version: '2.32.0', publishedAt: '2024-05-20T00:00:00.000000Z', yanked: true },
      { version: '2.32.1', publishedAt: '2024-05-20T18:00:00.000000Z' },
      // not valid for the injected (simplified) scheme: kept, sorted last
      { version: '2.32.0rc1', publishedAt: '2024-05-10T00:00:00.000000Z' },
    ]);
  });

  it('requests the PEP 503-normalized name', async () => {
    const h = new RecordedHttpClient({ [`GET ${PYPI}/typing-extensions/json`]: { body: { releases: { '4.0.0': [] } } } });
    expect(await new PypiAdapter(h, scheme).listVersions('Typing_Extensions')).toEqual([{ version: '4.0.0' }]);
  });

  it('returns [] for unknown projects and throws RegistryError on server errors', async () => {
    const h = new RecordedHttpClient({
      [`GET ${PYPI}/nope/json`]: { status: 404, body: { message: 'Not Found' } },
      [`GET ${PYPI}/broken/json`]: { status: 500, body: 'boom' },
      [`GET ${PYPI}/garbled/json`]: { body: '<html>' },
    });
    const a = new PypiAdapter(h, scheme);
    expect(await a.listVersions('nope')).toEqual([]);
    await expect(a.listVersions('broken')).rejects.toBeInstanceOf(RegistryError);
    await expect(a.listVersions('garbled')).rejects.toBeInstanceOf(RegistryError);
  });

  it('honours a custom index URL', async () => {
    const h = new RecordedHttpClient({ [`GET https://devpi.internal/root/pypi/requests/json`]: { body: fx('requests.json') } });
    expect(await new PypiAdapter(h, scheme, { indexUrl: 'https://devpi.internal/root/pypi/' }).listVersions('requests')).toHaveLength(7);
  });
});

describe('PypiAdapter.minimalSafeUpgrade', () => {
  const adv = (id: string, events: Advisory['affected'][number]['ranges'][number]['events'], pkg = 'requests'): Advisory => ({
    ...ADV_REQUESTS, id, affected: [{ ecosystem: 'pypi', packageName: pkg, ranges: [{ type: 'ECOSYSTEM', events }] }],
  });

  it('skips yanked releases', async () => {
    const fix = await new PypiAdapter(http(), scheme).minimalSafeUpgrade({
      packageName: 'requests', currentVersion: '2.31.0', advisory: adv('CVE-2024-35195', [{ introduced: '0' }, { fixed: '2.32.0' }]), otherAdvisories: [], now: NOW,
    });
    expect(fix?.targetVersion).toBe('2.32.1');
    expect(fix?.fixedVersions).toEqual(['2.32.1']);
  });

  it('matches advisory package names after PEP 503 normalization', async () => {
    const fix = await new PypiAdapter(http(), scheme).minimalSafeUpgrade({
      packageName: 'Requests', currentVersion: '2.29.0', constraint: '>=2.29,<2.32',
      advisory: adv('A', [{ introduced: '0' }, { fixed: '2.31.0' }], 'requests'),
      otherAdvisories: [adv('B', [{ introduced: '2.31.0' }, { fixed: '2.32.1' }], 'REQUESTS')], now: NOW,
    });
    // 2.31.0 is in the constraint but still affected by B; 2.32.1 is clean but outside the constraint.
    expect(fix).toEqual({
      currentVersion: '2.29.0', targetVersion: '2.32.1', bump: 'minor', fixedVersions: ['2.31.0', '2.32.1'],
      remainingAdvisories: [], withinConstraint: false, foundAt: NOW,
    });
  });

  it('ignores ranges for other ecosystems', async () => {
    const npmRange: Advisory = { ...ADV_REQUESTS, affected: [{ ecosystem: 'npm', packageName: 'requests', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] };
    const fix = await new PypiAdapter(http(), scheme).minimalSafeUpgrade({ packageName: 'requests', currentVersion: '2.29.0', advisory: npmRange, otherAdvisories: [], now: NOW });
    expect(fix?.targetVersion).toBe('2.30.0');
  });

  // Parity with FakeEcosystemAdapter, including yanked versions.
  const versions: PackageVersion[] = [
    { version: '1.0.0' }, { version: '1.0.1', yanked: true }, { version: '1.0.2' }, { version: '1.1.0' }, { version: '2.0.0' },
  ];
  const project = { releases: Object.fromEntries(versions.map((v) => [v.version, [{ yanked: !!v.yanked, upload_time_iso_8601: NOW }]])) };
  const cases: [string, string, string | undefined, Advisory, Advisory[]][] = [
    ['yanked fix skipped', '1.0.0', undefined, adv('A', [{ introduced: '0' }, { fixed: '1.0.1' }], 'pkg'), []],
    ['constraint preferred', '1.0.0', '>=1.0,<1.1', adv('A', [{ introduced: '0' }, { fixed: '1.0.1' }], 'pkg'), [adv('B', [{ introduced: '1.0.2' }, { fixed: '1.1.0' }], 'pkg')]],
    ['no fix', '1.0.0', undefined, adv('A', [{ introduced: '0' }], 'pkg'), []],
    ['dirty everywhere', '1.0.0', undefined, adv('A', [{ introduced: '0' }, { fixed: '1.0.2' }], 'pkg'), [adv('B', [{ introduced: '0' }], 'pkg')]],
  ];
  for (const [name, current, constraint, advisory, others] of cases) {
    it(`matches FakeEcosystemAdapter: ${name}`, async () => {
      const real = new PypiAdapter(new RecordedHttpClient({ [`GET ${PYPI}/pkg/json`]: { body: project } }), scheme);
      const fake = new FakeEcosystemAdapter('pypi', { pkg: versions }, scheme);
      const input = { packageName: 'pkg', currentVersion: current, ...(constraint ? { constraint } : {}), advisory, otherAdvisories: others, now: NOW };
      expect(await real.minimalSafeUpgrade(input)).toEqual(await fake.minimalSafeUpgrade(input));
    });
  }
});

describe('PypiAdapter.releaseNotes', () => {
  it('uses the Source project URL and returns releases in (from, to]', async () => {
    const notes = await new PypiAdapter(http(), scheme).releaseNotes('requests', '2.30.0', '2.32.0');
    expect(notes).toBe(
      '## v2.31.0\n\nSecurity: Proxy-Authorization header no longer leaked on redirect (CVE-2023-32681).\n\n' +
      '## v2.32.0\n\nDeprecated: verify=False handling changed.\n',
    );
  });

  it('falls back to home_page and returns "" when no GitHub repository is known', async () => {
    const viaHome = new RecordedHttpClient({
      [`GET ${PYPI}/x/json`]: { body: { info: { home_page: 'https://github.com/o/x', project_urls: { Docs: 'https://x.dev' } }, releases: {} } },
      [`GET ${GH}/repos/o/x/releases?per_page=100&page=1`]: { body: [{ tag_name: '1.1', body: 'b' }] },
    });
    expect(await new PypiAdapter(viaHome, scheme).releaseNotes('x', '1.0', '1.1')).toBe('## 1.1\n\nb\n');
    const none = new RecordedHttpClient({ [`GET ${PYPI}/y/json`]: { body: { info: { home_page: 'https://y.dev', project_urls: null }, releases: {} } } });
    expect(await new PypiAdapter(none, scheme).releaseNotes('y', '1.0', '1.1')).toBe('');
  });

  it('returns "" and logs a warning (without secrets) when the registry fails', async () => {
    const logger = new RecordingLogger();
    const h = new RecordedHttpClient({ [`GET ${PYPI}/z/json`]: { status: 503, body: '' } });
    const a = new PypiAdapter(h, scheme, { logger, indexHeaders: { authorization: 'Basic c2VjcmV0' } });
    expect(await a.releaseNotes('z', '1.0', '2.0')).toBe('');
    expect(logger.lines.map((l) => l.level)).toEqual(['warn']);
    expect(JSON.stringify(logger.lines)).not.toContain('c2VjcmV0');
  });
});
