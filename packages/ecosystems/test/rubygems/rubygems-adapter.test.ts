import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Advisory, HttpClient, RangeEvent } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_REQUESTS, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
// The rubygems scheme is part of this work package (packages/matching/src/schemes/rubygems.ts).
import { RubyGemsVersionScheme } from '../../../matching/src/schemes/rubygems.js';
import { RegistryError } from '../../src/npm/index.js';
import { RubyGemsAdapter, isGemPrerelease } from '../../src/rubygems/index.js';

const fx = (f: string) => readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8');
const RG = 'https://rubygems.org';
const GH = 'https://api.github.com';
const scheme = new RubyGemsVersionScheme();
const NOW = '2026-01-01T00:00:00Z';

function http(extra: Record<string, { status?: number; body: string | object }> = {}) {
  return new RecordedHttpClient({
    [`GET ${RG}/api/v1/versions/rack.json`]: { body: fx('rack.versions.json') },
    [`GET ${RG}/api/v1/versions/nokogiri.json`]: { body: fx('nokogiri.versions.json') },
    [`GET ${RG}/api/v1/gems/rack.json`]: { body: fx('rack.gem.json') },
    [`GET ${GH}/repos/rack/rack/releases?per_page=100&page=1`]: { body: fx('rack.releases.json') },
    ...extra,
  });
}
const adapter = (h = http()) => new RubyGemsAdapter({ http: h, scheme });

const adv = (id: string, events: RangeEvent[], pkg = 'rack', ecosystem: 'rubygems' | 'npm' = 'rubygems'): Advisory => ({
  ...ADV_REQUESTS, id, aliases: [], summary: `${pkg} advisory`,
  affected: [{ ecosystem, packageName: pkg, ranges: [{ type: 'ECOSYSTEM', events }] }],
});

// CVE-2023-27530 (rack multipart DoS): fixed in 2.0.9.3, 2.1.4.3, 2.2.6.3, 3.0.4.2.
const ADV_RACK = adv('GHSA-3h57-hmj3-gj3p', [{ introduced: '0' }, { fixed: '2.2.6.3' }]);

ecosystemAdapterConformance('rubygems', () => adapter(), {
  packageName: 'rack', vulnerable: '2.2.3', expectedFix: '2.2.6.3', advisory: ADV_RACK,
});

describe('RubyGemsAdapter.listVersions', () => {
  it('reads /api/v1/versions, sorted by Gem::Version (4-segment versions, pre-release letters)', async () => {
    const v = await adapter().listVersions('rack');
    expect(v.map((x) => x.version)).toEqual([
      '2.2.2', '2.2.3', '2.2.3.1', '2.2.6', '2.2.6.2', '2.2.6.3', '2.2.6.4', '2.10.0', '3.0.0.beta1', '3.0.0.rc1', '3.0.0',
    ]);
    expect(v[0]).toEqual({ version: '2.2.2', publishedAt: '2020-02-11T22:00:00.000Z' });
  });

  it('collapses platform builds into one version with the earliest date; yanked only if every build is', async () => {
    const v = await adapter().listVersions('nokogiri');
    expect(v).toEqual([
      { version: '1.13.4', publishedAt: '2022-04-11T00:00:00.000Z' },
      { version: '1.13.5', publishedAt: '2022-05-04T00:00:00.000Z', yanked: true },
      { version: '1.13.6', publishedAt: '2022-05-08T19:00:01.000Z' },
      { version: '1.14.0.rc1', publishedAt: '2022-12-01T00:00:00.000Z' },
    ]);
  });

  it('returns [] for unknown gems and throws RegistryError on server errors or malformed JSON', async () => {
    const a = adapter(new RecordedHttpClient({
      [`GET ${RG}/api/v1/versions/nope.json`]: { status: 404, body: 'This rubygem could not be found.' },
      [`GET ${RG}/api/v1/versions/broken.json`]: { status: 500, body: 'boom' },
      [`GET ${RG}/api/v1/versions/garbled.json`]: { body: '<html>' },
      [`GET ${RG}/api/v1/versions/object.json`]: { body: { error: 'x' } },
    }));
    expect(await a.listVersions('nope')).toEqual([]);
    expect(await a.listVersions('object')).toEqual([]);
    await expect(a.listVersions('broken')).rejects.toBeInstanceOf(RegistryError);
    await expect(a.listVersions('garbled')).rejects.toBeInstanceOf(RegistryError);
  });

  it('honours a custom registry URL and headers (Gemstash / private gem server)', async () => {
    const rec = new RecordedHttpClient({ [`GET https://gems.internal/api/v1/versions/rack.json`]: { body: fx('rack.versions.json') } });
    const seen: (Record<string, string> | undefined)[] = [];
    const h: HttpClient = { request: (req) => { seen.push(req.headers); return rec.request(req); } };
    const a = new RubyGemsAdapter({ http: h, scheme, registryUrl: 'https://gems.internal/', registryHeaders: { authorization: 'Basic x' } });
    expect(await a.listVersions('rack')).toHaveLength(11);
    expect(seen[0]?.authorization).toBe('Basic x');
  });

  it('url-encodes the gem name', async () => {
    const h = new RecordedHttpClient({ [`GET ${RG}/api/v1/versions/a%2Fb.json`]: { body: [] } });
    expect(await adapter(h).listVersions('a/b')).toEqual([]);
  });
});

describe('RubyGemsAdapter.minimalSafeUpgrade', () => {
  it('picks the lowest fixed 4-segment patch (2.2.6.3, not 2.10.0 or 3.0.0)', async () => {
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'rack', currentVersion: '2.2.3', constraint: '~> 2.2', advisory: ADV_RACK, otherAdvisories: [], now: NOW });
    expect(fix).toMatchObject({ targetVersion: '2.2.6.3', bump: 'patch', withinConstraint: true, remainingAdvisories: [] });
    expect(fix?.fixedVersions).toEqual(['2.2.6.3', '2.2.6.4', '2.10.0', '3.0.0']); // stable only: current is stable
  });

  it('skips a target that still has another advisory', async () => {
    const other = adv('GHSA-other', [{ introduced: '0' }, { fixed: '2.2.6.4' }]);
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'rack', currentVersion: '2.2.3', advisory: ADV_RACK, otherAdvisories: [other], now: NOW });
    expect(fix?.targetVersion).toBe('2.2.6.4');
  });

  it('skips yanked versions and pre-releases for a stable current version', async () => {
    const a = adv('GHSA-noko', [{ introduced: '0' }, { fixed: '1.13.5' }], 'nokogiri');
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'nokogiri', currentVersion: '1.13.4', advisory: a, otherAdvisories: [], now: NOW });
    expect(fix?.targetVersion).toBe('1.13.6');
    expect(fix?.fixedVersions).toEqual(['1.13.6']);
  });

  it('proposes a pre-release when no stable fix exists', async () => {
    const a = adv('GHSA-noko2', [{ introduced: '0' }, { fixed: '1.14.0.rc1' }], 'nokogiri');
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'nokogiri', currentVersion: '1.13.6', advisory: a, otherAdvisories: [], now: NOW });
    expect(fix).toMatchObject({ targetVersion: '1.14.0.rc1', bump: 'minor' });
  });

  it('honours a pessimistic constraint when choosing between fixes', async () => {
    const a = adv('GHSA-major', [{ introduced: '2.2.6.3' }, { fixed: '2.2.6.4' }]);
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'rack', currentVersion: '2.2.6.3', constraint: '~> 3.0', advisory: a, otherAdvisories: [], now: NOW });
    expect(fix).toMatchObject({ targetVersion: '3.0.0', bump: 'major', withinConstraint: true });
  });

  it('ignores ranges for another ecosystem or package and returns null when nothing is fixed', async () => {
    const npm = adv('GHSA-npm', [{ introduced: '0' }], 'rack', 'npm');
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'rack', currentVersion: '2.2.3', advisory: npm, otherAdvisories: [], now: NOW });
    expect(fix?.targetVersion).toBe('2.2.3.1');
    const all = adv('GHSA-all', [{ introduced: '0' }]);
    expect(await adapter().minimalSafeUpgrade({ packageName: 'rack', currentVersion: '2.2.3', advisory: all, otherAdvisories: [], now: NOW })).toBeNull();
  });
});

describe('RubyGemsAdapter.releaseNotes', () => {
  it('reads GitHub releases of the source_code_uri repository between the versions', async () => {
    const notes = await adapter().releaseNotes('rack', '2.2.3', '2.2.6.3');
    expect(notes).toContain('## v2.2.6.2');
    expect(notes).toContain('## v2.2.6.3');
    expect(notes).not.toContain('v2.2.6.4');
    expect(notes).not.toContain('draft');
    expect(notes.indexOf('v2.2.6.2')).toBeLessThan(notes.indexOf('v2.2.6.3'));
  });

  it('returns "" without a GitHub repository or when the registry fails, and logs no headers', async () => {
    const logger = new RecordingLogger();
    const h = new RecordedHttpClient({
      [`GET ${RG}/api/v1/gems/nohub.json`]: { body: { name: 'nohub', homepage_uri: 'https://example.org' } },
      [`GET ${RG}/api/v1/gems/down.json`]: { status: 503, body: 'x' },
    });
    const a = new RubyGemsAdapter({ http: h, scheme, logger, registryHeaders: { authorization: 'Bearer secret-token' } });
    expect(await a.releaseNotes('nohub', '1.0', '2.0')).toBe('');
    expect(await a.releaseNotes('down', '1.0', '2.0')).toBe('');
    expect(JSON.stringify(logger.lines)).not.toContain('secret-token');
  });
});

describe('isGemPrerelease', () => {
  it('follows Gem::Version#prerelease?', () => {
    expect(isGemPrerelease('1.0.0.rc1')).toBe(true);
    expect(isGemPrerelease('3.11.0.pre.1')).toBe(true);
    expect(isGemPrerelease('6.1.4.1')).toBe(false);
  });
});
