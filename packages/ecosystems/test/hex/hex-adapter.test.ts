import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { RegistryError } from '../../src/npm/index.js';
import { HexAdapter } from '../../src/hex/index.js';
// The Elixir-ordering scheme delivered by this same work package (packages/matching/src/schemes/hex.ts). Imported by path
// because @cvecatcher/ecosystems does not depend on @cvecatcher/matching; production code receives it injected.
import { HexVersionScheme } from '../../../matching/src/schemes/hex.js';

const fx = (f: string) => JSON.parse(readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8')) as object;
const API = 'https://hex.pm/api';
const GH = 'https://api.github.com';
const NOW = '2026-11-28T00:00:00Z';
const scheme = new HexVersionScheme();

function http(extra: Record<string, { status?: number; body: string | object }> = {}) {
  return new RecordedHttpClient({
    [`GET ${API}/packages/ex_aws`]: { body: fx('ex_aws.package.json') },
    [`GET ${API}/packages/cloak`]: { body: fx('cloak.package.json') },
    [`GET ${API}/packages/plug`]: { body: fx('plug.package.json') },
    ...extra,
  });
}
const adapter = (h = http()) => new HexAdapter({ http: h, scheme });

const semver = (...pairs: [string, string][]): AffectedRange['ranges'] => [{ type: 'SEMVER', events: pairs.map(([k, v]) => ({ [k]: v }) as AffectedRange['ranges'][number]['events'][number]) }];
const adv = (id: string, packageName: string, ranges: AffectedRange['ranges']): Advisory => ({
  id, aliases: [], sources: ['osv'], summary: id, published: NOW, modified: NOW, cvss: [], references: [],
  affected: [{ ecosystem: 'hex', packageName, ranges }],
});

// Real ranges from the OSV Hex dump (plausible dogfood).
const EX_AWS = ['EEF-CVE-2026-120720', 'EEF-CVE-2026-59697', 'EEF-CVE-2026-59698', 'EEF-CVE-2026-62269'].map((id, i) =>
  adv(id, 'ex_aws', semver(['introduced', ['2.1.7', '2.3.0', '2.1.7', '2.1.2'][i]!], ['fixed', '2.8.0'])));

ecosystemAdapterConformance('hex', () => adapter(), {
  packageName: 'ex_aws', vulnerable: '2.5.1', expectedFix: '2.8.0', advisory: EX_AWS[0]!,
});

describe('HexAdapter.listVersions', () => {
  it('reads releases with inserted_at, sorted by Elixir ordering (pre-releases first)', async () => {
    const v = await adapter().listVersions('cloak');
    expect(v.map((x) => x.version)).toEqual([
      '0.1.0-pre', '0.1.0', '0.2.0', '0.2.1', '0.2.2', '0.3.1', '0.3.2', '0.3.3', '0.4.0', '0.5.0', '0.6.0', '0.6.1', '0.6.2',
      '0.7.0-alpha.1', '0.7.0-alpha.2', '0.7.0', '0.8.0', '0.9.0', '0.9.1', '0.9.2', '1.0.0-alpha.0', '1.0.0', '1.0.1', '1.0.2', '1.0.3',
      '1.1.0', '1.1.1', '1.1.2', '1.1.3', '1.1.4',
    ]);
    expect(v.at(-1)?.publishedAt).toMatch(/^\d{4}-\d\d-\d\dT/);
  });

  it('marks retired releases as yanked (deprecated/renamed also as deprecated)', async () => {
    const v = await adapter().listVersions('plug');
    expect(v.filter((x) => x.yanked).map((x) => x.version)).toEqual(['1.13.0', '1.13.1', '1.20.0', '1.20.1']);
    const h = new RecordedHttpClient({
      [`GET ${API}/packages/old`]: { body: { releases: [{ version: '1.0.0' }, { version: '1.1.0' }], retirements: { '1.0.0': { reason: 'deprecated' } } } },
    });
    expect(await adapter(h).listVersions('old')).toEqual([{ version: '1.0.0', yanked: true, deprecated: true }, { version: '1.1.0' }]);
  });

  it('returns [] for unknown packages and invalid names, and throws RegistryError on server errors', async () => {
    const h = new RecordedHttpClient({
      [`GET ${API}/packages/nope`]: { status: 404, body: { status: 404, message: 'Page not found' } },
      [`GET ${API}/packages/broken`]: { status: 500, body: 'boom' },
      [`GET ${API}/packages/garbled`]: { body: '<html>' },
    });
    const a = adapter(h);
    expect(await a.listVersions('nope')).toEqual([]);
    expect(await a.listVersions('../etc/passwd')).toEqual([]); // never requested
    expect(await a.listVersions('Plug')).toEqual([]); // Hex names are lower-case
    await expect(a.listVersions('broken')).rejects.toBeInstanceOf(RegistryError);
    await expect(a.listVersions('garbled')).rejects.toBeInstanceOf(RegistryError);
  });

  it('honours a custom API URL and headers', async () => {
    const h = new RecordedHttpClient({ [`GET https://hex.internal/api/packages/cloak`]: { body: fx('cloak.package.json') } });
    const a = new HexAdapter({ http: h, scheme, apiUrl: 'https://hex.internal/api/', headers: { authorization: 'secret-key' } });
    expect(await a.listVersions('cloak')).toHaveLength(30);
  });
});

describe('HexAdapter.minimalSafeUpgrade', () => {
  it('ex_aws 2.5.1 -> 2.8.0 clears all four advisories (dogfood)', async () => {
    const fix = await adapter().minimalSafeUpgrade({
      packageName: 'ex_aws', currentVersion: '2.5.1', constraint: '~> 2.5', advisory: EX_AWS[0]!, otherAdvisories: EX_AWS.slice(1), now: NOW,
    });
    expect(fix).toMatchObject({ currentVersion: '2.5.1', targetVersion: '2.8.0', bump: 'minor', remainingAdvisories: [], withinConstraint: true, foundAt: NOW });
    expect(fix?.fixedVersions).toEqual(['2.8.0', '2.8.1', '2.8.2']);
  });

  it('cloak: no fix released gives null', async () => {
    const fix = await adapter().minimalSafeUpgrade({
      packageName: 'cloak', currentVersion: '1.1.4', advisory: adv('EEF-CVE-2026-95105', 'cloak', semver(['introduced', '0.1.0-pre'])), otherAdvisories: [], now: NOW,
    });
    expect(fix).toBeNull();
  });

  it('skips retired releases (plug 1.13.0 / 1.13.1 were retired as invalid)', async () => {
    const fix = await adapter().minimalSafeUpgrade({
      packageName: 'plug', currentVersion: '1.12.1', advisory: adv('X-1', 'plug', semver(['introduced', '0'], ['fixed', '1.13.0'])), otherAdvisories: [], now: NOW,
    });
    expect(fix?.targetVersion).toBe('1.13.2');
  });

  it('picks the fix on the current branch of a multi-branch advisory, and reports the constraint', async () => {
    const a = adv('EEF-CVE-2026-120287', 'plug', semver(['introduced', '1.13.0'], ['fixed', '1.20.4']));
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'plug', currentVersion: '1.20.3', constraint: '~> 1.13', advisory: a, otherAdvisories: [], now: NOW });
    expect(fix).toMatchObject({ targetVersion: '1.20.4', bump: 'patch', withinConstraint: true });
  });

  it('prefers a version without remaining advisories inside the constraint', async () => {
    const a = adv('A', 'ex_aws', semver(['introduced', '0'], ['fixed', '2.6.0']));
    const other = adv('B', 'ex_aws', semver(['introduced', '2.6.0'], ['fixed', '2.7.0']));
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'ex_aws', currentVersion: '2.5.1', constraint: '~> 2.5', advisory: a, otherAdvisories: [other], now: NOW });
    expect(fix).toMatchObject({ targetVersion: '2.7.0', remainingAdvisories: [] });
  });

  it('ignores ranges for other packages or ecosystems', async () => {
    const a: Advisory = { ...adv('A', 'ex_aws', []), affected: [
      { ecosystem: 'npm', packageName: 'ex_aws', ranges: semver(['introduced', '0']) },
      { ecosystem: 'hex', packageName: 'ex_aws_s3', ranges: semver(['introduced', '0']) },
    ] };
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'ex_aws', currentVersion: '2.5.1', advisory: a, otherAdvisories: [], now: NOW });
    expect(fix?.targetVersion).toBe('2.5.2');
  });

  it('returns null for an invalid current version (e.g. a git dependency)', async () => {
    expect(await adapter().minimalSafeUpgrade({ packageName: 'ex_aws', currentVersion: 'c6a773d1', advisory: EX_AWS[0]!, otherAdvisories: [], now: NOW })).toBeNull();
  });
});

describe('HexAdapter.releaseNotes', () => {
  it('reads GitHub releases of the repository named in meta.links', async () => {
    const h = http({
      [`GET ${GH}/repos/ex-aws/ex_aws/releases?per_page=100&page=1`]: { body: [
        { tag_name: 'v2.8.0', name: 'v2.8.0', body: 'Security fixes for S3 presigning', draft: false, prerelease: false },
        { tag_name: 'v2.5.1', name: 'v2.5.1', body: 'old', draft: false, prerelease: false },
      ] },
    });
    const notes = await adapter(h).releaseNotes('ex_aws', '2.5.1', '2.8.0');
    expect(notes).toContain('Security fixes for S3 presigning');
    expect(notes).not.toContain('old');
  });

  it('returns "" when the registry fails, without logging headers', async () => {
    const logger = new RecordingLogger();
    const h = new RecordedHttpClient({ [`GET ${API}/packages/down`]: { status: 503, body: 'x' } });
    const a = new HexAdapter({ http: h, scheme, logger, headers: { authorization: 'secret-key' } });
    expect(await a.releaseNotes('down', '1.0.0', '1.1.0')).toBe('');
    expect(JSON.stringify(logger.lines)).not.toContain('secret-key');
    expect(logger.lines.some((l) => l.level === 'warn')).toBe(true);
  });

  it('returns "" without a GitHub link', async () => {
    const h = new RecordedHttpClient({ [`GET ${API}/packages/nolinks`]: { body: { releases: [], meta: { links: { Docs: 'https://hexdocs.pm/nolinks' } } } } });
    expect(await adapter(h).releaseNotes('nolinks', '1.0.0', '1.1.0')).toBe('');
  });
});

describe('HexAdapter.coverageGaps / parseManifest', () => {
  const lock = '%{"a": {:hex, :a, "1.0.0", "x", [:mix], [], "hexpm", "y"}, "g": {:git, "https://x/g.git", "abc", []}}';
  it('reports git deps of a mix.lock', () => {
    expect(adapter().coverageGaps('sub/mix.lock', lock)).toEqual(['sub/mix.lock: 1 Hex git dependencies have no version and were not checked (g)']);
    expect(adapter().coverageGaps('mix.exs', 'defp deps do [] end')).toEqual([]);
  });
  it('delegates parseManifest', () => {
    expect(adapter().parseManifest('mix.lock', lock).map((d) => `${d.name}@${d.resolved ?? '-'}`)).toEqual(['a@1.0.0', 'g@-']);
  });
  it('parseManifestWithFiles reads the project and umbrella mix.exs, so only declared deps are direct (D8 plausible N2)', () => {
    const lock3 = '%{"a": {:hex, :a, "1.0.0", "x", [:mix], [], "hexpm", "y"}, "b": {:hex, :b, "2.0.0", "x", [:mix], [], "hexpm", "y"}, "c": {:hex, :c, "3.0.0", "x", [:mix], [], "hexpm", "y"}}';
    const repo: Record<string, string> = {
      'srv/mix.exs': 'defp deps do [{:a, "~> 1.0"}] end',
      'srv/apps/web/mix.exs': 'defp deps do [{:b, "~> 2.0", only: :test}] end',
    };
    const files = { read: (p: string) => repo[p], listDirs: (d: string) => (d === 'srv/apps' ? ['web'] : []) };
    const row = (d: { name: string; direct: boolean; scope?: string }) => `${d.name}|${d.direct ? 'direct' : 'transitive'}|${d.scope ?? '-'}`;
    expect(adapter().parseManifestWithFiles('srv/mix.lock', lock3, files).filter((d) => d.resolved).map(row).sort())
      .toEqual(['a|direct|runtime', 'b|direct|development', 'c|transitive|-']);
    // No mix.exs next to the lock: same as parseManifest (everything transitive).
    expect(adapter().parseManifestWithFiles('mix.lock', lock3, { read: () => undefined, listDirs: () => [] }).every((d) => !d.direct)).toBe(true);
  });
});
