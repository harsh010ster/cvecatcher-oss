import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, VersionScheme } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LOG4J, SimpleSemverScheme } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { escapeModulePath, GoAdapter, parseGoMod, parseRetractions } from '../../src/go/index.js';
import { RegistryResponseError } from '../../src/maven/index.js';
import { LooseScheme } from '../maven/loose-scheme.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const NOW = '2026-01-01T00:00:00Z';
const P = 'https://proxy.golang.org';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];

const TEXT: Recordings = {
  [`GET ${P}/golang.org/x/text/@v/list`]: { body: fx('golang.org_x_text.list') },
  [`GET ${P}/golang.org/x/text/@v/v0.44.0.mod`]: { body: fx('golang.org_x_text.v0.44.0.mod') },
};
const tomlRec = JSON.parse(fx('github.com_BurntSushi_toml.json')) as { list: string; mod: string; info: Record<string, string> };
const TOML: Recordings = {
  [`GET ${P}/github.com/!burnt!sushi/toml/@v/list`]: { body: tomlRec.list },
  [`GET ${P}/github.com/!burnt!sushi/toml/@v/v1.6.0.mod`]: { body: tomlRec.mod },
  ...Object.fromEntries(Object.entries(tomlRec.info).map(([v, body]) => [`GET ${P}/github.com/!burnt!sushi/toml/@v/${v}.info`, { body }])),
};
const RETRACTED: Recordings = {
  [`GET ${P}/example.com/mod/@v/list`]: { body: 'v1.0.0\nv1.0.1\nv1.0.2\nv1.0.3\nv1.1.0-rc.1\nv1.1.0\n' },
  [`GET ${P}/example.com/mod/@v/v1.1.0.mod`]: { body: 'module example.com/mod\n\ngo 1.21\n\nretract (\n\tv1.0.1 // broken\n\t[v1.0.2, v1.0.3] // leaks secrets\n)\n' },
};

const goAdv = (id: string, pkg: string, fixed: string, introduced = '0'): Advisory => ({
  ...ADV_LOG4J, id, aliases: [], kev: undefined, epss: undefined,
  affected: [{ ecosystem: 'go', packageName: pkg, ranges: [{ type: 'SEMVER', events: [{ introduced }, { fixed }] }] }],
});
/** GO-2022-1059 / CVE-2022-32149: x/text language.ParseAcceptLanguage DoS, fixed in 0.3.8 (OSV spelling, no "v"). */
const GO_2022_1059 = goAdv('CVE-2022-32149', 'golang.org/x/text', '0.3.8');

const adapter = (rec: Recordings, scheme: VersionScheme = new SimpleSemverScheme('go')) => new GoAdapter({ http: new RecordedHttpClient(rec), scheme });

ecosystemAdapterConformance('go (recorded proxy.golang.org)', () => adapter(TEXT), {
  packageName: 'golang.org/x/text', vulnerable: 'v0.3.7', expectedFix: 'v0.3.8', advisory: GO_2022_1059,
});

describe('GoAdapter.listVersions', () => {
  it('lists tagged versions with publish times, case-escaping the module path', async () => {
    const http = new RecordedHttpClient(TOML);
    const versions = await new GoAdapter({ http, scheme: new SimpleSemverScheme('go'), infoConcurrency: 3 }).listVersions('github.com/BurntSushi/toml');
    expect(versions).toHaveLength(16);
    expect(versions.find((v) => v.version === 'v1.2.1')).toEqual({ version: 'v1.2.1', publishedAt: JSON.parse(tomlRec.info['v1.2.1']!).Time });
    expect(versions.every((v) => typeof v.publishedAt === 'string' && !v.yanked)).toBe(true);
    expect(http.requests[0]).toBe(`GET ${P}/github.com/!burnt!sushi/toml/@v/list`);
    expect(http.requests[1]).toBe(`GET ${P}/github.com/!burnt!sushi/toml/@v/v1.6.0.mod`);
  });
  it('marks retracted versions as yanked (from the latest release go.mod)', async () => {
    const recs = { ...RETRACTED, ...Object.fromEntries(['v1.0.0', 'v1.0.1', 'v1.0.2', 'v1.0.3', 'v1.1.0-rc.1', 'v1.1.0'].map((v) => [`GET ${P}/example.com/mod/@v/${v}.info`, { status: 404, body: '' }])) };
    const versions = await adapter(recs, new LooseScheme('go')).listVersions('example.com/mod');
    expect(versions).toEqual([
      { version: 'v1.0.0' }, { version: 'v1.0.1', yanked: true }, { version: 'v1.0.2', yanked: true },
      { version: 'v1.0.3', yanked: true }, { version: 'v1.1.0-rc.1' }, { version: 'v1.1.0' },
    ]);
  });
  it('returns [] for unknown modules and throws on server errors', async () => {
    const a = adapter({ [`GET ${P}/example.com/gone/@v/list`]: { status: 410, body: 'gone' }, [`GET ${P}/example.com/boom/@v/list`]: { status: 500, body: '' } });
    expect(await a.listVersions('example.com/gone')).toEqual([]);
    await expect(a.listVersions('example.com/boom')).rejects.toBeInstanceOf(RegistryResponseError);
  });
  it('honours GOPROXY and tolerates a missing go.mod', async () => {
    const http = new RecordedHttpClient({
      'GET https://goproxy.internal/x.io/m/@v/list': { body: 'v0.1.0\n' },
      'GET https://goproxy.internal/x.io/m/@v/v0.1.0.mod': { status: 404, body: '' },
      'GET https://goproxy.internal/x.io/m/@v/v0.1.0.info': { body: '{"Version":"v0.1.0","Time":"2020-01-01T00:00:00Z"}' },
    });
    const a = new GoAdapter({ http, scheme: new SimpleSemverScheme('go'), proxyUrl: 'https://goproxy.internal/' });
    expect(await a.listVersions('x.io/m')).toEqual([{ version: 'v0.1.0', publishedAt: '2020-01-01T00:00:00Z' }]);
    expect(await a.releaseNotes('x.io/m', 'v0.1.0', 'v0.2.0')).toBe('');
  });
});

describe('GoAdapter.minimalSafeUpgrade', () => {
  it('does not fetch .info files and keeps the caller\'s "v" spelling', async () => {
    const http = new RecordedHttpClient(TEXT);
    const a = new GoAdapter({ http, scheme: new SimpleSemverScheme('go') });
    const withV = await a.minimalSafeUpgrade({ packageName: 'golang.org/x/text', currentVersion: 'v0.3.7', advisory: GO_2022_1059, otherAdvisories: [], now: NOW });
    expect(withV).toMatchObject({ currentVersion: 'v0.3.7', targetVersion: 'v0.3.8', bump: 'patch', withinConstraint: true });
    expect(withV?.fixedVersions.slice(0, 3)).toEqual(['v0.3.8', 'v0.4.0', 'v0.5.0']);
    expect(withV?.fixedVersions.at(-1)).toBe('v0.44.0');
    expect(http.requests.every((r) => !r.endsWith('.info'))).toBe(true);
    const noV = await a.minimalSafeUpgrade({ packageName: 'golang.org/x/text', currentVersion: '0.3.7', advisory: GO_2022_1059, otherAdvisories: [], now: NOW });
    expect(noV).toMatchObject({ currentVersion: '0.3.7', targetVersion: '0.3.8' });
    expect(noV?.fixedVersions[0]).toBe('0.3.8');
  });
  it('skips retracted versions and pre-releases', async () => {
    const fix = await adapter(RETRACTED, new LooseScheme('go')).minimalSafeUpgrade({ packageName: 'example.com/mod', currentVersion: 'v1.0.0', advisory: goAdv('GO-X', 'example.com/mod', '1.0.1'), otherAdvisories: [], now: NOW });
    expect(fix).toMatchObject({ targetVersion: 'v1.1.0', bump: 'minor', fixedVersions: ['v1.1.0'] });
  });
  it('fills remainingAdvisories and prefers clean versions', async () => {
    const other = goAdv('CVE-2022-OTHER', 'golang.org/x/text', '0.4.0');
    const fix = await adapter(TEXT).minimalSafeUpgrade({ packageName: 'golang.org/x/text', currentVersion: 'v0.3.7', advisory: GO_2022_1059, otherAdvisories: [other], now: NOW });
    expect(fix).toMatchObject({ targetVersion: 'v0.4.0', remainingAdvisories: [] });
    const forever = goAdv('CVE-FOREVER', 'golang.org/x/text', '9.9.9');
    const stuck = await adapter(TEXT).minimalSafeUpgrade({ packageName: 'golang.org/x/text', currentVersion: 'v0.3.7', advisory: GO_2022_1059, otherAdvisories: [forever, other], now: NOW });
    expect(stuck).toMatchObject({ targetVersion: 'v0.3.8', remainingAdvisories: ['CVE-2022-OTHER', 'CVE-FOREVER'] });
  });
  it('returns null when no fix exists', async () => {
    const fix = await adapter(TEXT).minimalSafeUpgrade({ packageName: 'golang.org/x/text', currentVersion: 'v0.3.7', advisory: goAdv('X', 'golang.org/x/text', '1.0.0'), otherAdvisories: [], now: NOW });
    expect(fix).toBeNull();
  });
});

describe('GoAdapter.parseManifest', () => {
  it('parses require blocks, single requires and indirect comments', () => {
    const d = adapter({}).parseManifest('svc/go.mod', fx('go.mod'));
    const m = 'svc/go.mod';
    expect(d).toEqual([
      { name: 'github.com/BurntSushi/toml', constraint: 'v1.2.1', resolved: 'v1.2.1', direct: true, manifestPath: m },
      { name: 'github.com/davecgh/go-spew', constraint: 'v1.1.1', resolved: 'v1.1.1', direct: false, manifestPath: m },
      // replace github.com/google/uuid => ../uuid: a local directory is never matched as a version.
      { name: 'github.com/google/uuid', constraint: 'v1.6.0', direct: true, manifestPath: m },
      { name: 'github.com/quoted/mod', constraint: 'v0.1.0', resolved: 'v0.1.0', direct: true, manifestPath: m },
      { name: 'github.com/stretchr/testify', constraint: 'v1.8.4', resolved: 'v1.8.4', direct: true, manifestPath: m },
      { name: 'golang.org/x/net', constraint: 'v0.17.0', resolved: 'v0.23.0', direct: false, manifestPath: m },
      { name: 'golang.org/x/text', constraint: 'v0.3.7', resolved: 'v0.3.7', direct: true, manifestPath: m },
      { name: 'gopkg.in/yaml.v3', constraint: 'v3.0.1', resolved: 'v3.0.1', direct: false, manifestPath: m },
      // toolchain go1.22.4
      { name: 'stdlib', constraint: 'go1.22.4', resolved: 'v1.22.4', direct: false, manifestPath: m },
    ]);
  });
  it('parses the real x/text go.mod', () => {
    expect(adapter({}).parseManifest('go.mod', fx('golang.org_x_text.v0.44.0.mod')).map((x) => `${x.name} ${x.constraint} ${x.direct}`)).toEqual([
      'golang.org/x/mod v0.42.0 false', 'golang.org/x/sync v0.25.0 false', 'golang.org/x/tools v0.52.0 true', 'stdlib >=v1.26.0 false',
    ]);
  });
  it('rejects other files', () => {
    expect(() => adapter({}).parseManifest('go.sum', '')).toThrow(/unsupported manifest/);
  });
});

describe('parseGoMod (go.mod is the source of truth, no toolchain)', () => {
  const names = (d: ReturnType<typeof parseGoMod>) => d.map((x) => `${x.name} ${x.resolved ?? '-'} ${x.direct ? 'direct' : 'indirect'}`);

  it('never resolves a local replace or the zero pseudo-version (dogfood prometheus: 3 false positives)', () => {
    const mod = [
      'module github.com/prometheus/prometheus/documentation/examples/remote_storage',
      'go 1.26.10',
      'replace github.com/prometheus/prometheus => ../../..',
      'require (',
      '\tgithub.com/prometheus/prometheus v0.0.0-00010101000000-000000000000',
      '\tgithub.com/local/abs v1.0.0',
      '\tgithub.com/placeholder/only v0.0.0-00010101000000-000000000000 // indirect',
      ')',
      'replace github.com/local/abs v1.0.0 => /src/abs',
    ].join('\n');
    expect(names(parseGoMod('go.mod', mod))).toEqual([
      'github.com/local/abs - direct',
      'github.com/placeholder/only - indirect',
      'github.com/prometheus/prometheus - direct',
      'stdlib - indirect',
    ]);
  });

  it('honours module replaces: same module (version) and a different module (reported under the replacement)', () => {
    const mod = [
      'module m',
      'go 1.22',
      'require golang.org/x/net v0.10.0 // indirect',
      'require github.com/old/lib v1.2.0',
      'require github.com/pinned/only v1.0.0',
      'replace golang.org/x/net => golang.org/x/net v0.30.0',
      'replace github.com/old/lib => github.com/fork/lib v1.2.1-fork',
      'replace github.com/pinned/only v0.9.0 => github.com/pinned/only v0.9.1', // other version: not applied
    ].join('\n');
    const d = parseGoMod('go.mod', mod);
    expect(names(d)).toEqual([
      'github.com/fork/lib v1.2.1-fork direct',
      'github.com/pinned/only v1.0.0 direct',
      'golang.org/x/net v0.30.0 indirect',
      'stdlib - indirect',
    ]);
    expect(d.find((x) => x.name === 'github.com/fork/lib')?.constraint).toBe('v1.2.0');
  });

  it('stdlib: toolchain directive is exact, go directive alone is a minimum (listed as a range, never matched)', () => {
    expect(parseGoMod('go.mod', 'module m\ngo 1.21.0\ntoolchain go1.21.13\n').find((d) => d.name === 'stdlib'))
      .toEqual({ name: 'stdlib', constraint: 'go1.21.13', resolved: 'v1.21.13', direct: false, manifestPath: 'go.mod' });
    expect(parseGoMod('go.mod', 'module m\ngo 1.27.0\n').find((d) => d.name === 'stdlib'))
      .toEqual({ name: 'stdlib', constraint: '>=v1.27.0', direct: false, manifestPath: 'go.mod' });
    expect(parseGoMod('go.mod', 'module m\ngo 1.19\n').find((d) => d.name === 'stdlib')?.constraint).toBe('>=v1.19.0');
    expect(parseGoMod('go.mod', 'module m\n').some((d) => d.name === 'stdlib')).toBe(false);
  });
});

describe('go helpers', () => {
  it('escapes module paths', () => {
    expect(escapeModulePath('github.com/BurntSushi/toml')).toBe('github.com/!burnt!sushi/toml');
    expect(escapeModulePath('golang.org/x/text')).toBe('golang.org/x/text');
  });
  it('parses retract directives', () => {
    expect(parseRetractions('retract v1.0.0\nretract [v1.1.0, v1.2.0] // why\nretract (\n v2.0.0\n)\n')).toEqual([
      { lo: 'v1.0.0', hi: 'v1.0.0' }, { lo: 'v1.1.0', hi: 'v1.2.0' }, { lo: 'v2.0.0', hi: 'v2.0.0' },
    ]);
  });
});
