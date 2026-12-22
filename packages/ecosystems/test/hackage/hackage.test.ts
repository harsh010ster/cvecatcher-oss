import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, RangeEvent } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LODASH } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  changelogSince, HACKAGE_USER_AGENT, HackageAdapter, HackageManifestError, hackageManifestKind, isHackagePackageName,
  parseCabalFile, parseCabalFreeze, parsePackageIdentifier, parsePreferredVersions, parseStackLock, readCabalFile,
  readStackLock, RELEASE_NOTES_MAX_CHARS,
} from '../../src/hackage/index.js';
import { RegistryResponseError } from '../../src/maven/index.js';
// The real hackage scheme (WP-49 owns both files). Imported by path: @cvecatcher/ecosystems does not depend on
// @cvecatcher/matching, and the shared package.json is not in this work package's paths.
import { HackageVersionScheme } from '../../../matching/src/schemes/hackage.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const NOW = '2026-11-28T00:00:00Z';
const H = 'https://hackage.haskell.org';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const scheme = new HackageVersionScheme();

/** Real `/package/<name>/preferred` answers (2026-11-28). */
const PKGS = ['JuicyPixels', 'warp', 'aeson', 'http2', 'crypton-x509-validation', 'scientific', 'base', 'process', 'Cabal'];
const REGISTRY: Recordings = {
  ...Object.fromEntries(PKGS.map((p) => [`GET ${H}/package/${p}/preferred`, { body: fx(`preferred-${p}.json`) }])),
  [`GET ${H}/package/no-such-package/preferred`]: { status: 404, body: '' },
  [`GET ${H}/package/boom/preferred`]: { status: 503, body: '' },
  [`GET ${H}/package/JuicyPixels-3.3.10/changelog`]: { body: fx('changelog-JuicyPixels-3.3.10.txt'), headers: { 'Content-Type': 'text/plain; charset=utf-8' } },
  [`GET ${H}/package/warp-3.4.17/changelog`]: { status: 404, body: '' },
  [`GET ${H}/package/http2-5.4.14/changelog`]: { body: '<!DOCTYPE html><html></html>', headers: { 'content-type': 'text/html' } },
};
const adapter = (rec: Recordings = REGISTRY) => new HackageAdapter({ http: new RecordedHttpClient(rec), scheme });

const hsec = (id: string, pkg: string, events: RangeEvent[], aliases: string[] = []): Advisory => ({
  ...ADV_LODASH, id, aliases, kev: undefined, epss: undefined, cvss: [],
  affected: [{ ecosystem: 'hackage', packageName: pkg, ranges: [{ type: 'ECOSYSTEM', events }], origin: id }],
});
// Ground truth from the pandoc dogfood (Hackage OSV dump, 2026-11-28).
const JUICY = hsec('HSEC-2026-0017', 'JuicyPixels', [{ introduced: '3.1.3' }, { fixed: '3.3.10' }]);
const WARP = hsec('HSEC-2026-0013', 'warp', [{ introduced: '1.3.3' }, { fixed: '3.4.17' }]);
const HTTP2 = hsec('HSEC-2026-0015', 'http2', [{ introduced: '4.0.0' }, { fixed: '5.4.14' }]);
const X509V_0008 = hsec('HSEC-2026-0008', 'crypton-x509-validation', [{ introduced: '1.6.12' }, { fixed: '1.9.1' }], ['CVE-2026-9648']);
const X509V_0016 = hsec('HSEC-2026-0016', 'crypton-x509-validation', [{ introduced: '1.6.12' }, { fixed: '1.10.2' }]);
const AESON_0001 = hsec('HSEC-2023-0001', 'aeson', [{ introduced: '0.4.0.0' }, { fixed: '2.0.1.0' }], ['CVE-2022-3433']);
const AESON_0007 = hsec('HSEC-2026-0007', 'aeson', [{ introduced: '0.12.0.0' }, { fixed: '2.2.5.1' }]);
const SCI_0011 = hsec('HSEC-2026-0011', 'scientific', [{ introduced: '0' }, { fixed: '0.3.9.0' }]);
const SCI_0012 = hsec('HSEC-2026-0012', 'scientific', [{ introduced: '0.3.9.0' }, { fixed: '0.3.10.0' }]);
const BASE = hsec('HSEC-2023-0007', 'base', [{ introduced: '3.0.3.1' }]);
const PROCESS = hsec('HSEC-2024-0003', 'process', [{ introduced: '1.0.0.0' }, { fixed: '1.6.23.0' }], ['CVE-2024-3566']);
const CABAL = hsec('HSEC-2026-0006', 'Cabal', [{ introduced: '2.2' }, { fixed: '3.18.1.0' }]);

ecosystemAdapterConformance('hackage (recorded Hackage, JuicyPixels)', () => adapter(), {
  packageName: 'JuicyPixels', vulnerable: '3.3.9', expectedFix: '3.3.10', advisory: JUICY,
});
ecosystemAdapterConformance('hackage (warp, skips nothing but the fixed range)', () => adapter(), {
  packageName: 'warp', vulnerable: '3.4.9', expectedFix: '3.4.17', advisory: WARP,
});

describe('isHackagePackageName', () => {
  it.each(['JuicyPixels', 'crypton-x509-validation', 'Cabal', 'x509', 'base64-bytestring', 'h2', 'ghc-prim', 'http2'])('accepts %s', (n) => {
    expect(isHackagePackageName(n)).toBe(true);
  });
  it.each(['', '../etc', 'a/b', 'a b', '-x', 'x-', 'a--b', '123', 'pkg-1', 'é', 'a.b', 'a?b'])('rejects %j (no URL path injection)', (n) => {
    expect(isHackagePackageName(n)).toBe(false);
  });
});

describe('HackageAdapter.listVersions', () => {
  it('lists every version ascending (PVP order), deprecated ones flagged, with a generic User-Agent', async () => {
    const seen: Record<string, string>[] = [];
    const rec = new RecordedHttpClient(REGISTRY);
    const http = { request: (r: Parameters<RecordedHttpClient['request']>[0]) => { seen.push(r.headers ?? {}); return rec.request(r); } };
    const versions = await new HackageAdapter({ http, scheme }).listVersions('warp');
    expect(rec.requests).toEqual([`GET ${H}/package/warp/preferred`]);
    expect(seen[0]).toEqual({ accept: 'application/json', 'user-agent': HACKAGE_USER_AGENT });
    expect(versions.at(-1)).toEqual({ version: '3.4.22' });
    expect(versions.filter((v) => v.deprecated).map((v) => v.version)).toEqual(['3.2.4']);
    const order = versions.map((v) => v.version);
    expect(order).toEqual([...order].sort((a, b) => scheme.compare(a, b)));
  });
  it('keeps 3.3 and 3.3.0-style distinct releases apart and orders them by list comparison', async () => {
    const v = (await adapter().listVersions('JuicyPixels')).map((x) => x.version);
    expect(v.indexOf('3.3')).toBeLessThan(v.indexOf('3.3.1'));
    expect(v.indexOf('3.3.3')).toBeLessThan(v.indexOf('3.3.3.1'));
    expect(v.indexOf('3.3.9')).toBeLessThan(v.indexOf('3.3.10'));
    expect(v).toHaveLength(67);
  });
  it('unknown package: []', async () => {
    expect(await adapter().listVersions('no-such-package')).toEqual([]);
  });
  it('other errors throw RegistryResponseError', async () => {
    await expect(adapter().listVersions('boom')).rejects.toBeInstanceOf(RegistryResponseError);
  });
  it('rejects a name that is not a Hackage package name before any request', async () => {
    const http = new RecordedHttpClient({});
    await expect(new HackageAdapter({ http, scheme }).listVersions('../admin')).rejects.toThrow(/invalid package name/);
    expect(http.requests).toEqual([]);
  });
  it('honours baseUrl (mirror)', async () => {
    const http = new RecordedHttpClient({ 'GET https://mirror.invalid/hk/package/aeson/preferred': { body: fx('preferred-aeson.json') } });
    const v = await new HackageAdapter({ http, scheme, baseUrl: 'https://mirror.invalid/hk/' }).listVersions('aeson');
    expect(v.length).toBeGreaterThan(100);
  });
  it('parsePreferredVersions: malformed JSON or entries are ignored; unpreferred counts as deprecated', () => {
    const cmp = (a: string, b: string) => scheme.compare(a, b);
    expect(parsePreferredVersions('not json', cmp)).toEqual([]);
    expect(parsePreferredVersions('null', cmp)).toEqual([]);
    expect(parsePreferredVersions(JSON.stringify({ 'normal-version': ['1.0', 7, 'x', '1.0.0'], 'unpreferred-version': ['0.9'] }), cmp)).toEqual([
      { version: '0.9', deprecated: true }, { version: '1.0' }, { version: '1.0.0' },
    ]);
  });
});

describe('HackageAdapter.minimalSafeUpgrade (dogfood pandoc, T-stack HEAD)', () => {
  const up = (packageName: string, currentVersion: string, advisory: Advisory, otherAdvisories: Advisory[] = [], constraint?: string) =>
    adapter().minimalSafeUpgrade({ packageName, currentVersion, advisory, otherAdvisories, now: NOW, ...(constraint ? { constraint } : {}) });

  it('JuicyPixels 3.3.9 -> 3.3.10: a PVP minor bump, inside pandoc.cabal\'s "< 3.4"', async () => {
    expect(await up('JuicyPixels', '3.3.9', JUICY, [], '>= 3.1.6.1 && < 3.4')).toEqual({
      currentVersion: '3.3.9', targetVersion: '3.3.10', bump: 'minor', fixedVersions: ['3.3.10'],
      remainingAdvisories: [], withinConstraint: true, foundAt: NOW,
    });
  });
  it('warp 3.4.9 -> 3.4.17', async () => {
    const fix = await up('warp', '3.4.9', WARP);
    expect(fix?.targetVersion).toBe('3.4.17');
    expect(fix?.bump).toBe('minor');
    expect(fix?.fixedVersions).toContain('3.4.22');
  });
  it('http2 5.3.10 -> 5.4.14: deprecated 5.3.11 and 5.4.10/5.4.11 are never proposed; A.B change is major', async () => {
    const fix = await up('http2', '5.3.10', HTTP2);
    expect(fix?.targetVersion).toBe('5.4.14');
    expect(fix?.bump).toBe('major');
    expect(fix?.fixedVersions).not.toContain('5.4.11');
  });
  it('crypton-x509-validation 1.6.14: the HSEC-2026-0008 fix 1.9.1 is still hit by HSEC-2026-0016, so 1.10.2 is chosen', async () => {
    const fix = await up('crypton-x509-validation', '1.6.14', X509V_0008, [X509V_0016]);
    expect(fix?.targetVersion).toBe('1.10.2');
    expect(fix?.remainingAdvisories).toEqual([]);
    expect(fix?.fixedVersions[0]).toBe('1.9.1');
  });
  it('...and prefers the clean 1.10.2 over the in-range 1.9.1 when the range is ^>=1.9 (flagged withinConstraint false)', async () => {
    const fix = await up('crypton-x509-validation', '1.6.14', X509V_0008, [X509V_0016], '^>=1.9');
    expect(fix?.targetVersion).toBe('1.10.2');
    expect(fix?.remainingAdvisories).toEqual([]);
    expect(fix?.withinConstraint).toBe(false);
  });
  it('...and reports the remaining advisory when nothing clean exists', async () => {
    const fix = await up('crypton-x509-validation', '1.6.14', X509V_0008, [hsec('HSEC-X', 'crypton-x509-validation', [{ introduced: '0' }])], '^>=1.9');
    expect(fix?.targetVersion).toBe('1.9.1');
    expect(fix?.remainingAdvisories).toEqual(['HSEC-X']);
    expect(fix?.withinConstraint).toBe(true);
  });
  it('aeson 1.5.6.0 (tag 2.14): smallest version fixing both advisories is 2.2.5.1, a major bump outside "< 2.1"', async () => {
    const fix = await up('aeson', '1.5.6.0', AESON_0001, [AESON_0007], '>= 1.4 && < 2.1');
    expect(fix?.targetVersion).toBe('2.2.5.1');
    expect(fix?.bump).toBe('major');
    expect(fix?.withinConstraint).toBe(false);
    expect(fix?.remainingAdvisories).toEqual([]);
  });
  it('scientific 0.3.7.0: HSEC-2026-0011 fix 0.3.9.0 is itself hit by HSEC-2026-0012; 0.3.10.0 is clean', async () => {
    const fix = await up('scientific', '0.3.7.0', SCI_0011, [SCI_0012]);
    expect(fix?.targetVersion).toBe('0.3.10.0');
    expect(fix?.bump).toBe('minor');
  });
  it('process 1.6.19.0 -> 1.6.23.0 (GHC boot package; the version is still published on Hackage)', async () => {
    expect((await up('process', '1.6.19.0', PROCESS))?.targetVersion).toBe('1.6.23.0');
  });
  it('Cabal 3.12.1.0 -> 3.18.1.0; the case-sensitive name "cabal" matches nothing', async () => {
    expect((await up('Cabal', '3.12.1.0', CABAL))?.targetVersion).toBe('3.18.1.0');
    // an advisory for "cabal" does not apply to "Cabal": the next release is already "fixed"
    expect((await up('Cabal', '3.12.1.0', hsec('X', 'cabal', [{ introduced: '0' }])))?.targetVersion).toBe('3.14.0.0');
  });
  it('base (HSEC-2023-0007, never fixed): null', async () => {
    expect(await up('base', '4.20.2.0', BASE)).toBeNull();
  });
  it('unknown package: null', async () => {
    expect(await up('no-such-package', '1.0', JUICY)).toBeNull();
  });
  it('is deterministic', async () => {
    const a = await up('aeson', '1.5.6.0', AESON_0001, [AESON_0007]);
    const b = await up('aeson', '1.5.6.0', AESON_0001, [AESON_0007]);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});

describe('HackageAdapter.releaseNotes', () => {
  it('returns the changelog of the target cut at the entry for "from"', async () => {
    const notes = await adapter().releaseNotes('JuicyPixels', '3.3.9', '3.3.10');
    expect(notes.startsWith('Change log')).toBe(true);
    expect(notes).toContain('v3.3.10 November 2026');
    expect(notes).toContain('out-of-bounds write');
    expect(notes).not.toContain('v3.3.9 June 2024');
  });
  it('"" for a missing changelog, an HTML answer or an invalid version', async () => {
    expect(await adapter().releaseNotes('warp', '3.4.9', '3.4.17')).toBe('');
    expect(await adapter().releaseNotes('http2', '5.3.10', '5.4.14')).toBe('');
    expect(await adapter().releaseNotes('warp', '3.4.9', '../x')).toBe('');
  });
  it('changelogSince: headings in several styles, inline mentions ignored, capped length', () => {
    const md = '# Changelog\n\n## 2.2.5.1\n- fix (was broken since 2.2.3.0)\n\n## [2.2.3.0] - 2024\n- old\n';
    expect(changelogSince(md, '2.2.3.0')).toBe('# Changelog\n\n## 2.2.5.1\n- fix (was broken since 2.2.3.0)');
    expect(changelogSince('x\n2.2.3.01\n', '2.2.3.0')).toBe('x\n2.2.3.01'); // a longer version is not a match
    expect(changelogSince('x\n2.2.3.0.1\n', '2.2.3.0')).toBe('x\n2.2.3.0.1');
    expect(changelogSince('x\nwarp-3.4.9\n', '3.4.9')).toBe('x');
    expect(changelogSince('no headings', '1.0')).toBe('no headings');
    expect(changelogSince('y'.repeat(RELEASE_NOTES_MAX_CHARS + 10), '1.0')).toHaveLength(RELEASE_NOTES_MAX_CHARS);
  });
});

describe('parseManifest: cabal.project.freeze / Stackage cabal.config', () => {
  it('reads exact pins; flags, installed and local packages are skipped; setup pins are build-scoped', () => {
    const d = adapter().parseManifest('cabal.project.freeze', fx('cabal.project.freeze'));
    expect(d.map((x) => `${x.name}@${x.resolved}${x.scope ? `:${x.scope}` : ''}`)).toEqual([
      'Cabal@3.12.1.0', 'Cabal@3.14.2.0:build', 'Cabal-syntax@3.12.1.0', 'JuicyPixels@3.3.10', 'QuickCheck@2.16.0.0',
      'aeson@2.2.3.0', 'base@4.20.2.0', 'commonmark@0.3.2', 'crypton-x509-validation@1.11.0', 'ghc-prim@0.12.0',
      'http2@5.4.14', 'process@1.6.26.1', 'rts@1.0.2', 'scientific@0.3.10.0', 'texmath@0.13.3.5', 'text@2.1.3',
      'warp@3.4.22', 'zlib@0.7.1.1',
    ]);
    expect(d.find((x) => x.name === 'JuicyPixels')).toEqual({
      name: 'JuicyPixels', constraint: '==3.3.10', resolved: '3.3.10', direct: false, manifestPath: 'cabal.project.freeze',
    });
  });
  it('reads a Stackage snapshot cabal.config (same format); `installed` boot packages carry no version', () => {
    const d = adapter().parseManifest('snap/cabal.config', fx('lts-24.66.cabal.config'));
    expect(d.map((x) => `${x.name}@${x.resolved}`)).toEqual([
      'JuicyPixels@3.3.9', 'aeson@2.2.5.1', 'crypton-x509@1.7.7', 'crypton-x509-validation@1.6.14', 'http2@5.3.10',
      'scientific@0.3.10.0', 'warp@3.4.9',
    ]);
  });
  it('accepts cabal.project.<name>.freeze; empty input gives []', () => {
    expect(adapter().parseManifest('cabal.project.ghc-9.10.freeze', 'constraints: any.text ==2.1.3\n')).toHaveLength(1);
    expect(parseCabalFreeze('cabal.project.freeze', '')).toEqual([]);
  });
  it('an invalid pinned version throws HackageManifestError', () => {
    expect(() => parseCabalFreeze('cabal.project.freeze', 'constraints: any.text ==2.1.x\n')).toThrow(HackageManifestError);
  });
});

describe('parseManifest: stack.yaml.lock', () => {
  it('reads Hackage extra-deps (revision and hash suffixes dropped); git/github/archive packages are skipped', () => {
    const d = adapter().parseManifest('stack.yaml.lock', fx('stack.yaml.lock'));
    expect(d).toEqual([
      { name: 'hslua', constraint: '==2.5.0', resolved: '2.5.0', direct: false, manifestPath: 'stack.yaml.lock' },
      { name: 'JuicyPixels', constraint: '==3.3.10', resolved: '3.3.10', direct: false, manifestPath: 'stack.yaml.lock' },
      { name: 'pandoc-types', constraint: '==1.23.1.2', resolved: '1.23.1.2', direct: false, manifestPath: 'stack.yaml.lock' },
      { name: 'skylighting', constraint: '==0.15.0.1', resolved: '0.15.0.1', direct: false, manifestPath: 'stack.yaml.lock' },
    ].sort((a, b) => (a.name < b.name ? -1 : 1)));
  });
  it('readStackLock exposes git pins and the snapshot for inventory', () => {
    const l = readStackLock('stack.yaml.lock', fx('stack.yaml.lock'));
    expect(l.git).toEqual([
      { name: 'commonmark', version: '0.3.2', repository: 'https://github.com/jgm/commonmark-hs', commit: '36c8663d1536f7b096ddc6660678f1147d37f219' },
      { name: 'texmath', version: '0.13.3.5', repository: 'https://github.com/jgm/texmath.git', commit: 'a969e8b2954434a88090051b59beb66c499b7820' },
    ]);
    expect(l.snapshots).toEqual([
      { original: 'lts-24.66', url: 'https://raw.githubusercontent.com/commercialhaskell/stackage-snapshots/master/lts/24/66.yaml' },
    ]);
  });
  it('empty lock gives []; malformed YAML throws HackageManifestError', () => {
    expect(parseStackLock('stack.yaml.lock', '')).toEqual([]);
    expect(parseStackLock('stack.yaml.lock', 'packages: []\nsnapshots: []\n')).toEqual([]);
    expect(() => parseStackLock('stack.yaml.lock', 'packages: [\n')).toThrow(HackageManifestError);
    expect(() => parseStackLock('stack.yaml.lock', '- a\n')).toThrow(HackageManifestError);
  });
  it.each([
    ['JuicyPixels-3.3.10@sha256:abc,1', { name: 'JuicyPixels', version: '3.3.10' }],
    ['aeson-2.2.3.0@rev:1', { name: 'aeson', version: '2.2.3.0' }],
    ['crypton-x509-validation-1.6.14', { name: 'crypton-x509-validation', version: '1.6.14' }],
    ['base64-bytestring-1.2.1.0', { name: 'base64-bytestring', version: '1.2.1.0' }],
    ['x509', null], ['-1.0', null], ['foo-1.0-rc1', null],
  ])('parsePackageIdentifier(%j)', (id, out) => {
    expect(parsePackageIdentifier(id)).toEqual(out);
  });
});

describe('parseManifest: *.cabal', () => {
  const decls = () => adapter().parseManifest('pandoc-like.cabal', fx('pandoc-like.cabal'));
  const by = (name: string) => decls().find((d) => d.name === name);

  it('reads every Hackage dependency, all direct, sorted; skips the package itself, internal libraries and description text', () => {
    expect(decls().map((d) => d.name)).toEqual([
      'alex', 'base', 'Cabal', 'commonmark', 'conduit', 'crypton', 'hspec-discover', 'http-client', 'http-client-tls',
      'http-types', 'http2', 'JuicyPixels', 'aeson', 'network-uri', 'process', 'QuickCheck', 'scientific', 'tasty',
      'tasty-bench', 'texmath', 'text', 'typst', 'unix', 'warp', 'xml-conduit',
    ].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)));
    expect(decls().every((d) => d.direct && d.manifestPath === 'pandoc-like.cabal')).toBe(true);
  });
  it('common stanzas count only through import (never-imported is not built)', () => {
    expect(by('never-imported')).toBeUndefined();
    expect(by('base')).toMatchObject({ constraint: '>= 4.18 && < 5', scope: 'runtime' });
  });
  it('scopes: library/executable runtime, test-suite/benchmark development, setup-depends/build-tool-depends build; strongest wins', () => {
    expect(by('JuicyPixels')?.scope).toBe('runtime');
    expect(by('tasty')?.scope).toBe('development');
    expect(by('QuickCheck')?.scope).toBe('development');
    expect(by('tasty-bench')?.scope).toBe('development');
    expect(by('Cabal')?.scope).toBe('build');
    expect(by('alex')).toMatchObject({ scope: 'build', constraint: '>= 3.2' });
    expect(by('hspec-discover')).toMatchObject({ scope: 'build', constraint: '' });
    expect(by('process')?.scope).toBe('runtime');
  });
  it('conditionals are flattened (union of branches); ranges are kept as written and intersected across stanzas', () => {
    expect(by('unix')?.constraint).toBe('>= 2.4 && < 2.9');
    expect(by('http-client')?.constraint).toBe('>= 0.4.30 && < 0.8');
    expect(by('http-types')?.constraint).toBe('>= 0.8 && < 0.13');
    expect(by('network-uri')?.constraint).toBe('>= 2.6 && < 2.8');
    expect(by('typst')?.constraint).toBe('^>= 0.12.1');
    expect(by('crypton')?.constraint).toBe('>= 0.30 && < 1.1 || ^>= 1.1');
    expect(by('JuicyPixels')?.constraint).toBe('== 3.3.* && >= 3.1.6.1 && < 3.4');
    expect(by('text')?.constraint).toBe('>= 1.1.1.0 && < 2.2');
    expect(by('http2')?.constraint).toBe('');
    // every constraint is valid Cabal syntax
    for (const d of decls()) expect(() => scheme.satisfies('1.0', d.constraint || '-any'), d.name).not.toThrow();
  });
  it('a ranged || is parenthesised when intersected', () => {
    const c = 'name: p\nversion: 1\nlibrary\n  build-depends: a >=1 || >=3\ntest-suite t\n  build-depends: a <5\n';
    expect(parseCabalFile('p.cabal', c)[0]?.constraint).toBe('<5 && (>=1 || >=3)');
  });
  it('with a freeze, resolved is the pinned version (unqualified pin preferred over setup.)', () => {
    const d = adapter().parseManifest('pandoc-like.cabal', fx('pandoc-like.cabal'), { path: 'cabal.project.freeze', content: fx('cabal.project.freeze') });
    expect(d.find((x) => x.name === 'JuicyPixels')?.resolved).toBe('3.3.10');
    expect(d.find((x) => x.name === 'Cabal')?.resolved).toBe('3.12.1.0');
    expect(d.find((x) => x.name === 'tasty')?.resolved).toBeUndefined();
    expect(scheme.satisfies('3.3.10', d.find((x) => x.name === 'JuicyPixels')!.constraint)).toBe(true);
  });
  it('with a stack.yaml.lock, resolved comes from the Hackage extra-deps only', () => {
    const d = adapter().parseManifest('pandoc-like.cabal', fx('pandoc-like.cabal'), { path: 'stack.yaml.lock', content: fx('stack.yaml.lock') });
    expect(d.find((x) => x.name === 'JuicyPixels')?.resolved).toBe('3.3.10');
    expect(d.find((x) => x.name === 'texmath')?.resolved).toBeUndefined(); // git pin: not a Hackage release
  });
  it('localPackages (other packages of the cabal.project) are first-party', () => {
    const cli = 'name: pandoc-cli\nversion: 3.14\nexecutable pandoc\n  build-depends: pandoc == 3.14, pandoc-server, text\n';
    expect(parseCabalFile('pandoc-cli/pandoc-cli.cabal', cli, undefined, { localPackages: ['pandoc', 'pandoc-server'] }).map((d) => d.name)).toEqual(['text']);
    const a = new HackageAdapter({ http: new RecordedHttpClient({}), scheme, localPackages: ['pandoc'] });
    expect(a.parseManifest('pandoc-cli/pandoc-cli.cabal', cli).map((d) => d.name)).toEqual(['pandoc-server', 'text']);
  });
  it('readCabalFile: name, version and sections; tabs, CRLF and leading-comma style', () => {
    const c = 'Name:    x\r\nVersion: 0.1.0.0\r\n\r\nLibrary\r\n\tBuild-Depends:\r\n\t    base\r\n\t  , containers >=0.6\r\n\t  , mtl:{mtl} ^>=2.3\r\n';
    const p = readCabalFile('x.cabal', c);
    expect(p).toMatchObject({ name: 'x', version: '0.1.0.0' });
    expect(p.sections[0]?.dependencies).toEqual([
      { name: 'base', range: '', field: 'build-depends' },
      { name: 'containers', range: '>=0.6', field: 'build-depends' },
      { name: 'mtl', range: '^>=2.3', field: 'build-depends' },
    ]);
  });
  it('version sets survive the comma split', () => {
    const c = 'name: x\nversion: 1\nlibrary\n  build-depends: a == { 1.2, 1.3 }, b ^>= { 2.0, 3.0 }\n';
    expect(parseCabalFile('x.cabal', c).map((d) => `${d.name} ${d.constraint}`)).toEqual(['a == { 1.2, 1.3 }', 'b ^>= { 2.0, 3.0 }']);
  });
  it('an unreadable build-depends entry throws HackageManifestError', () => {
    expect(() => parseCabalFile('x.cabal', 'name: x\nlibrary\n  build-depends: ../evil\n')).toThrow(HackageManifestError);
  });
  it('is deterministic', () => {
    expect(JSON.stringify(decls())).toBe(JSON.stringify(decls()));
  });
});

describe('parseManifest: dispatch', () => {
  it.each([
    ['pandoc.cabal', 'cabal'], ['pandoc-cli/pandoc-cli.cabal', 'cabal'], ['cabal.project.freeze', 'freeze'],
    ['cabal.project.local.freeze', 'freeze'], ['cabal.config', 'freeze'], ['stack.yaml.lock', 'stack-lock'],
    ['cabal.project', null], ['stack.yaml', null], ['package.yaml', null],
  ])('%s -> %s', (p, kind) => {
    expect(hackageManifestKind(p.slice(p.lastIndexOf('/') + 1))).toBe(kind);
  });
  it('throws for unsupported files', () => {
    expect(() => adapter().parseManifest('stack.yaml', '')).toThrow(/unsupported manifest/);
  });
});
