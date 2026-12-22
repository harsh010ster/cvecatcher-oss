import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, RangeEvent } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LODASH } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  isPubDevUrl, parsePubListing, parsePubspecLock, parsePubspecLockAll, parsePubspecYaml, PUB_API_ACCEPT, PUB_USER_AGENT,
  PubAdapter, PubManifestError, pubSdkCoverageGap, pubSdkPins, readPubspecLock,
} from '../../src/pub/index.js';
import { RegistryResponseError } from '../../src/maven/index.js';
// The real pub scheme (WP-51 owns both files). Imported by path: @cvecatcher/ecosystems does not depend on
// @cvecatcher/matching, and the shared package.json is not in this work package's paths.
import { PubVersionScheme } from '../../../matching/src/schemes/pub.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const NOW = '2026-11-28T00:00:00Z';
const P = 'https://pub.dev/api/packages';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const scheme = new PubVersionScheme();

/** Real pub.dev listings (2026-11-28), trimmed to version / retracted / published. */
const API: Recordings = {
  [`GET ${P}/http`]: { body: fx('api-http.json') },
  [`GET ${P}/archive`]: { body: fx('api-archive.json') },
  [`GET ${P}/shared_preferences_android`]: { body: fx('api-shared_preferences_android.json') },
  [`GET ${P}/no_such_package_xyz`]: { status: 404, body: '' },
  [`GET ${P}/boom`]: { status: 503, body: '' },
  [`GET ${P}/garbled`]: { body: '<html>' },
};
const adapter = (rec: Recordings = API) => new PubAdapter({ http: new RecordedHttpClient(rec), scheme });

const pubAdv = (id: string, pkg: string, events: RangeEvent[], aliases: string[] = [], versions?: string[]): Advisory => ({
  ...ADV_LODASH, id, aliases, kev: undefined, epss: undefined, cvss: [],
  affected: [{ ecosystem: 'pub', packageName: pkg, ranges: [{ type: 'ECOSYSTEM', events }], ...(versions ? { versions } : {}), origin: id }],
});
// The dogfood acceptance advisories (OSV Pub dump, 2026-11-28).
const HTTP = pubAdv('GHSA-4rgh-jx4f-qfcq', 'http', [{ introduced: '0' }, { fixed: '0.13.3' }], ['CVE-2020-35669']);
const ARCHIVE_1 = pubAdv('GHSA-9v85-q87q-g4vg', 'archive', [{ introduced: '0' }, { fixed: '3.3.8' }], ['CVE-2023-39139']);
const ARCHIVE_2 = pubAdv('GHSA-r285-q736-9v95', 'archive', [{ introduced: '0' }, { fixed: '3.3.8' }], ['CVE-2023-39137']);
const SPA = pubAdv('GHSA-3hpf-ff72-j67p', 'shared_preferences_android', [{ introduced: '2.3.3' }, { fixed: '2.3.4' }], [], ['2.3.3']);

ecosystemAdapterConformance('pub (recorded pub.dev: http)', () => adapter(), {
  packageName: 'http', vulnerable: '0.13.2', expectedFix: '0.13.3', advisory: HTTP,
});
ecosystemAdapterConformance('pub (recorded pub.dev: archive)', () => adapter(), {
  packageName: 'archive', vulnerable: '3.3.7', expectedFix: '3.3.8', advisory: ARCHIVE_1,
});
ecosystemAdapterConformance('pub (recorded pub.dev: shared_preferences_android)', () => adapter(), {
  packageName: 'shared_preferences_android', vulnerable: '2.3.3', expectedFix: '2.3.4', advisory: SPA,
});

describe('PubAdapter.listVersions', () => {
  it('lists every version with publish time, retracted versions flagged yanked, in listing order', async () => {
    const http = new RecordedHttpClient(API);
    const versions = await new PubAdapter({ http, scheme }).listVersions('shared_preferences_android');
    expect(versions).toHaveLength(59);
    expect(versions.filter((v) => v.yanked).map((v) => v.version)).toEqual(['2.1.1']);
    expect(versions.every((v) => typeof v.publishedAt === 'string')).toBe(true);
    expect(http.requests).toEqual([`GET ${P}/shared_preferences_android`]);
    const httpPkg = await adapter().listVersions('http');
    expect(httpPkg).toHaveLength(130);
    expect(httpPkg.map((v) => v.version)).toContain('0.11.3+17');
  });
  it('sends the v2 Accept header and a generic User-Agent, and no credentials', async () => {
    const seen: Record<string, string>[] = [];
    const http = { request: async (r: { headers?: Record<string, string> }) => { seen.push(r.headers ?? {}); return { status: 200, headers: {}, body: new TextEncoder().encode('{"versions":[]}') }; } };
    await new PubAdapter({ http, scheme }).listVersions('path');
    expect(seen).toEqual([{ accept: PUB_API_ACCEPT, 'user-agent': PUB_USER_AGENT }]);
  });
  it('returns [] for unknown packages; throws RegistryResponseError on server errors and unreadable bodies', async () => {
    const a = adapter();
    expect(await a.listVersions('no_such_package_xyz')).toEqual([]);
    await expect(a.listVersions('boom')).rejects.toBeInstanceOf(RegistryResponseError);
    await expect(a.listVersions('garbled')).rejects.toBeInstanceOf(RegistryResponseError);
  });
  it('rejects names that are not Dart package names (no path traversal)', async () => {
    for (const n of ['', '../etc', 'a/b', 'a b', '1abc', 'a-b', 'é', 'http?x=1']) await expect(adapter().listVersions(n)).rejects.toThrow(/invalid package name/);
  });
  it('honours hostedUrl (a mirror or private pub server), tolerates malformed and duplicate entries', async () => {
    const http = new RecordedHttpClient({
      'GET https://pub.internal/repo/api/packages/foo': { body: JSON.stringify({ name: 'foo', versions: [{ version: '1.0.0' }, { version: 7 }, null, { version: '1.0.0' }, { version: '1.0.1', retracted: false, published: '2026-01-01T00:00:00Z' }] }) },
    });
    const a = new PubAdapter({ http, scheme, hostedUrl: 'https://pub.internal/repo/' });
    expect(await a.listVersions('foo')).toEqual([{ version: '1.0.0' }, { version: '1.0.1', publishedAt: '2026-01-01T00:00:00Z' }]);
    expect(await a.releaseNotes('foo', '1.0.0', '1.0.1')).toBe('');
    expect(parsePubListing(null)).toEqual([]);
    expect(parsePubListing({ versions: 'x' })).toEqual([]);
  });
});

describe('PubAdapter.minimalSafeUpgrade', () => {
  const base = { otherAdvisories: [] as Advisory[], now: NOW };
  it('http 0.13.2 -> 0.13.3 (patch); archive 3.3.7 -> 3.3.8 clearing both advisories; inside the caret', async () => {
    const a = adapter();
    const http = await a.minimalSafeUpgrade({ ...base, packageName: 'http', currentVersion: '0.13.2', constraint: '^0.13.0', advisory: HTTP });
    expect(http).toMatchObject({ targetVersion: '0.13.3', bump: 'patch', withinConstraint: true, remainingAdvisories: [], foundAt: NOW });
    const arc = await a.minimalSafeUpgrade({ ...base, packageName: 'archive', currentVersion: '3.3.7', constraint: '^3.3.0', advisory: ARCHIVE_1, otherAdvisories: [ARCHIVE_2] });
    expect(arc).toMatchObject({ targetVersion: '3.3.8', bump: 'patch', withinConstraint: true, remainingAdvisories: [] });
  });
  it('an old 0.x http outside its caret is a major bump (0.12.2 -> 0.13.3 leaves ^0.12.0)', async () => {
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'http', currentVersion: '0.12.2', constraint: '^0.12.0', advisory: HTTP });
    expect(fix).toMatchObject({ targetVersion: '0.13.3', bump: 'major', withinConstraint: false });
  });
  it('orders "+N" builds as releases (http 0.11.3+16 -> 0.11.3+17 when +17 fixes it)', async () => {
    const adv = pubAdv('X-BUILD', 'http', [{ introduced: '0' }, { fixed: '0.11.3+17' }]);
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'http', currentVersion: '0.11.3+16', advisory: adv });
    expect(fix).toMatchObject({ targetVersion: '0.11.3+17', bump: 'patch' });
  });
  it('skips retracted versions (shared_preferences_android 2.1.1 is retracted)', async () => {
    const adv = pubAdv('X-1', 'shared_preferences_android', [{ introduced: '0' }, { fixed: '2.1.1' }]);
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'shared_preferences_android', currentVersion: '2.1.0', advisory: adv });
    expect(fix?.targetVersion).toBe('2.1.2');
    expect(fix?.fixedVersions).not.toContain('2.1.1');
  });
  it('prefers a version without remaining advisories', async () => {
    const early = pubAdv('X-early', 'archive', [{ introduced: '0' }, { fixed: '3.3.0' }]);
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'archive', currentVersion: '3.2.2', constraint: '^3.2.0', advisory: early, otherAdvisories: [ARCHIVE_2] });
    expect(fix).toMatchObject({ targetVersion: '3.3.8', remainingAdvisories: [], withinConstraint: true });
  });
  it('does not propose pre-releases for a stable current version, unless only a pre-release fixes it', async () => {
    const http = new RecordedHttpClient({ [`GET ${P}/demo`]: { body: JSON.stringify({ versions: ['1.0.0', '1.1.0-dev.1', '1.1.0', '2.0.0-dev.1'].map((version) => ({ version })) }) } });
    const a = new PubAdapter({ http, scheme });
    const stable = await a.minimalSafeUpgrade({ ...base, packageName: 'demo', currentVersion: '1.0.0', advisory: pubAdv('D-1', 'demo', [{ introduced: '0' }, { fixed: '1.1.0-dev.1' }]) });
    expect(stable?.targetVersion).toBe('1.1.0');
    const onlyPre = await a.minimalSafeUpgrade({ ...base, packageName: 'demo', currentVersion: '1.1.0', advisory: pubAdv('D-2', 'demo', [{ introduced: '0' }, { fixed: '2.0.0-dev.1' }]) });
    expect(onlyPre?.targetVersion).toBe('2.0.0-dev.1');
  });
  it('returns null when no fix is published; ignores ranges of other ecosystems', async () => {
    const none = pubAdv('X-none', 'http', [{ introduced: '0' }]);
    expect(await adapter().minimalSafeUpgrade({ ...base, packageName: 'http', currentVersion: '1.6.0', advisory: none })).toBeNull();
    const multi: Advisory = { ...HTTP, affected: [...HTTP.affected, { ecosystem: 'npm', packageName: 'http', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] };
    expect((await adapter().minimalSafeUpgrade({ ...base, packageName: 'http', currentVersion: '0.13.2', advisory: multi }))?.targetVersion).toBe('0.13.3');
  });
});

describe('parseLockfile: immich mobile/pubspec.lock (dogfood acceptance)', () => {
  const all = adapter().parseLockfile('mobile/pubspec.lock', fx('immich.pubspec.lock'));
  it('emits all 258 packages with their locked version (osv-scanner: 258)', () => {
    expect(all).toHaveLength(258);
    expect(new Set(all.map((d) => d.name)).size).toBe(258);
    expect(all.every((d) => d.resolved !== undefined && d.manifestPath === 'mobile/pubspec.lock')).toBe(true);
  });
  it('breakdown by source: 242 hosted pub.dev, 5 git, 3 path, 8 sdk; only the 242 are matchable', () => {
    const by = (s: string) => all.filter((d) => d.source === s);
    expect([by('hosted').length, by('git').length, by('path').length, by('sdk').length]).toEqual([242, 5, 3, 8]);
    expect(all.filter((d) => !d.nonRegistry).length).toBe(242);
    expect(by('hosted').every((d) => !d.nonRegistry && d.constraint === d.resolved)).toBe(true);
  });
  it('breakdown by dependency: 66 direct main, 13 direct dev, 2 overridden, 177 transitive', () => {
    expect(all.filter((d) => d.direct && d.scope === 'runtime').length).toBe(68);
    expect(all.filter((d) => d.direct && d.scope === 'development').length).toBe(13);
    expect(all.filter((d) => !d.direct).length).toBe(177);
    expect(all.filter((d) => !d.direct).every((d) => d.scope === undefined)).toBe(true);
  });
  it('the three advisory packages are present at clean versions', () => {
    const v = Object.fromEntries(all.map((d) => [d.name, d.resolved]));
    expect([v.archive, v.http, v.shared_preferences_android]).toEqual(['4.0.9', '1.6.0', '2.4.25']);
    for (const [name, adv] of [['archive', ARCHIVE_1], ['http', HTTP], ['shared_preferences_android', SPA]] as const) {
      expect(scheme.isAffected(v[name]!, adv.affected[0]!), name).toBe(false);
    }
  });
  it('git, path and sdk packages are flagged nonRegistry with a descriptive constraint', () => {
    const d = Object.fromEntries(all.map((x) => [x.name, x]));
    expect(d.cupertino_http).toMatchObject({ resolved: '3.0.0-wip', nonRegistry: true, direct: true, scope: 'runtime', source: 'git',
      constraint: 'git:https://github.com/mertalev/http#58b03c756b81d16b3975a8ae4b91d25360123bb5:pkgs/cupertino_http' });
    expect(d.objective_c).toMatchObject({ direct: true, scope: 'runtime', nonRegistry: true, source: 'git' }); // direct overridden
    expect(d.native_core).toMatchObject({ constraint: 'path:../native/native_core', nonRegistry: true, source: 'path', resolved: '0.0.0' });
    expect(d.flutter).toMatchObject({ constraint: 'sdk:flutter', resolved: '0.0.0', nonRegistry: true, source: 'sdk', direct: true, scope: 'runtime' });
    expect(d.flutter_test).toMatchObject({ constraint: 'sdk:flutter', direct: true, scope: 'development' });
    expect(d.sky_engine).toMatchObject({ source: 'sdk', direct: false });
  });
  it('parseManifest drops `resolved` on non-registry packages, so no reconcile mode can match them', () => {
    const decls = adapter().parseManifest('mobile/pubspec.lock', fx('immich.pubspec.lock'));
    expect(decls).toHaveLength(258);
    expect(decls.filter((d) => d.resolved !== undefined)).toHaveLength(242);
    expect(decls.find((d) => d.name === 'flutter')).not.toHaveProperty('resolved');
  });
  it('packages/ui/pubspec.lock: 24 packages, all at the same versions as the app lockfile', () => {
    const ui = parsePubspecLockAll('mobile/packages/ui/pubspec.lock', fx('immich-ui.pubspec.lock'));
    expect(ui).toHaveLength(24);
    const app = new Map(all.map((d) => [d.name, d.resolved]));
    expect(ui.filter((d) => d.source === 'hosted').every((d) => app.get(d.name) === d.resolved)).toBe(true);
  });
  it('reports the SDK pins as a coverage gap instead of matching them', () => {
    expect(pubSdkPins('mobile/pubspec.lock', fx('immich.pubspec.lock'))).toEqual({
      packages: ['flutter', 'flutter_driver', 'flutter_localizations', 'flutter_test', 'flutter_web_plugins', 'fuchsia_remote_debug_protocol', 'integration_test', 'sky_engine'],
      sdks: { dart: '>=3.13.0 <4.0.0', flutter: '3.47.9' },
    });
    expect(pubSdkCoverageGap('mobile/pubspec.lock', fx('immich.pubspec.lock')))
      .toBe('mobile/pubspec.lock: SDK Dart >=3.13.0 <4.0.0, Flutter 3.47.9 (8 sdk packages) not checked: no advisory source for the Dart/Flutter SDK');
    expect(pubSdkCoverageGap('x/pubspec.lock', 'packages: {}\n')).toBeUndefined();
  });
  it('is deterministic and sorted', () => {
    const again = adapter().parseLockfile('mobile/pubspec.lock', fx('immich.pubspec.lock'));
    expect(JSON.stringify(again)).toBe(JSON.stringify(all));
    expect(all.map((d) => d.name)).toEqual([...all.map((d) => d.name)].sort());
  });
});

describe('pubspec.lock: shapes', () => {
  const lock = [
    'packages:',
    '  http:', '    dependency: "direct main"', '    description:', '      name: http', '      sha256: "aa"', '      url: "https://pub.dev"', '    source: hosted', '    version: "0.13.2"',
    '  archive:', '    dependency: transitive', '    description:', '      name: archive', '      url: "https://pub.dartlang.org"', '    source: hosted', '    version: "3.3.7"',
    '  shared_preferences_android:', '    dependency: transitive', '    description:', '      name: shared_preferences_android', '      url: "https://pub.flutter-io.cn"', '    source: hosted', '    version: "2.3.3"',
    '  internal_kit:', '    dependency: "direct main"', '    description:', '      name: internal_kit', '      url: "https://dart.internal.example"', '    source: hosted', '    version: "1.0.0"',
    '  old_style:', '    dependency: "direct dev"', '    description:', '      name: old_style', '    source: hosted', '    version: "0.1.0"',
    '  no_version:', '    dependency: transitive', '    source: hosted',
    'sdks:', '  dart: ">=2.12.0 <3.0.0"',
  ].join('\n');
  it('pub.dev, its legacy host and mirror are registry packages; a private host is not', () => {
    const d = Object.fromEntries(parsePubspecLockAll('pubspec.lock', lock).map((x) => [x.name, x]));
    expect(Object.keys(d)).toEqual(['archive', 'http', 'internal_kit', 'old_style', 'shared_preferences_android']);
    expect(d.http).toEqual({ name: 'http', constraint: '0.13.2', resolved: '0.13.2', direct: true, manifestPath: 'pubspec.lock', scope: 'runtime', source: 'hosted' });
    expect(d.archive!.nonRegistry).toBeUndefined();
    expect(d.shared_preferences_android!.nonRegistry).toBeUndefined();
    expect(d.old_style).toMatchObject({ scope: 'development', direct: true });
    expect(d.old_style!.nonRegistry).toBeUndefined();
    expect(d.internal_kit).toMatchObject({ nonRegistry: true, constraint: 'hosted:https://dart.internal.example' });
  });
  it('the synthetic acceptance lockfile gives exactly the four advisories (via the scheme)', () => {
    const decls = parsePubspecLock('pubspec.lock', lock).filter((x) => x.resolved);
    const found = decls.flatMap((x) => [HTTP, ARCHIVE_1, ARCHIVE_2, SPA]
      .filter((a) => a.affected.some((r) => r.packageName === x.name && scheme.isAffected(x.resolved!, r))).map((a) => a.id)).sort();
    expect(found).toEqual(['GHSA-3hpf-ff72-j67p', 'GHSA-4rgh-jx4f-qfcq', 'GHSA-9v85-q87q-g4vg', 'GHSA-r285-q736-9v95']);
  });
  it('publicHosts option and isPubDevUrl', () => {
    const d = parsePubspecLockAll('pubspec.lock', lock, { publicHosts: ['pub.dev', 'dart.internal.example'] });
    expect(d.find((x) => x.name === 'internal_kit')!.nonRegistry).toBeUndefined();
    expect(d.find((x) => x.name === 'archive')!.nonRegistry).toBe(true);
    expect(isPubDevUrl(undefined)).toBe(true);
    expect(isPubDevUrl('https://pub.dev/')).toBe(true);
    expect(isPubDevUrl('https://PUB.dev')).toBe(true);
    expect(isPubDevUrl('https://pub.dev/private')).toBe(false);
    expect(isPubDevUrl('https://pub.dev.evil.example')).toBe(false);
    expect(isPubDevUrl('not a url')).toBe(false);
  });
  it('empty, header-only and invalid lockfiles', () => {
    expect(parsePubspecLockAll('pubspec.lock', '')).toEqual([]);
    expect(parsePubspecLockAll('pubspec.lock', '# Generated by pub\npackages: {}\nsdks:\n  dart: ">=3.0.0 <4.0.0"\n')).toEqual([]);
    expect(readPubspecLock('pubspec.lock', 'sdks:\n  dart: "3.0.0"\n')).toEqual({ packages: [], sdks: { dart: '3.0.0' } });
    expect(() => parsePubspecLockAll('x/pubspec.lock', 'packages: [1, 2]')).toThrow(PubManifestError);
    expect(() => parsePubspecLockAll('x/pubspec.lock', '- a\n- b\n')).toThrow(PubManifestError);
    expect(() => parsePubspecLockAll('x/pubspec.lock', 'packages:\n  a: {\n')).toThrow(/x\/pubspec.lock: invalid YAML/);
  });
  it('the adapter routes by file name and rejects other files', () => {
    const a = adapter();
    expect(a.parseManifest('sub/pubspec.lock', lock)).toEqual(parsePubspecLock('sub/pubspec.lock', lock));
    expect(() => a.parseManifest('pubspec.lock.bak', '')).toThrow(/unsupported manifest/);
    expect([...a.lockfileNames]).toEqual(['pubspec.lock']);
  });
});

describe('parseManifest: pubspec.yaml', () => {
  const lock = { path: 'mobile/pubspec.lock', content: fx('immich.pubspec.lock') };
  it('reads dependencies, dev_dependencies and dependency_overrides with their scope (immich)', () => {
    const decls = parsePubspecYaml('mobile/pubspec.yaml', fx('immich.pubspec.yaml'));
    const d = Object.fromEntries(decls.map((x) => [`${x.name}|${x.constraint}`, x]));
    expect(decls.every((x) => x.direct && x.manifestPath === 'mobile/pubspec.yaml' && x.resolved === undefined)).toBe(true);
    expect(d['http|^1.6.0']).toMatchObject({ scope: 'runtime', source: 'hosted' });
    expect(d['drift_sqlite_async|0.3.1']).toMatchObject({ scope: 'runtime' });
    expect(d['flutter_hooks|^0.21.3+1']).toBeDefined();
    expect(d['mocktail|^1.0.5']).toMatchObject({ scope: 'development' });
    expect(d['bonsoir|^5.1.11']).toMatchObject({ scope: 'runtime' });
    expect(d['flutter|sdk:flutter']).toMatchObject({ nonRegistry: true, source: 'sdk', scope: 'runtime' });
    expect(d['flutter_test|sdk:flutter']).toMatchObject({ nonRegistry: true, scope: 'development' });
    expect(d['immich_ui|path:./packages/ui']).toMatchObject({ nonRegistry: true, source: 'path' });
    expect(d['ok_http|git:https://github.com/mertalev/http#4af3095d842cf8604ab25c72613ce79ea44fbf2a:pkgs/ok_http/']).toMatchObject({ nonRegistry: true, source: 'git' });
    expect(d['objective_c|git:https://github.com/mertalev/native#2915556701f4734a784222f290a82adb1b101682:pkgs/objective_c/']).toMatchObject({ scope: 'runtime' });
    expect(decls).toHaveLength(81);
    expect(decls.filter((x) => !x.nonRegistry).length).toBe(70);
    // Every registry constraint is valid pub syntax.
    for (const x of decls.filter((y) => !y.nonRegistry)) expect(() => scheme.satisfies('1.0.0', x.constraint), x.constraint).not.toThrow();
  });
  it('fills resolved from pubspec.lock for pub.dev packages only, and the lock satisfies each constraint', () => {
    const decls = adapter().parseManifest('mobile/pubspec.yaml', fx('immich.pubspec.yaml'), lock);
    const registry = decls.filter((x) => !(x as { nonRegistry?: boolean }).nonRegistry);
    expect(registry.every((x) => x.resolved !== undefined)).toBe(true);
    expect(decls.filter((x) => (x as { nonRegistry?: boolean }).nonRegistry).every((x) => x.resolved === undefined)).toBe(true);
    for (const x of registry) expect(scheme.satisfies(x.resolved!, x.constraint), `${x.name} ${x.resolved} ${x.constraint}`).toBe(true);
    expect(decls.find((x) => x.name === 'http')!.resolved).toBe('1.6.0');
  });
  it('spec shapes: bare (any), version maps, hosted (url string, {name,url}, bare name), private hosts', () => {
    const yaml = [
      'name: app',
      'dependencies:',
      '  bare:',
      '  num: 1',
      '  mapped: { version: ">=1.0.0 <2.0.0" }',
      '  mapped_any: {}',
      '  mirror: { hosted: https://pub.flutter-io.cn, version: ^1.0.0 }',
      '  old_hosted: { hosted: { name: old_hosted, url: "https://pub.dartlang.org" }, version: ^2.0.0 }',
      '  name_only: { hosted: name_only, version: ^3.0.0 }',
      '  private: { hosted: "https://dart.internal.example", version: ^1.0.0 }',
      '  gitstr: { git: "https://example.com/x.git" }',
      'dev_dependencies:',
      '  bare: any',
      'dependency_overrides:',
      '  bare:',
    ].join('\n');
    const d = parsePubspecYaml('pubspec.yaml', yaml);
    expect(d.map((x) => [x.name, x.constraint, x.scope, x.nonRegistry ?? false])).toEqual([
      ['bare', 'any', 'runtime', false],
      ['gitstr', 'git:https://example.com/x.git', 'runtime', true],
      ['mapped', '>=1.0.0 <2.0.0', 'runtime', false],
      ['mapped_any', 'any', 'runtime', false],
      ['mirror', '^1.0.0', 'runtime', false],
      ['name_only', '^3.0.0', 'runtime', false],
      ['num', '1', 'runtime', false],
      ['old_hosted', '^2.0.0', 'runtime', false],
      ['private', 'hosted:https://dart.internal.example', 'runtime', true],
    ]);
  });
  it('a pubspec without dependencies declares nothing; invalid YAML throws with the path', () => {
    expect(parsePubspecYaml('native/native_core/pubspec.yaml', 'name: native_core\nenvironment:\n  sdk: ^3.0.0\n')).toEqual([]);
    expect(parsePubspecYaml('pubspec.yaml', '')).toEqual([]);
    expect(() => parsePubspecYaml('x/pubspec.yaml', 'dependencies: [\n')).toThrow(PubManifestError);
    expect(() => parsePubspecYaml('x/pubspec.yaml', 'just a string')).toThrow(PubManifestError);
  });
  it('is deterministic', () => {
    const a = parsePubspecYaml('m/pubspec.yaml', fx('immich.pubspec.yaml'), lock);
    const b = parsePubspecYaml('m/pubspec.yaml', fx('immich.pubspec.yaml'), lock);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});
