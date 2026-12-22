import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LOG4J, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
// The composer VersionScheme is part of this work package (packages/matching/src/schemes/composer.ts). The ecosystems
// package has no dependency on @cvecatcher/matching, so the tests import the file directly; production code injects it.
import { ComposerVersionScheme } from '../../../matching/src/schemes/composer.js';
import {
  ComposerAdapter, composerDevPackages, expandComposerMetadata, isComposerBranchVersion, isComposerPrerelease,
  normalizeComposerName, parseComposerManifest,
} from '../../src/composer/index.js';
import { ManifestParseError, RegistryError } from '../../src/npm/index.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const NOW = '2026-01-01T00:00:00Z';
const P2 = 'https://repo.packagist.org/p2';
const GH = 'https://api.github.com';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];

const REC: Recordings = {
  [`GET ${P2}/mtdowling/jmespath.php.json`]: { body: fx('p2_mtdowling_jmespath.php.json') },
  [`GET ${P2}/laravel/framework.json`]: { body: fx('p2_laravel_framework.json') },
  [`GET ${P2}/swiftmailer/swiftmailer.json`]: { body: fx('p2_swiftmailer_swiftmailer.json') },
  [`GET ${P2}/web-token/jwt-library.json`]: { body: fx('p2_web-token_jwt-library.json') },
  [`GET ${P2}/acme/missing.json`]: { status: 404, body: '' },
  [`GET ${P2}/acme/broken.json`]: { status: 502, body: '' },
  [`GET ${GH}/repos/jmespath/jmespath.php/releases?per_page=100&page=1`]: { body: fx('jmespath.releases.json') },
};

const scheme = new ComposerVersionScheme();
const adapter = (rec: Recordings = REC) => new ComposerAdapter({ http: new RecordedHttpClient(rec), scheme });

const composerAdv = (id: string, pkg: string, events: AffectedRange['ranges'][number]['events'][], aliases: string[] = []): Advisory => ({
  ...ADV_LOG4J, id, aliases, kev: undefined, epss: undefined, sources: ['osv'],
  affected: events.map((ev) => ({ ecosystem: 'composer' as const, packageName: pkg, ranges: [{ type: 'ECOSYSTEM' as const, events: ev }] })),
});

/** GHSA-pcw8-m77r-2528 (monica dogfood top finding): jmespath.php < 2.9.1. */
const JMESPATH = composerAdv('GHSA-pcw8-m77r-2528', 'mtdowling/jmespath.php', [[{ introduced: '0' }, { fixed: '2.9.1' }]]);
/** GHSA-gv7v-rgg6-548h / CVE-2024-52301: laravel/framework, fixed per line (OSV spelling, no "v"). */
const LARAVEL_ENV = composerAdv('GHSA-gv7v-rgg6-548h', 'laravel/framework', [
  [{ introduced: '0' }, { fixed: '6.20.45' }], [{ introduced: '7.0.0' }, { fixed: '7.30.7' }], [{ introduced: '8.0.0' }, { fixed: '8.83.28' }],
  [{ introduced: '9.0.0' }, { fixed: '9.52.17' }], [{ introduced: '10.0.0' }, { fixed: '10.48.23' }],
], ['CVE-2024-52301']);
/** GHSA-f9x3-7vq9-cph6: no fix on the 9.x line, first fix 10.50.4. */
const LARAVEL_TOKENGUARD = composerAdv('GHSA-f9x3-7vq9-cph6', 'laravel/framework', [[{ introduced: '0' }, { fixed: '10.50.4' }]]);
/** A second advisory that also affects 9.52.17 .. 9.52.19, to exercise "no remaining advisories". */
const LARAVEL_OTHER = composerAdv('GHSA-test-9520', 'Laravel/Framework', [[{ introduced: '9.52.17' }, { fixed: '9.52.20' }]]);

ecosystemAdapterConformance('composer (recorded repo.packagist.org)', () => adapter(), {
  packageName: 'mtdowling/jmespath.php', vulnerable: '2.7.0', expectedFix: '2.9.1', advisory: JMESPATH,
});
ecosystemAdapterConformance('composer (v-prefixed registry versions)', () => adapter(), {
  packageName: 'laravel/framework', vulnerable: 'v9.52.16', expectedFix: 'v9.52.17', advisory: LARAVEL_ENV,
});

describe('expandComposerMetadata (MetadataMinifier::expand)', () => {
  it('inherits keys from the previous entry and drops "__unset" ones', () => {
    const out = expandComposerMetadata([
      { name: 'a/b', version: '2.0.0', time: 't2', require: { php: '>=8' }, abandoned: 'c/d' },
      { version: '1.0.0', time: 't1', abandoned: '__unset' },
      { version: '0.9.0', require: '__unset' },
    ], true);
    expect(out).toEqual([
      { name: 'a/b', version: '2.0.0', time: 't2', require: { php: '>=8' }, abandoned: 'c/d' },
      { name: 'a/b', version: '1.0.0', time: 't1', require: { php: '>=8' } },
      { name: 'a/b', version: '0.9.0', time: 't1' },
    ]);
  });
  it('passes non-minified documents through and ignores non-objects', () => {
    expect(expandComposerMetadata([{ version: '1.0.0' }, 'x', null, { time: 't' }], false)).toEqual([{ version: '1.0.0' }, { time: 't' }]);
  });
});

describe('ComposerAdapter.listVersions', () => {
  it('lists tagged releases ascending with ISO publish times, keeping the "v" spelling', async () => {
    const http = new RecordedHttpClient(REC);
    const versions = await new ComposerAdapter({ http, scheme }).listVersions('Laravel/Framework');
    expect(http.requests).toEqual([`GET ${P2}/laravel/framework.json`]); // lower-cased; the ~dev document is never fetched
    expect(versions).toHaveLength(62);
    expect(versions[0]).toEqual({ version: 'v9.52.0', publishedAt: expect.stringMatching(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.000Z$/) });
    expect(versions.at(-1)?.version).toBe('v10.50.5');
    // 9.52.x sorts before 10.48.x, and 10.48.9 before 10.48.10 (not lexical)
    const idx = (v: string) => versions.findIndex((x) => x.version === v);
    expect(idx('v9.52.24')).toBeLessThan(idx('v10.48.0'));
    expect(idx('v10.48.9')).toBeLessThan(idx('v10.48.10'));
    expect(versions.every((v) => !v.deprecated && !v.yanked)).toBe(true);
  });
  it('expands minified entries (every version gets its own time)', async () => {
    const versions = await adapter().listVersions('mtdowling/jmespath.php');
    expect(versions.map((v) => v.version)).toEqual([
      '0.1.0', '0.2.0', '0.3.0', '0.4.0', '1.0.0', '1.1.0', '1.1.1', '2.0.0', '2.1.0', '2.2.0', '2.3.0', '2.4.0',
      '2.5.0', '2.6.0', '2.6.1', '2.7.0', '2.8.0', '2.9.0', '2.9.1', '2.9.2', '2.9.3', '2.9.4', '2.10.0',
    ]);
    expect(new Set(versions.map((v) => v.publishedAt)).size).toBe(23);
  });
  it('mixes "v4.1.8" and "4.1.7" spellings in one order', async () => {
    const versions = (await adapter().listVersions('swiftmailer/swiftmailer')).map((v) => v.version);
    expect(versions.slice(0, 7)).toEqual(['4.1.3', '4.1.4', '4.1.5', '4.1.6', '4.1.7', 'v4.1.8', 'v4.2.0']);
  });
  it('marks every version of an abandoned package deprecated and reports the replacement', async () => {
    const a = adapter();
    const versions = await a.listVersions('swiftmailer/swiftmailer');
    expect(versions.length).toBe(50);
    expect(versions.every((v) => v.deprecated === true)).toBe(true);
    expect(await a.abandoned('swiftmailer/swiftmailer')).toBe('symfony/mailer');
    expect(await a.abandoned('laravel/framework')).toBe(false);
  });
  it('skips branch versions served in the main document', async () => {
    const rec: Recordings = {
      [`GET ${P2}/acme/lib.json`]: { body: { minified: 'composer/2.0', packages: { 'acme/lib': [
        { name: 'acme/lib', version: 'dev-main', time: '2026-01-02T00:00:00+00:00' }, { version: '2.x-dev' }, { version: '1.1.0' },
        { version: '1.1.0-RC1' }, { version: '1.0.0' }, { version: '1.0.0' },
      ] } } },
    };
    expect((await adapter(rec).listVersions('acme/lib')).map((v) => v.version)).toEqual(['1.0.0', '1.1.0-RC1', '1.1.0']);
  });
  it('returns [] for unknown packages, platform packages and malformed names without a request', async () => {
    const http = new RecordedHttpClient(REC);
    const a = new ComposerAdapter({ http, scheme });
    expect(await a.listVersions('acme/missing')).toEqual([]);
    expect(await a.listVersions('php')).toEqual([]);
    expect(await a.listVersions('ext-json')).toEqual([]);
    expect(await a.listVersions('../../etc/passwd')).toEqual([]);
    expect(http.requests).toEqual([`GET ${P2}/acme/missing.json`]);
  });
  it('throws RegistryError on a 5xx (Temporal retries it)', async () => {
    await expect(adapter().listVersions('acme/broken')).rejects.toBeInstanceOf(RegistryError);
  });
  it('honours a custom repository URL (Private Packagist / mirror) and its headers', async () => {
    const http = new RecordedHttpClient({ 'GET https://mirror.example/p2/mtdowling/jmespath.php.json': { body: fx('p2_mtdowling_jmespath.php.json') } });
    const a = new ComposerAdapter({ http, scheme, repoUrl: 'https://mirror.example/', repoHeaders: { authorization: 'Bearer x' } });
    expect(await a.listVersions('mtdowling/jmespath.php')).toHaveLength(23);
  });
});

describe('ComposerAdapter.minimalSafeUpgrade', () => {
  const base = { otherAdvisories: [] as Advisory[], now: NOW };
  it('finds the minimal fix on the same line, in the registry spelling', async () => {
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'laravel/framework', currentVersion: 'v9.52.16', advisory: LARAVEL_ENV, constraint: '^9.19' });
    expect(fix).toMatchObject({ currentVersion: 'v9.52.16', targetVersion: 'v9.52.17', bump: 'patch', withinConstraint: true, remainingAdvisories: [], foundAt: NOW });
    expect(fix?.fixedVersions[0]).toBe('v9.52.17');
    expect(fix?.fixedVersions).not.toContain('v10.48.22'); // affected by the 10.x range
  });
  it('accepts the OSV spelling of the current version too', async () => {
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'laravel/framework', currentVersion: '9.52.16', advisory: LARAVEL_ENV });
    expect(fix?.targetVersion).toBe('v9.52.17');
  });
  it('skips fixed versions that other advisories still affect', async () => {
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'laravel/framework', currentVersion: 'v9.52.16', advisory: LARAVEL_ENV, otherAdvisories: [LARAVEL_OTHER] });
    expect(fix?.targetVersion).toBe('v9.52.20');
    expect(fix?.remainingAdvisories).toEqual([]);
  });
  it('"no fix on this major": the fix is a major bump outside the ^9 constraint', async () => {
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'laravel/framework', currentVersion: 'v9.52.16', advisory: LARAVEL_TOKENGUARD, constraint: '^9.19' });
    expect(fix).toMatchObject({ targetVersion: 'v10.50.4', bump: 'major', withinConstraint: false });
  });
  it('returns null when no released version is fixed', async () => {
    const never = composerAdv('GHSA-none', 'laravel/framework', [[{ introduced: '0' }]]);
    expect(await adapter().minimalSafeUpgrade({ ...base, packageName: 'laravel/framework', currentVersion: 'v9.52.16', advisory: never })).toBeNull();
  });
  it('returns null for a branch install (dev-master cannot be compared)', async () => {
    expect(await adapter().minimalSafeUpgrade({ ...base, packageName: 'laravel/framework', currentVersion: 'dev-master', advisory: LARAVEL_ENV })).toBeNull();
  });
  it('prefers stable releases over pre-releases', async () => {
    const rec: Recordings = {
      [`GET ${P2}/acme/lib.json`]: { body: { minified: 'composer/2.0', packages: { 'acme/lib': [
        { name: 'acme/lib', version: '1.1.0' }, { version: '1.1.0-RC1' }, { version: '1.0.1-beta1' }, { version: '1.0.0' },
      ] } } },
    };
    const adv = composerAdv('GHSA-acme', 'acme/lib', [[{ introduced: '0' }, { fixed: '1.0.1-beta1' }]]);
    const fix = await adapter(rec).minimalSafeUpgrade({ ...base, packageName: 'acme/lib', currentVersion: '1.0.0', advisory: adv });
    expect(fix?.targetVersion).toBe('1.1.0');
    expect(fix?.fixedVersions).toEqual(['1.1.0']);
  });
  it('ignores ranges of other ecosystems for the same name', async () => {
    const mixed: Advisory = { ...JMESPATH, affected: [...JMESPATH.affected, { ecosystem: 'npm', packageName: 'mtdowling/jmespath.php', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] };
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'mtdowling/jmespath.php', currentVersion: '2.7.0', advisory: mixed });
    expect(fix?.targetVersion).toBe('2.9.1');
  });
  it('is deterministic', async () => {
    const run = () => adapter().minimalSafeUpgrade({ ...base, packageName: 'web-token/jwt-library', currentVersion: '3.4.3', advisory: composerAdv('GHSA-3prj-6hqw-cm82', 'web-token/jwt-library', [[{ introduced: '0' }, { fixed: '3.4.10' }], [{ introduced: '4.0.0' }, { fixed: '4.1.0' }]]) });
    const [a, b] = await Promise.all([run(), run()]);
    expect(a).toEqual(b);
    expect(a?.targetVersion).toBe('3.4.10');
  });
});

describe('ComposerAdapter.releaseNotes', () => {
  it('concatenates GitHub releases in (from, to] from the source repository', async () => {
    const notes = await adapter().releaseNotes('mtdowling/jmespath.php', '2.7.0', '2.9.1');
    expect(notes).toBe('## 2.8.0\n\nAdded PHP 8.3 support.\n\n## 2.9.0\n\nDropped PHP 7.1.\n\n## 2.9.1\n\nFixed a security issue in the lexer.\n');
  });
  it('is "" for unknown packages and when Packagist fails, logging no headers', async () => {
    const logger = new RecordingLogger();
    const a = new ComposerAdapter({ http: new RecordedHttpClient(REC), scheme, logger, repoHeaders: { authorization: 'Bearer SECRET' } });
    expect(await a.releaseNotes('acme/missing', '1.0.0', '2.0.0')).toBe('');
    expect(await a.releaseNotes('acme/broken', '1.0.0', '2.0.0')).toBe('');
    expect(logger.lines.some((l) => l.msg === 'packagist metadata unavailable for release notes')).toBe(true);
    expect(JSON.stringify(logger.lines)).not.toContain('SECRET');
  });
});

describe('version helpers', () => {
  it.each(['dev-master', 'dev-feature/x', '2.x-dev', '1.0.x-dev', 'master'])('%s is a branch', (v) => expect(isComposerBranchVersion(v)).toBe(true));
  it.each(['1.0.0', 'v1.0.0', '1.0.0-dev', '1.0.0-RC1'])('%s is not a branch', (v) => expect(isComposerBranchVersion(v)).toBe(false));
  it.each([['1.0.0-RC1', true], ['v2.0.0-beta.2', true], ['1.0.0a1', true], ['1.0.0-dev', true], ['1.0.0', false], ['v1.0.0-p1', false], ['1.0.0-patch2', false], ['2.x-dev', true]] as const)(
    'isComposerPrerelease(%s) = %s', (v, r) => expect(isComposerPrerelease(v)).toBe(r));
  it('normalizeComposerName', () => {
    expect(normalizeComposerName('Laravel/Framework')).toBe('laravel/framework');
    expect(normalizeComposerName('mtdowling/jmespath.php')).toBe('mtdowling/jmespath.php');
    expect(normalizeComposerName('php')).toBeNull();
    expect(normalizeComposerName('ext-json')).toBeNull();
    expect(normalizeComposerName('a/b/c')).toBeNull();
  });
});

describe('parseComposerManifest', () => {
  it('composer.json alone: require + require-dev are direct, platform packages skipped, names lower-cased', () => {
    expect(parseComposerManifest('composer.json', fx('composer.json'))).toEqual([
      { name: 'aws/aws-sdk-php', constraint: '^3.300', direct: true, manifestPath: 'composer.json' },
      { name: 'laravel/framework', constraint: '^9.19', direct: true, manifestPath: 'composer.json' },
      { name: 'phpunit/phpunit', constraint: '^9.5.10', direct: true, manifestPath: 'composer.json' },
      { name: 'roave/security-advisories', constraint: 'dev-latest', direct: true, manifestPath: 'composer.json' },
      { name: 'werk365/etagconditionals', constraint: 'dev-master', direct: true, manifestPath: 'composer.json' },
    ]);
  });
  it('composer.json + composer.lock: direct with resolved versions, the rest transitive', () => {
    const decls = parseComposerManifest('app/composer.json', fx('composer.json'), { path: 'app/composer.lock', content: fx('composer.lock') });
    expect(decls).toEqual([
      { name: 'aws/aws-sdk-php', constraint: '^3.300', resolved: '3.305.4', direct: true, manifestPath: 'app/composer.json' },
      { name: 'guzzlehttp/guzzle', constraint: '7.8.1', resolved: '7.8.1', direct: false, manifestPath: 'app/composer.json' }, // parents disagree
      { name: 'laravel/framework', constraint: '^9.19', resolved: 'v9.52.16', direct: true, manifestPath: 'app/composer.json' },
      { name: 'mtdowling/jmespath.php', constraint: '^2.6', resolved: '2.7.0', direct: false, manifestPath: 'app/composer.json' },
      { name: 'phpunit/phpunit', constraint: '^9.5.10', resolved: '9.6.19', direct: true, manifestPath: 'app/composer.json' },
      { name: 'roave/security-advisories', constraint: 'dev-latest', resolved: 'dev-latest', direct: true, manifestPath: 'app/composer.json' },
      { name: 'symfony/http-foundation', constraint: '^6.2', resolved: 'v6.4.7', direct: false, manifestPath: 'app/composer.json' },
      { name: 'werk365/etagconditionals', constraint: 'dev-master', resolved: 'dev-master', direct: true, manifestPath: 'app/composer.json' },
    ]);
  });
  it('composer.lock alone: exact versions as written; direct = required by no other locked package', () => {
    const decls = parseComposerManifest('composer.lock', fx('composer.lock'));
    expect(decls.map((d) => [d.name, d.resolved, d.direct])).toEqual([
      ['aws/aws-sdk-php', '3.305.4', true],
      ['guzzlehttp/guzzle', '7.8.1', false],
      ['laravel/framework', 'v9.52.16', false], // also required by werk365/etagconditionals: sound but incomplete
      ['mtdowling/jmespath.php', '2.7.0', false],
      ['phpunit/phpunit', '9.6.19', true],
      ['roave/security-advisories', 'dev-latest', true],
      ['symfony/http-foundation', 'v6.4.7', false],
      ['werk365/etagconditionals', 'dev-master', true],
    ]);
    expect(decls.every((d) => d.manifestPath === 'composer.lock')).toBe(true);
  });
  it('lists dev-only lock packages', () => {
    expect(composerDevPackages('composer.lock', fx('composer.lock'))).toEqual(['phpunit/phpunit', 'roave/security-advisories']);
  });
  it('is deterministic regardless of key order', () => {
    const lock = JSON.parse(fx('composer.lock')) as { packages: unknown[] };
    const reversed = JSON.stringify({ ...lock, packages: [...lock.packages].reverse() });
    expect(parseComposerManifest('composer.lock', reversed)).toEqual(parseComposerManifest('composer.lock', fx('composer.lock')));
  });
  it('the adapter delegates to it', () => {
    expect(adapter().parseManifest('composer.lock', fx('composer.lock'))).toHaveLength(8);
  });
  it('rejects malformed files', () => {
    expect(() => parseComposerManifest('composer.json', '{')).toThrow(ManifestParseError);
    expect(() => parseComposerManifest('composer.json', '[]')).toThrow(ManifestParseError);
    expect(() => parseComposerManifest('composer.lock', '{"foo": 1}')).toThrow(ManifestParseError);
  });
});
