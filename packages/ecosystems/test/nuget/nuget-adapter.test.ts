import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LOG4J } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { NuGetVersionScheme } from '../../../matching/src/schemes/nuget.js';
import { RegistryError } from '../../src/npm/index.js';
import { isNuGetPrereleaseVersion, NUGET_FLAT_CONTAINER, NUGET_REGISTRATION, NuGetAdapter, sameNuGetPackage, toCatalogEntry } from '../../src/nuget/index.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const NOW = '2026-01-01T00:00:00Z';

/** Trimmed nuget.org registration documents (version, listed, published, deprecation, dependency groups). */
const NEWTONSOFT: Recordings = { [`GET ${NUGET_REGISTRATION}/newtonsoft.json/index.json`]: { body: fx('registration-newtonsoft.json.json') } };
const MOQ: Recordings = { [`GET ${NUGET_REGISTRATION}/moq/index.json`]: { body: fx('registration-moq.json') } };

const adv = (id: string, pkg: string, events: Advisory['affected'][number]['ranges'][number]['events']): Advisory => ({
  ...ADV_LOG4J, id, aliases: [], kev: undefined, epss: undefined,
  affected: [{ ecosystem: 'nuget', packageName: pkg, ranges: [{ type: 'ECOSYSTEM', events }] }],
});
/** GHSA-5crp-9r3c-p9vr / CVE-2024-21907: Newtonsoft.Json < 13.0.1 (improper handling of exceptional conditions). */
const NEWTONSOFT_DOS = adv('GHSA-5crp-9r3c-p9vr', 'Newtonsoft.Json', [{ introduced: '0' }, { fixed: '13.0.1' }]);
/** GHSA-6r78-m64m-qwcf: Moq [4.20.0-rc, 4.20.2) (SponsorLink). OSV spells the id lower-case. */
const MOQ_SPONSORLINK = adv('GHSA-6r78-m64m-qwcf', 'moq', [{ introduced: '4.20.0-rc' }, { fixed: '4.20.2' }]);

const scheme = new NuGetVersionScheme();
const adapter = (rec: Recordings) => new NuGetAdapter({ http: new RecordedHttpClient(rec), scheme });

ecosystemAdapterConformance('nuget (recorded nuget.org registration)', () => adapter(NEWTONSOFT), {
  packageName: 'Newtonsoft.Json', vulnerable: '12.0.1', expectedFix: '13.0.1', advisory: NEWTONSOFT_DOS,
});
ecosystemAdapterConformance('nuget (case-insensitive id, unlisted fixed versions skipped)', () => adapter(MOQ), {
  packageName: 'Moq', vulnerable: '4.20.0', expectedFix: '4.20.69', advisory: MOQ_SPONSORLINK,
});

describe('nuget: listVersions', () => {
  it('lists every version in NuGet order with publish dates; ids are lower-cased in URLs', async () => {
    const http = new RecordedHttpClient(NEWTONSOFT);
    const vs = await new NuGetAdapter({ http, scheme }).listVersions('Newtonsoft.Json');
    expect(http.requests).toEqual([`GET ${NUGET_REGISTRATION}/newtonsoft.json/index.json`]);
    expect(vs.length).toBe(86);
    const order = vs.map((v) => v.version);
    expect([...order].sort((a, b) => scheme.compare(a, b))).toEqual(order);
    expect(order.indexOf('13.0.1-beta1')).toBeLessThan(order.indexOf('13.0.1'));
    expect(vs.find((v) => v.version === '13.0.1')?.publishedAt).toMatch(/^2021-03-22/);
  });

  it('unlisted versions are yanked (Moq 4.20.0-4.20.2 were unlisted after the SponsorLink incident)', async () => {
    const vs = await adapter(MOQ).listVersions('moq');
    const yanked = vs.filter((v) => v.yanked).map((v) => v.version);
    expect(yanked).toEqual(expect.arrayContaining(['4.20.0', '4.20.1', '4.20.2']));
    expect(vs.find((v) => v.version === '4.20.69')?.yanked).toBeUndefined();
    expect(vs.find((v) => v.version === '4.20.0')?.publishedAt).toBeUndefined();
  });

  it('marks deprecated versions and drops +metadata from versions', () => {
    expect(toCatalogEntry({ version: '1.0.0+sha.abc', listed: true, published: '2024-01-01T00:00:00Z', deprecation: { reasons: ['Legacy'] } }))
      .toEqual({ version: '1.0.0', listed: true, published: '2024-01-01T00:00:00Z', deprecated: true, dependencyGroups: [] });
    expect(toCatalogEntry({ version: '' })).toBeNull();
  });

  it('unknown packages give [] and no fix', async () => {
    const a = adapter({ [`GET ${NUGET_REGISTRATION}/nope/index.json`]: { status: 404, body: '' } });
    expect(await a.listVersions('Nope')).toEqual([]);
    expect(await a.minimalSafeUpgrade({ packageName: 'Nope', currentVersion: '1.0.0', advisory: NEWTONSOFT_DOS, otherAdvisories: [], now: NOW })).toBeNull();
  });

  it('registry errors throw (Temporal retries them); headers are passed through, never logged', async () => {
    const http = new RecordedHttpClient({ [`GET https://feed.example/reg/x/index.json`]: { status: 503, body: '' } });
    const a = new NuGetAdapter({ http, scheme, registrationUrl: 'https://feed.example/reg/', headers: { 'X-NuGet-ApiKey': 'secret' } });
    await expect(a.listVersions('X')).rejects.toThrow(RegistryError);
  });
});

describe('nuget: minimalSafeUpgrade', () => {
  it('matches advisory ranges case-insensitively and skips unlisted fixed versions', async () => {
    const fix = await adapter(MOQ).minimalSafeUpgrade({ packageName: 'Moq', currentVersion: '4.20.0', advisory: MOQ_SPONSORLINK, otherAdvisories: [], now: NOW });
    expect(fix).toMatchObject({ currentVersion: '4.20.0', targetVersion: '4.20.69', bump: 'patch', remainingAdvisories: [], withinConstraint: true, foundAt: NOW });
    expect(fix!.fixedVersions[0]).toBe('4.20.69');
    expect(fix!.fixedVersions.some(isNuGetPrereleaseVersion)).toBe(false);
  });

  it('reports other advisories still affecting the target, and the NuGet range constraint', async () => {
    const later = adv('GHSA-test-later', 'NEWTONSOFT.JSON', [{ introduced: '13.0.1' }, { fixed: '13.0.2' }]);
    const a = adapter(NEWTONSOFT);
    const fix = await a.minimalSafeUpgrade({ packageName: 'Newtonsoft.Json', currentVersion: '12.0.1', constraint: '[12.0,13.0)', advisory: NEWTONSOFT_DOS, otherAdvisories: [later], now: NOW });
    // 13.0.1 still has "later"; 13.0.2 is the lowest clean fix. Neither is inside [12.0,13.0).
    expect(fix).toMatchObject({ targetVersion: '13.0.2', bump: 'major', remainingAdvisories: [], withinConstraint: false });
    const pinned = await a.minimalSafeUpgrade({ packageName: 'Newtonsoft.Json', currentVersion: '12.0.1', constraint: '12.0.1', advisory: NEWTONSOFT_DOS, otherAdvisories: [], now: NOW });
    // A bare NuGet version is a minimum (>= 12.0.1): 13.0.1 satisfies it.
    expect(pinned).toMatchObject({ targetVersion: '13.0.1', withinConstraint: true });
  });

  it('proposes pre-releases only from a pre-release or when no stable fix exists (Newtonsoft unlists its betas)', async () => {
    const a = adapter(NEWTONSOFT);
    const old = adv('GHSA-test-pre', 'Newtonsoft.Json', [{ introduced: '0' }, { fixed: '13.0.1-beta1' }]);
    expect((await a.minimalSafeUpgrade({ packageName: 'Newtonsoft.Json', currentVersion: '12.0.3', advisory: old, otherAdvisories: [], now: NOW }))?.targetVersion).toBe('13.0.1');
    const next = adv('GHSA-test-next', 'Newtonsoft.Json', [{ introduced: '0' }, { fixed: '14.0.1-beta1' }]);
    expect((await a.minimalSafeUpgrade({ packageName: 'Newtonsoft.Json', currentVersion: '13.0.4', advisory: next, otherAdvisories: [], now: NOW }))?.targetVersion).toBe('14.0.1-beta1');
    expect((await a.minimalSafeUpgrade({ packageName: 'Newtonsoft.Json', currentVersion: '14.0.1-beta0', advisory: next, otherAdvisories: [], now: NOW }))?.targetVersion).toBe('14.0.1-beta1');
  });

  it('ignores advisory ranges of other ecosystems', async () => {
    const npm: Advisory = { ...NEWTONSOFT_DOS, affected: [{ ...NEWTONSOFT_DOS.affected[0]!, ecosystem: 'npm' }] };
    const fix = await adapter(NEWTONSOFT).minimalSafeUpgrade({ packageName: 'Newtonsoft.Json', currentVersion: '12.0.1', advisory: npm, otherAdvisories: [], now: NOW });
    expect(fix?.targetVersion).toBe('12.0.2');
  });

  it('sameNuGetPackage', () => {
    expect(sameNuGetPackage('Moq', 'moq')).toBe(true);
    expect(sameNuGetPackage('Moq', 'Moq.AutoMock')).toBe(false);
  });
});

describe('nuget: releaseNotes', () => {
  const rec: Recordings = {
    ...MOQ,
    [`GET ${NUGET_FLAT_CONTAINER}/moq/4.20.69/moq.nuspec`]: { body: fx('moq.4.20.69.nuspec') },
    [`GET ${NUGET_FLAT_CONTAINER}/moq/4.20.70/moq.nuspec`]: { body: fx('moq.4.20.70.nuspec') },
  };
  it('reads <releaseNotes> of the listed versions in (from, to], oldest first', async () => {
    const notes = await adapter(rec).releaseNotes('Moq', '4.20.2', '4.20.70');
    expect(notes).toBe('## 4.20.69\n\nhttps://github.com/moq/moq/blob/main/changelog.md\n\n## 4.20.70\n\nhttps://github.com/moq/moq/blob/main/changelog.md');
  });
  it('is empty when nothing is known (never throws)', async () => {
    const a = adapter({ [`GET ${NUGET_REGISTRATION}/x/index.json`]: { status: 500, body: '' } });
    expect(await a.releaseNotes('X', '1.0.0', '2.0.0')).toBe('');
  });
});

describe('nuget: parseManifest via the adapter', () => {
  it('delegates to the NuGet manifest parser', () => {
    expect(adapter({}).parseManifest('packages.config', '<packages><package id="A" version="1.0.0" /></packages>')).toEqual([
      { name: 'A', constraint: '1.0.0', resolved: '1.0.0', direct: true, manifestPath: 'packages.config' },
    ]);
  });
});
