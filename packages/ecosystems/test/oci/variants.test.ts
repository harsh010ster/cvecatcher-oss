/**
 * The default `oci` VersionScheme and minimal safe base-image tags within the same variant
 * (dogfood helm-charts gap 4: couchdb-exporter v28 -> v30.17.0, modbus date tags; alpine stays alpine).
 */
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance, versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LOG4J, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { OciAdapter, OciVersionScheme, tagFamily, tagVariant } from '../../src/oci/index.js';
import { AuthAwareRecordedHttpClient, type Recording } from './recorded.js';

const NOW = '2026-11-28T00:00:00Z';
const tags = (registryPath: string, list: string[]): Record<string, Recording> => ({
  [`GET https://${registryPath}/tags/list`]: { body: { name: registryPath.split('/v2/')[1], tags: list } },
});
const adv = (id: string, pkg: string, events: AffectedRange['ranges'][number]['events'], versions?: string[]): Advisory => ({
  ...ADV_LOG4J, id, aliases: [], kev: undefined, epss: undefined,
  affected: [{ ecosystem: 'oci', packageName: pkg, ranges: [{ type: 'ECOSYSTEM', events }], ...(versions ? { versions } : {}) }],
});
const below = (id: string, pkg: string, fixed: string) => adv(id, pkg, [{ introduced: '0' }, { fixed }]);

function adapter(rec: Record<string, Recording>) {
  const logger = new RecordingLogger();
  return { logger, a: new OciAdapter({ http: new AuthAwareRecordedHttpClient(rec), scheme: new OciVersionScheme(), logger }) };
}

versionSchemeConformance('oci tags', () => new OciVersionScheme(), {
  lower: '20.11.0-alpine', higher: '20.12.0-alpine', patchOf: '20.11.3-alpine', minorOf: '20.13.0-alpine', majorOf: '21.0.0-alpine',
});

const NODE_TAGS = [
  '20.11-alpine', '20.11-alpine3.19', '20.11-slim', '20.11-bookworm', '20.11.1-alpine3.19', '20.12-alpine', '20.12-bookworm',
  '20.12.0-alpine3.19', '20.12.0-alpine3.20', '20.13.1-alpine3.21', '20.13-slim', 'latest', 'lts-alpine',
];
ecosystemAdapterConformance('oci with OciVersionScheme', () => adapter(tags('registry-1.docker.io/v2/library/node', NODE_TAGS)).a, {
  packageName: 'node', vulnerable: '20.11-alpine', expectedFix: '20.12-alpine', advisory: below('CVE-2099-0101', 'node', '20.12'),
});

describe('OciVersionScheme', () => {
  const s = new OciVersionScheme();
  it('orders tags by their numeric part, then prefix and suffix; non-numeric tags are invalid', () => {
    const sorted = ['20.12-alpine', 'v20.11', '20.11-alpine', '20.11', '9', '20.11.0', '20.11-bookworm'].sort((a, b) => s.compare(a, b));
    expect(sorted).toEqual(['9', '20.11', '20.11.0', '20.11-alpine', '20.11-bookworm', 'v20.11', '20.12-alpine']);
    expect(s.isValid('latest')).toBe(false);
    expect(s.isValid('lts-alpine')).toBe(false);
    expect(s.isValid('20230617_a144551')).toBe(true);
    expect(() => s.compare('latest', '1')).toThrow(/not a versioned image tag/);
  });
  it('evaluates OSV ranges on the numeric part and versions lists on tags or numbers', () => {
    const r: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '20.0' }, { fixed: '20.12' }, { introduced: '21.0' }, { last_affected: '21.2' }] }] };
    expect(s.isAffected('20.11-alpine', r)).toBe(true);
    expect(s.isAffected('20.12-alpine', r)).toBe(false);
    expect(s.isAffected('19.9', r)).toBe(false);
    expect(s.isAffected('21.2.0-slim', r)).toBe(true);
    expect(s.isAffected('21.3', r)).toBe(false);
    expect(s.isAffected('20.12-alpine', { ranges: [], versions: ['20.12-alpine'] })).toBe(true);
    expect(s.isAffected('v1.2', { ranges: [], versions: ['1.2'] })).toBe(true);
    expect(s.isAffected('latest', r)).toBe(false);
    // An unparsable bound never turns into "not affected".
    expect(s.isAffected('3.0', { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: 'next' }] }] })).toBe(true);
  });
  it('satisfies exact tags and numeric comparators', () => {
    expect(s.satisfies('20.12-alpine', '20.12-alpine')).toBe(true);
    expect(s.satisfies('20.12-alpine', '>=20.12 <21')).toBe(true);
    expect(s.satisfies('21.0-alpine', '>=20.12 <21')).toBe(false);
    expect(s.satisfies('20.12-alpine', '20.12-slim')).toBe(false);
    expect(s.satisfies('anything', '')).toBe(true);
  });
});

describe('tag variants', () => {
  it('treats commit-hash suffixes as build metadata and drops the Alpine release from the variant', () => {
    expect(tagFamily('20230617_a144551')).toEqual({ version: '20230617', family: '|1|+build' });
    expect(tagFamily('20230617_bookwrm')).toEqual({ version: '20230617', family: '|1|_bookwrm' });
    expect(tagVariant('v28')).toEqual({ version: '28', shape: 'v|', variant: 'v|' });
    expect(tagVariant('v30.17.0')?.shape).toBe('v|');
    expect(tagVariant('20.11.1-alpine3.19')).toEqual({ version: '20.11.1', shape: '|-alpine3.19', variant: '|-alpine' });
    expect(tagVariant('20.11-slim-bookworm')?.variant).toBe('|-slim-bookworm');
    expect(tagVariant('latest')).toBeNull();
  });
});

describe('OciAdapter.minimalSafeUpgrade within the variant', () => {
  it('upstream changed its tag scheme: couchdb-exporter v28 -> v30.17.0 (dogfood helm-charts)', async () => {
    const { a, logger } = adapter(tags('registry-1.docker.io/v2/gesellix/couchdb-prometheus-exporter', ['v26', 'v27', 'v28', 'v30.16.2', 'v30.17.0', 'latest', '30.17.0']));
    const fix = await a.minimalSafeUpgrade({
      packageName: 'gesellix/couchdb-prometheus-exporter', currentVersion: 'v28', advisory: below('CVE-2099-0201', 'gesellix/couchdb-prometheus-exporter', '30.17'), otherAdvisories: [], now: NOW,
    });
    expect(fix).toMatchObject({ currentVersion: 'v28', targetVersion: 'v30.17.0', bump: 'major', fixedVersions: ['v30.17.0'] });
    expect(logger.lines.some((l) => l.msg === 'oci: upgrade leaves the tag family')).toBe(true);
  });

  it('dated builds move to a newer date: modbus 20230617_a144551 -> 20240102_0bcd123', async () => {
    const { a } = adapter(tags('registry-1.docker.io/v2/openenergyprojects/modbus_exporter', ['20230516_9f8e7d6', '20230617_a144551', '20240102_0bcd123', '20240301', 'latest']));
    const fix = await a.minimalSafeUpgrade({
      packageName: 'openenergyprojects/modbus_exporter', currentVersion: '20230617_a144551', advisory: below('CVE-2023-44487', 'openenergyprojects/modbus_exporter', '20231011'), otherAdvisories: [], now: NOW,
    });
    expect(fix?.targetVersion).toBe('20240102_0bcd123');
  });

  it('alpine stays alpine; slim stays slim; bookworm stays bookworm', async () => {
    const { a } = adapter(tags('registry-1.docker.io/v2/library/node', NODE_TAGS));
    const advisory = below('CVE-2099-0102', 'node', '20.12');
    const up = (currentVersion: string) => a.minimalSafeUpgrade({ packageName: 'node', currentVersion, advisory, otherAdvisories: [], now: NOW });
    expect((await up('20.11-alpine'))?.targetVersion).toBe('20.12-alpine'); // same family first
    expect((await up('20.11.1-alpine3.19'))?.targetVersion).toBe('20.12.0-alpine3.19'); // same Alpine release first
    expect((await up('20.11-slim'))?.targetVersion).toBe('20.13-slim');
    expect((await up('20.11-bookworm'))?.targetVersion).toBe('20.12-bookworm');
    expect(await up('lts-alpine')).toBeNull();
  });

  it('moves the Alpine release only when the current one has no safe tag', async () => {
    const { a } = adapter(tags('registry-1.docker.io/v2/library/node', NODE_TAGS));
    // The fix needs 20.13: only 20.13.1-alpine3.21 has it among the alpine tags.
    const fix = await a.minimalSafeUpgrade({ packageName: 'node', currentVersion: '20.11.1-alpine3.19', advisory: below('CVE-2099-0103', 'node', '20.13'), otherAdvisories: [], now: NOW });
    expect(fix?.targetVersion).toBe('20.13.1-alpine3.21');
  });

  it('prefers a wider tier that is clean over a same-family tag with remaining advisories', async () => {
    const { a } = adapter(tags('registry-1.docker.io/v2/acme/app', ['v1', 'v2', 'v3.0.1']));
    const fix = await a.minimalSafeUpgrade({
      packageName: 'acme/app', currentVersion: 'v1', advisory: below('CVE-2099-0301', 'acme/app', '2'), otherAdvisories: [below('CVE-2099-0302', 'acme/app', '3')], now: NOW,
    });
    expect(fix).toMatchObject({ targetVersion: 'v3.0.1', remainingAdvisories: [] });
    // With nothing clean anywhere, the narrowest tier's target is kept and the remaining advisories are named.
    const { a: b } = adapter(tags('registry-1.docker.io/v2/acme/app', ['v1', 'v2']));
    const partial = await b.minimalSafeUpgrade({
      packageName: 'acme/app', currentVersion: 'v1', advisory: below('CVE-2099-0301', 'acme/app', '2'), otherAdvisories: [below('CVE-2099-0302', 'acme/app', '3')], now: NOW,
    });
    expect(partial).toMatchObject({ targetVersion: 'v2', remainingAdvisories: ['CVE-2099-0302'] });
  });
});
