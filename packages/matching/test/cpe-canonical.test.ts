import type { Advisory, Asset, Sbom } from '@cvecatcher/contracts';
import { describe, expect, it } from 'vitest';
import { DefaultMatcher, withVersionIfAny } from '../src/index.js';
// TODO(barrel): src/index.ts is not ours to edit; the new helpers are imported from cpe.ts until the integrator exports them.
import * as cpe from '../src/cpe.js';
import { DEFAULT_CPE_ALIASES, DefaultCpeMatcher, canonicalAssetCpe, cpeAliasVariants, isPlainReleaseVersion } from '../src/cpe.js';

const strict = new DefaultCpeMatcher({ aliases: [] });
const m = new DefaultCpeMatcher();

describe('canonicalAssetCpe (dogfood nodejs bug 4: update ANY vs NA)', () => {
  it('sets update NA for a plain release version', () => {
    expect(cpe.canonicalAssetCpe('cpe:2.3:a:openssl:openssl:4.0.0:*:*:*:*:*:*:*')).toBe('cpe:2.3:a:openssl:openssl:4.0.0:-:*:*:*:*:*:*');
    expect(cpe.canonicalAssetCpe('cpe:2.3:a:openssl:openssl:1.0.2k:*:*:*:*:*:*:*')).toBe('cpe:2.3:a:openssl:openssl:1.0.2k:-:*:*:*:*:*:*');
  });
  it('fills an ANY version first, then canonicalizes', () => {
    expect(cpe.canonicalAssetCpe('cpe:2.3:a:sqlite:sqlite:*:*:*:*:*:*:*:*', '3.54.1')).toBe('cpe:2.3:a:sqlite:sqlite:3.54.1:-:*:*:*:*:*:*');
  });
  it('keeps pre-releases, concrete updates, ANY versions and NA', () => {
    expect(cpe.canonicalAssetCpe('cpe:2.3:a:openssl:openssl:4.1.0-beta2:*:*:*:*:*:*:*')).toBe('cpe:2.3:a:openssl:openssl:4.1.0-beta2:*:*:*:*:*:*:*');
    expect(cpe.canonicalAssetCpe('cpe:2.3:a:openssl:openssl:4.0.0:beta1:*:*:*:*:*:*')).toBe('cpe:2.3:a:openssl:openssl:4.0.0:beta1:*:*:*:*:*:*');
    expect(cpe.canonicalAssetCpe('cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*')).toBe('cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*');
    expect(cpe.canonicalAssetCpe('cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*', '1.0')).toBe('cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*');
    expect(cpe.canonicalAssetCpe('nope')).toBeNull();
  });
  it('accepts CPE 2.2 URIs (README.chromium CPEPrefix)', () => {
    expect(cpe.canonicalAssetCpe('cpe:/a:zlib:zlib:1.4')).toBe('cpe:2.3:a:zlib:zlib:1.4:-:*:*:*:*:*:*');
  });
  it('isPlainReleaseVersion', () => {
    for (const v of ['4.1.0', '1.4', '79.1', '1.0.2k', '15.8.62.61']) expect(isPlainReleaseVersion(v)).toBe(true);
    for (const v of ['4.1.0-beta2', '2.0rc1', '1.0 beta', '', 'abc']) expect(isPlainReleaseVersion(v)).toBe(false);
  });
  it('withVersionIfAny (used by DefaultMatcher) delegates to canonicalAssetCpe', () => {
    expect(withVersionIfAny('cpe:2.3:a:openssl:openssl:4.0.0:*:*:*:*:*:*:*', '4.0.0')).toBe(cpe.canonicalAssetCpe('cpe:2.3:a:openssl:openssl:4.0.0:*:*:*:*:*:*:*'));
  });
});

describe('strict matching with canonical asset CPEs', () => {
  const asset = canonicalAssetCpe('cpe:2.3:a:openssl:openssl:4.0.0:*:*:*:*:*:*:*')!;
  it('asset 4.0.0:* vs pattern 4.0.0:- matches after canonicalization', () => {
    expect(strict.matches('cpe:2.3:a:openssl:openssl:4.0.0:*:*:*:*:*:*:*', 'cpe:2.3:a:openssl:openssl:4.0.0:-:*:*:*:*:*:*')).toBe(false);
    expect(strict.matches(asset, 'cpe:2.3:a:openssl:openssl:4.0.0:-:*:*:*:*:*:*')).toBe(true);
  });
  it('asset 4.0.0 vs pattern 4.0.0:beta1: no match', () => {
    expect(strict.matches(asset, 'cpe:2.3:a:openssl:openssl:4.0.0:beta1:*:*:*:*:*:*')).toBe(false);
  });
  it('pattern *:* (range criteria) unchanged', () => {
    expect(strict.matches(asset, 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*')).toBe(true);
  });
});

describe('vendor/product aliases (dogfood nodejs bug 5)', () => {
  it('arm:mbed_tls matches a trustedfirmware:mbed_tls pattern, and back', () => {
    const arm = 'cpe:2.3:a:arm:mbed_tls:4.0.0:-:*:*:*:*:*:*';
    const tf = 'cpe:2.3:a:trustedfirmware:mbed_tls:*:*:*:*:*:*:*:*';
    expect(strict.matches(arm, tf)).toBe(false);
    expect(m.matches(arm, tf)).toBe(true);
    expect(m.matches('cpe:2.3:a:trustedfirmware:mbed_tls:4.0.0:-:*:*:*:*:*:*', 'cpe:2.3:a:arm:mbed_tls:4.0.0:-:*:*:*:*:*:*')).toBe(true);
  });
  it('c-ares and ICU vendors', () => {
    expect(m.matches('cpe:2.3:a:c-ares:c-ares:1.34.9:-:*:*:*:*:*:*', 'cpe:2.3:a:c-ares_project:c-ares:*:*:*:*:*:*:*:*')).toBe(true);
    expect(m.matches('cpe:2.3:a:icu-project:international_components_for_unicode:79.1:-:*:*:*:*:*:*', 'cpe:2.3:a:unicode:international_components_for_unicode:79.1:*:*:*:*:*:*:*')).toBe(true);
  });
  it('aliases never widen the pattern: other attributes still compare strictly', () => {
    expect(m.matches('cpe:2.3:a:arm:mbed_tls:4.0.0:-:*:*:*:*:*:*', 'cpe:2.3:a:trustedfirmware:mbed_tls:3.6.0:*:*:*:*:*:*:*')).toBe(false);
    expect(m.matches('cpe:2.3:a:arm:mbed_tls:4.0.0:-:*:*:*:*:*:*', 'cpe:2.3:a:trustedfirmware:trusted_firmware-a:*:*:*:*:*:*:*:*')).toBe(false);
    expect(m.matches('cpe:2.3:a:openssl:openssl:4.0.0:-:*:*:*:*:*:*', 'cpe:2.3:a:trustedfirmware:mbed_tls:*:*:*:*:*:*:*:*')).toBe(false);
  });
  it('cpeAliasVariants is sorted and deterministic', () => {
    expect(cpeAliasVariants('cpe:2.3:a:arm:mbed_tls:4.0.0:-:*:*:*:*:*:*')).toEqual([
      'cpe:2.3:a:arm:mbed_tls:4.0.0:-:*:*:*:*:*:*',
      'cpe:2.3:a:arm:mbedtls:4.0.0:-:*:*:*:*:*:*',
      'cpe:2.3:a:mbed:mbedtls:4.0.0:-:*:*:*:*:*:*',
      'cpe:2.3:a:trustedfirmware:mbed_tls:4.0.0:-:*:*:*:*:*:*',
    ]);
    expect(cpeAliasVariants('cpe:2.3:a:*:*:1:*:*:*:*:*:*:*')).toEqual(['cpe:2.3:a:*:*:1:*:*:*:*:*:*:*']);
    expect(cpeAliasVariants('bad')).toEqual([]);
    expect(DEFAULT_CPE_ALIASES.length).toBeGreaterThan(3);
  });
});

describe('DefaultMatcher end to end with NVD-shaped criteria', () => {
  const T = 't1';
  const asset = (name: string, c: string, version: string): Asset => ({
    id: `a-${name}`, tenantId: T, kind: 'package', ecosystem: 'generic', name, version, cpe: c,
    location: { targetId: 'r', manifestPath: `deps/${name}/version.h`, direct: true },
  });
  const adv = (id: string, affected: Advisory['affected']): Advisory => ({
    id, aliases: [], sources: ['nvd'], summary: id, published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', cvss: [], affected, references: [],
  });
  const sbom: Sbom = {
    id: 's', tenantId: T, targetId: 'r', format: 'cyclonedx-1.6', generatedAt: '2026-01-01T00:00:00Z', generator: { name: 't', version: '1' }, sourceRevision: 'abc',
    components: [
      asset('openssl', 'cpe:2.3:a:openssl:openssl:4.0.0:*:*:*:*:*:*:*', '4.0.0'),
      asset('mbedtls', 'cpe:2.3:a:arm:mbed_tls:4.0.0:*:*:*:*:*:*:*', '4.0.0'),
    ],
  };
  it('version-specific NA criteria and renamed vendors both match; vendor rename does not leak to other products', () => {
    const advisories = [
      adv('CVE-1', [{ cpe: 'cpe:2.3:a:openssl:openssl:4.0.0:-:*:*:*:*:*:*', ranges: [] }]),
      adv('CVE-2', [{ cpe: 'cpe:2.3:a:trustedfirmware:mbed_tls:*:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '4.0.0' }, { fixed: '4.1.0' }] }] }]),
      adv('CVE-3', [{ cpe: 'cpe:2.3:a:openssl:openssl:4.0.0:beta1:*:*:*:*:*:*', ranges: [] }]),
      adv('CVE-4', [{ cpe: 'cpe:2.3:a:trustedfirmware:mbed_tls:*:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.6.6' }] }] }]),
    ];
    const got = new DefaultMatcher().match(sbom, advisories).map((c) => `${c.asset.name}:${c.advisoryId}:${c.matchedBy}`);
    expect(got).toEqual(['mbedtls:CVE-2:cpe', 'openssl:CVE-1:cpe']);
  });
});
