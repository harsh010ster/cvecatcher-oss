import { describe, expect, it } from 'vitest';
import type { Advisory, Asset } from '../src/index.js';
import { fixReleaseStatus } from '../src/index.js';

const adv = (affected: Advisory['affected']): Advisory => ({ id: 'CVE-1', aliases: [], sources: ['osv'], summary: '', published: '', modified: '', cvss: [], affected, references: [] });
const asset = (over: Partial<Asset>): Asset => ({ id: 'a', tenantId: 't', kind: 'package', name: 'x', version: '1', location: { targetId: 'tg', direct: true }, ...over });

describe('fixReleaseStatus: the "affected, no fix released yet" lane (owner decision 3)', () => {
  it('not-released when the ranges naming the package have no fixed event; released when one has', () => {
    const open = adv([{ ecosystem: 'deb', packageName: 'openssl', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }]);
    const fixed = adv([{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }]);
    const lastAffected = adv([{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { last_affected: '4.17.20' }] }] }]);
    expect(fixReleaseStatus(fixed, asset({ ecosystem: 'npm', name: 'lodash' }))).toBe('released');
    expect(fixReleaseStatus(lastAffected, asset({ ecosystem: 'npm', name: 'lodash' }))).toBe('not-released');
    // OS package: libssl3's advisory is filed under its source package openssl.
    const libssl = asset({ ecosystem: 'deb', name: 'libssl3', purl: 'pkg:deb/debian/libssl3@3.0.13-1?upstream=openssl%403.0.13-1&distro=debian-12' });
    expect(fixReleaseStatus(open, libssl)).toBe('not-released');
    // Merged origins (GHSA fixed + another source open-ended): one affected line has no fix, so no safe upgrade exists.
    const merged = adv([
      { ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] },
      { ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] },
    ]);
    expect(fixReleaseStatus(merged, asset({ ecosystem: 'npm', name: 'lodash' }))).toBe('not-released');
  });
  it("OS packages: only the asset's own distro release counts", () => {
    const perRelease = adv([
      { ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.15-1~deb12u1' }] }] },
      { ecosystem: 'deb', packageName: 'openssl', distro: { name: 'ubuntu', version: '22.04' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] },
    ]);
    const deb12 = asset({ ecosystem: 'deb', name: 'openssl', distro: { name: 'debian', version: '12' } });
    const jammy = asset({ ecosystem: 'deb', name: 'openssl', distro: { name: 'ubuntu', version: '22.04' } });
    expect(fixReleaseStatus(perRelease, deb12)).toBe('released');
    expect(fixReleaseStatus(perRelease, jammy)).toBe('not-released');
  });
  it('undefined when the advisory does not name the package by ecosystem (CPE-only: unknown, never claimed)', () => {
    expect(fixReleaseStatus(adv([{ cpe: 'cpe:2.3:a:x:y:*:*:*:*:*:*:*:*', ranges: [] }]), asset({ ecosystem: 'npm', name: 'y' }))).toBeUndefined();
    expect(fixReleaseStatus(adv([]), asset({}))).toBeUndefined();
  });
});
