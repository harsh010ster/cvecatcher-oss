/**
 * WP-130 sources: OSV distro trackers that were dropped as "unsupported" before (SUSE, openSUSE, Wolfi, Chainguard).
 * Fixtures are real OSV records recorded 2026-12-02 from osv-vulnerabilities.storage.googleapis.com.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Asset } from '@cvecatcher/contracts';
import { mapOsvEcosystem, mapOsvRecord, osvDistro, type OsvRecord } from '../../../src/feeds/osv/index.js';
import { assetDistro, osvDumpForDistro, osvDumpsForAssets } from '../../../src/backfill/index.js';

const rec = (f: string) => JSON.parse(readFileSync(new URL(`./fixtures/distro/${f}.json`, import.meta.url), 'utf8')) as OsvRecord;
const pkg = (purl: string, ecosystem: Asset['ecosystem']): Asset => ({
  id: purl, tenantId: 't', kind: 'package', purl, ecosystem, name: 'x', version: '1', location: { targetId: 't', direct: false },
});

describe('extra OSV distro trackers', () => {
  it('keys SUSE, openSUSE, Wolfi and Chainguard releases; LTSS/Micro/live-patching streams stay unkeyed', () => {
    expect(osvDistro('SUSE:Linux Enterprise Server 15 SP6')).toEqual({ name: 'sles', version: '15.6' });
    expect(osvDistro('SUSE:Linux Enterprise Server for SAP Applications 15 SP6')).toEqual({ name: 'sles', version: '15.6' });
    expect(osvDistro('SUSE:Linux Enterprise Module for Basesystem 15 SP7')).toEqual({ name: 'sles', version: '15.7' });
    expect(osvDistro('SUSE:Linux Enterprise Server 16.0')).toEqual({ name: 'sles', version: '16.0' });
    expect(osvDistro('SUSE:Linux Enterprise Server 15 SP6-LTSS')).toBeNull();
    expect(osvDistro('SUSE:Linux Enterprise Live Patching 15 SP5')).toBeNull();
    expect(osvDistro('SUSE:Linux Micro 6.2')).toBeNull();
    expect(osvDistro('openSUSE:Leap 15.6')).toEqual({ name: 'opensuse-leap', version: '15.6' });
    expect(osvDistro('openSUSE:Tumbleweed')).toEqual({ name: 'opensuse-tumbleweed', version: 'rolling' });
    expect(osvDistro('Wolfi')).toEqual({ name: 'wolfi', version: 'rolling' });
    expect(osvDistro('Chainguard')).toEqual({ name: 'chainguard', version: 'rolling' });
    expect(['SUSE', 'openSUSE', 'Wolfi', 'Chainguard'].map(mapOsvEcosystem)).toEqual(['rpm', 'rpm', 'apk', 'apk']);
  });

  it('CGA-62f2-r6r7-xg99 (hugo) maps for both Wolfi and Chainguard (before WP-130: null, dropped)', () => {
    const adv = mapOsvRecord(rec('CGA-62f2-r6r7-xg99'))!;
    expect(adv.id).toBe('CGA-62f2-r6r7-xg99');
    expect(adv.affected.map((a) => [a.ecosystem, a.packageName, a.distro?.name, a.distro?.version])).toEqual([
      ['apk', 'hugo', 'chainguard', 'rolling'], ['apk', 'hugo', 'wolfi', 'rolling'],
    ]);
    expect(adv.affected[0]!.ranges[0]!.events).toEqual([{ introduced: '0' }, { fixed: '0.171.0-r0' }]);
  });

  it('SUSE-SU-2026:5417-1 (Basesystem 15 SP7) is keyed by its single CVE; SUSE-SU-2026:3219-1 keeps only the SAP (non-LTSS) entry', () => {
    const ruby = mapOsvRecord(rec('SUSE-SU-2026_5417-1'))!;
    expect(ruby.id).toBe('CVE-2026-132825');
    expect(ruby.affected.map((a) => [a.ecosystem, a.packageName, a.distro])).toEqual([['rpm', 'ruby2.5', { name: 'sles', version: '15.7' }]]);
    const im = mapOsvRecord(rec('SUSE-SU-2026_3219-1'))!;
    expect(im.affected.map((a) => a.distro)).toEqual([{ name: 'sles', version: '15.6' }]);
  });

  it('plans the right dumps for images on these distros (syft distro= qualifiers)', () => {
    expect(assetDistro(pkg('pkg:rpm/opensuse/curl@8.6.0-1?distro=opensuse-leap-15.6', 'rpm'))).toEqual({ name: 'opensuse-leap', version: '15.6' });
    expect(assetDistro(pkg('pkg:apk/wolfi/hugo@0.170.0-r0?distro=wolfi-20230201', 'apk'))).toEqual({ name: 'wolfi', version: 'rolling' });
    expect(osvDumpForDistro({ name: 'sles', version: '15.6' })).toBe('SUSE');
    expect(osvDumpForDistro({ name: 'chainguard', version: '20230214' })).toBe('Chainguard');
    const plan = osvDumpsForAssets([
      pkg('pkg:apk/wolfi/hugo@0.170.0-r0?distro=wolfi-20230201', 'apk'),
      pkg('pkg:rpm/sles/ruby2.5@2.5.9-150700.24.13.1?distro=sles-15.7', 'rpm'),
    ]);
    expect(plan.dumps).toEqual(['SUSE', 'Wolfi']);
    expect(plan.unsupported).toEqual([]);
  });
});

describe('RHEL 10 streams (WP-130 tracker check)', () => {
  it('RHSA-2026:104762 ("Red Hat:enterprise_linux:10.3") maps to rhel 10; before WP-130 it was dropped', () => {
    expect(osvDistro('Red Hat:enterprise_linux:10.3')).toEqual({ name: 'rhel', version: '10' });
    expect(osvDistro('Red Hat:enterprise_linux_eus:10.2')).toBeNull();
    const adv = mapOsvRecord(rec('RHSA-2026_104762'))!;
    expect(adv.id).toBe('CVE-2026-129975');
    expect(new Set(adv.affected.map((a) => `${a.distro?.name}:${a.distro?.version}`))).toEqual(new Set(['rhel:10']));
  });
});
