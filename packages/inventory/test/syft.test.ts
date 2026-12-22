/** Syft JSON -> Sbom for images (OS packages with distro, digest, --platform, unresolved versions, gaps). */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { RecordingLogger, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import {
  DEFAULT_IMAGE_PLATFORM, SyftImageSource, distroFromQualifier, normalizeDistro, parseSyftJson, syftDistro, syftImageArgs, syftImageDigest,
  syftJsonToSbom, syftJsonToSbomWithStats, syftVersion, syftVersionStatus, type SyftJson,
} from '../src/syft.js';
import { SbomGenerationError } from '../src/sources.js';

// Trimmed from real `syft 1.57.1 scan registry:<image>@<digest> --platform linux/amd64 -o syft-json` output
// (a test scan of container-images digests).
const fixture = (name: string) => readFileSync(new URL(`./syft-${name}.fixture.json`, import.meta.url), 'utf8');
const doc = (name: string): SyftJson => parseSyftJson(fixture(name));
const opts = { tenantId: T, targetId: 'tgt-img', generatedAt: '2026-11-28T10:00:00.000Z' };
const byName = (s: ReturnType<typeof syftJsonToSbom>, name: string) => s.components.filter((c) => c.name === name);
const NGINX_DIGEST = 'sha256:b41c95c4080d503eac2e455a47280079c5905c6281a1a5ee8fe75b52a92b35a0';

describe('syftJsonToSbom: OS packages', () => {
  it('Debian packages get ecosystem deb and the image release (debian 12.5 -> 12); syft purl kept with upstream=', () => {
    const sbom = syftJsonToSbom(doc('nginx'), opts);
    const libc6 = byName(sbom, 'libc6')[0]!;
    expect(libc6).toMatchObject({
      kind: 'package', ecosystem: 'deb', name: 'libc6', version: '2.36-9+deb12u4', distro: { name: 'debian', version: '12' },
      location: { targetId: 'tgt-img', manifestPath: 'var/lib/dpkg/status' },
    });
    expect(libc6.purl).toMatch(/^pkg:deb\/debian\/libc6@2\.36-9%2Bdeb12u4\?.*upstream=glibc/);
    expect(libc6.cpe).toBeUndefined(); // OS packages are matched by distro feed only, never by guessed CPEs
    expect(libc6.versionStatus).toBeUndefined();
    const brotli = byName(sbom, 'libbrotli1')[0]!;
    expect(brotli.purl).toContain('upstream=brotli%401.0.9-2');
    expect(sbom.components.filter((c) => c.ecosystem === 'deb').every((c) => c.distro?.name === 'debian' && c.distro.version === '12')).toBe(true);
  });

  it('Alpine packages: ecosystem apk, release 3.18 (from 3.18.3)', () => {
    const sbom = syftJsonToSbom(doc('node'), opts);
    expect(byName(sbom, 'libcrypto3')[0]).toMatchObject({ ecosystem: 'apk', version: '3.1.2-r0', distro: { name: 'alpine', version: '3.18' }, location: { manifestPath: 'lib/apk/db/installed' } });
    expect(byName(sbom, 'ip')[0]).toMatchObject({ ecosystem: 'npm', version: '2.0.0' });
    expect(byName(sbom, 'ip')[0]!.distro).toBeUndefined();
  });

  it('rpm: epoch from metadata, distro from the purl when syft has no os-release', () => {
    const rpm: SyftJson = { artifacts: [{
      id: 'r1', name: 'openssl-libs', version: '3.0.7-27.el9', type: 'rpm', locations: [{ path: '/var/lib/rpm/rpmdb.sqlite' }],
      purl: 'pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm&distro=rhel-9.3',
      metadataType: 'rpm-db-entry', metadata: { name: 'openssl-libs', version: '3.0.7', epoch: 1, release: '27.el9', sourceRpm: 'openssl-3.0.7-27.el9.src.rpm' },
    }] };
    expect(syftJsonToSbom(rpm, opts).components[0]).toMatchObject({ ecosystem: 'rpm', version: '1:3.0.7-27.el9', distro: { name: 'rhel', version: '9' } });
    expect(syftJsonToSbom(rpm, opts).coverageGaps).toBeUndefined();
  });

  it('OS packages of a distro without advisory source (or without release) are named in coverageGaps', () => {
    const wolfi: SyftJson = {
      distro: { id: 'wolfi', versionID: '20230201' },
      artifacts: [
        { id: 'a', name: 'glibc', version: '2.38-r1', type: 'apk', purl: 'pkg:apk/wolfi/glibc@2.38-r1?arch=x86_64&distro=wolfi-20230201' },
        { id: 'b', name: 'ca-certificates', version: '20230506-r0', type: 'apk', purl: 'pkg:apk/wolfi/ca-certificates@20230506-r0?distro=wolfi-20230201' },
      ],
    };
    const sbom = syftJsonToSbom(wolfi, opts);
    expect(sbom.components.map((c) => c.distro)).toEqual([{ name: 'wolfi', version: '20230201' }, { name: 'wolfi', version: '20230201' }]);
    expect(sbom.coverageGaps).toEqual(['2 apk wolfi 20230201 OS packages were not checked: no advisory source for this distro release']);
    const sid: SyftJson = { distro: { id: 'debian' }, artifacts: [{ id: 'c', name: 'bash', version: '5.2-1', type: 'deb', purl: 'pkg:deb/debian/bash@5.2-1' }] };
    const s2 = syftJsonToSbom(sid, opts);
    expect(s2.components[0]!.distro).toBeUndefined();
    expect(s2.coverageGaps).toEqual(['1 deb (unknown distro) OS packages were not checked: no advisory source for this distro release']);
  });
});

describe('syftJsonToSbom: language packages, runtimes, versions', () => {
  it('gosu UNKNOWN and pseudo-versioned main modules are unresolved; dependencies keep exact versions', () => {
    const sbom = syftJsonToSbom(doc('postgres'), opts);
    const v = Object.fromEntries(sbom.components.filter((c) => c.ecosystem === 'go').map((c) => [c.name, [c.version, c.versionStatus ?? 'exact']]));
    expect(v).toEqual({
      'github.com/tianon/gosu': ['UNKNOWN', 'unresolved'],
      'github.com/opencontainers/runc': ['v1.1.0', 'exact'],
      'golang.org/x/sys': ['v0.0.0-20220907062415-87db552b00fd', 'exact'],
      stdlib: ['1.18.2', 'exact'], // purl version, as the CycloneDX path had it (syft-json says "go1.18.2")
    });
  });

  it('syftVersionStatus rules', () => {
    const go = (name: string, version: string, mainModule: string) => ({ name, version, type: 'go-module', purl: `pkg:golang/${name}@${version}`, metadata: { mainModule } });
    expect(syftVersionStatus(go('cmd/vet', 'UNKNOWN', 'cmd'), 'UNKNOWN')).toBe('unresolved');
    expect(syftVersionStatus(go('github.com/acme/app', 'v0.0.0-20240101000000-abcdef123456', 'github.com/acme/app'), 'v0.0.0-20240101000000-abcdef123456')).toBe('unresolved');
    expect(syftVersionStatus(go('github.com/acme/app', '(devel)', 'github.com/acme/app'), '(devel)')).toBe('unresolved');
    expect(syftVersionStatus(go('github.com/acme/app', 'v1.2.3', 'github.com/acme/app'), 'v1.2.3')).toBe('exact');
    expect(syftVersionStatus(go('golang.org/x/sys', 'v0.0.0-20220907062415-87db552b00fd', 'github.com/acme/app'), 'v0.0.0-20220907062415-87db552b00fd')).toBe('exact');
    // Maven coordinates guessed from a jar name (no pom.properties): Debian's libintl.jar, the JDK's jrt-fs.jar
    expect(syftVersionStatus({ type: 'java-archive', purl: 'pkg:maven/libintl/libintl@0.21', metadata: { virtualPath: '/usr/share/java/libintl.jar' } }, '0.21')).toBe('unresolved');
    expect(syftVersionStatus({ type: 'java-archive', purl: 'pkg:maven/org.slf4j/slf4j-api@2.0.9', metadata: { pomProperties: { groupId: 'org.slf4j' } } }, '2.0.9')).toBe('exact');
    expect(syftVersionStatus({ type: 'npm', purl: 'pkg:npm/x@1.0.0?vcs_url=git%2Bhttps://github.com/a/x' }, '1.0.0')).toBe('unresolved');
  });

  it('the nginx libintl jar guess is unresolved', () => {
    expect(byName(syftJsonToSbom(doc('nginx'), opts), 'libintl:libintl')[0]).toMatchObject({ ecosystem: 'maven', versionStatus: 'unresolved' });
  });

  it('pkg:generic runtimes and purl-less files are kept out of matching and reported as gaps', () => {
    const { sbom, stats } = syftJsonToSbomWithStats(doc('python'), opts);
    expect(byName(sbom, 'python')[0]).toMatchObject({ version: '3.11.4', purl: 'pkg:generic/python@3.11.4' });
    expect(byName(sbom, 'python')[0]!.ecosystem).toBeUndefined();
    expect(byName(sbom, 'pip')[0]).toMatchObject({ ecosystem: 'pypi', version: '23.1.2' });
    expect(stats.withoutPurl).toBe(3);
    expect(sbom.coverageGaps).toEqual([
      '1 pkg:generic components were not checked (no advisory source for this package type), e.g. python@3.11.4',
      '3 image files syft found without a package identity (no purl) were not checked',
    ]);
  });

  it('direct = not a dependency of another package (syft dependency-of relationships)', () => {
    const sbom = syftJsonToSbom(doc('nginx'), opts);
    expect(byName(sbom, 'libc6')[0]!.location.direct).toBe(false); // libc6 is a dependency of other packages
    expect(sbom.components.some((c) => c.location.direct)).toBe(true);
  });

  it('is deterministic: same input, same ids and order', () => {
    const a = syftJsonToSbom(doc('nginx'), opts);
    const shuffled = doc('nginx');
    shuffled.artifacts = [...shuffled.artifacts!].reverse();
    expect(JSON.stringify(syftJsonToSbom(shuffled, opts))).toBe(JSON.stringify(a));
  });
});

describe('image identity', () => {
  it('sourceRevision is the manifest digest, also for a tag scan', () => {
    expect(syftJsonToSbom(doc('nginx'), opts).sourceRevision).toBe(NGINX_DIGEST);
    const byTag = doc('nginx');
    byTag.source!.metadata = { ...byTag.source!.metadata!, userInput: 'nginx:1.25.3' };
    byTag.source!.version = '1.25.3';
    expect(syftJsonToSbom(byTag, { ...opts, imageRef: 'nginx:1.25.3' }).sourceRevision).toBe(NGINX_DIGEST);
  });
  it('falls back to repoDigests, then to the ref', () => {
    expect(syftImageDigest({ source: { metadata: { repoDigests: [`nginx@${NGINX_DIGEST}`] } } })).toBe(NGINX_DIGEST);
    expect(syftJsonToSbom({ artifacts: [] }, { ...opts, imageRef: 'nginx:1.25.3' }).sourceRevision).toBe('nginx:1.25.3');
  });
  it('generator version from the document', () => expect(syftJsonToSbom(doc('node'), opts).generator).toEqual({ name: 'syft', version: '1.57.1' }));
});

describe('distro helpers', () => {
  it.each([
    ['debian', '12.5', { name: 'debian', version: '12' }], ['alpine', '3.18.3', { name: 'alpine', version: '3.18' }], ['ubuntu', '22.04', { name: 'ubuntu', version: '22.04' }],
    ['rhel', '9.3', { name: 'rhel', version: '9' }], ['rocky', '8.9', { name: 'rocky', version: '8' }], ['almalinux', '9.4', { name: 'almalinux', version: '9' }], ['Debian', '11', { name: 'debian', version: '11' }],
  ])('normalizeDistro(%s, %s)', (id, v, want) => expect(normalizeDistro(id, v)).toEqual(want));
  it('syftDistro / distroFromQualifier', () => {
    expect(syftDistro(doc('nginx'))).toEqual({ name: 'debian', version: '12' });
    expect(syftDistro({ distro: { id: 'debian', name: 'Debian GNU/Linux' } })).toBeNull();
    expect(distroFromQualifier('ubuntu-22.04')).toEqual({ name: 'ubuntu', version: '22.04' });
    expect(distroFromQualifier(undefined)).toBeNull();
  });
  it('syftVersion prefers the purl version (Go stdlib "go1.21.0" -> "1.21.0")', () => {
    expect(syftVersion({ type: 'go-module', version: 'go1.21.0', purl: 'pkg:golang/stdlib@1.21.0' })).toBe('1.21.0');
    expect(syftVersion({ type: 'go-module', version: 'UNKNOWN', purl: 'pkg:golang/github.com/tianon/gosu' })).toBe('UNKNOWN');
    expect(syftVersion({ type: 'rpm', version: '1:3.0.7-27.el9', purl: 'pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?epoch=1', metadata: { epoch: 1 } })).toBe('1:3.0.7-27.el9');
  });
  it('syftVersion keeps existing epochs', () => {
    expect(syftVersion({ type: 'rpm', version: '1:3.0.7-27.el9', metadata: { epoch: 1 } })).toBe('1:3.0.7-27.el9');
    expect(syftVersion({ type: 'rpm', version: '2.34-83.el9', metadata: { epoch: null } })).toBe('2.34-83.el9');
    expect(syftVersion({ type: 'deb', version: '1:2.39.2-1.1' })).toBe('1:2.39.2-1.1');
  });
});

describe('SyftImageSource', () => {
  const clock = fixedClock('2026-11-28T10:00:00.000Z');
  const image = sampleTarget({ id: 'tgt-img', kind: 'image', ref: 'nginx:1.25.3' });
  const key = ['syft', ...syftImageArgs(image.ref)].join(' ');

  it('runs syft from the registry with --platform and syft-json, and converts the output', async () => {
    const runner = new ScriptedCommandRunner({ [key]: { stdout: fixture('nginx') } });
    const ctx = tenantContext(T);
    const log = ctx.logger as RecordingLogger;
    const sbom = await new SyftImageSource({ runner, clock }).generateSbom(ctx, image);
    expect(runner.calls).toEqual(['syft scan registry:nginx:1.25.3 --platform linux/amd64 --output syft-json --quiet']);
    expect(sbom).toMatchObject({ targetId: 'tgt-img', sourceRevision: NGINX_DIGEST, generatedAt: '2026-11-28T10:00:00.000Z', generator: { name: 'syft', version: '1.57.1' } });
    expect(sbom.components.filter((c) => c.ecosystem === 'deb').length).toBeGreaterThan(5);
    const line = log.lines.find((l) => l.msg === 'sbom generated')!;
    expect(line.fields).toMatchObject({ os_packages: { 'deb debian 12': 8 }, digest_known: true });
    expect(JSON.stringify(log.lines)).not.toContain('libc6'); // only counts are logged
  });

  it('passes a configured platform; validates ref and platform', async () => {
    expect(syftImageArgs('nginx:1.25.3', 'linux/arm64/v8')).toContain('linux/arm64/v8');
    expect(DEFAULT_IMAGE_PLATFORM).toBe('linux/amd64');
    expect(() => syftImageArgs('nginx', '--evil')).toThrow(/invalid platform/);
    const src = new SyftImageSource({ runner: new ScriptedCommandRunner({}), clock });
    expect(src.key).toBe('syft-oci');
    expect(src.supports(sampleTarget())).toBe(false);
    await expect(src.generateSbom(tenantContext(T), { ...image, ref: '--config=/etc/passwd' })).rejects.toThrow(/invalid image reference/);
  });

  it('fails on non-zero exit or non-syft output', async () => {
    await expect(new SyftImageSource({ runner: new ScriptedCommandRunner({ [key]: { exitCode: 1 } }), clock }).generateSbom(tenantContext(T), image)).rejects.toThrow(SbomGenerationError);
    await expect(new SyftImageSource({ runner: new ScriptedCommandRunner({ [key]: { stdout: '{"bomFormat":"CycloneDX"}' } }), clock }).generateSbom(tenantContext(T), image)).rejects.toThrow(/Invalid syft JSON/);
  });
});
