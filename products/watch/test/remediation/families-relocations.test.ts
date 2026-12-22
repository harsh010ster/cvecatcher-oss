import { describe, expect, it } from 'vitest';
import type { Advisory, EcosystemAdapter, Finding, FixCandidate, PackageVersion } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding } from '@cvecatcher/contracts/fakes';
import {
  alignedTarget,
  bomImports,
  catalogRefs,
  detectFamily,
  gradleVariableRefs,
  isRelocation,
  knownRename,
  parsePomRelocation,
  planRemediation,
  type WatchRemediationDeps,
} from '../../src/index.js';
import { mavenScheme, memoryLogger } from './helpers.js';

const NOW = '2026-11-28T00:00:00.000Z';

const CATALOG = `[versions]
netty = "4.1.100.Final"
jackson = "2.15.0"

[libraries]
netty-codec-http = { module = "io.netty:netty-codec-http", version.ref = "netty" }
netty-handler = { group = "io.netty", name = "netty-handler", version.ref = "netty" }
netty-tcnative = { module = "io.netty:netty-tcnative-boringssl-static", version = "2.0.61.Final" }
jackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }
`;

const BUILD = `
val logbackVersion: String by project
dependencies {
    implementation("ch.qos.logback:logback-classic:$logbackVersion")
    implementation("ch.qos.logback:logback-core:\${logbackVersion}")
    implementation(platform("com.fasterxml.jackson:jackson-bom:2.15.0"))
    implementation("com.fasterxml.jackson.core:jackson-annotations")
    implementation(libs.netty.codec.http)
}
`;

const POM = `<project>
  <properties><guava.version>30.1.1-jre</guava.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>io.netty</groupId><artifactId>netty-bom</artifactId><version>4.1.100.Final</version><type>pom</type><scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>\${guava.version}</version></dependency>
    <dependency><groupId>com.google.guava</groupId><artifactId>guava-testlib</artifactId><version>\${guava.version}</version><scope>test</scope></dependency>
    <dependency><groupId>io.netty</groupId><artifactId>netty-buffer</artifactId></dependency>
    <dependency><groupId>io.netty</groupId><artifactId>netty-common</artifactId></dependency>
  </dependencies>
</project>`;

describe('version families', () => {
  it('reads catalog refs and script variables', () => {
    expect(catalogRefs(CATALOG)).toEqual([
      { module: 'io.netty:netty-codec-http', ref: 'netty' },
      { module: 'io.netty:netty-handler', ref: 'netty' },
      { module: 'com.fasterxml.jackson.core:jackson-databind', ref: 'jackson' },
    ]);
    expect(gradleVariableRefs(BUILD)).toEqual([
      { module: 'ch.qos.logback:logback-classic', variable: 'logbackVersion' },
      { module: 'ch.qos.logback:logback-core', variable: 'logbackVersion' },
    ]);
    expect(bomImports({ path: 'build.gradle.kts', content: BUILD })).toEqual(['com.fasterxml.jackson:jackson-bom']);
    expect(bomImports({ path: 'pom.xml', content: POM })).toEqual(['io.netty:netty-bom']);
  });

  it('detects catalog, property and BOM families (a family of one is none)', () => {
    const files = [{ path: 'gradle/libs.versions.toml', content: CATALOG }, { path: 'build.gradle.kts', content: BUILD }];
    expect(detectFamily(files, 'io.netty:netty-handler')).toEqual({ key: 'catalog:netty', members: ['io.netty:netty-codec-http', 'io.netty:netty-handler'] });
    expect(detectFamily(files, 'com.fasterxml.jackson.core:jackson-databind')).toBeNull();
    expect(detectFamily(files, 'ch.qos.logback:logback-core')).toEqual({ key: 'property:logbackVersion', members: ['ch.qos.logback:logback-classic', 'ch.qos.logback:logback-core'] });
    expect(detectFamily(files, 'com.fasterxml.jackson.core:jackson-annotations')).toEqual({
      key: 'bom:com.fasterxml.jackson:jackson-bom', members: ['com.fasterxml.jackson.core:jackson-annotations'], bom: 'com.fasterxml.jackson:jackson-bom',
    });
    const pom = [{ path: 'pom.xml', content: POM }];
    expect(detectFamily(pom, 'com.google.guava:guava')?.key).toBe('property:guava.version');
    expect(detectFamily(pom, 'io.netty:netty-common')).toMatchObject({ key: 'bom:io.netty:netty-bom', members: ['io.netty:netty-buffer', 'io.netty:netty-common'] });
  });

  it('aligned target: lowest common, unaffected version >= the single-artifact fix', () => {
    const v = (...xs: string[]): PackageVersion[] => xs.map((version) => ({ version }));
    const memberVersions = new Map([
      ['io.netty:netty-codec-http', v('4.1.100.Final', '4.1.108.Final', '4.1.118.Final', '4.1.119.Final')],
      ['io.netty:netty-handler', v('4.1.100.Final', '4.1.119.Final', '4.2.0.Alpha1')],
    ]);
    expect(alignedTarget({ scheme: mavenScheme, minimum: '4.1.108.Final', memberVersions, isAcceptable: () => true })).toBe('4.1.119.Final');
    expect(alignedTarget({ scheme: mavenScheme, minimum: '4.1.120.Final', memberVersions, isAcceptable: () => true })).toBeNull();
  });
});

describe('relocations', () => {
  it('known renames and POM <relocation>', () => {
    expect(knownRename('org.bouncycastle:bcprov-jdk15on')).toEqual({ name: 'org.bouncycastle:bcprov-jdk18on', source: 'known-rename' });
    expect(knownRename('org.bouncycastle:bcprov-jdk18on')).toBeNull();
    const pom = '<project><distributionManagement><relocation><groupId>com.mysql</groupId><artifactId>mysql-connector-j</artifactId><version>8.0.33</version></relocation></distributionManagement></project>';
    expect(parsePomRelocation(pom, 'mysql:mysql-connector-java')).toEqual({ name: 'com.mysql:mysql-connector-j', version: '8.0.33', source: 'pom' });
    expect(parsePomRelocation('<project/>', 'a:b')).toBeNull();
  });
});

// ---------------------------------------------------------------- planRemediation for Maven

function mavenAdapter(versions: Record<string, string[]>, fix: FixCandidate | null): EcosystemAdapter {
  return {
    key: 'maven',
    parseManifest: () => [],
    listVersions: async (n) => (versions[n] ?? []).map((version) => ({ version })),
    releaseNotes: async () => '',
    minimalSafeUpgrade: async () => fix,
  };
}

function directFinding(name: string, version: string, manifestPath: string): Finding {
  return sampleFinding(sampleAsset(name, version, 'maven', { location: { targetId: 'tgt', manifestPath, direct: true } }));
}

const adv = (id: string, name: string, events: Advisory['affected'][number]['ranges'][number]['events'], aliases: string[] = []): Advisory => ({
  id, aliases, sources: ['osv'], summary: '', published: NOW, modified: NOW, cvss: [], references: [],
  affected: [{ ecosystem: 'maven', packageName: name, ranges: [{ type: 'ECOSYSTEM', events }] }],
});

describe('planRemediation (Maven)', () => {
  const deps: WatchRemediationDeps = { schemes: [mavenScheme] };

  it('bcprov-jdk15on has no fix: proposes bcprov-jdk18on at the lowest safe version (relocation marker)', async () => {
    const finding = directFinding('org.bouncycastle:bcprov-jdk15on', '1.69', 'build.gradle.kts');
    const a = adv('GHSA-bc', 'org.bouncycastle:bcprov-jdk15on', [{ introduced: '0' }], ['CVE-2024-29857']);
    const a18 = adv('GHSA-bc-18', 'org.bouncycastle:bcprov-jdk18on', [{ introduced: '0' }, { fixed: '1.78' }], ['CVE-2024-29857']);
    const fix = await planRemediation(
      {
        finding, advisory: a, adapter: mavenAdapter({ 'org.bouncycastle:bcprov-jdk18on': ['1.71', '1.77', '1.78', '1.78.1', '1.80'] }, null),
        advisories: { query: async ({ packageName }: { packageName?: string }) => (packageName === 'org.bouncycastle:bcprov-jdk18on' ? [a18] : []) } as never,
        fix: null, now: NOW, log: memoryLogger(),
      },
      deps,
    );
    expect(fix).toMatchObject({ currentVersion: '1.69', targetVersion: '1.78', bump: 'major', fixedVersions: [], parent: { name: 'org.bouncycastle:bcprov-jdk18on', targetVersion: '1.78' } });
    expect(isRelocation(fix!)).toBe(true);
  });

  it('netty family: the target is raised to a version every catalog member publishes', async () => {
    const finding = directFinding('io.netty:netty-codec-http', '4.1.100.Final', 'gradle/libs.versions.toml');
    const a = adv('GHSA-n', 'io.netty:netty-codec-http', [{ introduced: '0' }, { fixed: '4.1.108.Final' }]);
    const single: FixCandidate = { currentVersion: '4.1.100.Final', targetVersion: '4.1.108.Final', bump: 'patch', fixedVersions: ['4.1.108.Final'], remainingAdvisories: [], withinConstraint: true, foundAt: NOW };
    const files: Record<string, string> = { 'gradle/libs.versions.toml': CATALOG };
    const fix = await planRemediation(
      {
        finding, advisory: a,
        adapter: mavenAdapter({ 'io.netty:netty-codec-http': ['4.1.100.Final', '4.1.108.Final', '4.1.110.Final'], 'io.netty:netty-handler': ['4.1.100.Final', '4.1.110.Final'] }, single),
        advisories: { query: async () => [] }, fix: single, now: NOW, log: memoryLogger(), readFile: async (p) => files[p] ?? null,
      },
      deps,
    );
    expect(fix).toMatchObject({ targetVersion: '4.1.110.Final', bump: 'patch' });
    expect(fix?.parent).toBeUndefined();
  });

  it('BOM-managed member: bumps the BOM to the lowest version managing a safe version', async () => {
    const finding = directFinding('io.netty:netty-common', '4.1.100.Final', 'pom.xml');
    const a = adv('GHSA-c', 'io.netty:netty-common', [{ introduced: '0' }, { fixed: '4.1.118.Final' }]);
    const single: FixCandidate = { currentVersion: '4.1.100.Final', targetVersion: '4.1.118.Final', bump: 'patch', fixedVersions: ['4.1.118.Final'], remainingAdvisories: [], withinConstraint: true, foundAt: NOW };
    const managed: Record<string, string> = { '4.1.110.Final': '4.1.110.Final', '4.1.118.Final': '4.1.118.Final' };
    const fix = await planRemediation(
      {
        finding, advisory: a, adapter: mavenAdapter({ 'io.netty:netty-bom': ['4.1.100.Final', '4.1.110.Final', '4.1.118.Final'] }, single),
        advisories: { query: async () => [] }, fix: single, now: NOW, log: memoryLogger(), readFile: async (p) => (p === 'pom.xml' ? POM : null),
      },
      { ...deps, bomManagedVersions: async (_bom, v) => (managed[v] ? new Map([['io.netty:netty-common', managed[v]!]]) : null) },
    );
    expect(fix?.parent).toEqual({ name: 'io.netty:netty-bom', currentVersion: '4.1.100.Final', targetVersion: '4.1.118.Final', bump: 'patch' });
    expect(isRelocation(fix!)).toBe(false);
  });

  it('without schemes it is the pre-WP-40 behaviour', async () => {
    const finding = directFinding('a:b', '1.0', 'pom.xml');
    expect(await planRemediation({ finding, advisory: adv('X', 'a:b', [{ introduced: '0' }]), adapter: mavenAdapter({}, null), advisories: { query: async () => [] }, fix: null, now: NOW, log: memoryLogger() }, undefined)).toBeNull();
  });
});
